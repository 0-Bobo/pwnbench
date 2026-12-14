from __future__ import annotations

import base64
import platform
import subprocess
from pathlib import Path

import pytest

from triage_web.autopwn import registry, strat_stdin_fuzz
from triage_web.autopwn.strat_stdin_fuzz import (
    _FRAME_PREFIXES,
    _recipes,
    detect_framing,
    framed_recipes,
    solve_stdin_fuzz,
)

FIXTURE_C = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int prod = -1, qty = 0;
    printf("menu\\n> ");
    fflush(stdout);
    if (scanf("%d", &prod) != 1) return 0;
    if (prod < 1 || prod > 9) return 0;
    printf("qty\\n> ");
    fflush(stdout);
    if (scanf("%d", &qty) != 1) return 0;
    long cost = (long)prod * qty;
    if (cost > 100) { printf("troppo\\n"); return 0; }
    if (prod == 3 && cost < 0) {
        FILE *f = fopen("flag.txt", "r");
        char buf[64];
        if (f && fgets(buf, sizeof buf, f)) printf("%s\\n", buf);
        if (f) fclose(f);
        return 0;
    }
    printf("ok\\n");
    return 0;
}
"""


def test_recipes_shape() -> None:
    recipes = _recipes()
    assert "3\n-1\nn\n" in recipes
    assert "7\n" in recipes
    assert len(recipes) <= 150


def _view(target: Path, **overrides: object) -> registry.StaticView:
    fields: dict = {
        "path": str(target),
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset({"__isoc99_scanf"}),
        "func_names": frozenset(),
        "strings_lc": "",
        "wins": (),
        "smc_reason": None,
    }
    fields.update(overrides)
    return registry.StaticView(**fields)


_GCC: bool | None = None


def _gcc_available() -> bool:
    global _GCC
    if _GCC is None:
        try:
            res = subprocess.run(["gcc", "--version"], capture_output=True, timeout=15)
            _GCC = res.returncode == 0
        except OSError:
            _GCC = False
    return _GCC


@pytest.mark.skipif(platform.system() != "Linux" or not _gcc_available(), reason="gcc unavailable")
def test_live_menu_fixture_recovers_flag(tmp_path: Path) -> None:
    src = tmp_path / "menufix.c"
    src.write_text(FIXTURE_C, encoding="utf-8")
    out = tmp_path / "menufix"
    res = subprocess.run(["gcc", "-O0", "-o", str(out), str(src)], cwd=tmp_path, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    (tmp_path / "flag.txt").write_text("flag{stdin_fuzz_live}\n", encoding="utf-8")

    v = _view(out)
    assert registry._score_stdin_fuzz(v) is not None

    r = solve_stdin_fuzz(str(out), timeout=120.0)
    assert r.ok, r.reason
    assert r.flag == "flag{stdin_fuzz_live}"
    assert r.recipe.startswith("3\n")


def test_gate_requires_reads_input(tmp_path: Path) -> None:
    assert registry._score_stdin_fuzz(_view(tmp_path / "x")) is not None
    assert registry._score_stdin_fuzz(_view(tmp_path / "x", fmt="PE")) is None
    assert registry._score_stdin_fuzz(_view(tmp_path / "x", arch="mips")) is None
    assert registry._score_stdin_fuzz(_view(tmp_path / "x", imports=frozenset({"socket", "scanf"}))) is None


# --- Phase 43: framing-aware mutation ------------------------------------------


def _capture_scripts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    capture: list[str] = []

    class FakeProc:
        stdout = b"FUZZ-TRIED 0\n"
        stderr = b""

    def fake_run_script(script: str, timeout: float = 30.0):
        capture.append(script)
        return FakeProc()

    monkeypatch.setattr(strat_stdin_fuzz, "run_script", fake_run_script)
    return capture


def test_detect_framing_signals(tmp_path: Path) -> None:
    clean = tmp_path / "clean.bin"
    clean.write_bytes(b"\x7fELF" + b"\x00" * 64)
    assert detect_framing(str(clean)) is None

    htons = tmp_path / "htons.bin"
    htons.write_bytes(b"\x7fELF" + b"junk" + b"htons" + b"junk")
    assert detect_framing(str(htons)) == "u16-be"

    ntohl = tmp_path / "ntohl.bin"
    ntohl.write_bytes(b"recv\x00ntohl\x00")
    assert detect_framing(str(ntohl)) == "u32-be"

    bswap = tmp_path / "bswap.bin"
    bswap.write_bytes(b"__bswap_16_ka")
    assert detect_framing(str(bswap)) == "u16-be"

    both = tmp_path / "both.bin"
    both.write_bytes(b"xxntohsxxntohlxx")  # first matching hint wins
    assert detect_framing(str(both)) == "u16-be"

    delimited = tmp_path / "delimited.bin"
    delimited.write_bytes(b'scanf("%63s")\nfgets line\n')  # \n-delimited framing is not modeled
    assert detect_framing(str(delimited)) is None

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert detect_framing(str(empty)) is None

    assert detect_framing(str(tmp_path / "nope.bin")) is None  # missing file
    assert detect_framing(str(tmp_path)) is None  # directory: OSError -> no signal


def test_framed_recipes_well_formed_bulk_and_boundary_lengths() -> None:
    for frame, (width, order) in _FRAME_PREFIXES.items():
        top = (1 << (8 * width)) - 1
        recipes = framed_recipes(frame)
        assert recipes, frame
        assert len(recipes) <= strat_stdin_fuzz._MAX_FRAMED_RECIPES
        well_formed = sum(1 for r in recipes if int.from_bytes(r[:width], order) == len(r) - width)
        assert well_formed >= 24, frame  # the bulk keeps length == len(payload)
        probe_lens = {int.from_bytes(r[:width], order) for r in recipes if r[width:] == b"A" * 64}
        assert {0, 1, 63, 65, top - 1, top} <= probe_lens, frame  # boundary tail swings the length field


def _payload_universe(seeds: list[bytes]) -> set[bytes]:
    out: set[bytes] = set()
    for seed in seeds:
        out.add(seed)
        out.update(strat_stdin_fuzz._payload_mutants(seed))
    return out


def test_framed_recipes_mutate_only_the_payload_region() -> None:
    seeds = strat_stdin_fuzz._framed_seeds()
    # mutant contract: <=3 differing bytes, each rewritten to 0x00 or 0xFF
    for seed in seeds:
        for mutant in strat_stdin_fuzz._payload_mutants(seed):
            diffs = [i for i in range(len(seed)) if mutant[i] != seed[i]]
            assert 1 <= len(diffs) <= 3
            assert all(mutant[i] in (0x00, 0xFF) for i in diffs)

    universe = _payload_universe(seeds)
    for frame, (width, _order) in _FRAME_PREFIXES.items():
        for recipe in framed_recipes(frame):
            assert recipe[width:] in universe, (frame, recipe)


def test_framing_off_is_byte_identical_to_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_enc = [base64.b64encode(r.encode()).decode() for r in _recipes()]
    clean = tmp_path / "clean.bin"
    clean.write_bytes(b"\x7fELF" + b"\x00" * 64)
    delimited = tmp_path / "delimited.bin"
    delimited.write_bytes(b'scanf("%63s")\nfgets line\n')
    scripts = _capture_scripts(monkeypatch)
    for target in (clean, delimited):
        r = solve_stdin_fuzz(str(target), timeout=30.0)
        assert not r.ok
        assert r.frame is None
        assert "framed" not in r.reason
    assert len(scripts) == 2
    for script in scripts:
        assert f"RECIPES = {legacy_enc!r}" in script


def test_framed_mode_appends_mutants_and_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    framed_bin = tmp_path / "framed.bin"
    framed_bin.write_bytes(b"\x7fELF" + b"\x00" * 8 + b"libc\0htons\0recv\0")
    _capture_scripts(monkeypatch)
    r = solve_stdin_fuzz(str(framed_bin), timeout=30.0)
    assert not r.ok
    assert r.frame == "u16-be"
    assert "(framed: u16-be length prefix)" in r.reason
    legacy_enc = [base64.b64encode(x.encode()).decode() for x in _recipes()]
    framed_enc = [base64.b64encode(b).decode() for b in framed_recipes("u16-be")]
    scripts = _capture_scripts(monkeypatch)
    solve_stdin_fuzz(str(framed_bin), timeout=30.0)
    assert f"RECIPES = {(legacy_enc + framed_enc)!r}" in scripts[-1]


def test_explicit_frame_hint_wins_and_pinned_stdin_skips_framing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = tmp_path / "clean.bin"
    clean.write_bytes(b"\x7fELF" + b"\x00" * 64)
    _capture_scripts(monkeypatch)
    r = solve_stdin_fuzz(str(clean), timeout=30.0, frame="u16-le")  # hint wins over a clean binary
    assert not r.ok
    assert r.frame == "u16-le"
    assert "framed: u16-le length prefix" in r.reason

    hinted = tmp_path / "hinted.bin"
    hinted.write_bytes(b"junkntohsjunk")
    r2 = solve_stdin_fuzz(str(hinted), timeout=30.0, stdin="PIN")  # operator-pinned stdin: no framing
    assert not r2.ok
    assert r2.frame is None
    assert "framed" not in r2.reason
    user_enc = base64.b64encode(b"PIN").decode()
    legacy_enc = [base64.b64encode(x.encode()).decode() for x in _recipes()]
    capture = _capture_scripts(monkeypatch)
    solve_stdin_fuzz(str(hinted), timeout=30.0, stdin="PIN")
    assert f"RECIPES = {[user_enc, *legacy_enc]!r}" in capture[-1]


def test_stdin_fuzz_attempt_detail_carries_frame_note(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hinted = tmp_path / "hinted.bin"
    hinted.write_bytes(b"\x7fELF" + b"junk" + b"htons" + b"junk")
    recipe = framed_recipes("u16-be")[0]  # first framed recipe: well-formed u16-be frame
    data = recipe
    assert int.from_bytes(data[:2], "big") == len(data) - 2 == 8  # length field consistent with payload
    out = f"FUZZ-FLAG flag{{framed}}\nFUZZ-RECIPE {base64.b64encode(recipe).decode()}\nFUZZ-TRIED 7\n"

    class FakeProc:
        stdout = out.encode()
        stderr = b""

    monkeypatch.setattr(strat_stdin_fuzz, "run_script", lambda script, timeout=30.0: FakeProc())
    ctx = registry.RunCtx(path=str(hinted), flag_pattern=None, remaining=60.0)
    attempt = registry._run_stdin_fuzz(ctx)
    assert attempt.ok
    assert attempt.flag == "flag{framed}"
    assert attempt.strategy == "stdin_fuzz"
    assert "recipe=" in attempt.detail
    assert "framed: u16-be length prefix" in attempt.detail


def test_framed_recipes_reject_unknown_frame_and_pack_len_wraps() -> None:
    with pytest.raises(ValueError):
        framed_recipes("u64-le")
    for frame, (width, order) in _FRAME_PREFIXES.items():
        assert len(strat_stdin_fuzz._pack_len(frame, (1 << (8 * width)) - 1)) == width
        assert int.from_bytes(strat_stdin_fuzz._pack_len(frame, 1 << (8 * width)), order) == 0


FRAME_FIXTURE_C = """
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char hdr[2];
    if (read(0, hdr, 2) != 2) return 0;
    unsigned n = (unsigned)hdr[0] | ((unsigned)hdr[1] << 8); /* u16 LE length prefix */
    char buf[64];
    ssize_t got = read(0, buf, sizeof buf);
    if (n == 8 && got == 8 && memcmp(buf, "AAAAAAAA", 8) == 0) {
        FILE *f = fopen("flag.txt", "r");
        char out[64];
        if (f && fgets(out, sizeof out, f)) printf("%s\\n", out);
        if (f) fclose(f);
        return 0;
    }
    printf("reject\\n");
    return 0;
}
"""


@pytest.mark.skipif(platform.system() != "Linux" or not _gcc_available(), reason="gcc unavailable")
def test_live_framed_fixture_recovers_flag(tmp_path: Path) -> None:
    src = tmp_path / "framefix.c"
    src.write_text(FRAME_FIXTURE_C, encoding="utf-8")
    out = tmp_path / "framefix"
    res = subprocess.run(["gcc", "-O0", "-o", str(out), str(src)], cwd=tmp_path, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    (tmp_path / "flag.txt").write_text("flag{framed_fuzz_live}\n", encoding="utf-8")

    r = solve_stdin_fuzz(str(out), timeout=120.0, frame="u16-le")
    assert r.ok, r.reason
    assert r.frame == "u16-le"
    assert r.flag == "flag{framed_fuzz_live}"
    data = r.recipe.encode("latin-1")
    # captured stdin: the u16-LE length field matches the payload it prefixes
    assert int.from_bytes(data[:2], "little") == len(data) - 2 == 8
