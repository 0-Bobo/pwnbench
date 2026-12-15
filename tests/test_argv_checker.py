from __future__ import annotations

import subprocess
import time

import pytest

from triage_web.autopwn import registry, runner
from triage_web.autopwn.strat_argv_checker import (
    _brute_positions,
    _looks_success,
    solve_argv_checker,
)


def _view(**kw):
    base = {
        "path": "x",
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset({"__isoc99_scanf", "puts", "printf"}),
        "func_names": frozenset({"main"}),
        "strings_lc": "enter the key\ncorrect\nwrong\n",
        "wins": (),
        "smc_reason": None,
    }
    base.update(kw)
    return registry.StaticView(**base)


def test_score_gate_hits_for_stdin_checker():
    scored = registry._score_argv_checker(_view())
    assert scored is not None
    score, why = scored
    assert 70 <= score < 75
    assert "per-character" in why


def test_score_gate_rejects_win_and_non_elf():
    assert registry._score_argv_checker(_view(wins=("win",))) is None
    assert registry._score_argv_checker(_view(fmt="PE")) is None
    assert registry._score_argv_checker(_view(arch="arm")) is None
    assert registry._score_argv_checker(_view(imports=frozenset({"printf", "puts"}))) is None
    assert registry._score_argv_checker(_view(strings_lc="just text")) is None
    assert registry._score_argv_checker(_view(imports=frozenset({"printf"}))) is None
    assert registry._score_argv_checker(_view(imports=frozenset({"socket", "bind", "scanf", "puts"}))) is None


def test_score_registered_in_plan_order():
    plans = registry.plan(_view())
    names = [p.name for p in plans]
    assert "argv_checker" in names
    scores = {p.name: p.score for p in plans}
    assert scores["argv_checker"] > scores["brute"]


def test_looks_success_words_and_pattern():
    assert _looks_success(b"Correct!")
    assert _looks_success(b"congratz")
    assert not _looks_success(b"wrong")
    assert _looks_success(b"nope flag{xyz_ab}", r"flag\{[^}\n]{4,190}\}")


def test_brute_positions_quadratic_oracle():
    def t_of(c: int) -> int:
        return (c * c + 3 * c) & 0xFF

    answer = "z3isoverkill"
    table = [t_of(ord(ch)) for ch in answer]

    def run_fn(data: bytes) -> tuple[int, bytes, dict[int, int]]:
        cand = data.rstrip(b"\n").ljust(20, b"A")
        out = b""
        prog = 0
        counts: dict[int, int] = {}
        for i, ch in enumerate(cand[: len(table)]):
            prog += 1
            if t_of(ch) != table[i]:
                counts[0x2000] = counts.get(0x2000, 0) + (20 - i)
                break
            counts[0x1000 + i] = 1
            if i + 1 == len(table):
                out = b"Correct!\n"
        return prog, out, counts

    log: list[str] = []
    got, flag = _brute_positions(run_fn, flag_pattern=None, max_positions=20, deadline=time.monotonic() + 10.0, log=log)
    assert got == answer
    assert flag is None


def test_brute_positions_no_early_exit_accumulator_oracle():
    answer = "fixme"
    table = [(ord(ch) * ord(ch) + 7 * ord(ch)) & 0xFF for ch in answer]

    def run_fn(data: bytes) -> tuple[int, bytes, dict[int, int]]:
        cand = data.rstrip(b"\n").ljust(12, b"A")
        out = b"No, not my flag...\n"
        prog = 0
        counts: dict[int, int] = {}
        for i, ch in enumerate(cand[: len(table)]):
            prog += 1
            counts[0x500] = counts.get(0x500, 0) + 1
            o = ord(chr(ch))
            if ((o * o + 7 * o) & 0xFF) == table[i]:
                counts[0x900] = counts.get(0x900, 0) + 1
        if all(((o2 * o2 + 7 * o2) & 0xFF) == t for o2, t in zip(cand[: len(table)], table, strict=False)):
            out = b"Correct!\n"
        return prog, out, counts

    log: list[str] = []
    got, _flag = _brute_positions(
        run_fn, flag_pattern=None, max_positions=10, deadline=time.monotonic() + 10.0, log=log
    )
    assert got[: len(answer)] == answer


def test_solve_rejects_non_elf(tmp_path):
    p = tmp_path / "fake.exe"
    p.write_bytes(b"MZ" + b"\x00" * 32)
    r = solve_argv_checker(str(p))
    assert not r.ok
    assert "not an elf" in r.reason


def test_solve_declines_an_unconfirmed_answer_with_ambiguous_target_output(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_argv_checker as sac

    monkeypatch.setattr(sac, "_brute_positions", lambda *a, **k: ("notaflag", None))

    class FakeProc:
        stdout = b"please continue...\n"
        stderr = b""

    monkeypatch.setattr(runner, "run_target", lambda *a, **k: FakeProc())
    r = solve_argv_checker(str(autopwn_samples["arith_check"]))
    assert not r.ok
    assert r.flag is None
    assert "not confirmed" in r.reason


def _gcc() -> bool:
    try:
        return subprocess.run(["gcc", "--version"], capture_output=True, timeout=15).returncode == 0
    except OSError:
        return False


def _pick_answer(k: int = 3, n: int = 12) -> str:
    seen: dict[int, int] = {}
    chars: list[str] = []
    for c in range(0x21, 0x7F):
        t = (c * c + k * c) & 0xFF
        if t not in seen:
            seen[t] = c
            chars.append(chr(c))
        if len(chars) == n:
            break
    return "".join(chars)


_LIVE_C = """
#include <stdio.h>
static const unsigned char T[12] = {%s};
int main(void) {
    char buf[32];
    if (scanf("%%20s", buf) != 1) return 1;
    for (int i = 0; i < 12; i++) {
        unsigned c = (unsigned char)buf[i];
        if (!c || (unsigned char)(c * c + 3 * c) != T[i]) { puts("Wrong"); return 2; }
    }
    puts("Correct!");
    return 0;
}
"""


@pytest.mark.skipif(not _gcc(), reason="gcc unavailable")
def test_solve_live_quadratic_fixture(tmp_path):
    answer = _pick_answer()
    assert len(answer) == 12
    table = ",".join(str((ord(ch) * ord(ch) + 3 * ord(ch)) & 0xFF) for ch in answer)
    src = tmp_path / "keycheck.c"
    src.write_text(_LIVE_C % table, encoding="utf-8")
    out = tmp_path / "keycheck"
    rc = subprocess.run(
        ["gcc", "-O0", "-no-pie", "-fno-stack-protector", "-o", "keycheck", "keycheck.c"],
        cwd=tmp_path,
        capture_output=True,
        timeout=30,
    )
    assert rc.returncode == 0, rc.stderr
    r = solve_argv_checker(str(out), timeout=180)
    assert r.ok, r.reason + " | " + " / ".join(r.log[-5:])
    assert r.answer == answer
