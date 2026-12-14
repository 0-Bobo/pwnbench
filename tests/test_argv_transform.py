import subprocess

import pytest

from triage_web.autopwn import runner
from triage_web.autopwn.strat_argv_transform import (
    _blob_len,
    _blob_windows,
    _candidates,
    _order_chars,
    _sets_from_table,
    solve_argv_transform,
)

PLANTED = "triage-argv-transform-ok"
KEY = [(i * 11 + 7) & 0xFF for i in range(len(PLANTED))]


def _up(ch):
    return chr(ord(ch) - 32) if "a" <= ch <= "z" else ch


def _blob():
    return [(ord(_up(c)) ^ KEY[i]) & 0xFF for i, c in enumerate(PLANTED)]


def _gcc_available():
    try:
        p = subprocess.run(["gcc", "--version"], capture_output=True, timeout=30)
    except OSError:
        return False
    return p.returncode == 0


def _xor_table(L, key):
    return {chr(k): bytes((k ^ key[i]) & 0xFF for i in range(L)) for k in range(0x20, 0x7F)}


def _up_table(L, key):
    def up(b):
        return b - 32 if 97 <= b <= 122 else b

    return {chr(k): bytes(((up(k) ^ key[i]) & 0xFF) for i in range(L)) for k in range(0x20, 0x7F)}


def test_order_chars_prefers_leet_then_lowercase():
    assert _order_chars(list("!Ii0Oo_-")) == ["_", "!", "0", "i", "o", "I", "O", "-"]


def test_sets_xor_bijective_recovers_planted():
    L = 8
    planted = "sp1n_r0d"
    key = [3, 5, 7, 11, 13, 17, 19, 23]
    blob = bytes((ord(planted[i]) ^ key[i]) & 0xFF for i in range(L))
    table = _xor_table(L, key)
    sets = _sets_from_table(table, blob, L)
    assert all(len(s) == 1 for s in sets)
    assert _candidates(sets) == [planted]


def test_sets_case_collision_classes():
    L = 9
    planted = "triage-ok"
    key = [7, 14, 21, 28, 35, 42, 49, 56, 63]
    blob = bytes((ord(_up(planted[i])) ^ key[i]) & 0xFF for i in range(L))
    table = _up_table(L, key)
    sets = _sets_from_table(table, blob, L)
    for i, ch in enumerate(planted):
        if "a" <= ch <= "z":
            assert sorted(sets[i]) == sorted([ch, chr(ord(ch) - 32)])
        else:
            assert sets[i] == [ch]
    assert _candidates(sets)[0] == planted


def test_candidates_cap_and_ordering():
    sets = [list("abc"), list("xy"), list("ab"), list("q")]
    cands = _candidates(sets)
    assert len(cands) == 12
    assert cands[0] == "axaq"
    big = [list("ab")] * 8
    assert len(_candidates(big)) == 64


def test_blob_len_scans_nul():
    assert _blob_len(b"ABCD\x00junk") == 4
    assert _blob_len(b"ABCD") == 0


def test_blob_windows_matches_true_blob():
    L = 6
    key = [3, 1, 4, 1, 5, 9]
    planted = "abc123"
    table = _xor_table(L, key)
    blob = bytes((ord(planted[i]) ^ key[i]) & 0xFF for i in range(L))
    ro = b"junkpad\x00\x00" + blob + b"\x00tail"
    wins = _blob_windows(ro, table, L)
    assert blob in wins


def test_solve_rejects_non_elf(tmp_path):
    p = tmp_path / "fake.bin"
    p.write_bytes(b"MZ" + b"\x00" * 64)
    res = solve_argv_transform(str(p))
    assert res.ok is False
    assert res.flag is None
    assert "elf" in res.reason


def _fixture_src(plan):
    L = len(PLANTED)
    blob_c = ",".join(str(b) for b in _blob()) + ",0"
    lines = [
        "#include <stdio.h>",
        "#include <string.h>",
        f"static const unsigned char blob[{L + 1}] = {{{blob_c}}};",
    ]
    if plan == "a":
        lines += [
            "static int cmp2(const unsigned char *a, const unsigned char *b) {",
            "    int i;",
            f"    for (i = 0; i < {L}; i++) {{",
            "        if (a[i] != b[i]) {",
            "            return 0;",
            "        }",
            "    }",
            "    return 1;",
            "}",
        ]
    lines += [
        "int main(int argc, char **argv) {",
        f"    unsigned char out[{L + 1}];",
        "    int i;",
        "    int ok;",
        "    if (argc < 2 || strlen(argv[1]) != " + str(L) + ") {",
        '        puts("Wrong input");',
        "        return 0;",
        "    }",
        f"    for (i = 0; i < {L}; i++) {{",
        "        unsigned char c = (unsigned char)argv[1][i];",
        "        if (c >= 'a' && c <= 'z') {",
        "            c = (unsigned char)(c - 32);",
        "        }",
        "        out[i] = (unsigned char)((c ^ (unsigned char)((i * 11 + 7) & 0xFF)) & 0xFF);",
        "    }",
        f"    out[{L}] = 0;",
    ]
    if plan == "a":
        lines += ["    ok = cmp2(out, blob);"]
    else:
        lines += [
            "    ok = 1;",
            f"    for (i = 0; i < {L}; i++) {{",
            "        if (out[i] != blob[i]) {",
            "            ok = 0;",
            "            break;",
            "        }",
            "    }",
        ]
    lines += [
        "    if (ok) {",
        '        puts("Input correct!");',
        "    } else {",
        '        puts("Wrong input");',
        "    }",
        "    return 0;",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _compile(tmp_path, plan):
    src = tmp_path / f"argvx_{plan}.c"
    src.write_text(_fixture_src(plan), encoding="utf-8")
    elf = tmp_path / f"argvx_{plan}.bin"
    p = subprocess.run(["gcc", "-O0", "-o", str(elf), str(src)], capture_output=True, timeout=120)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    return str(elf)


@pytest.mark.skipif(not _gcc_available(), reason="gcc unavailable")
def test_solve_argv_transform_plan_a(tmp_path):
    elf = _compile(tmp_path, "a")
    res = solve_argv_transform(str(elf), max_positions=32)
    assert res.ok, res.reason
    assert res.flag == PLANTED
    assert PLANTED in res.candidates
    assert len(res.candidates) <= 64
    for i, ch in enumerate(PLANTED):
        s = res.per_position[i]
        assert ch in s
        if "a" <= ch <= "z":
            assert chr(ord(ch) - 32) in s
        assert len(s) <= 2
    p = runner.run_target(str(elf), stdin=b"", argv=(res.flag,), timeout=10.0)
    assert b"Input correct!" in p.stdout


@pytest.mark.skipif(not _gcc_available(), reason="gcc unavailable")
def test_solve_argv_transform_plan_b(tmp_path):
    elf = _compile(tmp_path, "b")
    res = solve_argv_transform(str(elf), max_positions=32)
    assert res.ok, res.reason
    assert res.flag == PLANTED
    assert PLANTED in res.candidates
    p = runner.run_target(str(elf), stdin=b"", argv=(res.flag,), timeout=10.0)
    assert b"Input correct!" in p.stdout
