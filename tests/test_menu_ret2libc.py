from __future__ import annotations

import subprocess

import pytest
from test_rop_syscall import GADGET_BLOB, _synthetic_elf

from triage_web.autopwn import registry
from triage_web.autopwn.strat_menu_ret2libc import _static_plan, solve_menu_ret2libc


def _view(**kw):
    base = {
        "path": "x",
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset({"puts", "printf", "fgets", "__isoc99_scanf", "__libc_start_main"}),
        "func_names": frozenset({"main"}),
        "strings_lc": "main menu\n1) store secret\n3) exit\n> \n%d\n",
        "wins": (),
        "smc_reason": None,
    }
    base.update(kw)
    return registry.StaticView(**base)


def test_score_gate_hits_for_menu_binary():
    scored = registry._score_menu_ret2libc(_view())
    assert scored is not None
    score, why = scored
    assert 70 <= score < 75
    assert "menu" in why


def test_score_gate_rejects_other_shapes():
    assert registry._score_menu_ret2libc(_view(wins=("win",))) is None
    assert registry._score_menu_ret2libc(_view(fmt="PE")) is None
    assert registry._score_menu_ret2libc(_view(arch="aarch64")) is None
    assert registry._score_menu_ret2libc(_view(imports=frozenset({"printf", "puts"}))) is None
    assert registry._score_menu_ret2libc(_view(imports=frozenset({"fgets"}))) is None


def test_score_registered_in_plan_order():
    plans = registry.plan(_view())
    names = [p.name for p in plans]
    assert "menu_ret2libc" in names
    scores = {p.name: p.score for p in plans}
    assert scores["menu_ret2libc"] > scores["ret2libc"]


def test_static_plan_builds_newline_free_orw_chains():
    plan = _static_plan(_synthetic_elf())
    assert plan is not None
    assert all(b"\n" not in blob for _, blob in plan)
    offs = [off for off, _ in plan]
    assert offs == sorted(offs)
    assert offs[0] >= 0x20
    off, blob = plan[0]
    assert blob[:off] == b"A" * off


def test_static_plan_rejects_incomplete_gadget_set():
    raw = bytearray(_synthetic_elf())
    i = 0x100 + GADGET_BLOB.index(b"\x0f\x05")
    raw[i : i + 2] = b"\x90\x90"
    assert _static_plan(bytes(raw)) is None


def test_solve_rejects_non_elf(tmp_path):
    p = tmp_path / "fake.bin"
    p.write_bytes(b"MZ" + b"\x00" * 32)
    r = solve_menu_ret2libc(str(p))
    assert not r.ok
    assert "not an elf" in r.reason.lower()


def _gcc() -> bool:
    try:
        return subprocess.run(["gcc", "--version"], capture_output=True, timeout=15).returncode == 0
    except OSError:
        return False


_MENU_C = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__asm__(
    ".globl gadget_ret\\n"
    "gadget_ret:\\n"
    " ret\\n"
    ".globl gadget_pop_rdi\\n"
    "gadget_pop_rdi:\\n"
    " pop %rdi\\n"
    " ret\\n"
);

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    while (1) {
        int choice = -1;
        printf("> ");
        if (scanf("%d", &choice) != 1) return 0;
        getchar();
        if (choice == 1) {
            char buf[64];
            unsigned char key = (unsigned char)(rand() & 0xFF);
            memset(buf, 0, sizeof buf);
            if (!fgets(buf, 256, stdin)) return 0;
            for (int i = 0; i < 0x40; i++) buf[i] ^= key;
            puts("stored");
        } else if (choice == 3) {
            break;
        } else {
            puts("?");
        }
    }
    return 0;
}
"""


@pytest.mark.skipif(not _gcc(), reason="gcc unavailable")
def test_solve_live_menu_ret2libc_fixture(tmp_path):
    src = tmp_path / "vault.c"
    src.write_text(_MENU_C, encoding="utf-8")
    rc = subprocess.run(
        ["gcc", "-O0", "-no-pie", "-fno-stack-protector", "-o", "vault", "vault.c"],
        cwd=tmp_path,
        capture_output=True,
        timeout=30,
    )
    assert rc.returncode == 0, rc.stderr
    r = solve_menu_ret2libc(str(tmp_path / "vault"), timeout=240)
    assert r.ok, r.reason + " | " + " / ".join(r.log[-5:])
    assert r.flag and r.flag.startswith("flag{")
