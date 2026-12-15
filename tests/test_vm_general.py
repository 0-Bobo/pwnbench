"""Phase 49 tests: the learned (generalized) stack-VM lift.

The legacy lift (strat_vm_lift) hardcodes tiny_vm's 7-opcode map and key
0xA5. The learned lift (strat_vm_general) recovers the dispatch construct
and handler effects from the interpreter binary itself, then interprets the
bytecode in Python - no full-length emulation.
"""

from __future__ import annotations

import shlex
import subprocess
import time
from functools import reduce
from operator import xor
from pathlib import Path

import pytest

from triage_web.autopwn import strat_vm_general as general
from triage_web.autopwn.strat_emulate import HAS_UNICORN
from triage_web.autopwn.strat_vm_lift import solve_vm_lift

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

needs_unicorn = pytest.mark.skipif(not HAS_UNICORN, reason="unicorn unavailable")


def _tool_available(tool: str) -> bool:
    try:
        probe = subprocess.run([tool, "--version"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


requires_gcc = pytest.mark.skipif(not _tool_available("gcc"), reason="gcc unavailable")


requires_gxx = pytest.mark.skipif(not _tool_available("g++"), reason="g++ unavailable")


# --- tiny_vm: the learned path must agree with the hardcoded map ------------


@needs_unicorn
def test_learn_recovers_tiny_vm_dispatch_and_the_0xa5_family():
    profile = general.learn_vm_profile(str(SAMPLES / "tiny_vm"))
    assert profile is not None
    assert profile.shape == "jump_table_rel32"
    assert sorted(profile.ops) == list(range(7))
    general.classify_handlers(profile)
    xor_ops = [op for op, info in profile.ops.items() if "alu:xor" in info.tags]
    cmp_ops = [op for op, info in profile.ops.items() if "alu:cmp" in info.tags]
    assert xor_ops == [2]  # the XOR handler at 0x401216
    assert cmp_ops == [5]  # the CMP handler at 0x4012ef


@needs_unicorn
def test_learned_lift_solves_tiny_vm_with_the_same_key_and_flag():
    learned = general.solve_vm_lift_learned(str(SAMPLES / "tiny_vm"))
    assert learned.ok
    assert learned.flag == "flag{vm_devirtualized}"
    assert learned.key == 0xA5
    assert learned.ops == 158


def test_legacy_lift_on_tiny_vm_is_unchanged():
    r = solve_vm_lift(str(SAMPLES / "tiny_vm"))
    assert r.ok
    assert r.flag == "flag{vm_devirtualized}"
    assert r.key == 0xA5
    assert r.ops == 158


@needs_unicorn
def test_registry_run_vm_lift_prefers_the_legacy_lift_on_tiny_vm():
    from triage_web.autopwn.registry import RunCtx, _run_vm_lift

    att = _run_vm_lift(RunCtx(path=str(SAMPLES / "tiny_vm"), flag_pattern=None, remaining=30))
    assert att.ok and att.flag == "flag{vm_devirtualized}"
    assert att.detail == "stack-VM program lifted (key=0xa5, 158 ops)"


# --- synthetic interpreter: a different opcode map, hand-built --------------


FIXTURE_FLAG = b"flag{generalized_lift}"
FIXTURE_KEY = 0xAA
FIXTURE_PROGRAM_LEN = 185


def _fixture_program(flag: bytes = FIXTURE_FLAG) -> bytes:
    """Encode a tiny_vm-shaped program for opcodes 0x31..0x37.

    Per flag byte: PUSHC a / PUSHC a^byte / XOR / DUP / OUT / XOR folds the
    output into the digest at the stack bottom; the tail guards with
    PUSHC digest / CMP / JNZ +1 past the 0xFF abort / HALT.
    """
    halt, pushc, xorr, dup, out, cmp_, jnz = 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    prog = bytearray((pushc, 0x00))  # digest seed
    for i, ch in enumerate(flag):
        a = (0x3C + i) & 0xFF
        prog += bytes((pushc, a, pushc, a ^ ch, xorr, dup, out, xorr))
    digest = reduce(xor, flag, 0)
    prog += bytes((pushc, digest, cmp_, jnz, 1, 0xFF, halt))
    return bytes(prog)


def _fixture_source() -> str:
    enc = bytes(b ^ FIXTURE_KEY for b in _fixture_program())
    rows = [", ".join(f"0x{x:02x}" for x in enc[i : i + 12]) for i in range(0, len(enc), 12)]
    arr = ",\n    ".join(rows)
    return (
        "/* Phase 49 test fixture: stack-VM interpreter with a different opcode\n"
        " * map than tiny_vm (0x31..0x37 instead of 0x00..0x06) and a different\n"
        " * bytecode XOR key. Same 7-op family and program shape.\n"
        " */\n"
        "#include <stdio.h>\n"
        "#include <stddef.h>\n"
        "\n"
        "static const unsigned char bc_enc[] = {\n    " + arr + ",\n};\n"
        f"#define BC_LEN {len(enc)}u\n"
        f"#define FLAG_LEN {len(FIXTURE_FLAG)}u\n"
        f"#define BC_XOR {FIXTURE_KEY:#x}u\n"
        "\n"
        "static int vm_run(const unsigned char *prog, size_t n, unsigned char *out,\n"
        "                  size_t out_cap, size_t *out_len) {\n"
        "    unsigned char st[64];\n"
        "    size_t sp = 0;\n"
        "    size_t pc = 0;\n"
        "    *out_len = 0;\n"
        "    while (pc < n) {\n"
        "        unsigned char op = prog[pc++];\n"
        "        switch (op) {\n"
        "        case 0x31: return 1;\n"
        "        case 0x32: /* PUSHC */\n"
        "            if (sp >= sizeof(st) || pc >= n) return 0;\n"
        "            st[sp++] = prog[pc++];\n"
        "            break;\n"
        "        case 0x33: /* XOR */\n"
        "            if (sp < 2) return 0;\n"
        "            st[sp - 2] ^= st[sp - 1];\n"
        "            sp--;\n"
        "            break;\n"
        "        case 0x34: /* DUP */\n"
        "            if (sp == 0 || sp >= sizeof(st)) return 0;\n"
        "            st[sp] = st[sp - 1];\n"
        "            sp++;\n"
        "            break;\n"
        "        case 0x35: /* OUT */\n"
        "            if (sp == 0 || *out_len >= out_cap) return 0;\n"
        "            out[(*out_len)++] = st[--sp];\n"
        "            break;\n"
        "        case 0x36: /* CMP */\n"
        "            if (sp < 2) return 0;\n"
        "            st[sp - 2] = (unsigned char)(st[sp - 2] == st[sp - 1]);\n"
        "            sp--;\n"
        "            break;\n"
        "        case 0x37: /* JNZ rel8 */\n"
        "            if (sp == 0 || pc >= n) return 0;\n"
        "            {\n"
        "                signed char rel = (signed char)prog[pc++];\n"
        "                if (st[--sp] != 0)\n"
        "                    pc = (size_t)((ptrdiff_t)pc + rel);\n"
        "            }\n"
        "            break;\n"
        "        default: return 0;\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "int main(void) {\n"
        "    unsigned char prog[256];\n"
        "    unsigned char out[32];\n"
        "    size_t out_len = 0;\n"
        "    size_t i;\n"
        "    for (i = 0; i < BC_LEN; i++)\n"
        "        prog[i] = (unsigned char)(bc_enc[i] ^ BC_XOR);\n"
        "    if (vm_run(prog, BC_LEN, out, sizeof(out), &out_len) && out_len == FLAG_LEN) {\n"
        "        out[out_len] = 0;\n"
        "        puts((char *)out);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )


def _compile_fixture(tmp_path: Path, name: str, extra_flags: str = "") -> Path:
    src = tmp_path / f"{name}.c"
    src.write_text(_fixture_source(), encoding="utf-8")
    out = tmp_path / name
    res = subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", *shlex.split(extra_flags), "-o", str(out), str(src)],
        cwd=tmp_path,
        capture_output=True,
        timeout=120,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    return out


def _assert_fixture_program_shape():
    prog = _fixture_program()
    assert len(prog) == FIXTURE_PROGRAM_LEN
    # sanity: the encoded program decodes to the flag under VM semantics
    st: list[int] = []
    out = bytearray()
    pc = 0
    while pc < len(prog):
        op = prog[pc]
        pc += 1
        if op == 0x31:
            break
        elif op == 0x32:
            st.append(prog[pc])
            pc += 1
        elif op == 0x33:
            st[-2] ^= st[-1]
            st.pop()
        elif op == 0x34:
            st.append(st[-1])
        elif op == 0x35:
            out.append(st.pop())
        elif op == 0x36:
            st[-2] = int(st[-2] == st[-1])
            st.pop()
        elif op == 0x37:
            rel = prog[pc]
            pc += 1
            if st.pop():
                pc += rel
    assert bytes(out) == FIXTURE_FLAG


@needs_unicorn
@requires_gcc
def test_synthetic_interpreter_with_a_different_opmap_lifts_to_the_flag(tmp_path):
    _assert_fixture_program_shape()
    built = _compile_fixture(tmp_path, "vm_alt_map")
    r = general.solve_vm_lift_learned(str(built))
    assert r.ok, r.reason
    assert r.flag == FIXTURE_FLAG.decode()
    assert r.key == FIXTURE_KEY
    assert r.ops > 100


@needs_unicorn
@requires_gcc
def test_compare_chain_dispatch_interpreter_also_lifts(tmp_path):
    built = _compile_fixture(tmp_path, "vm_cmp_chain", extra_flags="-fno-jump-tables")
    r = general.solve_vm_lift_learned(str(built))
    assert r.ok, r.reason
    assert r.flag == FIXTURE_FLAG.decode()
    assert r.key == FIXTURE_KEY
    assert any("compare_chain" in line for line in r.log)


@needs_unicorn
@requires_gcc
def test_python_interpretation_beats_full_length_emulation(tmp_path):
    # The learned lift interprets the bytecode in Python (sub-second here);
    # emulating this interpreter class to completion is what times out on
    # fsvm-scale targets. Generous bound so the assert never flakes.
    built = _compile_fixture(tmp_path, "vm_fast_path")
    started = time.monotonic()
    r = general.solve_vm_lift_learned(str(built))
    elapsed = time.monotonic() - started
    assert r.ok and r.flag == FIXTURE_FLAG.decode()
    assert elapsed < 30.0


# --- aliased dispatch tables and the relaxed family pin ----------------------


def _aliased_fixture_source() -> str:
    """The fixture interpreter with a second opcode sharing the XOR body.

    Aliased tables are common in real targets (openECSC 2024 r4 matrix):
    the jump table has more opcodes than handler bodies, so tag-unique
    role pinning cannot hold and the interpretation sweep must decide.
    """
    return _fixture_source().replace(
        "case 0x33: /* XOR */",
        "case 0x33: case 0x38: /* XOR (0x38 aliases the 0x33 body) */",
    )


def _compile_aliased_fixture(tmp_path: Path, name: str) -> Path:
    src = tmp_path / f"{name}.c"
    src.write_text(_aliased_fixture_source(), encoding="utf-8")
    out = tmp_path / name
    res = subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(out), str(src)],
        cwd=tmp_path,
        capture_output=True,
        timeout=120,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    return out


@needs_unicorn
@requires_gcc
def test_aliased_dispatch_records_alias_groups_and_shared_tags(tmp_path):
    built = _compile_aliased_fixture(tmp_path, "vm_aliased")
    profile = general.learn_vm_profile(str(built))
    assert profile is not None
    assert sorted(profile.ops) == [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38]
    assert profile.aliased
    (members,) = profile.alias_groups.values()
    assert members == [0x33, 0x38]
    assert profile.alias_map == {0x33: 0x33, 0x38: 0x33}
    general.classify_handlers(profile)
    assert not profile.uncertain
    # one trace per handler body; aliased opcodes share the body's effects
    assert profile.ops[0x38].addr == profile.ops[0x33].addr
    assert profile.ops[0x38].tags == profile.ops[0x33].tags
    assert "alu:xor" in profile.ops[0x33].tags


@needs_unicorn
@requires_gcc
def test_family_candidates_relaxes_only_for_aliased_tables(tmp_path):
    built = _compile_aliased_fixture(tmp_path, "vm_aliased_unit")
    profile = general.learn_vm_profile(str(built))
    assert profile is not None
    general.classify_handlers(profile)
    # the very same profile without the alias record still gets the strict,
    # honest refusal: relaxing is keyed on the aliased table, not on shape
    saved = profile.alias_groups
    profile.alias_groups = {}
    strict, why = general.family_candidates(profile)
    assert not strict
    assert "expected exactly one xor-class handler" in why
    profile.alias_groups = saved
    relaxed, why = general.family_candidates(profile)
    assert relaxed and not why
    # unpinned roles grow the space past the strict pin's 96-candidate cap
    assert len(relaxed) == general._RELAXED_LIMIT
    assert any("relaxed family pin" in line for line in profile.log)


@needs_unicorn
@requires_gcc
def test_relaxed_family_pin_solves_the_aliased_interpreter(tmp_path):
    built = _compile_aliased_fixture(tmp_path, "vm_aliased_solve")
    r = general.solve_vm_lift_learned(str(built))
    assert r.ok, r.reason
    assert r.flag == FIXTURE_FLAG.decode()
    assert r.key == FIXTURE_KEY
    assert any("alias groups" in line for line in r.log)
    assert any("relaxed family pin" in line for line in r.log)


# --- libc++ handlers on the synthetic state ----------------------------------


def _libcxx_fixture_source() -> str:
    """The fixture interpreter with the OUT handler built on iostream/std::string.

    The handler calls libstdc++ imports (string ctor, char append, ostream
    output); the modeled ABI intercepts them on the synthetic state so the
    handler classifies as string-building + output instead of refusing.
    """
    return (
        _fixture_source()
        .replace(
            "#include <stdio.h>\n#include <stddef.h>\n",
            "#include <stdio.h>\n#include <stddef.h>\n#include <iostream>\n#include <string>\n",
        )
        .replace(
            "        case 0x35: /* OUT */\n"
            "            if (sp == 0 || *out_len >= out_cap) return 0;\n"
            "            out[(*out_len)++] = st[--sp];\n"
            "            break;\n",
            "        case 0x35: /* OUT via a short-string-optimized std::string */\n"
            "            if (sp == 0) return 0;\n"
            "            {\n"
            "                std::string s;\n"
            "                s += (char)st[--sp];\n"
            '                std::cout << "vm:" << s;\n'
            "            }\n"
            "            break;\n",
        )
    )


@needs_unicorn
@requires_gxx
def test_libcxx_string_build_and_output_handlers_classify(tmp_path):
    src = tmp_path / "vm_libcxx.cpp"
    src.write_text(_libcxx_fixture_source(), encoding="utf-8")
    out = tmp_path / "vm_libcxx"
    res = subprocess.run(
        ["g++", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(out), str(src)],
        cwd=tmp_path,
        capture_output=True,
        timeout=120,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    profile = general.learn_vm_profile(str(out))
    assert profile is not None
    general.classify_handlers(profile)
    # modeled imports keep every handler on the synthetic state
    assert not profile.uncertain
    out_info = profile.ops[0x35]
    assert "string" in out_info.tags
    assert "output" in out_info.tags
    # iostream output is captured as rows, not lost
    assert any(row.startswith("vm:") for row in out_info.rows)
    r = general.solve_vm_lift_learned(str(out))
    assert r.ok, r.reason
    assert r.flag == FIXTURE_FLAG.decode()
    assert r.key == FIXTURE_KEY


# --- honest degradation -----------------------------------------------------


@needs_unicorn
def test_unknown_dispatch_shape_declines_with_a_reason():
    r = general.solve_vm_lift_learned(str(SAMPLES / "keycheck"))
    assert not r.ok
    assert r.reason == "no dispatch construct learned from the interpreter loop"


@needs_unicorn
def test_handler_family_ambiguity_declines_honestly():
    # vm_flag's ISA is a 3-op push/xor/out VM: no CMP handler exists, so the
    # lift must say so instead of guessing.
    r = general.solve_external_bytecode(str(SAMPLES / "vm_flag"), str(SAMPLES / "vm_flag.bytecode"))
    assert not r.ok
    assert "expected exactly one cmp-class handler" in r.reason


@needs_unicorn
def test_registry_run_vm_lift_declines_with_the_learned_reason():
    from triage_web.autopwn.registry import RunCtx, _run_vm_lift

    att = _run_vm_lift(RunCtx(path=str(SAMPLES / "keycheck"), flag_pattern=None, remaining=30))
    assert not att.ok
    assert att.detail == "no dispatch construct learned from the interpreter loop"


# --- registry wiring ---------------------------------------------------------


def test_score_vm_lift_fires_on_a_bytecode_companion():
    from triage_web.autopwn.registry import StaticView, _score_vm_lift

    def _view(**over: object) -> StaticView:
        base = {
            "path": "dummy",
            "fmt": "ELF",
            "arch": "x86_64",
            "bits": 64,
            "imports": frozenset(),
            "func_names": frozenset(),
            "strings_lc": "",
            "wins": (),
            "smc_reason": None,
        }
        return StaticView(**{**base, **over})  # type: ignore[arg-type]

    companion = _view(companions={"bytecode": "/x"})
    scored = _score_vm_lift(companion)
    assert scored is not None and scored[0] == 47
    # unchanged: embedded blob without companion still scores
    no_blob = _view()
    assert _score_vm_lift(no_blob) is None
