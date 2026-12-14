"""Edge-branch coverage for engine.py's decompiler defensive paths.

The corpus tests (test_antistatic_corpus) drive the happy paths of the
opaque-predicate prover and the flattened-dispatcher recovery with
well-formed samples. These tests drive the SAME module functions directly
with fabricated instruction dicts and synthetic dispatcher skeletons so
every validation/guard branch (bad hex operands, missing state stores,
short jump tables, hostile body slices) is exercised on every platform -
no capstone-shaped input required, since the functions under test operate
on plain insn dicts.
"""

import struct

import pytest

from triage_web.engine import Disassembler, Expr

VAR = {"offset": -4, "name": "var_4", "suggested": "state", "accesses": []}


@pytest.fixture
def dis() -> Disassembler:
    return Disassembler()


def _mk(rows: list[tuple[str, object]], base: int = 0x9000) -> tuple[list, dict]:
    """Fabricate insn dicts from (mnemonic, op_str) rows; 4 bytes each."""
    insns = []
    a = base
    for mn, ops in rows:
        insns.append({"address": a, "mnemonic": mn, "op_str": ops, "size": 4})
        a += 4
    idx_of = {i["address"]: k for k, i in enumerate(insns)}
    return insns, idx_of


# ---------------------------------------------------------------------------
# Expr algebra: xor/shift folds and the GF(2) parity polynomial
# ---------------------------------------------------------------------------


def test_xor_and_shift_identity_folds() -> None:
    x = Expr.var("x")
    assert Expr.xor(x, Expr.const(0)) is x
    assert Expr.xor(Expr.const(0), x) is x
    folded = Expr.xor(Expr.const(5), Expr.const(3))
    assert (folded.op, folded.args[0]) == ("const", 6)
    assert Expr.shift(x, Expr.const(0), right=True) is x


def test_parity_poly_tops_and_unknown_ops(dis: Disassembler) -> None:
    x, y = Expr.var("x"), Expr.var("y")
    # non-Expr and ops the parity algebra does not model bail out
    assert Expr._parity_poly(None) is None
    assert Expr._parity_poly(Expr("shr", x, Expr.const(1))) is None
    # or_: bit0(a|b) = a0 + b0 + a0*b0 -> {x, y, xy}; None operand -> None
    assert Expr._parity_poly(Expr("or_", x, y)) == frozenset(
        {frozenset({"x"}), frozenset({"y"}), frozenset({"x", "y"})}
    )
    assert Expr._parity_poly(Expr("or_", x, 5)) is None
    # and_: constant even mask forces even; non-constant rhs unmodeled
    assert Expr._parity_poly(Expr("and_", x, Expr.const(4))) == frozenset()
    assert Expr._parity_poly(Expr("and_", x, y)) is None
    # neg keeps the parity, not_ adds the constant one (bit0(~x) = x0 ^ 1)
    assert Expr._parity_poly(Expr("neg", x)) == frozenset({frozenset({"x"})})
    assert Expr._parity_poly(Expr("not_", 7)) is None
    assert Expr._parity_poly(Expr("not_", x)) == frozenset({frozenset(), frozenset({"x"})})


# ---------------------------------------------------------------------------
# junk-jump displacement guards
# ---------------------------------------------------------------------------


def test_junk_jump_disp_rejects_truncated_forms(dis: Disassembler) -> None:
    # Synthetic nxt/rel combos: capstone's real instruction sizes (eb/7x=2,
    # 0F 84=6, e9=5) always route to the earlier nxt>=n guard, so these
    # bounds checks only fire on inconsistent bookkeeping - exercised here
    # directly, guarding the contract instead of trusting it.
    assert dis._junk_jump_disp(b"\xeb", 0, 0, 1) is None  # eb cut before disp
    assert dis._junk_jump_disp(b"\x0f\x84\x01\x00", 0, 2, 4) is None  # 0F 84 <6B
    assert dis._junk_jump_disp(b"\xe9\x01\x00", 0, 2, 3) is None  # e9 <5B


# ---------------------------------------------------------------------------
# opaque-predicate prover: fabricated insn lists
# ---------------------------------------------------------------------------


def test_tautology_ranges_swallows_unparsable_jump_operands(dis: Disassembler) -> None:
    rows = [("nop", "")] * 4 + [("mov", "eax, 0x4"), ("test", "eax, eax"), ("je", "0xzz")]
    insns, _ = _mk(rows, base=0x4000)
    dead, verdicts = dis._find_dead_tautology_ranges(insns, 0x4000, {-8: VAR})
    assert dead == [] and verdicts == {}


def test_tautology_ranges_swallows_unparsable_jcc_target(dis: Disassembler) -> None:
    rows = [
        ("nop", ""),
        ("mov", "eax, 0x4"),
        ("test", "eax, eax"),
        ("je", "0xzz"),
        ("nop", ""),
        ("jmp", "0x4000"),
    ]
    insns, _ = _mk(rows, base=0x4000)
    dead, verdicts = dis._find_dead_tautology_ranges(insns, 0x4000, {-8: VAR})
    assert dead == [] and verdicts == {}


def test_prover_eval_insn_unmodeled_shapes(dis: Disassembler) -> None:
    regs = {"eax": Expr.const(2)}
    assert dis._prover_eval_insn("or", ["eax", "0x1"], regs, {}) is None
    assert dis._prover_eval_insn("imul", ["eax", "0x2"], {}, {}) is None
    assert dis._prover_eval_insn("lea", ["eax", "[rbp - 8]"], regs, {}) is None


def test_imm_val_rejects_non_numeric(dis: Disassembler) -> None:
    assert dis._imm_val("banana") is None
    assert dis._imm_val("0x10") == 16
    assert dis._imm_val("42") == 42


# ---------------------------------------------------------------------------
# flattened-dispatcher recovery: synthetic skeletons
# ---------------------------------------------------------------------------

BASE = 0x1000
TABLE = 0x2000
TBASE = 0x1045
DEF_T = 0x1230
EXIT = 0x63


def _skeleton(
    *,
    entry_state: int | None = 0x0,
    hi: int = EXIT,
    state_var: bool = True,
    loop_jne: str | None = None,
    head: list[tuple[str, str]] | None = None,
    bodies: list[list[tuple[str, str]]] | None = None,
    table: dict[int, int] | None = None,
    read_mem=None,
):
    """Build a synthetic flattened-function analysis around a jump-table loop.

    Layout: prologue (entry state store + entry jmp) -> dispatcher head
    (bound checks, scale/table/base leas, jmp rax) -> loop condition
    (cmp/jne back-edge) -> one extra cmp/je selector with an unparsable
    target -> case bodies. Returns (analysis, read_mem, loop_head, func_end).
    """
    insns: list[dict] = []
    a = BASE

    def emit(mn: str, ops: str) -> int:
        nonlocal a
        insns.append({"address": a, "mnemonic": mn, "op_str": ops, "size": 4})
        a += 4
        return a - 4

    emit("endbr64", "")
    emit("nop", "")
    if entry_state is not None:
        emit("mov", f"dword ptr [rbp - 4], {entry_state:#x}")
    loop_head = a + 4  # the entry jmp sits between the store and the head
    emit("jmp", f"{loop_head:#x}")
    if head is None:
        # default dispatcher head; rip displacements are computed at emit
        # time so the table lands exactly on TABLE and the base on TBASE
        head_rows = [
            ("cmp", f"dword ptr [rbp - 4], {hi:#x}"),
            ("jg", f"{DEF_T:#x}"),
            ("cmp", "dword ptr [rbp - 4], 0x0"),
            ("js", f"{DEF_T:#x}"),
            ("lea", "rdx, [rax*8]"),
        ]
        for mn, ops in head_rows:
            emit(mn, ops)
        emit("lea", f"rdx, [rip + {TABLE - (a + 4):#x}]")
        emit("lea", f"rax, [rip + {TBASE - (a + 4):#x}]")
        emit("jmp", "rax")
    else:
        for mn, ops in head:
            emit(mn, ops)
    # pad sits between the head and the loop condition so every skeleton
    # clears the wrapper's 25-insn gate regardless of head/bodies size
    while len(insns) < 26:
        emit("nop", "")
    loop_cond = a
    emit("cmp", f"dword ptr [rbp - 4], {EXIT:#x}")
    emit("jne", loop_jne if loop_jne is not None else f"{loop_head:#x}")
    emit("cmp", "dword ptr [rbp - 4], 0x62")
    emit("je", "0xzz")
    targets: dict[int, int] = {}
    if bodies:
        for s, rows in bodies.items():
            targets[s] = a
            for mn, ops in rows:
                emit(mn, ops)
            # the recovery demands every body jump back to the loop
            # condition block, so the tail jmp is part of the layout
            emit("jmp", f"{loop_cond:#x}")
    func_end = a
    if table is None:
        # every entry must be in range or the recovery rejects the table
        # outright; unlisted states pile onto the first real case body so
        # the scan window still reaches the cmp/je pair past the table
        fallback = min(targets.values()) if targets else loop_head
        table = {s: targets.get(s, fallback) for s in range(hi + 1)}

    def _read_mem(addr: int, n: int) -> bytes:
        if read_mem is not None:
            return read_mem(addr, n)
        offs = [t - TBASE for t in (table[s] for s in range(hi + 1))]
        return struct.pack(f"<{len(offs)}q", *offs)[:n]

    stack_vars = [VAR] if state_var else []
    analysis = {"address": BASE, "insns": insns, "stack_vars": stack_vars, "calls": []}
    return analysis, _read_mem, loop_head, func_end


def test_dispatcher_wraps_short_analysis_and_hostile_inner(dis: Disassembler) -> None:
    analysis, read_mem, _lh, _fe = _skeleton()
    assert dis._recover_flattened_dispatcher({"insns": []}, {}, read_mem, "main") is None
    assert dis._recover_flattened_dispatcher(analysis, {}, None, "main") is None
    broken = analysis["insns"][:]
    for insn in broken:
        insn.pop("size")
    assert dis._recover_flattened_dispatcher({"address": BASE, "insns": broken}, {}, read_mem, "main") is None


def test_dispatcher_loop_scan_skips_bad_jne_and_unknown_state_var(dis: Disassembler) -> None:
    bad_target, read_mem, _lh, _fe = _skeleton(loop_jne="0xzz")
    assert dis._recover_flattened_dispatcher(bad_target, {}, read_mem, "main") is None
    no_var, read_mem2, _lh2, _fe2 = _skeleton(state_var=False)
    assert dis._recover_flattened_dispatcher(no_var, {}, read_mem2, "main") is None


def test_dispatcher_head_bails_on_ret_bad_default_and_stray_jmp(dis: Disassembler) -> None:
    ret_head, read_mem, _lh, _fe = _skeleton(
        head=[("ret", ""), ("cmp", f"dword ptr [rbp - 4], {EXIT:#x}"), ("jg", f"{DEF_T:#x}")]
    )
    assert dis._recover_flattened_dispatcher(ret_head, {}, read_mem, "main") is None

    bad_default, read_mem2, _lh2, _fe2 = _skeleton(
        head=[
            ("cmp", f"dword ptr [rbp - 4], {EXIT:#x}"),
            ("jg", "0xzz"),
            ("ret", ""),
        ]
    )
    assert dis._recover_flattened_dispatcher(bad_default, {}, read_mem2, "main") is None

    stray, read_mem3, _lh3, _fe3 = _skeleton(head=[("jmp", "rdx")])
    assert dis._recover_flattened_dispatcher(stray, {}, read_mem3, "main") is None


def test_dispatcher_head_requires_table_idiom(dis: Disassembler) -> None:
    # jmp rax ends the head scan, but without the lea idiom there is no table
    bare, read_mem, _lh, _fe = _skeleton(head=[("jmp", "rax")])
    assert dis._recover_flattened_dispatcher(bare, {}, read_mem, "main") is None
    # short table read
    short, read_mem2, _lh2, _fe2 = _skeleton(read_mem=lambda addr, n: b"\x00" * 8)
    assert dis._recover_flattened_dispatcher(short, {}, read_mem2, "main") is None
    # every table entry points outside the function
    wild, read_mem3, _lh3, _fe3 = _skeleton(table={s: 0x11000 + s for s in range(EXIT + 1)}, bodies={})
    assert dis._recover_flattened_dispatcher(wild, {}, read_mem3, "main") is None


def test_dispatcher_requires_entry_selector_and_known_states(dis: Disassembler) -> None:
    no_store, read_mem, _lh, _fe = _skeleton(entry_state=None)
    assert dis._recover_flattened_dispatcher(no_store, {}, read_mem, "main") is None
    # entry state 99 is outside the hi=2 table (states 0..2)
    unknown, read_mem2, _lh2, _fe2 = _skeleton(
        entry_state=0x63, hi=0x2, table={0: 0x1010, 1: 0x1010, 2: 0x1010}, bodies={}
    )
    assert dis._recover_flattened_dispatcher(unknown, {}, read_mem2, "main") is None


def test_dispatcher_bails_on_unparsable_body_and_short_chain(dis: Disassembler) -> None:
    unparsable, read_mem, _lh, _fe = _skeleton(bodies={0: [("nop", "")]})
    assert dis._recover_flattened_dispatcher(unparsable, {}, read_mem, "main") is None
    # exit hit after one body -> chain shorter than 3
    short_chain, read_mem2, _lh2, _fe2 = _skeleton(
        bodies={0: [("mov", f"dword ptr [rbp - 4], {EXIT:#x}")]},
    )
    assert dis._recover_flattened_dispatcher(short_chain, {}, read_mem2, "main") is None


def test_dispatcher_caps_chain_at_sixteen_bodies(dis: Disassembler) -> None:
    bodies = {}
    for s in range(17):
        bodies[s] = [("mov", f"dword ptr [rbp - 4], {s + 1:#x}")]
    cycling, read_mem, _lh, _fe = _skeleton(bodies=bodies)
    assert dis._recover_flattened_dispatcher(cycling, {}, read_mem, "main") is None


def test_dispatcher_recovers_the_synthetic_chain_end_to_end(dis: Disassembler) -> None:
    bodies = {
        0: [("mov", "dword ptr [rbp - 4], 0x1"), ("ret", "")],
        1: [("mov", "dword ptr [rbp - 4], 0x2")],
        2: [("mov", f"dword ptr [rbp - 4], {EXIT:#x}")],
    }
    ok, read_mem, _lh, _fe = _skeleton(bodies=bodies)
    out = dis._recover_flattened_dispatcher(ok, {}, read_mem, "main")
    assert out is not None
    assert "flattened dispatcher recovered as linear chain" in out
    assert "int state;" in out and "state = 0;" in out
    assert out.endswith("}")


# ---------------------------------------------------------------------------
# _chain_parse_body: validation branches driven one at a time
# ---------------------------------------------------------------------------


def _run_body(dis: Disassembler, rows, *, boundaries=None, lh=0x8000):
    insns, idx_of = _mk(rows)
    t = insns[0]["address"]
    func_end = insns[-1]["address"] + insns[-1]["size"] + 16
    return dis._chain_parse_body(insns, idx_of, t, boundaries or [], lh, -4, {-4: VAR}, {}, {}, func_end)


def test_chain_body_rejects_missing_target_and_thin_slices(dis: Disassembler) -> None:
    insns, _ = _mk([("nop", "")])
    assert dis._chain_parse_body(insns, {}, 0x9000, [], 0x8000, -4, {-4: VAR}, {}, {}, 0x9800) is None
    assert _run_body(dis, [("nop", "")]) is None
    assert _run_body(dis, [("nop", ""), ("nop", "")]) is None
    assert _run_body(dis, [("nop", ""), ("jmp", "0x9100")]) is None


def test_chain_body_requires_a_state_store(dis: Disassembler) -> None:
    assert _run_body(dis, [("nop", ""), ("jmp", "0x8000")]) is None


def test_chain_body_unparsable_check_target_falls_back_to_unconditional(dis: Disassembler) -> None:
    body = _run_body(
        dis,
        [
            ("mov", "dword ptr [rbp - 4], 0x1"),
            ("cmp", "eax, 0x1"),
            ("je", "0xzz"),
            ("jmp", "0x8000"),
        ],
    )
    assert body is not None
    assert body["cond"] is None and body["pass"] == 1


def test_chain_body_check_mnemonic_must_be_a_pass_op(dis: Disassembler) -> None:
    insns, _ = _mk(
        [
            ("mov", "dword ptr [rbp - 4], 0x1"),
            ("cmp", "eax, 0x1"),
            ("js", "0x9014"),
            ("jmp", "0x8000"),
        ]
    )
    t = insns[0]["address"]
    r = dis._chain_parse_body(
        insns, {i["address"]: k for k, i in enumerate(insns)}, t, [], 0x8000, -4, {-4: VAR}, {}, {}, 0x9800
    )
    assert r is None


def test_chain_body_check_needs_a_compare_before_it(dis: Disassembler) -> None:
    assert (
        _run_body(
            dis,
            [
                ("mov", "dword ptr [rbp - 4], 0x1"),
                ("nop", ""),
                ("je", "0x9010"),
                ("mov", "eax, 0x7"),
                ("jmp", "0x8000"),
            ],
        )
        is None
    )


def test_chain_body_pass_scan_stops_at_the_check_target(dis: Disassembler) -> None:
    # the je target IS the insn right after it: the pass scan breaks on the
    # address guard and no pass value ever materializes
    insns, _ = _mk(
        [
            ("mov", "dword ptr [rbp - 4], 0x1"),
            ("cmp", "eax, 0x1"),
            ("je", "0x900c"),
            ("nop", ""),
            ("jmp", "0x8000"),
        ]
    )
    t = insns[0]["address"]
    r = dis._chain_parse_body(
        insns, {i["address"]: k for k, i in enumerate(insns)}, t, [], 0x8000, -4, {-4: VAR}, {}, {}, 0x9800
    )
    assert r is None


def test_chain_body_render_failure_and_malformed_compare(dis: Disassembler, monkeypatch: pytest.MonkeyPatch) -> None:
    # a render that cannot represent the slice poisons the conditional path;
    # simulate by injecting a failing renderer
    monkeypatch.setattr(dis, "_render_chain_insns", lambda *a, **k: (None, None))
    assert (
        _run_body(
            dis,
            [
                ("mov", "dword ptr [rbp - 4], 0x1"),
                ("cmp", "eax, 0x1"),
                ("je", "0x9010"),
                ("mov", "eax, 0x7"),
                ("jmp", "0x8000"),
            ],
        )
        is None
    )


def test_chain_body_single_operand_compare_has_no_condition(dis: Disassembler) -> None:
    # single-operand compare cannot form a condition (runs with the real
    # renderer: a poisoned renderer would fail the body before the parse)
    assert (
        _run_body(
            dis,
            [
                ("mov", "dword ptr [rbp - 4], 0x2"),
                ("cmp", "eax"),
                ("je", "0x9010"),
                ("mov", "eax, 0x7"),
                ("jmp", "0x8000"),
            ],
        )
        is None
    )


def test_chain_body_unconditional_pass_from_feeding_register(dis: Disassembler) -> None:
    body = _run_body(
        dis,
        [
            ("mov", "eax, 0x5"),
            ("mov", "dword ptr [rbp - 4], eax"),
            ("jmp", "0x8000"),
        ],
    )
    assert body is not None
    assert body["pass"] == 5 and body["cond"] is None


def test_chain_body_unconditional_pass_from_unparsable_register_bails(
    dis: Disassembler, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        _run_body(
            dis,
            [
                ("mov", "eax, [rbp - 12]"),
                ("mov", "dword ptr [rbp - 4], eax"),
                ("jmp", "0x8000"),
            ],
        )
        is None
    )
    # a poisoned render also kills the unconditional path
    monkeypatch.setattr(dis, "_render_chain_insns", lambda *a, **k: (None, None))
    assert (
        _run_body(
            dis,
            [
                ("mov", "eax, 0x9"),
                ("mov", "dword ptr [rbp - 4], 0x2"),
                ("jmp", "0x8000"),
            ],
        )
        is None
    )


# ---------------------------------------------------------------------------
# _render_chain_insns and _chain_operand: register/operand resolution
# ---------------------------------------------------------------------------


def test_render_tracks_arithmetic_and_aliases(dis: Disassembler) -> None:
    lines, regs = dis._render_chain_insns(
        [
            {"address": 0, "mnemonic": "mov", "op_str": "eax, 0x5", "size": 4},
            {"address": 4, "mnemonic": "add", "op_str": "eax, 0x1", "size": 4},
            {"address": 8, "mnemonic": "mov", "op_str": "rbx, rax", "size": 4},
        ],
        {-8: VAR},
        {},
        {},
    )
    assert lines == [] and "eax" in regs and "rbx" in regs
    for mn in ("sub", "xor", "and", "or", "imul", "shl"):
        _, regs2 = dis._render_chain_insns(
            [
                {"address": 0, "mnemonic": "mov", "op_str": "eax, 0x5", "size": 4},
                {"address": 4, "mnemonic": mn, "op_str": "eax, 0x1", "size": 4},
            ],
            {-8: VAR},
            {},
            {},
        )
        assert "eax" in regs2, mn


def test_render_untracked_operand_and_stack_store_edges(dis: Disassembler) -> None:
    # r8 matches the register shape but nothing tracks it
    _, regs = dis._render_chain_insns(
        [{"address": 0, "mnemonic": "add", "op_str": "rbx, r8", "size": 4}], {-8: VAR}, {}, {}
    )
    assert "rbx" not in regs
    # stack store whose slot has no var model degrades to a comment
    lines, _ = dis._render_chain_insns(
        [{"address": 0, "mnemonic": "mov", "op_str": "dword ptr [rbp - 8], 0x1", "size": 4}],
        {-4: VAR},
        {},
        {},
    )
    assert lines == ["/* mov dword ptr [rbp - 8], 0x1 */;"]


def test_render_kill_consume_call_and_fallbacks(dis: Disassembler) -> None:
    lines, regs = dis._render_chain_insns(
        [{"address": 0, "mnemonic": "lea", "op_str": "eax, [rbp - 8]", "size": 4}], {-8: VAR}, {}, {}
    )
    assert lines == [] and "eax" not in regs
    lines, _ = dis._render_chain_insns([{"address": 0, "mnemonic": "cmp", "op_str": "eax, 0x1", "size": 4}], {}, {}, {})
    assert lines == []
    lines, _ = dis._render_chain_insns([{"address": 0, "mnemonic": "call", "op_str": "rax", "size": 4}], {}, {}, {})
    assert lines == ["/* call rax */;"]
    lines, _ = dis._render_chain_insns([{"address": 0, "mnemonic": "push", "op_str": "rbp", "size": 4}], {}, {}, {})
    assert lines == ["/* push rbp */;"]


def test_render_returns_none_when_an_insn_cannot_be_represented(
    dis: Disassembler, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the try/except in _render_chain_insns is a defensive net: every parse
    # inside it is regex-guarded, so no capstone-shaped insn reaches it.
    # Inject a failure to pin the contract: catch, abandon, (None, None).
    def explode(_regs: dict, _reg: str) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(dis, "_prover_kill", explode)
    out = dis._render_chain_insns([{"address": 0, "mnemonic": "mov", "op_str": "eax, 0x5", "size": 4}], {}, {}, {})
    assert out == (None, None)


def test_chain_operand_resolves_mem_regs_and_subregs(dis: Disassembler) -> None:
    hit = dis._chain_operand("dword ptr [rbp - 4]", {}, {-4: VAR})
    assert hit is not None and hit.op == "var"
    assert dis._chain_operand("dword ptr [rbp - 4]", {}, {}) is None
    regs = {"eax": Expr.var("x")}
    sub = dis._chain_operand("al", regs, {})
    assert sub is not None and sub.op == "and_"
    assert dis._chain_operand("al", {}, {}) is None
    assert dis._chain_operand("0x10", {}, {}) is None
