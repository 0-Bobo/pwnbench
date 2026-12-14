from __future__ import annotations

from triage_web.cfg import CFGBuilder, CFGStructurer, DominatorTree
from triage_web.decompile_actions import default_pipeline
from triage_web.emit_c import CCodeGenerator
from triage_web.engine import Disassembler, Expr
from triage_web.pcode import OpCode, Translator, Varnode
from triage_web.ssa_engine import build_ssa


def _insns(*rows):
    return [{"address": addr, "mnemonic": mnem, "op_str": op_str, "size": size} for (addr, mnem, op_str, size) in rows]


def _find_cbranch(ops):
    return next(op for op in ops if op.opcode == OpCode.CBRANCH)


def _defining_op(ops, vn):
    return next(op for op in ops if op.output is vn)


def _pcode_c(insns, base_addr):
    ops = Translator().translate(insns, base_addr=base_addr)
    graph = CFGBuilder().build(ops, base_addr=base_addr)
    ctx = build_ssa(graph)
    default_pipeline().run(ctx)
    domtree = DominatorTree(ctx.graph)
    domtree.compute()
    CFGStructurer(ctx.graph, domtree).structure()
    return CCodeGenerator(ctx).emit()


def _analysis(insns):
    return {
        "address": insns[0]["address"],
        "size": 0x40,
        "insns": list(insns),
        "stack_frame": 0,
        "stack_vars": [],
        "calls": [],
        "prologue": insns[0]["address"],
        "epilogue": insns[-1]["address"],
        "basic_blocks": [[insns[0]["address"], insns[-1]["address"]]],
    }


def test_no_merge_diamond_keeps_both_arms_statements():
    insns = _insns(
        (0x401140, "endbr64", "", 4),
        (0x401144, "cmp", "byte ptr [rip + 0x2edd], 0", 7),
        (0x40114B, "jne", "0x401160", 2),
        (0x40114D, "push", "rbp", 1),
        (0x40114E, "mov", "rbp, rsp", 3),
        (0x401151, "call", "0x4010d0", 5),
        (0x401156, "mov", "byte ptr [rip + 0x2ecb], 1", 7),
        (0x40115D, "pop", "rbp", 1),
        (0x40115E, "ret", "", 1),
        (0x401160, "ret", "", 1),
    )
    code = _pcode_c(insns, 0x401140)
    assert "sub_4010d0();" in code
    assert "= 1;" in code
    assert code.count("return;") == 2
    assert "if (" in code
    assert "reg_100" not in code


def test_cmp_with_memory_operand_feeds_real_condition():
    ops = Translator().translate(
        _insns(
            (0x1000, "cmp", "byte ptr [rip + 0x10], 0", 7),
            (0x1007, "jne", "0x100a", 2),
            (0x100A, "ret", "", 1),
        ),
        base_addr=0x1000,
    )
    cbranch = _find_cbranch(ops)
    pred = _defining_op(ops, cbranch.inputs[0])
    assert pred.opcode == OpCode.INT_NOTEQUAL
    assert pred.inputs[0].is_unique()
    assert pred.inputs[1] == Varnode.const(0)


def test_direct_call_renders_sysv_register_arguments():
    insns = _insns(
        (0x1000, "mov", "edi, 3", 5),
        (0x1005, "mov", "rsi, 4", 5),
        (0x100A, "call", "0x2000", 5),
        (0x100F, "ret", "", 1),
    )
    code = _pcode_c(insns, 0x1000)
    assert "sub_2000(3, 4);" in code


def test_indirect_call_renders_arguments_after_target():
    insns = _insns(
        (0x1000, "mov", "rax, 0x4000", 7),
        (0x1007, "mov", "edi, 1", 5),
        (0x100C, "call", "rax", 3),
        (0x100F, "ret", "", 1),
    )
    code = _pcode_c(insns, 0x1000)
    assert "(*indirect_call)(1);" in code


def test_frame_setup_idiom_is_elided():
    insns = _insns(
        (0x1000, "push", "rbp", 1),
        (0x1001, "mov", "rbp, rsp", 3),
        (0x1004, "sub", "rsp, 0x10", 4),
        (0x1008, "mov", "dword ptr [rbp - 4], 7", 7),
        (0x100F, "leave", "", 1),
        (0x1010, "pop", "rbp", 1),
        (0x1011, "ret", "", 1),
    )
    code = _pcode_c(insns, 0x1000)
    assert "= 7;" in code
    assert "return;" in code
    assert "- 8" not in code
    assert "= rbp;" not in code
    assert "rsp" not in code


def test_push_without_frame_setup_is_kept():
    insns = _insns(
        (0x1000, "push", "rdi", 1),
        (0x1001, "call", "0x2000", 5),
        (0x1006, "pop", "rdi", 1),
        (0x1007, "ret", "", 1),
    )
    code = _pcode_c(insns, 0x1000)
    assert "sub_2000();" in code
    assert "= rdi;" in code


MEMCMP_INSNS = [
    {"address": 0x1000, "mnemonic": "push", "op_str": "rbp"},
    {"address": 0x1001, "mnemonic": "mov", "op_str": "rbp, rsp"},
    {"address": 0x1004, "mnemonic": "lea", "op_str": "rsi, [rip + 0x2008]"},
    {"address": 0x100B, "mnemonic": "lea", "op_str": "rdi, [rip + 0x2010]"},
    {"address": 0x1012, "mnemonic": "mov", "op_str": "ecx, 0x10"},
    {"address": 0x1017, "mnemonic": "cld", "op_str": ""},
    {"address": 0x1018, "mnemonic": "repne", "op_str": "cmpsb byte ptr [rsi]"},
    {"address": 0x101A, "mnemonic": "mov", "op_str": "eax, 0"},
    {"address": 0x101F, "mnemonic": "pop", "op_str": "rbp"},
    {"address": 0x1020, "mnemonic": "ret", "op_str": ""},
]


def test_repne_cmpsb_renders_memcmp_call():
    code = Disassembler().decompile_function(_analysis(MEMCMP_INSNS), {})
    assert "memcmp(" in code
    assert "cmpsb" not in code


def test_memcmp_idiom_matcher_requires_direction_flag_and_setup():
    match = Disassembler._match_memcmp_idiom(MEMCMP_INSNS, 6, {})
    assert match == (1, "memcmp(rsi, rdi, ecx)")

    resolved = Disassembler._match_memcmp_idiom(
        MEMCMP_INSNS,
        6,
        {"esi": Expr.const(0x402008), "edi": Expr.const(0x402010), "ecx": Expr.const(16)},
    )
    assert resolved == (1, "memcmp(0x402008, 0x402010, 16)")

    repe_rows = [dict(row) for row in MEMCMP_INSNS]
    repe_rows[6] = {"address": 0x1018, "mnemonic": "repe", "op_str": "cmpsb byte ptr [rsi]"}
    assert Disassembler._match_memcmp_idiom(repe_rows, 6, {}) == (1, "memcmp(rsi, rdi, ecx)")

    no_cld = [row for row in MEMCMP_INSNS if row["mnemonic"] != "cld"]
    assert Disassembler._match_memcmp_idiom(no_cld, 5, {}) is None

    no_count = [row for row in MEMCMP_INSNS if not (row["mnemonic"] == "mov" and row["op_str"].startswith("ecx"))]
    assert Disassembler._match_memcmp_idiom(no_count, 5, {}) is None

    plain = Disassembler._match_memcmp_idiom(
        [{"address": 0x1018, "mnemonic": "cmpsb", "op_str": "byte ptr [rsi]"}],
        0,
        {},
    )
    assert plain is None
