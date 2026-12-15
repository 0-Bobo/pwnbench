from __future__ import annotations

from triage_web.cfg import BlockType, CFGBuilder, CFGStructurer, DominatorTree
from triage_web.decompile_actions import default_pipeline
from triage_web.engine import Disassembler
from triage_web.pcode import Translator
from triage_web.ssa_engine import build_ssa

_FIXTURE = [
    (0x1000, "cmp", "eax, 5", 3),
    (0x1003, "jne", "0x100A", 3),
    (0x1006, "mov", "[ebx], eax", 4),
    (0x100A, "mov", "[ecx], eax", 4),
    (0x100E, "ret", "", 1),
]


def _insns(rows):
    return [{"address": addr, "mnemonic": mnem, "op_str": op_str, "size": size} for (addr, mnem, op_str, size) in rows]


def _build_graph():
    ops = Translator().translate(_insns(_FIXTURE), base_addr=0x1000)
    return CFGBuilder().build(ops, base_addr=0x1000)


def test_boundary_and_connect_produce_three_blocks_with_real_addr_targets():
    graph = _build_graph()

    assert graph.num_blocks == 3

    branch_block = graph.blocks[0]
    assert len(branch_block.succs) == 2
    assert branch_block.succs[0].ops[0].addr == 0x100A
    assert branch_block.succs[1].ops[0].addr == 0x1006


def test_no_else_diamond_is_recognized_as_condition():
    graph = _build_graph()
    ctx = build_ssa(graph)
    default_pipeline().run(ctx)

    domtree = DominatorTree(ctx.graph)
    domtree.compute()
    CFGStructurer(ctx.graph, domtree).structure()

    branch_block = ctx.graph.blocks[0]
    assert branch_block.block_type == BlockType.CONDITION


def test_decompile_with_pcode_renders_natural_if_no_else():
    analysis = {"address": 0x1000, "insns": _insns(_FIXTURE)}
    code = Disassembler().decompile_with_pcode(analysis)

    assert "// no C code generated" not in code
    assert "if (1)" not in code
    assert "tmp_" not in code
    assert "goto" not in code
    assert "else" not in code

    assert "if (" in code
    assert "==" in code
    assert "5" in code

    assert "rbx" in code
    assert "rcx" in code
    assert code.count("rcx") == 1


_FIXTURE_IFELSE = [
    (0x2000, "cmp", "eax, 5", 3),
    (0x2003, "jne", "0x200D", 3),
    (0x2006, "mov", "[ebx], eax", 4),
    (0x200A, "jmp", "0x2011", 3),
    (0x200D, "mov", "[ecx], eax", 4),
    (0x2011, "ret", "", 1),
]


def test_decompile_with_pcode_renders_two_armed_if_else():
    analysis = {"address": 0x2000, "insns": _insns(_FIXTURE_IFELSE)}
    code = Disassembler().decompile_with_pcode(analysis)

    assert "// no C code generated" not in code
    assert "goto" not in code

    assert "if (" in code
    assert code.count("else {") == 1

    assert "rax" in code
    assert "5" in code

    assert "rbx" in code
    assert "rcx" in code
    assert code.count("rbx") == 1
    assert code.count("rcx") == 1
