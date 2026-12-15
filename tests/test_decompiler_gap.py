from __future__ import annotations

from triage_web.cfg import (
    BasicBlock,
    BlockGraph,
    CFGBuilder,
    DominatorTree,
    _branch_target_addr,
)
from triage_web.decompile_actions import ConstantPropagation
from triage_web.emit_c import CCodeGenerator, _varnode_key
from triage_web.pcode import (
    CONST,
    UNIQUE,
    AddressSpace,
    OpCode,
    PcodeOp,
    Varnode,
)
from triage_web.ssa_engine import SSAContext, SSASimplifier, _place_phi_nodes


def _block(index: int, *ops: PcodeOp) -> BasicBlock:
    block = BasicBlock(index)
    for op in ops:
        block.add_op(op)
    return block


def _copy(out: Varnode, src: Varnode) -> PcodeOp:
    return PcodeOp(OpCode.COPY, out, [src])


def _basic_graph() -> tuple[BlockGraph, BasicBlock, BasicBlock]:
    graph = BlockGraph()
    entry = _block(0, _copy(Varnode.var("rax", 8), Varnode.const(1)))
    exit_block = _block(1, _copy(Varnode.var("rbx", 8), Varnode.const(2)))
    graph.add_block(entry)
    graph.add_block(exit_block)
    entry.succs.append(exit_block)
    exit_block.preds.append(entry)
    return graph, entry, exit_block


def test_block_property_helpers():
    bare = BasicBlock(7)
    assert bare.is_exit is True
    caller = _block(0, PcodeOp(OpCode.CALL, None, [Varnode.const(0)]))
    assert caller.has_call is True
    ret = _block(1, PcodeOp(OpCode.RETURN, None, []))
    assert ret.has_return is True


def test_block_eq_non_block_is_false():
    assert (BasicBlock(0) == "nope") is False


def test_branch_target_addr_shapes():
    branch = PcodeOp(OpCode.BRANCH, None, [Varnode.var("rax", 8)], addr=0x30)
    assert _branch_target_addr(branch) == 0x30
    cond = PcodeOp(OpCode.CBRANCH, None, [Varnode.var("rax", 8), Varnode.const(0x40)])
    assert _branch_target_addr(cond) == 0x40
    assert _branch_target_addr(PcodeOp(OpCode.CBRANCH, None, [Varnode.var("rax", 8)])) is None
    assert _branch_target_addr(PcodeOp(OpCode.RETURN, None, [])) is None


def test_connect_handles_empty_blocks_branchind_and_calls():
    builder = CFGBuilder()
    indirect = _block(0, PcodeOp(OpCode.BRANCHIND, None, []))
    call = _block(1, PcodeOp(OpCode.CALL, None, [Varnode.const(0)]))
    after = _block(2, _copy(Varnode.var("rax", 8), Varnode.const(1)))
    empty = _block(3)
    graph = builder._connect([indirect, call, after, empty], [])
    assert graph.num_blocks == 4
    assert indirect.succs == []
    assert after in call.succs
    assert empty.last_op is None


def test_dominator_tree_on_empty_graph():
    DominatorTree(BlockGraph()).compute()


def test_dominator_tree_tolerates_predless_block():
    graph = BlockGraph()
    entry = _block(0, _copy(Varnode.var("rax", 8), Varnode.const(1)))
    orphan = _block(1)
    graph.add_block(entry)
    graph.add_block(orphan)
    tree = DominatorTree(graph)
    tree.graph.rpo = lambda: [entry, orphan]
    tree.compute()
    assert tree._idom[entry] is None
    assert tree._idom[orphan] is None


def test_dominator_tree_tolerates_unprocessed_pred():
    graph = BlockGraph()
    entry = _block(0)
    other = _block(1)
    outside = _block(2)
    other.preds.append(outside)
    graph.add_block(entry)
    tree = DominatorTree(graph)
    tree.graph.rpo = lambda: [entry, other]
    tree.compute()
    assert entry in tree._idom


def test_dominance_frontier_walk_stops_at_missing_idom():
    graph = BlockGraph()
    entry = _block(0)
    mid = _block(1)
    join = _block(2)
    outside = _block(3)
    entry.succs.append(mid)
    mid.preds.append(entry)
    mid.succs.append(join)
    join.preds.append(mid)
    join.preds.append(outside)
    graph.add_block(entry)
    graph.add_block(mid)
    graph.add_block(join)
    graph.add_block(outside)
    tree = DominatorTree(graph)
    tree.graph.rpo = lambda: [entry, mid, join, outside]
    tree.compute()
    assert join in tree._df[outside]


def test_dominates_same_block_is_true():
    graph, entry, _ = _basic_graph()
    tree = DominatorTree(graph)
    tree.compute()
    assert tree._dominates(entry, entry) is True


def test_place_phi_nodes_skips_const_varnames():
    graph, entry, _ = _basic_graph()
    assert _place_phi_nodes({"const:5": {entry}}, DominatorTree(graph)) == {}


def test_simplifier_marks_call_outputs_and_removes_dead_ops():
    graph = BlockGraph()
    block = _block(
        0,
        PcodeOp(OpCode.CALL, Varnode.var("rax", 8), [Varnode.const(0)]),
        _copy(Varnode(UNIQUE, 16, 8), Varnode.const(1)),
        _copy(Varnode(CONST, 5, 8), Varnode.const(1)),
        _copy(Varnode.var("rbx", 8), Varnode.var("rax", 8)),
    )
    graph.add_block(block)
    simplifier = SSASimplifier(SSAContext(graph))
    assert simplifier.constant_propagation() is True
    assert simplifier.dead_code_elimination() is True
    assert any(op.opcode == OpCode.CALL and op.output is not None for op in block.ops)
    assert all(op.output is None or not op.output.is_unique() for op in block.ops)


def test_constant_propagation_seeds_lattice_from_const_outputs():
    graph = BlockGraph()
    const_out = Varnode(CONST, 5, 8)
    block = _block(
        0,
        _copy(const_out, Varnode.const(1)),
        PcodeOp(OpCode.INT_ADD, Varnode.var("rax", 8), [const_out, Varnode.var("rcx", 8)]),
    )
    graph.add_block(block)
    action = ConstantPropagation()
    assert action.apply(SSAContext(graph)) is False
    assert list(action._lattice.values()) == [5]


def test_eval_op_folds_pairs_and_rejects_unknown_opcodes():
    action = ConstantPropagation()
    assert action._eval_op(OpCode.INT_ADD, [1, 2]) == 3
    assert action._eval_op(OpCode.STORE, [1, 2]) is None


def _emit(graph: BlockGraph) -> str:
    return CCodeGenerator(SSAContext(graph)).emit()


def test_emit_condition_for_cbranch_with_two_succs():
    graph = BlockGraph()
    head = _block(
        0,
        _copy(Varnode.var("rax", 8), Varnode.const(1)),
        PcodeOp(OpCode.CBRANCH, None, [Varnode.var("rax", 8), Varnode.const(0x40)]),
    )
    taken = _block(1, _copy(Varnode.var("rbx", 8), Varnode.const(2)))
    fallthrough = _block(2, _copy(Varnode.var("rcx", 8), Varnode.const(3)))
    head.succs.extend([taken, fallthrough])
    taken.preds.append(head)
    fallthrough.preds.append(head)
    graph.add_block(head)
    graph.add_block(taken)
    graph.add_block(fallthrough)
    source = _emit(graph)
    assert "reg_" in source
    assert graph.entry is head


def test_emit_cbranch_with_single_succ_falls_through():
    graph = BlockGraph()
    head = _block(
        0,
        PcodeOp(OpCode.CBRANCH, None, [Varnode.var("rdx", 8), Varnode.const(0x50)]),
    )
    nxt = _block(1, _copy(Varnode.var("rsi", 8), Varnode.const(4)))
    head.succs.append(nxt)
    nxt.preds.append(head)
    graph.add_block(head)
    graph.add_block(nxt)
    assert graph.entry is head
    assert "reg_" in _emit(graph)


def test_emit_reassigns_already_declared_outputs():
    graph = BlockGraph()
    shared = Varnode.var("rax", 8)
    graph.add_block(
        _block(
            0,
            PcodeOp(OpCode.INT_ADD, shared, [shared, Varnode.const(1)]),
            PcodeOp(OpCode.INT_ADD, shared, [shared, Varnode.const(1)]),
            PcodeOp(OpCode.INT_ADD, shared, [shared, Varnode.const(1)]),
            PcodeOp(OpCode.INT_ZEXT, shared, [shared]),
            PcodeOp(OpCode.INT_ZEXT, shared, [shared]),
            PcodeOp(OpCode.INT_NEGATE, shared, [shared]),
            PcodeOp(OpCode.INT_2COMP, shared, [shared]),
        )
    )
    source = _emit(graph)
    assert source.count("+ 1;") >= 2
    assert source.count("unsigned long long") >= 2
    assert source.count("~reg_") >= 1
    assert source.count("-reg_") >= 1


def test_emit_handles_unknown_address_space():
    join = AddressSpace("join")
    foreign = Varnode(join, 8, 8)
    graph = BlockGraph()
    graph.add_block(_block(0, _copy(foreign, foreign)))
    source = _emit(graph)
    assert "unknown" in source
    assert "v_0" in source


def test_varnode_key_of_none_is_empty():
    assert _varnode_key(None) == ""
