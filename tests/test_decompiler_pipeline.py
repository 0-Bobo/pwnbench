from __future__ import annotations

import pytest

from triage_web.cfg import (
    BasicBlock,
    BlockGraph,
    BlockType,
    CFGBuilder,
    CFGStructurer,
    DominatorTree,
    find_if_merge,
)
from triage_web.decompile_actions import (
    Action,
    ActionPipeline,
    BlockMerge,
    ConstantPropagation,
    CopyPropagation,
    DeadCodeElimination,
    StackTrim,
    SubvariableReduction,
    TrivialArithElimination,
    TypeRecovery,
    UnreachableBlockElimination,
    default_pipeline,
)
from triage_web.emit_c import CCodeGenerator
from triage_web.pcode import AddressSpace, OpCode, PcodeOp, Varnode
from triage_web.ssa_engine import SSAContext, SSAMemory, SSASimplifier, build_ssa


def _reg(off: int, size: int = 8) -> Varnode:
    return Varnode(AddressSpace.get("register"), off, size)


def _const(v: int, size: int = 8) -> Varnode:
    return Varnode(AddressSpace.get("const"), v, size)


def _uniq(off: int, size: int = 8) -> Varnode:
    return Varnode(AddressSpace.get("unique"), off, size)


def _ram(off: int, size: int = 8) -> Varnode:
    return Varnode(AddressSpace.get("ram"), off, size)


def _op(code: OpCode, output: Varnode | None = None, inputs: list[Varnode] | None = None, addr: int = 0) -> PcodeOp:
    return PcodeOp(code, output, inputs or [], addr=addr)


def _block(index: int, ops: list[PcodeOp]) -> BasicBlock:
    b = BasicBlock(index)
    b.ops = ops
    return b


def _link(pred: BasicBlock, succ: BasicBlock) -> None:
    pred.succs.append(succ)
    succ.preds.append(pred)


def _manual_graph(blocks: list[BasicBlock], entry: BasicBlock) -> BlockGraph:
    graph = BlockGraph()
    graph.blocks = blocks
    graph.entry = entry
    return graph


def _diamond_ops() -> tuple[BlockGraph, dict[str, BasicBlock]]:
    u_cond = _uniq(0)
    u_t = _uniq(1)
    u_f = _uniq(2)
    u_m = _uniq(3)
    entry = _block(
        0,
        [
            _op(OpCode.INT_SLESS, u_cond, [_reg(0), _const(5, 4)], addr=0x1000),
            _op(OpCode.CBRANCH, None, [u_cond, _const(0x1010, 8)], addr=0x1004),
        ],
    )
    t = _block(
        1,
        [_op(OpCode.INT_XOR, u_t, [_reg(0), _const(1)], addr=0x1010), _op(OpCode.BRANCH, None, [], addr=0x1020)],
    )
    f = _block(
        2,
        [_op(OpCode.INT_XOR, u_f, [_reg(0), _const(2)], addr=0x1008), _op(OpCode.BRANCH, None, [], addr=0x1020)],
    )
    merge = _block(
        3,
        [
            _op(OpCode.INT_ADD, u_m, [u_t, u_f], addr=0x1020),
            _op(OpCode.STORE, None, [_const(0), _ram(0x600), u_m], addr=0x1024),
        ],
    )
    _link(entry, t)
    _link(entry, f)
    _link(t, merge)
    _link(f, merge)
    return _manual_graph([entry, t, f, merge], entry), {"entry": entry, "t": t, "f": f, "merge": merge}


class TestCfgBuilder:
    def test_partition_splits_at_return(self):
        ops = [
            _op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000),
            _op(OpCode.RETURN, None, [_reg(0)], addr=0x1004),
            _op(OpCode.CALL, None, [_const(0x4000, 8)], addr=0x1008),
        ]
        graph = CFGBuilder().build(ops)

        assert graph.num_blocks == 2
        assert graph.entry is graph.blocks[0]
        assert [op.opcode for op in graph.blocks[0].ops] == [OpCode.INT_ADD, OpCode.RETURN]
        assert [op.opcode for op in graph.blocks[1].ops] == [OpCode.CALL]

    def test_unconditional_branch_joins_target(self):
        ops = [
            _op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000),
            _op(OpCode.BRANCH, None, [], addr=0x1010),
            _op(OpCode.INT_SUB, _uniq(1), [_reg(0), _const(1)], addr=0x1004),
            _op(OpCode.RETURN, None, [_reg(0)], addr=0x1010),
        ]
        graph = CFGBuilder().build(ops)

        assert graph.num_blocks == 3
        branch_block, mid, tail = graph.blocks
        assert branch_block.succs == [tail]
        assert mid.succs == [tail]

    def test_cbranch_orders_target_before_fallthrough(self):
        ops = [
            _op(OpCode.INT_SLESS, _uniq(0), [_reg(0), _const(5, 4)], addr=0x1000),
            _op(OpCode.CBRANCH, None, [_uniq(0), _const(0x1010, 8)], addr=0x1004),
            _op(OpCode.INT_SUB, _uniq(1), [_reg(0), _const(1)], addr=0x1008),
            _op(OpCode.RETURN, None, [_reg(0)], addr=0x1010),
        ]
        graph = CFGBuilder().build(ops)

        head = graph.blocks[0]
        assert len(head.succs) == 2
        assert head.succs[0].ops[0].addr == 0x1010
        assert head.succs[1].ops[0].addr == 0x1008

    def test_empty_op_list_yields_empty_graph(self):
        graph = CFGBuilder().build([])

        assert graph.num_blocks == 0
        assert graph.entry is None
        assert graph.exit is None

    def test_get_block_by_index(self):
        graph = CFGBuilder().build([_op(OpCode.RETURN, None, [_reg(0)], addr=0x1000)])

        assert graph.get_block(0) is graph.blocks[0]
        assert graph.get_block(7) is None


class TestFindIfMerge:
    def test_same_block_is_not_a_merge(self):
        b = _block(0, [])
        assert find_if_merge(b, b) is None

    def test_common_successor(self):
        t, f, m = _block(0, []), _block(1, []), _block(2, [])
        _link(t, m)
        _link(f, m)
        assert find_if_merge(t, f) is m

    def test_true_block_is_the_merge(self):
        t, f = _block(0, []), _block(1, [])
        _link(f, t)
        assert find_if_merge(t, f) is t

    def test_false_block_is_the_merge(self):
        t, f = _block(0, []), _block(1, [])
        _link(t, f)
        assert find_if_merge(t, f) is f

    def test_no_merge(self):
        t, f = _block(0, []), _block(1, [])
        assert find_if_merge(t, f) is None


class TestDominatorTree:
    def test_idoms_and_frontiers_on_diamond(self):
        graph, blocks = _diamond_ops()
        domtree = DominatorTree(graph)
        domtree.compute()

        entry, t, f, merge = blocks["entry"], blocks["t"], blocks["f"], blocks["merge"]
        assert entry.idom is None
        assert t.idom is entry
        assert f.idom is entry
        assert merge.idom is entry
        assert domtree.dominance_frontier[t] == {merge}
        assert domtree.dominance_frontier[f] == {merge}
        assert domtree.dominance_frontier[entry] == set()
        assert domtree.idom[entry] is None

    def test_back_edge_marks_loop_header(self):
        graph, blocks = _diamond_ops()
        header = _block(4, [])
        body = _block(5, [])
        tail = _block(6, [])
        _link(blocks["entry"], header)
        _link(header, body)
        _link(header, tail)
        _link(body, header)
        graph.blocks.extend([header, body, tail])
        domtree = DominatorTree(graph)
        domtree.compute()

        assert header.loop_header is True
        assert tail.loop_header is False
        assert domtree.dominance_frontier[body] == {header}

    def test_rpo_order_ends_at_merge(self):
        graph, blocks = _diamond_ops()
        order = graph.rpo()

        assert order[0] is blocks["entry"]
        assert order[-1] is blocks["merge"]
        assert len(order) == 4


class TestCfgStructurer:
    def test_diamond_becomes_condition(self):
        graph, blocks = _diamond_ops()
        domtree = DominatorTree(graph)
        domtree.compute()
        CFGStructurer(graph, domtree).structure()

        assert blocks["entry"].block_type == BlockType.CONDITION

    def test_cbranch_without_merge_is_condition(self):
        entry = _block(
            0,
            [
                _op(OpCode.INT_SLESS, _uniq(0), [_reg(0), _const(5, 4)], addr=0x1000),
                _op(OpCode.CBRANCH, None, [_uniq(0), _const(0x1010, 8)], addr=0x1004),
            ],
        )
        t = _block(1, [_op(OpCode.RETURN, None, [_reg(0)], addr=0x1010)])
        f = _block(2, [_op(OpCode.RETURN, None, [_const(0)], addr=0x1008)])
        _link(entry, t)
        _link(entry, f)
        graph = _manual_graph([entry, t, f], entry)
        domtree = DominatorTree(graph)
        domtree.compute()
        CFGStructurer(graph, domtree).structure()

        assert entry.block_type == BlockType.CONDITION

    def test_loop_header_becomes_while(self):
        entry = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
        header = _block(1, [_op(OpCode.CBRANCH, None, [_uniq(0), _const(0x1000, 8)], addr=0x1004)])
        body = _block(2, [_op(OpCode.INT_SUB, _uniq(1), [_reg(0), _const(1)], addr=0x1008)])
        tail = _block(3, [_op(OpCode.RETURN, None, [_reg(0)], addr=0x100C)])
        _link(entry, header)
        _link(header, body)
        _link(header, tail)
        _link(body, header)
        graph = _manual_graph([entry, header, body, tail], entry)
        domtree = DominatorTree(graph)
        domtree.compute()
        CFGStructurer(graph, domtree).structure()

        assert header.block_type == BlockType.WHILE
        assert body in header.loop_body

    def test_branchind_becomes_switch(self):
        b = _block(0, [_op(OpCode.BRANCHIND, None, [_reg(0)], addr=0x1000)])
        graph = _manual_graph([b], b)
        domtree = DominatorTree(graph)
        domtree.compute()
        CFGStructurer(graph, domtree).structure()

        assert b.block_type == BlockType.SWITCH


class TestBuildSsa:
    def test_phi_insertion_and_versioning(self):
        graph, blocks = _diamond_ops()
        ctx = build_ssa(graph)

        merge = blocks["merge"]
        phi = merge.ops[0]
        assert phi.is_phi
        assert phi.opcode == OpCode.MULTIEQUAL
        assert phi.output.version == 1
        assert len(phi.inputs) == 2
        assert all(inp.version is not None for inp in phi.inputs)
        assert ctx.varnodes
        assert phi.output.def_op is phi

    def test_varname_key_format(self):
        from triage_web.ssa_engine import _varname_key

        assert _varname_key(_reg(0)) == "register:0:8"
        assert _varname_key(_uniq(3, 4)) == "unique:3:4"

    def test_reset_clears_state(self):
        graph, _ = _diamond_ops()
        ctx = build_ssa(graph)
        ctx.reset()

        assert ctx.varnodes == []
        assert not ctx._next_version
        assert not ctx._version_stack


class TestSsaSimplifier:
    def test_dead_code_elimination_keeps_live_chain(self):
        graph, _ = _diamond_ops()
        ctx = build_ssa(graph)
        simplifier = SSASimplifier(ctx)

        changed = simplifier.dead_code_elimination()

        assert isinstance(changed, bool)
        merge = next(b for b in graph.blocks if b.index == 3)
        assert any(op.opcode == OpCode.STORE for op in merge.ops)
        assert any(op.is_phi for op in merge.ops)

    def test_copy_propagation_rewrites_uses(self):
        graph, _ = _diamond_ops()
        ctx = build_ssa(graph)
        merge = next(b for b in graph.blocks if b.index == 3)
        phi_out = merge.ops[0].output
        cp = _op(OpCode.COPY, _uniq(9), [phi_out], addr=0x1028)
        use = _op(OpCode.INT_ADD, _uniq(10), [cp.output, _const(1)], addr=0x102C)
        merge.ops.append(cp)
        merge.ops.append(use)
        ctx = build_ssa(graph)
        simplifier = SSASimplifier(ctx)

        assert simplifier.copy_propagation() is True
        assert use.inputs[0] is phi_out
        assert not cp.output.uses

    def test_run_all_converges(self):
        graph, _ = _diamond_ops()
        ctx = build_ssa(graph)
        SSASimplifier(ctx).run_all()

        merge = next(b for b in graph.blocks if b.index == 3)
        assert any(op.opcode == OpCode.STORE for op in merge.ops)


class TestConstantPropagation:
    def test_folds_constant_arithmetic(self):
        b = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_const(1), _const(2)], addr=0x1000)])
        graph = _manual_graph([b], b)
        ctx = SSAContext(graph)
        simplifier = SSASimplifier(ctx)
        lattice: dict[str, int | None] = {}

        assert simplifier.constant_propagation(lattice) is True
        assert list(lattice.values()) == [3]

    def test_preseeded_lattice_values_are_kept(self):
        b = _block(0, [_op(OpCode.COPY, _uniq(0), [_const(7)], addr=0x1000)])
        graph = _manual_graph([b], b)
        ctx = SSAContext(graph)
        simplifier = SSASimplifier(ctx)
        lattice = {"const:7:8": 42}

        simplifier.constant_propagation(lattice)

        assert lattice["const:7:8"] == 42

    def test_eval_op_matrix(self):
        simplifier = SSASimplifier(SSAContext(BlockGraph()))
        ev = simplifier._eval_op

        assert ev(OpCode.INT_ADD, [1, 2]) == 3
        assert ev(OpCode.INT_SUB, [5, 2]) == 3
        assert ev(OpCode.INT_MULT, [3, 4]) == 12
        assert ev(OpCode.INT_AND, [0xF0, 0x0F]) == 0
        assert ev(OpCode.INT_OR, [0xF0, 0x0F]) == 0xFF
        assert ev(OpCode.INT_XOR, [0xFF, 0x0F]) == 0xF0
        assert ev(OpCode.INT_LEFT, [1, 4]) == 16
        assert ev(OpCode.INT_RIGHT, [16, 2]) == 4
        assert ev(OpCode.INT_SRIGHT, [16, 2]) == 4
        assert ev(OpCode.INT_SRIGHT, [-8, 1]) == (-8 >> 1) | (~0 << 63)
        assert ev(OpCode.INT_NEGATE, [5]) == -6
        assert ev(OpCode.INT_2COMP, [5]) == -5
        assert ev(OpCode.COPY, [9]) == 9
        assert ev(OpCode.INT_ZEXT, [0x100000004]) == 4
        assert ev(OpCode.INT_SEXT, [0xFFFFFFFF]) == -1
        assert ev(OpCode.INT_SEXT, [0x7FFFFFFF]) == 0x7FFFFFFF
        assert ev(OpCode.INT_ADD, [1]) is None
        assert ev(OpCode.COPY, []) is None
        assert ev(OpCode.INT_MULT, [2]) is None
        assert ev(OpCode.RETURN, [1, 2]) is None


class TestSsaMemory:
    def test_store_keeps_only_pcode_backed_values(self):
        mem = SSAMemory()
        backed = type("Op", (), {"op": "x"})()
        plain = "not-an-op"

        mem.store("rax", "cached", {"cached": backed})
        assert mem.load("RAX") is backed

        mem.store("rax", "cached", {"cached": plain})
        assert mem.load("rax") is None

    def test_load_missing_key(self):
        assert SSAMemory().load("nope") is None


class TestActionBase:
    def test_run_counts_single_apply(self):
        class Once(Action):
            def __init__(self):
                super().__init__("once")
                self.applied = 0

            def apply(self, ctx: SSAContext) -> bool:
                self.applied += 1
                return self.applied == 1

        action = Once()
        ctx = SSAContext(BlockGraph())

        assert action.run(ctx) is True
        assert action._count == 1
        assert action.run(ctx) is False
        assert action._count == 1

    def test_repeat_runs_to_fixpoint(self):
        class Twice(Action):
            def __init__(self):
                super().__init__("twice", repeat=True)
                self.applied = 0

            def apply(self, ctx: SSAContext) -> bool:
                self.applied += 1
                return self.applied <= 2

        action = Twice()
        ctx = SSAContext(BlockGraph())

        assert action.run(ctx) is True
        assert action._count == 2

    def test_pipeline_runs_phases_and_prints_stats(self, capsys: pytest.CaptureFixture[str]):
        class Noop(Action):
            def __init__(self):
                super().__init__("noop")

            def apply(self, ctx: SSAContext) -> bool:
                return False

        pipeline = ActionPipeline()
        pipeline.add_phase("p1", [Noop()])
        pipeline.run(SSAContext(BlockGraph()))
        pipeline.print_stats()

        out = capsys.readouterr().out
        assert "noop: 0 changes" in out


class TestStackTrim:
    def test_removes_stack_pointer_writes_only(self):
        b = _block(
            0,
            [
                _op(OpCode.INT_SUB, _reg(32), [_reg(32), _const(8)], addr=0x1000),
                _op(OpCode.INT_SUB, _reg(40), [_reg(40), _const(8)], addr=0x1004),
                _op(OpCode.INT_ADD, _reg(0), [_reg(0), _const(1)], addr=0x1008),
            ],
        )
        graph = _manual_graph([b], b)
        ctx = SSAContext(graph)

        assert StackTrim().apply(ctx) is True
        assert [op.output.offset for op in b.ops if op.output] == [0]

    def test_no_stack_writes_reports_unchanged(self):
        b = _block(0, [_op(OpCode.INT_ADD, _reg(0), [_reg(0), _const(1)], addr=0x1000)])
        graph = _manual_graph([b], b)

        assert StackTrim().apply(SSAContext(graph)) is False


class TestDeadCodeElimination:
    def test_drops_dead_defs_keeps_store_chain(self):
        dead = _op(OpCode.INT_XOR, _uniq(0), [_reg(0), _reg(0)], addr=0x1000)
        live = _op(OpCode.INT_ADD, _uniq(1), [_reg(0), _const(1)], addr=0x1004)
        store = _op(OpCode.STORE, None, [_const(0), _ram(0x600), live.output], addr=0x1008)
        b = _block(0, [dead, live, store])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert DeadCodeElimination().apply(ctx) is True
        assert dead not in b.ops
        assert live in b.ops
        assert store in b.ops

    def test_keeps_call_outputs(self):
        call = _op(OpCode.CALL, _uniq(0), [_const(0x4000, 8)], addr=0x1000)
        b = _block(0, [call])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert DeadCodeElimination().apply(ctx) is False
        assert call in b.ops


class TestCopyPropagationAction:
    def test_rewrites_all_uses(self):
        graph, blocks = _diamond_ops()
        ctx = build_ssa(graph)
        phi_out = blocks["merge"].ops[0].output
        cp = _op(OpCode.COPY, _uniq(9), [phi_out], addr=0x1028)
        use = _op(OpCode.INT_ADD, _uniq(10), [cp.output, _const(1)], addr=0x102C)
        blocks["merge"].ops.append(cp)
        blocks["merge"].ops.append(use)
        ctx = build_ssa(graph)

        assert CopyPropagation().apply(ctx) is True
        assert use.inputs[0] is phi_out

    def test_copy_without_uses_is_untouched(self):
        b = _block(0, [_op(OpCode.COPY, _uniq(0), [_reg(0)], addr=0x1000)])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert CopyPropagation().apply(ctx) is False


class TestConstantPropagationAction:
    def test_phi_outputs_are_not_folded(self):
        phi = _op(OpCode.MULTIEQUAL, _uniq(0), [_const(1), _const(2)], addr=0x1000)
        b = _block(0, [phi])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)
        action = ConstantPropagation()

        assert action.apply(ctx) is False
        assert not action._lattice


class TestTrivialArithElimination:
    def test_identity_rules_become_copies(self):
        out0, out1, out2, out3 = _uniq(0), _uniq(1), _uniq(2), _uniq(3)
        same = _reg(0)
        ops = [
            _op(OpCode.INT_ADD, out0, [_reg(1), _const(0)], addr=0x1000),
            _op(OpCode.INT_SUB, out1, [_reg(1), _const(0)], addr=0x1004),
            _op(OpCode.INT_MULT, out2, [_reg(1), _const(1)], addr=0x1008),
            _op(OpCode.INT_AND, out3, [same, same], addr=0x100C),
        ]
        b = _block(0, ops)
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert TrivialArithElimination().apply(ctx) is True
        assert all(op.opcode == OpCode.COPY for op in b.ops)

    def test_or_and_xor_self_identities(self):
        same = _reg(0)
        out0, out1 = _uniq(0), _uniq(1)
        ops = [
            _op(OpCode.INT_OR, out0, [same, same], addr=0x1000),
            _op(OpCode.INT_XOR, out1, [same, same], addr=0x1004),
        ]
        b = _block(0, ops)
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert TrivialArithElimination().apply(ctx) is True
        assert b.ops[0].opcode == OpCode.COPY
        assert b.ops[1].opcode == OpCode.COPY
        assert b.ops[1].inputs[0].is_constant()

    def test_non_trivial_ops_survive(self):
        b = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(2)], addr=0x1000)])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert TrivialArithElimination().apply(ctx) is False
        assert b.ops[0].opcode == OpCode.INT_ADD


class TestSubvariableReduction:
    def test_nested_subpiece_merges_offsets(self):
        inner = _op(OpCode.SUBPIECE, _uniq(0), [_reg(0), _const(0, 1)], addr=0x1000)
        outer = _op(OpCode.SUBPIECE, _uniq(1), [inner.output, _const(1, 1)], addr=0x1004)
        b = _block(0, [inner, outer])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert SubvariableReduction().apply(ctx) is True
        assert b.ops[1].opcode == OpCode.SUBPIECE
        assert b.ops[1].inputs[0].offset == 0
        assert b.ops[1].inputs[1].offset == 1

    def test_unnested_subpiece_survives(self):
        sp = _op(OpCode.SUBPIECE, _uniq(0), [_reg(0), _const(0, 1)], addr=0x1000)
        b = _block(0, [sp])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        assert SubvariableReduction().apply(ctx) is False
        assert b.ops[0] is sp


class TestUnreachableBlockElimination:
    def test_drops_orphan_blocks(self):
        reachable = _block(0, [_op(OpCode.RETURN, None, [_reg(0)], addr=0x1000)])
        orphan = _block(1, [_op(OpCode.RETURN, None, [_reg(1)], addr=0x2000)])
        graph = _manual_graph([reachable, orphan], reachable)

        assert UnreachableBlockElimination().apply(SSAContext(graph)) is True
        assert graph.blocks == [reachable]

    def test_keeps_reachable_blocks(self):
        b = _block(0, [_op(OpCode.RETURN, None, [_reg(0)], addr=0x1000)])
        graph = _manual_graph([b], b)

        assert UnreachableBlockElimination().apply(SSAContext(graph)) is False
        assert graph.blocks == [b]


class TestBlockMerge:
    def test_chains_single_pred_single_succ(self):
        a = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
        c = _block(1, [_op(OpCode.INT_ADD, _uniq(1), [_reg(0), _const(2)], addr=0x1004)])
        d = _block(2, [_op(OpCode.RETURN, None, [_reg(0)], addr=0x1008)])
        _link(a, c)
        _link(c, d)
        graph = _manual_graph([a, c, d], a)
        ctx = SSAContext(graph)

        assert BlockMerge().apply(ctx) is True
        assert graph.blocks == [a]
        assert len(a.ops) == 3
        assert a.succs == []

    def test_goto_chain_merges(self):
        a = _block(0, [_op(OpCode.BRANCH, None, [], addr=0x1004)])
        b = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1004)])
        _link(a, b)
        graph = _manual_graph([a, b], a)

        assert BlockMerge().apply(SSAContext(graph)) is True
        assert graph.blocks == [a]
        assert len(a.ops) == 2


class TestTypeRecovery:
    def test_sizes_map_to_c_types(self):
        outs = [_uniq(0, 1), _uniq(1, 2), _uniq(2, 4), _uniq(3, 8), _uniq(4, 16)]
        ops = [_op(OpCode.COPY, out, [_reg(0)], addr=0x1000 + i * 4) for i, out in enumerate(outs)]
        b = _block(0, ops)
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)
        action = TypeRecovery()

        assert action.apply(ctx) is True
        assert [action.types[k] for k in sorted(action.types)] == ["char", "short", "int", "long", "uint128_t"]

    def test_ptradd_yields_pointer_type(self):
        base = _op(OpCode.COPY, _uniq(0), [_reg(0)], addr=0x1000)
        ptr = _op(OpCode.PTRADD, _uniq(1), [base.output, _const(0), _const(4)], addr=0x1004)
        b = _block(0, [base, ptr])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)
        action = TypeRecovery()

        action.apply(ctx)
        ptr_key = next(k for k in action.types if "unique:1:" in k)
        assert action.types[ptr_key] == "long*"


class TestDefaultPipeline:
    def test_end_to_end_trims_frame_and_dead_code(self):
        frame = _op(OpCode.INT_SUB, _reg(32), [_reg(32), _const(8)], addr=0x1000)
        dead = _op(OpCode.INT_XOR, _uniq(0), [_reg(0), _reg(0)], addr=0x1004)
        live = _op(OpCode.INT_ADD, _uniq(1), [_reg(0), _const(1)], addr=0x1008)
        store = _op(OpCode.STORE, None, [_const(0), _ram(0x600), live.output], addr=0x100C)
        ret = _op(OpCode.RETURN, None, [_reg(0)], addr=0x1010)
        b = _block(0, [frame, dead, live, store, ret])
        graph = _manual_graph([b], b)
        ctx = build_ssa(graph)

        default_pipeline().run(ctx)

        remaining = [op.opcode for op in graph.blocks[0].ops]
        assert OpCode.STORE in remaining
        assert OpCode.RETURN in remaining
        for op in graph.blocks[0].ops:
            if op.output is not None:
                assert op.output.offset != 32


class TestEmitCStatements:
    def _gen(self, graph: BlockGraph) -> CCodeGenerator:
        return CCodeGenerator(SSAContext(graph))

    def test_arith_declaration_then_reassignment(self):
        b = _block(
            0,
            [
                _op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000),
                _op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(2)], addr=0x1004),
            ],
        )
        gen = self._gen(_manual_graph([b], b))
        code = gen.emit()

        assert "long tmp_0 = rax + 1;" in code
        assert "tmp_0 = rax + 2;" in code

    def test_operator_symbols(self):
        cases = [
            (OpCode.INT_SUB, "rax - 1"),
            (OpCode.INT_MULT, "rax * 1"),
            (OpCode.INT_AND, "rax & 1"),
            (OpCode.INT_OR, "rax | 1"),
            (OpCode.INT_XOR, "rax ^ 1"),
            (OpCode.INT_LEFT, "rax << 1"),
            (OpCode.INT_RIGHT, "rax >> 1"),
            (OpCode.INT_SRIGHT, "rax >> 1"),
            (OpCode.INT_EQUAL, "(rax == 1)"),
            (OpCode.INT_NOTEQUAL, "(rax != 1)"),
            (OpCode.INT_LESS, "(rax < 1)"),
            (OpCode.INT_LESSEQUAL, "(rax <= 1)"),
            (OpCode.INT_SLESS, "(rax < 1)"),
            (OpCode.INT_SLESSEQUAL, "(rax <= 1)"),
            (OpCode.BOOL_AND, "(rax && 1)"),
            (OpCode.BOOL_OR, "(rax || 1)"),
            (OpCode.BOOL_XOR, "(rax ^^ 1)"),
        ]
        for opcode, needle in cases:
            b = _block(0, [_op(opcode, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
            gen = self._gen(_manual_graph([b], b))
            assert needle in gen.emit(), opcode

    def test_unary_extend_casts(self):
        b = _block(
            0,
            [
                _op(OpCode.INT_NEGATE, _uniq(0), [_reg(0)], addr=0x1000),
                _op(OpCode.INT_2COMP, _uniq(1), [_reg(0)], addr=0x1004),
                _op(OpCode.INT_ZEXT, _uniq(2), [_reg(0)], addr=0x1008),
                _op(OpCode.INT_SEXT, _uniq(3), [_reg(0)], addr=0x100C),
            ],
        )
        gen = self._gen(_manual_graph([b], b))
        code = gen.emit()

        assert "~rax" in code
        assert "-rax" in code
        assert "(unsigned long long)(rax)" in code
        assert "(long long)(rax)" in code

    def test_load_store_ptradd_ptrsub(self):
        ptr = _op(OpCode.COPY, _uniq(0), [_reg(0)], addr=0x1000)
        load = _op(OpCode.LOAD, _uniq(1), [_const(0), ptr.output], addr=0x1004)
        ptradd1 = _op(OpCode.PTRADD, _uniq(2), [ptr.output, _const(1), _const(1)], addr=0x1008)
        ptradd4 = _op(OpCode.PTRADD, _uniq(3), [ptr.output, _const(1), _const(4)], addr=0x100C)
        ptrsub = _op(OpCode.PTRSUB, _uniq(4), [ptr.output, _const(8)], addr=0x1010)
        store = _op(OpCode.STORE, None, [_const(0), ptr.output, load.output], addr=0x1014)
        b = _block(0, [ptr, load, ptradd1, ptradd4, ptrsub, store])
        gen = self._gen(_manual_graph([b], b))
        code = gen.emit()

        assert "*(tmp_0)" in code
        assert "tmp_0[1]" in code
        assert "tmp_0[1 * 4]" in code
        assert "(tmp_0 + 8)" in code
        assert "*(tmp_0) = tmp_1;" in code

    def test_calls_and_returns(self):
        call = _op(OpCode.CALL, _uniq(0), [_const(3), _const(4)], addr=0x4000)
        call_void = _op(OpCode.CALL, None, [_const(1)], addr=0x4008)
        indirect = _op(OpCode.CALLIND, None, [_reg(0), _reg(0)], addr=0x1008)
        ret_val = _op(OpCode.RETURN, None, [_reg(0)], addr=0x100C)
        ret_void = _op(OpCode.RETURN, None, [], addr=0x1010)
        b = _block(0, [call, call_void, indirect, ret_val, ret_void])
        gen = self._gen(_manual_graph([b], b))
        code = gen.emit()

        assert "sub_4000(3, 4);" in code
        assert "sub_4008(1);" in code
        assert "(*indirect_call)(rax);" in code
        assert "return rax;" in code
        assert "return;" in code

    def test_short_store_without_operands_is_skipped(self):
        short_store = _op(OpCode.STORE, None, [_const(0)], addr=0x1000)
        b = _block(0, [short_store])
        gen = self._gen(_manual_graph([b], b))

        assert gen.emit() == ""

    def test_outputless_sub_and_and_are_skipped(self):
        ops = [
            _op(OpCode.INT_SUB, None, [_reg(0), _const(1)], addr=0x1000),
            _op(OpCode.INT_AND, None, [_reg(0), _const(1)], addr=0x1004),
        ]
        b = _block(0, ops)
        gen = self._gen(_manual_graph([b], b))

        assert gen.emit() == ""

    def test_phi_ops_render_nothing(self):
        phi = _op(OpCode.MULTIEQUAL, _uniq(0), [_reg(0), _reg(1)], addr=0x1000)
        b = _block(0, [phi])
        gen = self._gen(_manual_graph([b], b))

        assert gen.emit() == ""

    def test_unknown_operation_with_output_declares_zero(self):
        mystery = _op(OpCode.PIECE, _uniq(0), [_reg(0), _reg(1)], addr=0x1000)
        b = _block(0, [mystery])
        gen = self._gen(_manual_graph([b], b))
        code = gen.emit()

        assert "tmp_0 = 0;" in code


class TestEmitCConditions:
    def _diamond_with_merge_side(self, side: str) -> tuple[BlockGraph, dict[str, BasicBlock]]:
        graph, blocks = _diamond_ops()
        merge, t, f = blocks["merge"], blocks["t"], blocks["f"]
        if side == "true":
            f.succs.remove(merge)
            merge.preds.remove(f)
            _link(f, t)
        else:
            t.succs.remove(merge)
            merge.preds.remove(t)
            _link(t, f)
        return graph, blocks

    def test_else_emitted_for_nonempty_false_arm(self):
        graph, blocks = _diamond_ops()
        blocks["f"].ops.insert(0, _op(OpCode.INT_ADD, _uniq(7), [_reg(0), _const(1)], addr=0x1008))
        blocks["entry"].block_type = BlockType.CONDITION
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "if (rax < 5)" in code
        assert "else {" in code

    def test_merge_on_false_side_follows_if(self):
        graph, blocks = self._diamond_with_merge_side("false")
        blocks["entry"].block_type = BlockType.CONDITION
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "if (rax < 5)" in code
        assert "else {" not in code

    def test_merge_on_true_side_negates_condition(self):
        graph, blocks = self._diamond_with_merge_side("true")
        blocks["entry"].block_type = BlockType.CONDITION
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "if (" in code
        assert "5 <= rax" in code

    def test_condition_without_compare_def_falls_back_to_varnode(self):
        entry = _block(0, [_op(OpCode.CBRANCH, None, [_reg(0), _const(0x1010, 8)], addr=0x1000)])
        t = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1010)])
        f = _block(2, [_op(OpCode.RETURN, None, [], addr=0x1004)])
        _link(entry, t)
        _link(entry, f)
        entry.block_type = BlockType.CONDITION
        graph = _manual_graph([entry, t, f], entry)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "if (rax)" in code

    def test_negated_condition_without_compare_def(self):
        entry = _block(0, [_op(OpCode.CBRANCH, None, [_uniq(0), _const(0x1010, 8)], addr=0x1000)])
        t = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1010)])
        f = _block(2, [_op(OpCode.RETURN, None, [], addr=0x1004)])
        _link(entry, t)
        _link(entry, f)
        _link(f, t)
        entry.block_type = BlockType.CONDITION
        graph = _manual_graph([entry, t, f], entry)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "if (!" in code

    def test_condition_without_cbranch_yields_one(self):
        entry = _block(0, [])
        t = _block(1, [])
        _link(entry, t)
        graph = _manual_graph([entry, t], entry)
        gen = CCodeGenerator(SSAContext(graph))

        assert gen._build_condition(entry) == "1"

    def test_condition_block_with_single_succ_falls_back_to_plain(self):
        b = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
        b.block_type = BlockType.CONDITION
        nxt = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1004)])
        _link(b, nxt)
        graph = _manual_graph([b, nxt], b)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "rax + 1" in code
        assert "if (" not in code


class TestEmitCBlocks:
    def test_while_loop_emits_header_and_exit(self):
        entry = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
        header = _block(
            1,
            [
                _op(OpCode.INT_SLESS, _uniq(1), [_reg(0), _const(5, 4)], addr=0x1004),
                _op(OpCode.CBRANCH, None, [_uniq(1), _const(0x1010, 8)], addr=0x1008),
            ],
        )
        body = _block(2, [_op(OpCode.BRANCH, None, [], addr=0x1004)])
        tail = _block(3, [_op(OpCode.RETURN, None, [], addr=0x1010)])
        _link(entry, header)
        _link(header, body)
        _link(header, tail)
        _link(body, header)
        header.block_type = BlockType.WHILE
        graph = _manual_graph([entry, header, body, tail], entry)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "while (rax < 5) {" in code
        assert "}" in code

    def test_switch_emits_cases(self):
        header = _block(0, [_op(OpCode.BRANCHIND, None, [_reg(0)], addr=0x1000)])
        case1 = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1004)])
        header.switch_cases = {1: case1}
        header.block_type = BlockType.SWITCH
        _link(header, case1)
        graph = _manual_graph([header, case1], header)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "switch (unknown) {" in code
        assert "case 1:" in code
        assert "break;" in code

    def test_goto_for_unvisited_branch_target(self):
        b0 = _block(0, [_op(OpCode.INT_ADD, _uniq(0), [_reg(0), _const(1)], addr=0x1000)])
        b1 = _block(1, [_op(OpCode.BRANCH, None, [], addr=0x1008)])
        b2 = _block(2, [_op(OpCode.RETURN, None, [], addr=0x1008)])
        _link(b0, b1)
        _link(b1, b2)
        graph = _manual_graph([b0, b1, b2], b0)
        gen = CCodeGenerator(SSAContext(graph))
        code = gen.emit()

        assert "goto LABEL_B2;" in code

    def test_if_type_delegates_to_condition(self):
        entry = _block(
            0,
            [
                _op(OpCode.INT_SLESS, _uniq(0), [_reg(0), _const(5, 4)], addr=0x1000),
                _op(OpCode.CBRANCH, None, [_uniq(0), _const(0x1010, 8)], addr=0x1004),
            ],
        )
        t = _block(1, [_op(OpCode.RETURN, None, [], addr=0x1010)])
        f = _block(2, [_op(OpCode.RETURN, None, [], addr=0x1008)])
        _link(entry, t)
        _link(entry, f)
        entry.block_type = BlockType.IF
        graph = _manual_graph([entry, t, f], entry)
        gen = CCodeGenerator(SSAContext(graph))

        assert "if (" in gen.emit()


class TestEmitCHelpers:
    def test_varnode_expr_forms(self):
        gen = CCodeGenerator(SSAContext(BlockGraph()))
        ve = gen._varnode_expr

        assert ve(None) == "0"
        assert ve(_const(5)) == "5"
        assert ve(_const(-5)) == "(-5)"
        assert ve(_const(20000)) == "0x4e20"
        assert ve(_reg(0)) == "rax"
        assert ve(_reg(0, 1)) == "(rax & 0xff)"
        assert ve(_uniq(0)) == "tmp_0"
        assert ve(_ram(0x1234)) == "mem_1234"
        assert ve(Varnode(AddressSpace.get("stack"), 8, 8)) == "mem_8"

    def test_register_name_fallback(self):
        gen = CCodeGenerator(SSAContext(BlockGraph()))

        assert gen._register_name(0x1234, 8) == "reg_1234"
        assert gen._register_name(0, 8) == "rax"

    def test_var_type_and_names(self):
        gen = CCodeGenerator(SSAContext(BlockGraph()))

        assert gen._var_type(_uniq(0, 1)) == "char"
        assert gen._var_type(_uniq(0, 2)) == "short"
        assert gen._var_type(_uniq(0, 4)) == "int"
        assert gen._var_type(_uniq(0, 8)) == "long"
        assert gen._var_type(_uniq(0, 16)) == "int128_t"
        assert gen._var_name(None) == "void"
        assert gen._declare_var(None) == "void"

    def test_declare_var_emits_declaration_once(self):
        b = _block(0, [])
        graph = _manual_graph([b], b)
        gen = CCodeGenerator(SSAContext(graph))
        vn = _uniq(0)

        first = gen._declare_var(vn)
        second = gen._declare_var(vn)

        assert first == second == "tmp_0"
        assert gen.lines == ["long tmp_0;"]

    def test_block_label(self):
        gen = CCodeGenerator(SSAContext(BlockGraph()))

        assert gen._block_label(_block(3, [])) == "LABEL_B3"

    def test_op_expr_fallbacks(self):
        gen = CCodeGenerator(SSAContext(BlockGraph()))

        assert gen._op_expr(_op(OpCode.COPY, _uniq(0), [], addr=0)) == "0"
        assert gen._op_expr(_op(OpCode.LOAD, _uniq(0), [_const(0)], addr=0)) == "0"
        assert gen._op_expr(_op(OpCode.INT_MULT, _uniq(0), [_reg(0)], addr=0)) == "0"
