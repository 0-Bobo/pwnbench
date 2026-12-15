from __future__ import annotations

from abc import ABC, abstractmethod

from .cfg import BasicBlock
from .pcode import OpCode, PcodeOp, Varnode
from .ssa_engine import SSAContext, _varname_key


class Action(ABC):
    def __init__(self, name: str, repeat: bool = False):
        self.name = name
        self.repeat = repeat
        self._count = 0

    @abstractmethod
    def apply(self, ctx: SSAContext) -> bool: ...

    def run(self, ctx: SSAContext) -> bool:
        changed = self.apply(ctx)
        if changed:
            self._count += 1
        if self.repeat and changed:
            while self.apply(ctx):
                self._count += 1
        return changed


class ActionPipeline:
    def __init__(self):
        self.phases: list[tuple[str, list[Action]]] = []

    def add_phase(self, name: str, actions: list[Action]):
        self.phases.append((name, actions))

    def run(self, ctx: SSAContext):
        for _phase_name, actions in self.phases:
            for action in actions:
                action.run(ctx)

    def print_stats(self):
        for _phase_name, actions in self.phases:
            for a in actions:
                print(f"  {a.name}: {a._count} changes")


_STACK_REG_OFFSETS = (0x20, 0x28)


class StackTrim(Action):
    """Remove stack-pointer bookkeeping writes left by frame idioms.

    The lifter translates every instruction, including push/pop/sub rsp
    sequences. Register reads through RSP/RBP stay untouched, so local
    slots addressed off the frame keep rendering; only the writes are
    dropped and the dead def chains fall to DeadCodeElimination.
    """

    def __init__(self):
        super().__init__("stack_trim")

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        for block in ctx.graph.blocks:
            kept = []
            for op in block.ops:
                out = op.output
                if out is not None and out.is_register() and out.offset in _STACK_REG_OFFSETS:
                    changed = True
                    continue
                kept.append(op)
            block.ops = kept
        return changed


class DeadCodeElimination(Action):
    def __init__(self):
        super().__init__("dead_code_elimination", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        necessary: set[Varnode] = set()

        def mark(vn: Varnode):
            if vn in necessary or vn.is_constant():
                return
            necessary.add(vn)
            if vn.def_op:
                for inp in vn.def_op.inputs:
                    mark(inp)

        for block in ctx.graph.blocks:
            for op in block.ops:
                if op.is_store or op.is_branch or op.is_return or op.is_call:
                    for inp in op.inputs:
                        mark(inp)
                if op.is_store:
                    for inp in op.inputs:
                        mark(inp)

        changed = False
        for block in ctx.graph.blocks:
            new_ops = []
            for op in block.ops:
                if op.output and op.output not in necessary:
                    if not op.is_store and not op.is_call and not op.is_branch:
                        changed = True
                        continue
                new_ops.append(op)
            block.ops = new_ops

        return changed


class CopyPropagation(Action):
    def __init__(self):
        super().__init__("copy_propagation", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        for block in ctx.graph.blocks:
            for op in block.ops:
                if op.is_copy and op.output and op.inputs:
                    src = op.inputs[0]
                    dst = op.output
                    if not dst.uses:
                        continue
                    for use_op in list(dst.uses):
                        for i, inp in enumerate(use_op.inputs):
                            if inp is dst:
                                use_op.inputs[i] = src
                    dst.uses.clear()
                    changed = True
        return changed


class ConstantPropagation(Action):
    def __init__(self):
        super().__init__("constant_propagation", repeat=True)
        self._lattice: dict[str, int | None] = {}

    def apply(self, ctx: SSAContext) -> bool:
        changed = False

        for block in ctx.graph.blocks:
            for op in block.ops:
                if op.output and op.output.is_constant():
                    self._lattice[_varname_key(op.output)] = op.output.offset

        for block in ctx.graph.blocks:
            for op in block.ops:
                if op.output and op.is_phi:
                    continue
                if op.output and _varname_key(op.output) not in self._lattice:
                    all_const = True
                    vals = []
                    for inp in op.inputs:
                        vn = _varname_key(inp)
                        if vn in self._lattice:
                            vals.append(self._lattice[vn])
                        elif inp.is_constant():
                            vals.append(inp.offset)
                        else:
                            all_const = False
                            break
                    if all_const and vals:
                        result = self._eval_op(op.opcode, vals)
                        if result is not None:
                            self._lattice[_varname_key(op.output)] = result
                            changed = True

        return changed

    def _eval_op(self, opcode: OpCode, vals: list[int]) -> int | None:
        ops = {
            OpCode.INT_ADD: lambda v: v[0] + v[1],
            OpCode.INT_SUB: lambda v: v[0] - v[1],
            OpCode.INT_MULT: lambda v: v[0] * v[1],
            OpCode.INT_AND: lambda v: v[0] & v[1],
            OpCode.INT_OR: lambda v: v[0] | v[1],
            OpCode.INT_XOR: lambda v: v[0] ^ v[1],
            OpCode.INT_LEFT: lambda v: v[0] << v[1],
            OpCode.INT_RIGHT: lambda v: v[0] >> v[1],
            OpCode.INT_NEGATE: lambda v: ~v[0],
            OpCode.INT_2COMP: lambda v: -v[0],
            OpCode.COPY: lambda v: v[0],
            OpCode.INT_SRIGHT: lambda v: (v[0] >> v[1]) if v[0] >= 0 else (v[0] >> v[1]) | (~0 << (64 - v[1])),
        }
        fn = ops.get(opcode)
        if fn and len(vals) >= 2:
            return fn(vals[:2])
        elif fn and len(vals) == 1:
            return fn(vals)
        return None


class TrivialArithElimination(Action):
    def __init__(self):
        super().__init__("trivial_arith_elim", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        for block in ctx.graph.blocks:
            new_ops = []
            for op in block.ops:
                if op.opcode == OpCode.INT_ADD and len(op.inputs) >= 2:
                    if op.inputs[1].is_constant() and op.inputs[1].offset == 0:
                        new_op = PcodeOp(OpCode.COPY, op.output, [op.inputs[0]], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                if op.opcode == OpCode.INT_SUB and len(op.inputs) >= 2:
                    if op.inputs[1].is_constant() and op.inputs[1].offset == 0:
                        new_op = PcodeOp(OpCode.COPY, op.output, [op.inputs[0]], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                if op.opcode == OpCode.INT_MULT and len(op.inputs) >= 2:
                    if op.inputs[1].is_constant() and op.inputs[1].offset == 1:
                        new_op = PcodeOp(OpCode.COPY, op.output, [op.inputs[0]], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                if op.opcode == OpCode.INT_AND and len(op.inputs) >= 2:
                    if op.inputs[0] is op.inputs[1]:
                        new_op = PcodeOp(OpCode.COPY, op.output, [op.inputs[0]], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                if op.opcode == OpCode.INT_OR and len(op.inputs) >= 2:
                    if op.inputs[0] is op.inputs[1]:
                        new_op = PcodeOp(OpCode.COPY, op.output, [op.inputs[0]], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                if op.opcode == OpCode.INT_XOR and len(op.inputs) >= 2:
                    if op.inputs[0] is op.inputs[1]:
                        new_op = PcodeOp(OpCode.COPY, op.output, [Varnode.const(0)], addr=op.addr)
                        new_ops.append(new_op)
                        changed = True
                        continue
                new_ops.append(op)
            block.ops = new_ops
        return changed


class SubvariableReduction(Action):
    def __init__(self):
        super().__init__("subvariable_reduction", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        for block in ctx.graph.blocks:
            new_ops = []
            for op in block.ops:
                if op.opcode == OpCode.SUBPIECE and op.inputs:
                    src = op.inputs[0]
                    if src.def_op and src.def_op.opcode == OpCode.SUBPIECE:
                        inner_a = src.def_op.inputs[1].offset if len(src.def_op.inputs) >= 2 else 0
                        outer_b = op.inputs[1].offset if len(op.inputs) >= 2 else 0
                        total = inner_a + outer_b
                        new_op = PcodeOp(
                            OpCode.SUBPIECE, op.output, [src.def_op.inputs[0], Varnode.const(total)], addr=op.addr
                        )
                        new_ops.append(new_op)
                        changed = True
                        continue
                new_ops.append(op)
            block.ops = new_ops
        return changed


class UnreachableBlockElimination(Action):
    def __init__(self):
        super().__init__("unreachable_block_elim", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        reachable: set[BasicBlock] = set()
        work = [ctx.graph.entry] if ctx.graph.entry else []

        while work:
            b = work.pop()
            if b in reachable:
                continue
            reachable.add(b)
            for s in b.succs:
                if s not in reachable:
                    work.append(s)

        changed = False
        before = len(ctx.graph.blocks)
        ctx.graph.blocks = [b for b in ctx.graph.blocks if b in reachable]
        if len(ctx.graph.blocks) < before:
            changed = True
        return changed


class BlockMerge(Action):
    def __init__(self):
        super().__init__("block_merge", repeat=True)

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        i = 0
        while i < len(ctx.graph.blocks) - 1:
            a = ctx.graph.blocks[i]
            b = ctx.graph.blocks[i + 1]
            if len(a.succs) == 1 and a.succs[0] is b and len(b.preds) == 1:
                a.ops.extend(b.ops)
                a.succs = b.succs
                for s in b.succs:
                    s.preds = [a if p is b else p for p in s.preds]
                ctx.graph.blocks.pop(i + 1)
                changed = True
            else:
                i += 1
        return changed


class TypeRecovery(Action):
    SIMPLE_TYPES = {1: "char", 2: "short", 4: "int", 8: "long"}

    def __init__(self):
        super().__init__("type_recovery", repeat=False)
        self.types: dict[str, str] = {}

    def apply(self, ctx: SSAContext) -> bool:
        changed = False
        for block in ctx.graph.blocks:
            for op in block.ops:
                if not op.output:
                    continue
                varname = _varname_key(op.output)
                if varname in self.types:
                    continue

                t = self.SIMPLE_TYPES.get(op.output.size, f"uint{op.output.size * 8}_t")
                self.types[varname] = t
                changed = True

                if op.opcode == OpCode.PTRADD and op.inputs:
                    pointee_type = self.types.get(_varname_key(op.inputs[0]), "int")
                    self.types[varname] = f"{pointee_type}*"
                    changed = True

        return changed


def default_pipeline() -> ActionPipeline:
    pipeline = ActionPipeline()

    pipeline.add_phase(
        "simplify",
        [
            StackTrim(),
            DeadCodeElimination(),
            CopyPropagation(),
            TrivialArithElimination(),
            ConstantPropagation(),
            SubvariableReduction(),
        ],
    )

    pipeline.add_phase(
        "cf_cleanup",
        [
            UnreachableBlockElimination(),
            BlockMerge(),
        ],
    )

    pipeline.add_phase(
        "type_recovery",
        [
            TypeRecovery(),
        ],
    )

    return pipeline
