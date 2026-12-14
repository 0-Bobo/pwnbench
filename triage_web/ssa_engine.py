from __future__ import annotations

from collections import defaultdict

from .cfg import BasicBlock, BlockGraph, DominatorTree
from .pcode import AddressSpace, OpCode, PcodeOp, Varnode


class SSAContext:
    def __init__(self, graph: BlockGraph):
        self.graph = graph
        self.varnodes: list[Varnode] = []
        self._next_version: defaultdict[str, int] = defaultdict(int)
        self._version_stack: defaultdict[str, list[int]] = defaultdict(list)

    def reset(self):
        self.varnodes.clear()
        self._next_version.clear()
        self._version_stack.clear()


def build_ssa(graph: BlockGraph) -> SSAContext:
    ctx = SSAContext(graph)
    domtree = DominatorTree(graph)
    domtree.compute()

    defsites: defaultdict[str, set[BasicBlock]] = defaultdict(set)
    for block in graph.blocks:
        for op in block.ops:
            if op.output:
                varname = _varname_key(op.output)
                defsites[varname].add(block)

    phi_blocks: defaultdict[str, set[BasicBlock]] = _place_phi_nodes(defsites, domtree)

    _insert_phi_nodes(graph, phi_blocks)

    _rename_variables(graph, domtree, ctx)

    _build_def_use(ctx)

    return ctx


def _varname_key(vn: Varnode) -> str:
    return f"{vn.space.name}:{vn.offset}:{vn.size}"


def _place_phi_nodes(defsites: dict[str, set[BasicBlock]], domtree: DominatorTree) -> defaultdict[str, set[BasicBlock]]:
    phi_blocks: defaultdict[str, set[BasicBlock]] = defaultdict(set)

    for varname, defblocks in defsites.items():
        if varname.startswith("const:"):
            continue

        work = list(defblocks)
        processed = set()

        while work:
            b = work.pop()
            for df_block in domtree.dominance_frontier.get(b, set()):
                if df_block not in processed:
                    phi_blocks[varname].add(df_block)
                    processed.add(df_block)
                    if df_block not in defsites.get(varname, set()):
                        work.append(df_block)

    return phi_blocks


def _insert_phi_nodes(graph: BlockGraph, phi_blocks: dict[str, set[BasicBlock]]):
    for block in graph.blocks:
        varnames = [v for v, blocks in phi_blocks.items() if block in blocks]
        if not varnames:
            continue

        phi_ops = []
        for varname in varnames:
            parts = varname.split(":")
            space_name = parts[0]
            offset = int(parts[1]) if parts[1] else 0
            size = int(parts[2]) if len(parts) > 2 else 8

            space = AddressSpace.get(space_name)
            output = Varnode(space, offset, size)

            inputs = [Varnode(space, offset, size) for _ in block.preds]
            phi_op = PcodeOp(OpCode.MULTIEQUAL, output, inputs)
            phi_ops.append(phi_op)

        block.ops = phi_ops + block.ops


def _rename_variables(graph: BlockGraph, domtree: DominatorTree, ctx: SSAContext):

    def rename(block: BasicBlock):
        pushed: list[str] = []

        for op in block.ops:
            if op.is_phi and op.output:
                varname = _varname_key(op.output)
                ver = ctx._next_version[varname]
                ctx._next_version[varname] += 1
                op.output.version = ver
                ctx._version_stack[varname].append(ver)
                pushed.append(varname)
                ctx.varnodes.append(op.output)

        for op in block.ops:
            if op.is_phi:
                continue

            for inp in op.inputs:
                if inp.is_constant():
                    continue
                varname = _varname_key(inp)
                if ctx._version_stack[varname]:
                    inp.version = ctx._version_stack[varname][-1]

            if op.output:
                varname = _varname_key(op.output)
                ver = ctx._next_version[varname]
                ctx._next_version[varname] += 1
                op.output.version = ver
                ctx._version_stack[varname].append(ver)
                pushed.append(varname)
                ctx.varnodes.append(op.output)

        children = [b for b in graph.blocks if b.idom is block]
        for child in children:
            rename(child)

        for varname in pushed:
            ctx._version_stack[varname].pop()

    if graph.entry:
        rename(graph.entry)


def _build_def_use(ctx: SSAContext):
    for block in ctx.graph.blocks:
        for op in block.ops:
            if op.output:
                op.output.def_op = op

            for inp in op.inputs:
                if not inp.is_constant():
                    inp.uses.append(op)


class SSASimplifier:
    def __init__(self, ctx: SSAContext):
        self.ctx = ctx
        self.graph = ctx.graph

    def run_all(self):
        changed = True
        max_iter = 10
        while changed and max_iter > 0:
            changed = False
            changed |= self.dead_code_elimination()
            changed |= self.copy_propagation()
            max_iter -= 1

    def dead_code_elimination(self) -> bool:
        necessary: set[Varnode] = set()

        def mark(vn: Varnode):
            if vn in necessary or vn.is_constant():
                return
            necessary.add(vn)
            if vn.def_op:
                for inp in vn.def_op.inputs:
                    mark(inp)

        for block in self.graph.blocks:
            for op in block.ops:
                if op.is_store or op.is_branch or op.is_return or op.is_call:
                    for inp in op.inputs:
                        mark(inp)
                if op.is_call and op.output:
                    mark(op.output)

        changed = False
        for block in self.graph.blocks:
            new_ops = []
            for op in block.ops:
                if op.output and op.output not in necessary and not op.is_store:
                    changed = True
                    continue
                new_ops.append(op)
            block.ops = new_ops

        return changed

    def copy_propagation(self) -> bool:
        changed = False
        for block in self.graph.blocks:
            for op in block.ops:
                if op.is_copy:
                    src = op.inputs[0]
                    dst = op.output
                    if dst and dst.uses:
                        for use_op in dst.uses:
                            for i, inp in enumerate(use_op.inputs):
                                if inp is dst:
                                    use_op.inputs[i] = src
                        changed = True
                        dst.uses.clear()
        return changed

    def constant_propagation(self, lattice: dict[str, int | None] | None = None) -> bool:
        if lattice is None:
            lattice = {}

        for block in self.graph.blocks:
            for op in block.ops:
                if op.output and op.output.is_constant():
                    varname = _varname_key(op.output)
                    lattice[varname] = op.output.offset

        changed = False
        for block in self.graph.blocks:
            for op in block.ops:
                if op.output and _varname_key(op.output) not in lattice:
                    all_const = True
                    input_vals = []
                    for inp in op.inputs:
                        varname = _varname_key(inp)
                        if varname in lattice:
                            input_vals.append(lattice[varname])
                        elif inp.is_constant():
                            input_vals.append(inp.offset)
                        else:
                            all_const = False
                            break

                    if all_const:
                        result = self._eval_op(op.opcode, input_vals)
                        if result is not None:
                            lattice[_varname_key(op.output)] = result
                            changed = True

        return changed

    def _eval_op(self, opcode: OpCode, inputs: list[int]) -> int | None:
        if opcode == OpCode.INT_ADD:
            return inputs[0] + inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_SUB:
            return inputs[0] - inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_MULT:
            return inputs[0] * inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_AND:
            return inputs[0] & inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_OR:
            return inputs[0] | inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_XOR:
            return inputs[0] ^ inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_LEFT:
            return inputs[0] << inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_RIGHT:
            return inputs[0] >> inputs[1] if len(inputs) >= 2 else None
        elif opcode == OpCode.INT_SRIGHT:
            val = inputs[0]
            shift = inputs[1]
            if val < 0:
                return (val >> shift) | (~0 << (64 - shift))
            return val >> shift
        elif opcode == OpCode.INT_NEGATE:
            return ~inputs[0]
        elif opcode == OpCode.INT_2COMP:
            return -inputs[0]
        elif opcode == OpCode.COPY:
            return inputs[0] if inputs else None
        elif opcode == OpCode.INT_ZEXT:
            return inputs[0] & 0xFFFFFFFF
        elif opcode == OpCode.INT_SEXT:
            val = inputs[0] & 0xFFFFFFFF
            if val & 0x80000000:
                return val | ~0xFFFFFFFF
            return val
        return None


class SSAMemory:
    def __init__(self):
        self._cache: dict = {}

    def store(self, dst: str, src: str, regs: dict) -> None:
        if src in regs and hasattr(regs[src], "op"):
            self._cache[dst.lower()] = regs[src]
        else:
            self._cache.pop(dst.lower(), None)

    def load(self, op: str):
        return self._cache.get(op.lower())
