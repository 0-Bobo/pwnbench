from __future__ import annotations

from collections import defaultdict
from enum import IntEnum

from .pcode import OpCode, PcodeOp


class BlockType(IntEnum):
    PLAIN = 0
    GOTO = 1
    CONDITION = 2
    LIST = 3
    IF = 4
    WHILE = 5
    INFWHILE = 6
    FOR = 7
    SWITCH = 8


class BasicBlock:
    def __init__(self, index: int = 0, name: str = ""):
        self.index = index
        self.name = name or f"B{index}"
        self.ops: list[PcodeOp] = []
        self.succs: list[BasicBlock] = []
        self.preds: list[BasicBlock] = []

        self.idom: BasicBlock | None = None
        self.dominance_frontier: set[BasicBlock] = set()
        self.depth: int = 0

        self.block_type: BlockType = BlockType.PLAIN
        self.children: list[BasicBlock] = []
        self.loop_header: bool = False
        self.loop_body: set[BasicBlock] = set()
        self.switch_cases: dict[int, BasicBlock] = {}

    def add_op(self, op: PcodeOp):
        self.ops.append(op)

    @property
    def last_op(self) -> PcodeOp | None:
        return self.ops[-1] if self.ops else None

    @property
    def is_entry(self) -> bool:
        return len(self.preds) == 0

    @property
    def is_exit(self) -> bool:
        return len(self.succs) == 0

    @property
    def has_call(self) -> bool:
        return any(op.is_call for op in self.ops)

    @property
    def has_return(self) -> bool:
        return any(op.is_return for op in self.ops)

    def __repr__(self):
        return f"<{self.name} ops={len(self.ops)} succs={len(self.succs)}>"

    def __hash__(self):
        return hash(self.index)

    def __eq__(self, other):
        if not isinstance(other, BasicBlock):
            return NotImplemented
        return self.index == other.index


class BlockGraph:
    def __init__(self):
        self.blocks: list[BasicBlock] = []
        self.entry: BasicBlock | None = None
        self.exit: BasicBlock | None = None
        self._block_by_addr: dict[int, BasicBlock] = {}

    def add_block(self, block: BasicBlock):
        self.blocks.append(block)
        if block.is_entry:
            self.entry = block

    def get_block(self, index: int) -> BasicBlock | None:
        for b in self.blocks:
            if b.index == index:
                return b
        return None

    @property
    def num_blocks(self) -> int:
        return len(self.blocks)

    def rpo(self) -> list[BasicBlock]:
        visited = set()
        order = []

        def dfs(b: BasicBlock):
            if b in visited:
                return
            visited.add(b)
            for s in b.succs:
                dfs(s)
            order.append(b)

        if self.entry:
            dfs(self.entry)
        return list(reversed(order))

    def __repr__(self):
        return f"<BlockGraph {len(self.blocks)} blocks>"


def _branch_target_addr(op: PcodeOp) -> int | None:
    if op.opcode is OpCode.BRANCH:
        return op.addr
    if op.opcode is OpCode.CBRANCH:
        for inp in op.inputs:
            if inp.is_constant() and inp.size > 4:
                return inp.offset
        return None
    return None


def find_if_merge(t: BasicBlock, f: BasicBlock) -> BasicBlock | None:
    if t is f:
        return None
    common = set(t.succs) & set(f.succs)
    if common:
        return next(iter(common))
    if t in f.succs:
        return t
    if f in t.succs:
        return f
    return None


class CFGBuilder:
    def build(self, pcode_ops: list[PcodeOp], base_addr: int = 0) -> BlockGraph:
        if not pcode_ops:
            return BlockGraph()

        boundaries = self._find_boundaries(pcode_ops)

        blocks = self._partition(pcode_ops, boundaries)

        graph = self._connect(blocks, pcode_ops)

        return graph

    def _find_boundaries(self, ops: list[PcodeOp]) -> set[int]:
        boundaries = {0}

        addr_to_idx: dict[int, int] = {}
        for i, op in enumerate(ops):
            if op.addr not in addr_to_idx and op.opcode is not OpCode.BRANCH:
                addr_to_idx[op.addr] = i

        for i, op in enumerate(ops):
            if op.is_branch or op.is_return:
                if i + 1 < len(ops):
                    boundaries.add(i + 1)
                target = _branch_target_addr(op)
                if target is not None:
                    idx = addr_to_idx.get(target)
                    if idx is not None:
                        boundaries.add(idx)
            if op.is_call:
                pass

        return boundaries

    def _partition(self, ops: list[PcodeOp], boundaries: set[int]) -> list[BasicBlock]:
        blocks = []
        current = BasicBlock(len(blocks))

        for i, op in enumerate(ops):
            if i in boundaries and current.ops:
                blocks.append(current)
                current = BasicBlock(len(blocks))
            current.add_op(op)

        if current.ops:
            blocks.append(current)

        return blocks

    def _connect(self, blocks: list[BasicBlock], ops: list[PcodeOp]) -> BlockGraph:
        graph = BlockGraph()

        addr_map: dict[int, BasicBlock] = {}
        for b in blocks:
            if b.ops:
                addr_map[b.ops[0].addr] = b

        for i, block in enumerate(blocks):
            graph.add_block(block)
            last_op = block.last_op
            if not last_op:
                continue

            if last_op.is_branch:
                if last_op.opcode == OpCode.BRANCH:
                    target_addr = _branch_target_addr(last_op)
                    if target_addr is not None:
                        target = addr_map.get(target_addr)
                        if target and target not in block.succs:
                            block.succs.append(target)
                            target.preds.append(block)
                elif last_op.opcode == OpCode.CBRANCH:
                    if last_op.inputs:
                        for inp in last_op.inputs:
                            if inp.is_constant() and inp.size > 4:
                                target = addr_map.get(inp.offset)
                                if target and target not in block.succs:
                                    block.succs.append(target)
                                    target.preds.append(block)
                    if i + 1 < len(blocks):
                        next_block = blocks[i + 1]
                        if next_block not in block.succs:
                            block.succs.append(next_block)
                            next_block.preds.append(block)
                elif last_op.opcode == OpCode.BRANCHIND:
                    pass
            elif last_op.is_return:
                pass
            elif last_op.is_call:
                if i + 1 < len(blocks):
                    next_block = blocks[i + 1]
                    block.succs.append(next_block)
                    next_block.preds.append(block)
            else:
                if i + 1 < len(blocks):
                    next_block = blocks[i + 1]
                    block.succs.append(next_block)
                    next_block.preds.append(block)

        if blocks:
            graph.entry = blocks[0]
            graph.exit = blocks[-1]

        return graph


class DominatorTree:
    def __init__(self, graph: BlockGraph):
        self.graph = graph
        self._idom: dict[BasicBlock, BasicBlock] = {}
        self._df: dict[BasicBlock, set[BasicBlock]] = defaultdict(set)

    def compute(self):
        self._compute_idoms()
        self._compute_dominance_frontiers()
        self._assign_loop_depths()

    def _compute_idoms(self):
        blocks = self.graph.rpo()
        if not blocks:
            return

        entry = blocks[0]
        self._idom[entry] = entry

        for b in blocks[1:]:
            self._idom[b] = None

        changed = True
        while changed:
            changed = False
            for b in blocks[1:]:
                if not b.preds:
                    continue
                new_idom = None
                for p in b.preds:
                    if self._idom.get(p) is not None:
                        new_idom = p
                        break
                if new_idom is None:
                    continue
                for p in b.preds:
                    if p is new_idom:
                        continue
                    if self._idom.get(p) is not None:
                        new_idom = self._intersect(p, new_idom)
                if self._idom[b] is not new_idom:
                    self._idom[b] = new_idom
                    changed = True

        self._idom[entry] = None

        for b, idom in self._idom.items():
            b.idom = idom

    def _intersect(self, b1: BasicBlock, b2: BasicBlock) -> BasicBlock:
        finger1 = b1
        finger2 = b2
        blocks = self.graph.rpo()
        rank = {b: i for i, b in enumerate(blocks)}

        while finger1 is not finger2:
            while rank.get(finger1, 0) > rank.get(finger2, 0):
                finger1 = self._idom.get(finger1) or finger1
            while rank.get(finger2, 0) > rank.get(finger1, 0):
                finger2 = self._idom.get(finger2) or finger2
        return finger1

    def _compute_dominance_frontiers(self):
        blocks = self.graph.rpo()
        for b in blocks:
            self._df[b] = set()

        if not blocks:
            return

        for b in blocks:
            if len(b.preds) < 2:
                continue
            for p in b.preds:
                runner = p
                while runner is not self._idom.get(b):
                    self._df[runner].add(b)
                    runner = self._idom.get(runner)
                    if runner is None:
                        break

        for b, df in self._df.items():
            b.dominance_frontier = df

    def _assign_loop_depths(self):
        blocks = self.graph.rpo()
        for b in blocks:
            for s in b.succs:
                if self._dominates(s, b):
                    s.loop_header = True

    def _dominates(self, dom: BasicBlock, b: BasicBlock) -> bool:
        if dom is b:
            return True
        current = self._idom.get(b)
        while current is not None:
            if current is dom:
                return True
            current = self._idom.get(current)
        return False

    @property
    def idom(self) -> dict[BasicBlock, BasicBlock]:
        return self._idom

    @property
    def dominance_frontier(self) -> dict[BasicBlock, set[BasicBlock]]:
        return self._df


class CFGStructurer:
    def __init__(self, graph: BlockGraph, domtree: DominatorTree):
        self.graph = graph
        self.domtree = domtree

    def structure(self) -> BlockGraph:
        self._detect_if_else()
        self._detect_loops()
        self._detect_switch()
        return self.graph

    def _detect_if_else(self):
        for block in self.graph.blocks:
            if len(block.succs) == 2:
                t = block.succs[0]
                f = block.succs[1]
                merge = find_if_merge(t, f)
                if merge is not None:
                    block.block_type = BlockType.CONDITION
                    merge.preds = [p for p in merge.preds if p is not t or p is not f]
                elif block.last_op is not None and block.last_op.opcode == OpCode.CBRANCH:
                    block.block_type = BlockType.CONDITION

    def _detect_loops(self):
        for block in self.graph.blocks:
            if block.loop_header:
                for s in block.succs:
                    if block in s.succs or self.domtree._dominates(block, s):
                        block.block_type = BlockType.WHILE
                        block.loop_body = self._collect_loop_body(block, s)
                        break

    def _collect_loop_body(self, header: BasicBlock, back_edge: BasicBlock) -> set[BasicBlock]:
        body = set()
        work = [back_edge]
        while work:
            b = work.pop()
            if b is header or b in body:
                continue
            body.add(b)
            for s in b.succs:
                if s not in body:
                    work.append(s)
        return body

    def _detect_switch(self):
        for block in self.graph.blocks:
            last = block.last_op
            if last and last.opcode == OpCode.BRANCHIND:
                block.block_type = BlockType.SWITCH
