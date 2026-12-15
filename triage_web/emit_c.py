from __future__ import annotations

from .cfg import BasicBlock, BlockType, find_if_merge
from .pcode import REGISTERS, OpCode, PcodeOp, Varnode
from .ssa_engine import SSAContext


class CCodeGenerator:
    UNARY_PREC = {
        "!": 2,
        "~": 2,
        "++": 2,
        "--": 2,
        "*": 2,
        "&": 2,
        "-": 2,
        "+": 2,
    }
    PREC = {
        "[]": 1,
        "()": 1,
        "->": 1,
        ".": 1,
        "*": 3,
        "/": 3,
        "%": 3,
        "+": 4,
        "-": 4,
        "<<": 5,
        ">>": 5,
        "<": 6,
        "<=": 6,
        ">": 6,
        ">=": 6,
        "==": 7,
        "!=": 7,
        "&": 8,
        "^": 9,
        "|": 10,
        "&&": 11,
        "||": 12,
        "=": 13,
        ",": 14,
    }

    _NEGATE_OPCODE = {
        OpCode.INT_EQUAL: (OpCode.INT_NOTEQUAL, False),
        OpCode.INT_NOTEQUAL: (OpCode.INT_EQUAL, False),
        OpCode.INT_SLESS: (OpCode.INT_SLESSEQUAL, True),
        OpCode.INT_SLESSEQUAL: (OpCode.INT_SLESS, True),
        OpCode.INT_LESS: (OpCode.INT_LESSEQUAL, True),
        OpCode.INT_LESSEQUAL: (OpCode.INT_LESS, True),
    }

    def __init__(self, ctx: SSAContext):
        self.ctx = ctx
        self.variable_names: dict[str, str] = {}
        self.declared_vars: set[str] = set()
        self.next_var_id: int = 0
        self.indent = 0
        self.lines: list[str] = []
        self.use_labels = False

    def emit(self) -> str:
        self.lines = []
        self._emit_block_graph(self.ctx.graph.entry)
        return "\n".join(self.lines)

    def _emit_block_graph(self, block: BasicBlock | None, visited: set | None = None):
        if visited is None:
            visited = set()
        if block is None or block in visited:
            return
        visited.add(block)

        if block.block_type == BlockType.CONDITION:
            self._emit_condition(block, visited)
        elif block.block_type == BlockType.WHILE:
            self._emit_while(block, visited)
        elif block.block_type == BlockType.IF:
            self._emit_if(block, visited)
        elif block.block_type == BlockType.SWITCH:
            self._emit_switch(block, visited)
        else:
            self._emit_plain(block, visited)

    def _emit_plain(self, block: BasicBlock, visited: set):
        for op in block.ops:
            line = self._emit_op(op)
            if line:
                self._writeln(line)

        if (block.succs and not block.last_op) or not block.last_op.is_branch:
            for s in block.succs:
                self._emit_block_graph(s, visited)
        elif block.succs and block.last_op.opcode == OpCode.CBRANCH:
            if len(block.succs) >= 2:
                self._emit_condition(block, visited)
            else:
                self._emit_block_graph(block.succs[0], visited)
        elif block.succs and block.last_op.opcode == OpCode.BRANCH:
            if block.succs[0] not in visited:
                label = self._block_label(block.succs[0])
                self._writeln(f"goto {label};")

    def _emit_condition(self, block: BasicBlock, visited: set):
        if len(block.succs) < 2:
            self._emit_plain(block, visited)
            return

        true_block = block.succs[0]
        false_block = block.succs[1]
        merge = find_if_merge(true_block, false_block)

        arm_visited = visited.copy()
        if merge is not None:
            arm_visited.add(merge)

        if merge is true_block and false_block is not merge:
            condition = self._build_condition(block, negate=True)
            self._writeln(f"if ({condition}) {{")
            self.indent += 1
            self._emit_block_graph(false_block, arm_visited.copy())
            self.indent -= 1
            self._writeln("}")
        elif merge is false_block and true_block is not merge:
            condition = self._build_condition(block, negate=False)
            self._writeln(f"if ({condition}) {{")
            self.indent += 1
            self._emit_block_graph(true_block, arm_visited.copy())
            self.indent -= 1
            self._writeln("}")
        else:
            condition = self._build_condition(block, negate=False)
            self._writeln(f"if ({condition}) {{")
            self.indent += 1
            self._emit_block_graph(true_block, arm_visited.copy())
            self.indent -= 1
            self._writeln("}")

            if false_block and (len(false_block.ops) > 0 or set(false_block.succs) != {merge}):
                self._writeln("else {")
                self.indent += 1
                self._emit_block_graph(false_block, arm_visited.copy())
                self.indent -= 1
                self._writeln("}")

        if merge is not None and merge not in visited:
            self._emit_block_graph(merge, visited)

    def _emit_while(self, block: BasicBlock, visited: set):
        condition = self._build_condition(block) or "1"
        self._writeln(f"while ({condition}) {{")
        self.indent += 1

        body_exit = block.succs[0] if block.succs else None
        if body_exit:
            self._emit_block_graph(body_exit, visited)

        self.indent -= 1
        self._writeln("}")

        if len(block.succs) > 1:
            self._emit_block_graph(block.succs[1], visited)

    def _emit_if(self, block: BasicBlock, visited: set):
        self._emit_condition(block, visited)

    def _emit_switch(self, block: BasicBlock, visited: set):
        switch_var = "unknown"
        self._writeln(f"switch ({switch_var}) {{")
        self.indent += 1
        for case_val, target in block.switch_cases.items():
            self._writeln(f"case {case_val}:")
            self.indent += 1
            self._emit_block_graph(target, visited)
            self._writeln("break;")
            self.indent -= 1
        self.indent -= 1
        self._writeln("}")

    def _build_condition(self, block: BasicBlock, negate: bool = False) -> str:
        for op in block.ops:
            if op.opcode == OpCode.CBRANCH and op.inputs:
                cond_vn = op.inputs[0]
                def_op = cond_vn.def_op
                if def_op is None:
                    def_op = next(
                        (
                            o
                            for o in reversed(block.ops)
                            if o.output is not None
                            and o.output.space is cond_vn.space
                            and o.output.offset == cond_vn.offset
                            and o.output.size == cond_vn.size
                            and o.opcode in self._NEGATE_OPCODE
                        ),
                        None,
                    )
                if def_op is not None and len(def_op.inputs) >= 2:
                    opcode = def_op.opcode
                    operands = def_op.inputs[:2]
                    if negate and opcode in self._NEGATE_OPCODE:
                        opcode, swap = self._NEGATE_OPCODE[opcode]
                        if swap:
                            operands = [operands[1], operands[0]]
                    sym = self._op_symbol(opcode)
                    lhs = self._varnode_expr(operands[0])
                    rhs = self._varnode_expr(operands[1])
                    return f"{lhs} {sym} {rhs}"
                expr = self._varnode_expr(cond_vn)
                return f"!{expr}" if negate else expr
        return "1"

    def _emit_op(self, op: PcodeOp) -> str:
        if op.is_phi:
            return ""

        if op.is_call:
            return self._emit_call(op)

        if op.is_return:
            return self._emit_return(op)

        if op.is_store:
            return self._emit_store(op)

        if op.is_load and op.output:
            return self._declare_and_assign(op)

        if op.is_copy and op.output:
            return self._emit_copy(op)

        if op.output and op.opcode in (
            OpCode.INT_ADD,
            OpCode.INT_SUB,
            OpCode.INT_MULT,
            OpCode.INT_AND,
            OpCode.INT_OR,
            OpCode.INT_XOR,
            OpCode.INT_LEFT,
            OpCode.INT_RIGHT,
            OpCode.INT_SRIGHT,
        ):
            return self._emit_arith(op)

        if op.output and op.opcode in (OpCode.INT_NEGATE, OpCode.INT_2COMP):
            return self._emit_unary(op)

        if op.output and op.opcode in (OpCode.INT_ZEXT, OpCode.INT_SEXT):
            return self._emit_extend(op)

        if op.opcode == OpCode.PTRADD and op.output:
            return self._declare_and_assign(op)

        if op.opcode == OpCode.PTRSUB and op.output:
            return self._declare_and_assign(op)

        if op.output:
            return self._declare_and_assign(op)

        return ""

    def _emit_call(self, op: PcodeOp) -> str:
        if op.opcode == OpCode.CALL:
            parts = [f"sub_{op.addr:x}"]
            args = op.inputs or []
        else:
            parts = ["(*indirect_call)"]
            args = op.inputs[1:] if op.inputs else []
        arg_exprs = [self._varnode_expr(inp) for inp in args]
        call_str = f"{parts[0]}({', '.join(arg_exprs)})"
        if op.output:
            return self._declare_var(op.output) + " = " + call_str + ";"
        return call_str + ";"

    def _emit_return(self, op: PcodeOp) -> str:
        if op.inputs:
            return f"return {self._varnode_expr(op.inputs[0])};"
        return "return;"

    def _emit_store(self, op: PcodeOp) -> str:
        if len(op.inputs) >= 3:
            ptr = self._varnode_expr(op.inputs[1])
            val = self._varnode_expr(op.inputs[2])
            return f"*({ptr}) = {val};"
        return ""

    def _emit_copy(self, op: PcodeOp) -> str:
        dst = self._var_name(op.output)
        src = self._varnode_expr(op.inputs[0])

        if dst not in self.declared_vars:
            self.declared_vars.add(dst)
            type_str = self._var_type(op.output, op.inputs[0])
            return f"{type_str} {dst} = {src};"
        return f"{dst} = {src};"

    def _emit_arith(self, op: PcodeOp) -> str:
        dst = self._var_name(op.output)
        op_sym = self._op_symbol(op.opcode)

        lhs = self._varnode_expr(op.inputs[0])
        rhs = self._varnode_expr(op.inputs[1])
        expr = f"{lhs} {op_sym} {rhs}"

        if dst not in self.declared_vars:
            self.declared_vars.add(dst)
            return f"{self._var_type(op.output)} {dst} = {expr};"
        return f"{dst} = {expr};"

    def _emit_unary(self, op: PcodeOp) -> str:
        dst = self._var_name(op.output)
        op_sym = "~" if op.opcode == OpCode.INT_NEGATE else "-"
        val = self._varnode_expr(op.inputs[0])
        expr = f"{op_sym}{val}"

        if dst not in self.declared_vars:
            self.declared_vars.add(dst)
            return f"{self._var_type(op.output)} {dst} = {expr};"
        return f"{dst} = {expr};"

    def _emit_extend(self, op: PcodeOp) -> str:
        dst = self._var_name(op.output)
        val = self._varnode_expr(op.inputs[0])
        cast = "(unsigned long long)" if op.opcode == OpCode.INT_ZEXT else "(long long)"
        expr = f"{cast}({val})"

        if dst not in self.declared_vars:
            self.declared_vars.add(dst)
            return f"{self._var_type(op.output)} {dst} = {expr};"
        return f"{dst} = {expr};"

    def _declare_and_assign(self, op: PcodeOp) -> str:
        dst = self._var_name(op.output)
        expr = self._op_expr(op)

        if dst not in self.declared_vars:
            self.declared_vars.add(dst)
            return f"{self._var_type(op.output)} {dst} = {expr};"
        return f"{dst} = {expr};"

    def _op_expr(self, op: PcodeOp) -> str:
        if op.is_copy:
            return self._varnode_expr(op.inputs[0]) if op.inputs else "0"

        if op.opcode == OpCode.LOAD:
            if len(op.inputs) >= 2:
                return f"*({self._varnode_expr(op.inputs[1])})"
            return "0"

        if op.opcode == OpCode.PTRADD and len(op.inputs) >= 3:
            base = self._varnode_expr(op.inputs[0])
            idx = self._varnode_expr(op.inputs[1])
            scale = op.inputs[2].offset if op.inputs[2].is_constant() else 1
            if scale == 1:
                return f"{base}[{idx}]"
            return f"{base}[{idx} * {scale}]"

        if op.opcode == OpCode.PTRSUB and len(op.inputs) >= 2:
            base = self._varnode_expr(op.inputs[0])
            offset = self._varnode_expr(op.inputs[1])
            return f"({base} + {offset})"

        sym = self._op_symbol(op.opcode)
        if sym and len(op.inputs) >= 2:
            lhs = self._varnode_expr(op.inputs[0])
            rhs = self._varnode_expr(op.inputs[1])
            return f"({lhs} {sym} {rhs})"

        return "0"

    def _varnode_expr(self, vn: Varnode | None) -> str:
        if vn is None:
            return "0"
        if vn.is_constant():
            val = vn.offset
            if val < 0:
                return f"({val})"
            if val > 9999:
                return hex(val)
            return str(val)
        if vn.is_register():
            return self._register_name(vn.offset, vn.size)
        if vn.is_unique():
            return self._var_name(vn)
        if vn.is_memory():
            return self._var_name(vn)
        return "unknown"

    def _register_name(self, offset: int, size: int) -> str:
        rev_map: dict[int, str] = {}
        for (off, sz), name in REGISTERS.items():
            if sz == 8 and off not in rev_map:
                rev_map[off] = name.lower()
        name = rev_map.get(offset, f"reg_{offset:x}")
        if size < 8:
            return f"({name} & {'0x' + 'f' * (size * 2)})"
        return name

    def _var_name(self, vn: Varnode | None) -> str:
        if vn is None:
            return "void"
        key = _varnode_key(vn)
        if key in self.variable_names:
            return self.variable_names[key]

        if vn.is_register():
            return self._register_name(vn.offset, vn.size)

        if vn.is_unique():
            name = f"tmp_{self.next_var_id}"
            self.next_var_id += 1
        elif vn.is_memory():
            name = f"mem_{vn.offset:x}"
        else:
            name = f"v_{self.next_var_id}"
            self.next_var_id += 1

        self.variable_names[key] = name
        return name

    def _var_type(self, out: Varnode, inp: Varnode | None = None) -> str:
        size = out.size
        if size == 1:
            return "char"
        elif size == 2:
            return "short"
        elif size == 4:
            return "int"
        elif size == 8:
            return "long"
        return f"int{size * 8}_t"

    def _op_symbol(self, opcode: OpCode) -> str:
        return {
            OpCode.INT_ADD: "+",
            OpCode.INT_SUB: "-",
            OpCode.INT_MULT: "*",
            OpCode.INT_AND: "&",
            OpCode.INT_OR: "|",
            OpCode.INT_XOR: "^",
            OpCode.INT_LEFT: "<<",
            OpCode.INT_RIGHT: ">>",
            OpCode.INT_SRIGHT: ">>",
            OpCode.INT_EQUAL: "==",
            OpCode.INT_NOTEQUAL: "!=",
            OpCode.INT_LESS: "<",
            OpCode.INT_LESSEQUAL: "<=",
            OpCode.INT_SLESS: "<",
            OpCode.INT_SLESSEQUAL: "<=",
            OpCode.BOOL_AND: "&&",
            OpCode.BOOL_OR: "||",
            OpCode.BOOL_NEGATE: "!",
            OpCode.BOOL_XOR: "^^",
        }.get(opcode, "")

    def _block_label(self, block: BasicBlock) -> str:
        return f"LABEL_{block.name}"

    def _writeln(self, s: str = ""):
        indent = "  " * self.indent
        self.lines.append(indent + s)

    def _declare_var(self, vn: Varnode | None) -> str:
        if vn is None:
            return "void"
        name = self._var_name(vn)
        if name not in self.declared_vars:
            self.declared_vars.add(name)
            type_str = self._var_type(vn)
            self._writeln(f"{type_str} {name};")
        return name


def _varnode_key(vn: Varnode | None) -> str:
    if vn is None:
        return ""
    return f"{vn.space.name}:{vn.offset:x}:{vn.size}:{vn.version}"
