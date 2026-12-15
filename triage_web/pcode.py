from __future__ import annotations

from enum import IntEnum


class OpCode(IntEnum):
    COPY = 1
    LOAD = 2
    STORE = 3
    BRANCH = 4
    CBRANCH = 5
    BRANCHIND = 6
    CALL = 7
    CALLIND = 8
    CALLOTHER = 9
    RETURN = 10
    INT_EQUAL = 11
    INT_NOTEQUAL = 12
    INT_SLESS = 13
    INT_SLESSEQUAL = 14
    INT_LESS = 15
    INT_LESSEQUAL = 16
    INT_ZEXT = 17
    INT_SEXT = 18
    INT_ADD = 19
    INT_SUB = 20
    INT_CARRY = 21
    INT_SCARRY = 22
    INT_SBORROW = 23
    INT_2COMP = 24
    INT_NEGATE = 25
    INT_XOR = 26
    INT_AND = 27
    INT_OR = 28
    INT_LEFT = 29
    INT_RIGHT = 30
    INT_SRIGHT = 31
    INT_MULT = 32
    INT_DIV = 33
    INT_SDIV = 34
    INT_REM = 35
    INT_SREM = 36
    BOOL_NEGATE = 37
    BOOL_XOR = 38
    BOOL_AND = 39
    BOOL_OR = 40
    FLOAT_EQUAL = 41
    FLOAT_NOTEQUAL = 42
    FLOAT_LESS = 43
    FLOAT_LESSEQUAL = 44
    FLOAT_NAN = 46
    FLOAT_ADD = 47
    FLOAT_DIV = 48
    FLOAT_MULT = 49
    FLOAT_SUB = 50
    FLOAT_NEG = 51
    FLOAT_ABS = 52
    FLOAT_SQRT = 53
    FLOAT_INT2FLOAT = 54
    FLOAT_FLOAT2FLOAT = 55
    FLOAT_TRUNC = 56
    FLOAT_CEIL = 57
    FLOAT_FLOOR = 58
    FLOAT_ROUND = 59
    MULTIEQUAL = 60
    INDIRECT = 61
    PIECE = 62
    SUBPIECE = 63
    CAST = 64
    PTRADD = 65
    PTRSUB = 66
    SEGMENTOP = 67
    CPOOLREF = 68
    NEW = 69
    INSERT = 70
    ZPULL = 71
    POPCOUNT = 72
    LZCOUNT = 73
    SPULL = 74


class AddressSpace:
    RAM = "ram"
    REGISTER = "register"
    CONST = "const"
    STACK = "stack"
    UNIQUE = "unique"

    _ALL_SPACES = {}

    def __init__(self, name: str, base: int = 0, size: int = 0):
        self.name = name
        self.base = base
        self.size = size
        AddressSpace._ALL_SPACES[name] = self

    def __repr__(self):
        return f"<Space {self.name}>"

    @staticmethod
    def get(name: str) -> AddressSpace:
        if name not in AddressSpace._ALL_SPACES:
            AddressSpace(name)
        return AddressSpace._ALL_SPACES[name]


RAM = AddressSpace.get("ram")
REGISTER = AddressSpace.get("register")
CONST = AddressSpace.get("const")
STACK = AddressSpace.get("stack")
UNIQUE = AddressSpace.get("unique")


class Varnode:
    __slots__ = ("def_op", "offset", "size", "space", "uses", "version")

    def __init__(self, space: AddressSpace, offset: int, size: int, version: int = 0):
        self.space = space
        self.offset = offset
        self.size = size
        self.version = version
        self.def_op: PcodeOp | None = None
        self.uses: list[PcodeOp] = []

    def copy(self, version: int = 0) -> Varnode:
        v = Varnode(self.space, self.offset, self.size, version)
        return v

    @staticmethod
    def const(value: int, size: int = 8) -> Varnode:
        return Varnode(CONST, value, size)

    @staticmethod
    def var(name: str, size: int = 8) -> Varnode:
        offset = sum(ord(c) * (31**i) for i, c in enumerate(name)) & 0xFFFF
        return Varnode(REGISTER, offset, size)

    def is_constant(self) -> bool:
        return self.space is CONST

    def is_register(self) -> bool:
        return self.space is REGISTER

    def is_memory(self) -> bool:
        return self.space in (RAM, STACK)

    def is_unique(self) -> bool:
        return self.space is UNIQUE

    @property
    def varnode_id(self) -> tuple:
        return (self.space.name, self.offset, self.size, self.version)

    def __repr__(self):
        if self.space is CONST:
            return f"#{self.offset}:{self.size}"
        if self.space is REGISTER:
            return f"reg[{self.offset:x}]:{self.size}"
        return f"{self.space.name}[{self.offset:x}]:{self.size}"

    def __hash__(self):
        return hash(self.varnode_id)

    def __eq__(self, other):
        if not isinstance(other, Varnode):
            return NotImplemented
        return self.varnode_id == other.varnode_id


class PcodeOp:
    __slots__ = ("addr", "inputs", "opcode", "output")

    def __init__(
        self, opcode: OpCode, output: Varnode | None = None, inputs: list[Varnode] | None = None, addr: int = 0
    ):
        self.opcode = opcode
        self.output = output
        self.inputs = inputs or []
        self.addr = addr

    def __repr__(self):
        out = str(self.output) if self.output else "_"
        ins = ", ".join(str(v) for v in self.inputs)
        opname = self.opcode.name
        return f"{opname}({ins}) → {out}"

    @property
    def is_phi(self) -> bool:
        return self.opcode == OpCode.MULTIEQUAL

    @property
    def is_branch(self) -> bool:
        return self.opcode in (OpCode.BRANCH, OpCode.CBRANCH, OpCode.BRANCHIND)

    @property
    def is_call(self) -> bool:
        return self.opcode in (OpCode.CALL, OpCode.CALLIND)

    @property
    def is_return(self) -> bool:
        return self.opcode == OpCode.RETURN

    @property
    def is_load(self) -> bool:
        return self.opcode == OpCode.LOAD

    @property
    def is_store(self) -> bool:
        return self.opcode == OpCode.STORE

    @property
    def is_copy(self) -> bool:
        return self.opcode == OpCode.COPY


_X86_COND_MAP = {
    "je": (OpCode.INT_EQUAL, False),
    "jz": (OpCode.INT_EQUAL, False),
    "jne": (OpCode.INT_NOTEQUAL, False),
    "jnz": (OpCode.INT_NOTEQUAL, False),
    "jl": (OpCode.INT_SLESS, False),
    "jge": (OpCode.INT_SLESSEQUAL, True),
    "jg": (OpCode.INT_SLESS, True),
    "jle": (OpCode.INT_SLESSEQUAL, False),
    "jb": (OpCode.INT_LESS, False),
    "jae": (OpCode.INT_LESSEQUAL, True),
    "ja": (OpCode.INT_LESS, True),
    "jbe": (OpCode.INT_LESSEQUAL, False),
}


class Translator:
    def __init__(self):
        self._simple_ops: dict[str, OpCode] = {
            "mov": OpCode.COPY,
            "movzx": OpCode.INT_ZEXT,
            "movsx": OpCode.INT_SEXT,
            "movsxd": OpCode.INT_SEXT,
            "add": OpCode.INT_ADD,
            "sub": OpCode.INT_SUB,
            "inc": OpCode.INT_ADD,
            "dec": OpCode.INT_SUB,
            "imul": OpCode.INT_MULT,
            "mul": OpCode.INT_MULT,
            "idiv": OpCode.INT_SDIV,
            "div": OpCode.INT_DIV,
            "xor": OpCode.INT_XOR,
            "and": OpCode.INT_AND,
            "or": OpCode.INT_OR,
            "not": OpCode.INT_NEGATE,
            "neg": OpCode.INT_2COMP,
            "shl": OpCode.INT_LEFT,
            "shr": OpCode.INT_RIGHT,
            "sar": OpCode.INT_SRIGHT,
            "lea": OpCode.PTRADD,
            "cmp": OpCode.INT_SUB,
            "test": OpCode.INT_AND,
            "push": OpCode.STORE,
            "pop": OpCode.LOAD,
            "ret": OpCode.RETURN,
            "nop": OpCode.COPY,
        }
        self._no_output = {"push", "stosb", "stosd", "stosq", "repne_scasb", "rep_stosb", "ret", "nop"}
        self._mem_ops = {"stosb", "stosd", "stosq"}
        self._last_flags: tuple | None = None
        self._reg_defs: dict[int, Varnode] = {}
        self._arg_reg_offsets = (0x28, 0x20, 0x18, 0x10, 0x40, 0x48)

    def _is_frame_setup(self, capstone_insns: list, index: int) -> bool:
        if index + 1 >= len(capstone_insns):
            return False
        rows = []
        for insn in capstone_insns[index : index + 2]:
            if hasattr(insn, "address"):
                rows.append((insn.mnemonic.lower(), (insn.op_str or "").strip().lower()))
            else:
                rows.append((insn["mnemonic"].lower(), insn.get("op_str", "").strip().lower()))
        (m0, o0), (m1, o1) = rows
        if m0 != "push" or o0 not in ("rbp", "ebp"):
            return False
        return m1 == "mov" and o1 in ("rbp, rsp", "ebp, esp")

    def _track_reg_defs(self, ops: list[PcodeOp]):
        for op in ops:
            if op.output is not None and op.output.is_register():
                self._reg_defs[op.output.offset] = op.output

    def _collect_call_args(self) -> list[Varnode]:
        args = [self._reg_defs[off] for off in self._arg_reg_offsets if off in self._reg_defs]
        for off in (*self._arg_reg_offsets, 0x0):
            self._reg_defs.pop(off, None)
        return args

    def translate(self, capstone_insns: list, loader=None, base_addr: int = 0) -> list[PcodeOp]:
        pcode_ops = []
        self._last_flags = None
        self._reg_defs = {}
        targets = self._collect_targets(capstone_insns, base_addr)

        index = 0
        while index < len(capstone_insns):
            insn = capstone_insns[index]
            if hasattr(insn, "address"):
                addr = insn.address or base_addr
                mnem = insn.mnemonic.lower().replace(".", "_")
                op_str = insn.op_str or ""
            else:
                addr = insn.get("address", base_addr)
                mnem = insn["mnemonic"].lower().replace(".", "_")
                op_str = insn.get("op_str", "")

            if self._is_frame_setup(capstone_insns, index):
                index += 2
                continue

            ops = self._translate_one(insn, mnem, op_str, addr, targets)
            pcode_ops.extend(ops)
            self._track_reg_defs(ops)
            if mnem in ("call", "jmp", "ret") or mnem.startswith("j"):
                self._reg_defs.clear()
            index += 1

        return pcode_ops

    def _collect_targets(self, insns: list, base_addr: int) -> set:
        targets = set()
        for insn in insns:
            if hasattr(insn, "address"):
                addr = insn.address
                mnem = insn.mnemonic.lower()
                op_str = insn.op_str or ""
            else:
                addr = insn.get("address", 0)
                mnem = insn["mnemonic"].lower()
                op_str = insn.get("op_str", "")

            if mnem.startswith("j") and mnem != "jmp":
                if op_str and op_str.startswith("0x"):
                    try:
                        targets.add(int(op_str, 16))
                    except ValueError:
                        pass
            elif mnem == "jmp":
                if op_str and op_str.startswith("0x"):
                    try:
                        targets.add(int(op_str, 16))
                    except ValueError:
                        pass
            elif mnem in ("call",):
                if op_str and op_str.startswith("0x"):
                    try:
                        targets.add(int(op_str, 16))
                    except ValueError:
                        pass
        for insn in insns:
            if hasattr(insn, "address"):
                addr = insn.address
                mnem = insn.mnemonic.lower()
                insn_size = insn.size
            else:
                addr = insn.get("address", 0)
                mnem = insn["mnemonic"].lower()
                insn_size = insn.get("size", 1)
            if mnem in ("jmp", "ret") or mnem.startswith("j"):
                targets.add(addr + insn_size)
        return targets

    def _translate_one(self, insn: dict, mnem: str, op_str: str, addr: int, targets: set) -> list[PcodeOp]:
        base_mnem = mnem.replace(".", "_")

        if base_mnem == "call":
            return self._translate_call(insn, op_str, addr)

        if base_mnem == "jmp":
            return self._translate_jump(insn, op_str, addr, targets)

        if base_mnem.startswith("j") and base_mnem != "jmp":
            return self._translate_cond_jump(insn, base_mnem, op_str, addr, targets)

        if base_mnem == "ret":
            return [PcodeOp(OpCode.RETURN, addr=addr)]

        if base_mnem == "push":
            return self._translate_push(insn, op_str, addr)

        if base_mnem == "pop":
            return self._translate_pop(insn, op_str, addr)

        if base_mnem in ("stosb", "stosd", "stosq"):
            return self._translate_stos(insn, base_mnem, addr)

        if base_mnem == "cmp":
            return self._translate_cmp(insn, op_str, addr)

        if base_mnem == "test":
            return self._translate_test(insn, op_str, addr)

        if base_mnem == "lea":
            return self._translate_lea(insn, op_str, addr)

        if base_mnem in self._simple_ops:
            return self._translate_alu(insn, base_mnem, op_str, addr, targets)

        return []

    def _parse_operand(self, op_str: str) -> tuple:
        op_str = op_str.strip()
        if not op_str:
            return ("unknown", "", 0)

        import re

        m = re.match(r"^(?:(byte|word|dword|qword|xmmword)\s+)?(?:ptr\s+)?(\[.*\])$", op_str)
        if m:
            sizes = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}
            return ("mem", m.group(2), sizes.get(m.group(1), 8))

        if op_str.startswith("["):
            return ("mem", op_str, 8)

        if op_str.startswith("0x") or op_str.startswith("-0x"):
            try:
                return ("imm", int(op_str, 16) if "0x" in op_str else int(op_str), 0)
            except ValueError:
                return ("imm", 0, 0)
        try:
            return ("imm", int(op_str), 0)
        except ValueError:
            pass

        return ("reg", op_str.lower(), 0)

    def _parse_mem_ref(self, mem_str: str) -> dict:
        import re

        parts = {"base": None, "index": None, "scale": 1, "disp": 0}
        s = mem_str.strip("[]")
        m = re.match(
            r"([a-z0-9]+)(?:\s*\+\s*([a-z0-9]+)(?:\s*\*\s*(\d+))?)?"
            r"(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?$",
            s,
            re.IGNORECASE,
        )
        if not m:
            return parts
        groups = m.groups()
        parts["base"] = groups[0]
        idx = groups[1]
        if idx and (idx.startswith("0x") or idx.lstrip("-").isdigit()):
            parts["disp"] = int(idx, 16) if idx.startswith("0x") else int(idx)
        elif idx:
            parts["index"] = idx
        scale = groups[2]
        if scale:
            parts["scale"] = int(scale)
        sign = groups[3]
        disp = groups[4]
        if disp:
            v = int(disp, 16) if disp.startswith("0x") else int(disp)
            parts["disp"] = -v if sign == "-" else v
        return parts

    def _varnode_for_reg(self, reg_name: str, size: int = 8) -> Varnode:
        return Varnode(REGISTER, self._reg_offset(reg_name), size)

    def _reg_offset(self, name: str) -> int:
        REG_MAP = {
            "rax": 0x0000,
            "rbx": 0x0008,
            "rcx": 0x0010,
            "rdx": 0x0018,
            "rsi": 0x0020,
            "rdi": 0x0028,
            "rbp": 0x0030,
            "rsp": 0x0038,
            "r8": 0x0040,
            "r9": 0x0048,
            "r10": 0x0050,
            "r11": 0x0058,
            "r12": 0x0060,
            "r13": 0x0068,
            "r14": 0x0070,
            "r15": 0x0078,
            "rip": 0x0080,
            "eax": 0x0000,
            "ebx": 0x0008,
            "ecx": 0x0010,
            "edx": 0x0018,
            "esi": 0x0020,
            "edi": 0x0028,
            "ebp": 0x0030,
            "esp": 0x0038,
            "eip": 0x0080,
            "eflags": 0x0100,
            "cs": 0x0200,
            "ds": 0x0208,
            "es": 0x0210,
            "fs": 0x0218,
            "gs": 0x0220,
            "ss": 0x0228,
        }
        return REG_MAP.get(name, hash(name) & 0xFFFF)

    def _translate_call(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        ops = []
        args = self._collect_call_args()
        target = self._parse_operand(op_str)
        if target[0] == "imm":
            _addr = int(op_str, 16) if op_str.startswith("0x") else int(op_str)
            ops.append(PcodeOp(OpCode.CALL, None, args, addr=_addr))
        else:
            if target[0] == "reg":
                target_vn = self._varnode_for_reg(target[1])
            elif target[0] == "mem":
                target_vn = Varnode(UNIQUE, addr & 0xFFFF, 8)
                ops.append(PcodeOp(OpCode.LOAD, target_vn, [Varnode.const(0), Varnode.const(0)], addr=addr))
            else:
                target_vn = Varnode.const(0, 8)
            ops.append(PcodeOp(OpCode.CALLIND, None, [target_vn, *args], addr=addr))
        return ops

    def _translate_jump(self, insn: dict, op_str: str, addr: int, targets: set) -> list[PcodeOp]:
        target = self._parse_operand(op_str)
        if target[0] == "imm":
            target_addr = int(op_str, 16) if op_str.startswith("0x") else int(op_str)
            ops = [PcodeOp(OpCode.BRANCH, addr=target_addr)]
        elif target[0] == "reg":
            ops = [PcodeOp(OpCode.BRANCHIND, None, [self._varnode_for_reg(target[1])], addr=addr)]
        elif target[0] == "mem":
            ops = [PcodeOp(OpCode.BRANCHIND, None, [Varnode.const(0, 8)], addr=addr)]
        else:
            ops = [PcodeOp(OpCode.BRANCH, addr=addr)]
        return ops

    def _translate_cond_jump(self, insn: dict, mnem: str, op_str: str, addr: int, targets: set) -> list[PcodeOp]:
        try:
            target_addr = int(op_str, 16) if op_str.startswith("0x") else int(op_str)
        except (ValueError, AttributeError):
            return []
        ops = []

        map_entry = _X86_COND_MAP.get(mnem)
        cond_vn = Varnode(UNIQUE, ((addr & 0xFFFF) | 0x10000), 1)
        if self._last_flags is not None and map_entry is not None:
            cmp_op, swap = map_entry
            kind, a, b = self._last_flags
            if kind == "test":
                if mnem in ("je", "jz"):
                    ops.append(PcodeOp(OpCode.INT_EQUAL, cond_vn, [a, Varnode.const(0)], addr=addr))
                elif mnem in ("jne", "jnz"):
                    ops.append(PcodeOp(OpCode.INT_NOTEQUAL, cond_vn, [a, Varnode.const(0)], addr=addr))
                else:
                    cond_vn = self._varnode_for_reg("eflags")
            else:
                lhs, rhs = (b, a) if swap else (a, b)
                ops.append(PcodeOp(cmp_op, cond_vn, [lhs, rhs], addr=addr))
        else:
            cond_vn = self._varnode_for_reg("eflags")

        ops.append(PcodeOp(OpCode.CBRANCH, None, [cond_vn, Varnode.const(target_addr, 8)], addr=addr))
        return ops

    def _translate_push(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        ops = []
        rsp_vn = self._varnode_for_reg("rsp")
        new_rsp = Varnode(UNIQUE, addr & 0xFFFF, 8)
        ops.append(PcodeOp(OpCode.INT_SUB, new_rsp, [rsp_vn, Varnode.const(8)], addr=addr))
        val_op = self._parse_operand(op_str)
        if val_op[0] == "reg":
            val_vn = self._varnode_for_reg(val_op[1])
        elif val_op[0] == "imm":
            val_vn = Varnode.const(val_op[1], 8)
        else:
            val_vn = Varnode.const(0, 8)
        ops.append(PcodeOp(OpCode.STORE, None, [Varnode.const(0), new_rsp, val_vn], addr=addr))
        ops.append(PcodeOp(OpCode.COPY, rsp_vn, [new_rsp], addr=addr))
        return ops

    def _translate_pop(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        ops = []
        rsp_vn = self._varnode_for_reg("rsp")
        loaded = Varnode(UNIQUE, addr & 0xFFFF, 8)
        ops.append(PcodeOp(OpCode.LOAD, loaded, [Varnode.const(0), rsp_vn], addr=addr))
        val_op = self._parse_operand(op_str)
        if val_op[0] == "reg":
            dst_vn = self._varnode_for_reg(val_op[1])
            ops.append(PcodeOp(OpCode.COPY, dst_vn, [loaded], addr=addr))
        new_rsp = Varnode(UNIQUE, (addr & 0xFFFF) + 100, 8)
        ops.append(PcodeOp(OpCode.INT_ADD, new_rsp, [rsp_vn, Varnode.const(8)], addr=addr))
        ops.append(PcodeOp(OpCode.COPY, rsp_vn, [new_rsp], addr=addr))
        return ops

    def _translate_stos(self, insn: dict, mnem: str, addr: int) -> list[PcodeOp]:
        ops = []
        step = 1 if "b" in mnem else (4 if "d" in mnem else 8)
        rdi_vn = self._varnode_for_reg("rdi")
        ax_reg = "rax" if step == 8 else ("eax" if step == 4 else "al")
        ax_vn = self._varnode_for_reg(ax_reg)
        ops.append(PcodeOp(OpCode.STORE, None, [Varnode.const(0), rdi_vn, ax_vn], addr=addr))
        new_rdi = Varnode(UNIQUE, addr & 0xFFFF, 8)
        ops.append(PcodeOp(OpCode.INT_ADD, new_rdi, [rdi_vn, Varnode.const(step)], addr=addr))
        ops.append(PcodeOp(OpCode.COPY, rdi_vn, [new_rdi], addr=addr))
        return ops

    def _load_mem_operand(self, mem_str: str, addr: int, ops: list) -> Varnode:
        mem_info = self._parse_mem_ref(mem_str)
        base_vn = self._varnode_for_reg(mem_info["base"]) if mem_info["base"] else Varnode.const(0)
        addr_vn = base_vn
        if mem_info["disp"]:
            addr_vn = Varnode(UNIQUE, (addr & 0xFFFF) + 3000, 8)
            ops.append(PcodeOp(OpCode.INT_ADD, addr_vn, [base_vn, Varnode.const(mem_info["disp"])], addr=addr))
        loaded = Varnode(UNIQUE, (addr & 0xFFFF) + 3100, 8)
        ops.append(PcodeOp(OpCode.LOAD, loaded, [Varnode.const(0), addr_vn], addr=addr))
        return loaded

    def _translate_cmp(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        parts = op_str.split(",", 1)
        a = b = None
        ops = []
        if len(parts) == 2:
            src_op = self._parse_operand(parts[0].strip())
            dst_op = self._parse_operand(parts[1].strip())
            if src_op[0] == "reg" and dst_op[0] == "reg":
                a, b = self._varnode_for_reg(src_op[1]), self._varnode_for_reg(dst_op[1])
            elif src_op[0] == "reg" and dst_op[0] == "imm":
                a, b = self._varnode_for_reg(src_op[1]), Varnode.const(dst_op[1])
            elif src_op[0] == "imm" and dst_op[0] == "reg":
                a, b = Varnode.const(src_op[1]), self._varnode_for_reg(dst_op[1])
            elif src_op[0] == "mem" and dst_op[0] in ("imm", "reg"):
                a = self._load_mem_operand(src_op[1], addr, ops)
                b = Varnode.const(dst_op[1]) if dst_op[0] == "imm" else self._varnode_for_reg(dst_op[1])
            elif src_op[0] in ("imm", "reg") and dst_op[0] == "mem":
                b = self._load_mem_operand(dst_op[1], addr, ops)
                a = Varnode.const(src_op[1]) if src_op[0] == "imm" else self._varnode_for_reg(src_op[1])
        if a is None or b is None:
            self._last_flags = None
            return [PcodeOp(OpCode.INT_SUB, addr=addr)]
        self._last_flags = ("cmp", a, b)
        ops.append(PcodeOp(OpCode.INT_SUB, Varnode(UNIQUE, addr & 0xFFFF, 4), [a, b], addr=addr))
        return ops

    def _translate_test(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        parts = op_str.split(",", 1)
        a = b = None
        if len(parts) == 2:
            src_op = self._parse_operand(parts[0].strip())
            dst_op = self._parse_operand(parts[1].strip())
            if src_op[0] == "reg" and dst_op[0] == "reg":
                a, b = self._varnode_for_reg(src_op[1]), self._varnode_for_reg(dst_op[1])
            elif src_op[0] == "reg" and dst_op[0] == "imm":
                a, b = self._varnode_for_reg(src_op[1]), Varnode.const(dst_op[1])
        if a is None or b is None:
            self._last_flags = None
            return [PcodeOp(OpCode.INT_AND, addr=addr)]
        out_vn = Varnode(UNIQUE, addr & 0xFFFF, 4)
        self._last_flags = ("test", out_vn, None)
        return [PcodeOp(OpCode.INT_AND, out_vn, [a, b], addr=addr)]

    def _translate_lea(self, insn: dict, op_str: str, addr: int) -> list[PcodeOp]:
        parts = op_str.split(",", 1)
        if len(parts) == 2:
            dest_reg = parts[0].strip()
            src_mem = parts[1].strip()
            mem_info = self._parse_mem_ref(src_mem)
            if mem_info["base"]:
                out = self._varnode_for_reg(dest_reg)
                base_vn = self._varnode_for_reg(mem_info["base"])
                if mem_info["index"]:
                    idx_vn = self._varnode_for_reg(mem_info["index"])
                    ops = [PcodeOp(OpCode.PTRADD, out, [base_vn, idx_vn, Varnode.const(mem_info["scale"])], addr=addr)]
                else:
                    ops = self._make_copy_with_offset(out, base_vn, mem_info["disp"], addr)
                return ops
        return []

    def _make_copy_with_offset(self, dest: Varnode, base: Varnode, offset: int, addr) -> list[PcodeOp]:
        if offset == 0:
            return [PcodeOp(OpCode.COPY, dest, [base], addr=addr)]
        const_vn = Varnode.const(offset)
        return [PcodeOp(OpCode.INT_ADD, dest, [base, const_vn], addr=addr)]

    def _translate_alu(self, insn: dict, mnem: str, op_str: str, addr: int, targets: set) -> list[PcodeOp]:
        opcode = self._simple_ops.get(mnem)
        if opcode is None:
            return []

        parts = op_str.split(",", 1)
        if len(parts) < 2:
            if len(parts) == 1 and parts[0]:
                op = self._parse_operand(parts[0])
                if op[0] == "reg":
                    reg_vn = self._varnode_for_reg(op[1])
                    if mnem in ("inc",):
                        ops = [PcodeOp(OpCode.INT_ADD, reg_vn, [reg_vn, Varnode.const(1)], addr=addr)]
                        return ops
                    elif mnem in ("dec",):
                        ops = [PcodeOp(OpCode.INT_SUB, reg_vn, [reg_vn, Varnode.const(1)], addr=addr)]
                        return ops
                    elif mnem in ("not",):
                        return [PcodeOp(OpCode.INT_NEGATE, reg_vn, [reg_vn], addr=addr)]
                    elif mnem in ("neg",):
                        return [PcodeOp(OpCode.INT_2COMP, reg_vn, [reg_vn], addr=addr)]
            return []

        src_str = parts[0].strip()
        dst_str = parts[1].strip()
        src_op = self._parse_operand(src_str)
        dst_op = self._parse_operand(dst_str)

        dest = src_op
        src = dst_op

        ops = []

        if mnem == "nop":
            return ops

        if mnem == "mov":
            if dest[0] == "reg":
                dst_vn = self._varnode_for_reg(dest[1])
                if src[0] == "reg":
                    src_vn = self._varnode_for_reg(src[1])
                    ops.append(PcodeOp(OpCode.COPY, dst_vn, [src_vn], addr=addr))
                elif src[0] == "imm":
                    ops.append(PcodeOp(OpCode.COPY, dst_vn, [Varnode.const(src[1])], addr=addr))
                elif src[0] == "mem":
                    mem_info = self._parse_mem_ref(src[1])
                    if mem_info["base"]:
                        base_vn = self._varnode_for_reg(mem_info["base"])
                        addr_vn = base_vn
                        if mem_info["disp"]:
                            addr_vn = Varnode(UNIQUE, (addr & 0xFFFF) + 1000, 8)
                            ops.append(
                                PcodeOp(OpCode.INT_ADD, addr_vn, [base_vn, Varnode.const(mem_info["disp"])], addr=addr)
                            )
                        ops.append(PcodeOp(OpCode.LOAD, dst_vn, [Varnode.const(0), addr_vn], addr=addr))
                    else:
                        ops.append(PcodeOp(OpCode.LOAD, dst_vn, [Varnode.const(0), Varnode.const(0)], addr=addr))
            elif dest[0] == "mem":
                src_vn = Varnode.const(0)
                if src[0] == "reg":
                    src_vn = self._varnode_for_reg(src[1])
                elif src[0] == "imm":
                    src_vn = Varnode.const(src[1])
                mem_info = self._parse_mem_ref(dest[1])
                if mem_info["base"]:
                    base_vn = self._varnode_for_reg(mem_info["base"])
                    addr_vn = base_vn
                    if mem_info["disp"]:
                        addr_vn = Varnode(UNIQUE, (addr & 0xFFFF) + 2000, 8)
                        ops.append(
                            PcodeOp(OpCode.INT_ADD, addr_vn, [base_vn, Varnode.const(mem_info["disp"])], addr=addr)
                        )
                    ops.append(PcodeOp(OpCode.STORE, None, [Varnode.const(0), addr_vn, src_vn], addr=addr))
                else:
                    ops.append(PcodeOp(OpCode.STORE, None, [Varnode.const(0), Varnode.const(0), src_vn], addr=addr))
            return ops

        if dest[0] == "reg" and src[0] == "reg":
            dst_vn = self._varnode_for_reg(dest[1])
            src_vn = self._varnode_for_reg(src[1])
            ops.append(PcodeOp(opcode, dst_vn, [dst_vn, src_vn], addr=addr))

        elif dest[0] == "reg" and src[0] == "imm":
            dst_vn = self._varnode_for_reg(dest[1])
            const_vn = Varnode.const(src[1])
            ops.append(PcodeOp(opcode, dst_vn, [dst_vn, const_vn], addr=addr))

        elif dest[0] == "reg" and src[0] == "mem":
            dst_vn = self._varnode_for_reg(dest[1])
            mem_info = self._parse_mem_ref(src[1])
            if mem_info.get("base"):
                base_vn = self._varnode_for_reg(mem_info["base"])
                addr_vn = base_vn
                if mem_info.get("disp"):
                    addr_vn = Varnode(UNIQUE, (addr & 0xFFFF) + 3000, 8)
                    ops.append(PcodeOp(OpCode.INT_ADD, addr_vn, [base_vn, Varnode.const(mem_info["disp"])], addr=addr))
                loaded = Varnode(UNIQUE, (addr & 0xFFFF) + 4000, 8)
                ops.append(PcodeOp(OpCode.LOAD, loaded, [Varnode.const(0), addr_vn], addr=addr))
                ops.append(PcodeOp(opcode, dst_vn, [dst_vn, loaded], addr=addr))

        return ops
