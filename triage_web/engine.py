import logging
import re

log = logging.getLogger("triage-web")

_REG_ALIAS = {
    "rax": "eax",
    "rbx": "ebx",
    "rcx": "ecx",
    "rdx": "edx",
    "rsi": "esi",
    "rdi": "edi",
    "rsp": "esp",
    "rbp": "ebp",
    "eax": "rax",
    "ebx": "rbx",
    "ecx": "rcx",
    "edx": "rdx",
    "esi": "rsi",
    "edi": "rdi",
    "esp": "rsp",
    "ebp": "rbp",
}
_SIZE_PREFIX = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
_MEM_REF_RE = re.compile(r"\[([a-z]+)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
_SIMPLE_MEM_RE = re.compile(r"\[\s*([a-z0-9]+)\s*\]", re.IGNORECASE)


class Expr:
    __slots__ = ("args", "op")
    # xor/shr/shl added for the opaque_predicates parity prover and
    # control_flow_flattening chain rendering
    OPS = {"var", "const", "add", "sub", "mul", "neg", "not_", "and_", "or_", "xor", "shr", "shl"}

    def __init__(self, op: str, *args):
        assert op in self.OPS, f"unknown Expr op: {op}"
        self.op = op
        self.args = args

    @staticmethod
    def var(name: str):
        return Expr("var", name)

    @staticmethod
    def const(val: int):
        return Expr("const", val)

    @staticmethod
    def add(a, b):
        if isinstance(a, Expr) and a.op == "const" and isinstance(b, Expr) and b.op == "const":
            return Expr("const", a.args[0] + b.args[0])
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 0:
            return a
        if isinstance(a, Expr) and a.op == "const" and a.args[0] == 0:
            return b
        if isinstance(a, Expr) and a.op == "add" and isinstance(b, Expr) and b.op == "const":
            if isinstance(a.args[1], Expr) and a.args[1].op == "const":
                return Expr.add(a.args[0], Expr.const(a.args[1].args[0] + b.args[0]))
        return Expr("add", a, b)

    @staticmethod
    def sub(a, b):
        if isinstance(a, Expr) and a.op == "const" and isinstance(b, Expr) and b.op == "const":
            return Expr("const", a.args[0] - b.args[0])
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 0:
            return a
        return Expr("sub", a, b)

    @staticmethod
    def mul(a, b):
        if isinstance(a, Expr) and a.op == "const" and isinstance(b, Expr) and b.op == "const":
            return Expr("const", a.args[0] * b.args[0])
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 1:
            return a
        if isinstance(a, Expr) and a.op == "const" and a.args[0] == 1:
            return b
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 0:
            return Expr.const(0)
        return Expr("mul", a, b)

    @staticmethod
    def neg(v):
        return Expr("neg", v)

    @staticmethod
    def not_(v):
        return Expr("not_", v)

    @staticmethod
    def and_(a, b):
        return Expr("and_", a, b)

    @staticmethod
    def or_(a, b):
        return Expr("or_", a, b)

    @staticmethod
    def xor(a, b):
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 0:
            return a
        if isinstance(a, Expr) and a.op == "const" and a.args[0] == 0:
            return b
        if isinstance(a, Expr) and a.op == "const" and isinstance(b, Expr) and b.op == "const":
            return Expr("const", a.args[0] ^ b.args[0])
        return Expr("xor", a, b)

    @staticmethod
    def shift(a, b, right=True):
        if isinstance(b, Expr) and b.op == "const" and b.args[0] == 0:
            return a
        return Expr("shr" if right else "shl", a, b)

    @staticmethod
    def _parity_poly(e):
        """Bit-0 of `e` as a boolean polynomial over variable parities.

        Represented as a frozenset of monomials (each a frozenset of symbol
        names) in GF(2)[v...] with the idempotent reduction v*v = v. The empty
        frozenset is the zero polynomial (value provably even); the set
        containing only the empty monomial is one (provably odd). This keeps
        the correlation the naive three-valued evaluation loses: x*(x+1)
        reduces to x^2 + x = x + x = 0, proving the guard tautology
        (samples/opaque_predicates pred_true_1 / pred_false). Returns None
        when bit-0 is not derivable (unknown op or operand).
        """
        if not isinstance(e, Expr):
            return None
        op = e.op
        if op == "const":
            return frozenset({frozenset()}) if e.args[0] & 1 else frozenset()
        if op == "var":
            return frozenset({frozenset((e.args[0],))})
        a = e.args[0] if e.args else None
        b = e.args[1] if len(e.args) > 1 else None
        pa = Expr._parity_poly(a)
        pb = Expr._parity_poly(b)
        if op in ("add", "sub", "xor"):
            return None if pa is None or pb is None else pa ^ pb
        if op == "or_":
            # bit0(a|b) = a0 + b0 + a0*b0 over GF(2)
            if pa is None or pb is None:
                return None
            return pa ^ pb ^ Expr._poly_mul(pa, pb)
        if op == "mul":
            return None if pa is None or pb is None else Expr._poly_mul(pa, pb)
        if op == "and_":
            if isinstance(b, Expr) and b.op == "const":
                if b.args[0] & 1 == 0:
                    return frozenset()
                return pa
            return None
        if op == "neg":
            return pa  # bit0(-x) == bit0(x)
        if op == "not_":
            if pa is None:
                return None
            one = frozenset({frozenset()})
            return pa ^ one
        return None

    @staticmethod
    def _poly_mul(pa, pb):
        counts: dict = {}
        for ma in pa:
            for mb in pb:
                m = ma | mb  # squarefree product: v*v -> v (idempotent reduction)
                counts[m] = counts.get(m, 0) + 1
        return frozenset(m for m, c in counts.items() if c % 2)


def _is_const_int(e, v=None):
    return isinstance(e, Expr) and e.op == "const" and (v is None or e.args[0] == v)


def _expr_str(e: Expr, wrap_parens=True) -> str:
    if not isinstance(e, Expr):
        return str(e)
    if e.op == "var":
        return e.args[0]
    if e.op == "const":
        v = e.args[0]
        return str(v) if -256 < v < 256 else hex(v)
    if e.op == "neg":
        return f"-{_expr_str(e.args[0])}"
    if e.op == "not_":
        return f"~{_expr_str(e.args[0])}"
    if e.op == "and_":
        return f"{_expr_str(e.args[0])} & {_expr_str(e.args[1])}"
    if e.op == "or_":
        return f"{_expr_str(e.args[0])} | {_expr_str(e.args[1])}"

    left, right = e.args[0], e.args[1]
    sym = {"add": "+", "sub": "-", "mul": "*", "xor": "^", "shr": ">>", "shl": "<<"}[e.op]
    if e.op == "add" and isinstance(right, Expr) and right.op == "const":
        rv = right.args[0]
        l_str = _expr_str(left, wrap_parens=False)
        if rv == 0:
            return l_str
        if rv > 0:
            body = f"{l_str} + {rv}"
        else:
            body = f"{l_str} - {-rv}"
    else:
        body = f"{_expr_str(left)} {sym} {_expr_str(right)}"
    return f"({body})" if wrap_parens else body


def _reg_lookup(name: str, regs: dict):
    val = regs.get(name)
    if val is not None:
        return _expr_str(val) if isinstance(val, Expr) else val
    alias = _REG_ALIAS.get(name)
    if alias:
        val = regs.get(alias)
        return _expr_str(val) if isinstance(val, Expr) else val
    return None


def _expr_to_base_offset(e: "Expr") -> tuple | None:
    if not isinstance(e, Expr):
        return None
    if e.op == "var":
        name = e.args[0]
        for prefix in ("var_", "reg_"):
            if name.startswith(prefix):
                name = name[len(prefix) :]
                break
        return (name, 0)
    if e.op == "const":
        return None
    if e.op == "add" and len(e.args) == 2:
        base = _expr_to_base_offset(e.args[0])
        if base is not None and isinstance(e.args[1], Expr) and e.args[1].op == "const":
            return (base[0], base[1] + e.args[1].args[0])
        return base
    if e.op == "sub" and len(e.args) == 2:
        base = _expr_to_base_offset(e.args[0])
        if base is not None and isinstance(e.args[1], Expr) and e.args[1].op == "const":
            return (base[0], base[1] - e.args[1].args[0])
        return None
    if e.op == "mul" and len(e.args) == 2:
        base = _expr_to_base_offset(e.args[0])
        if base is not None and isinstance(e.args[1], Expr) and e.args[1].op == "const":
            return (base[0], base[1] * e.args[1].args[0])
        return None
    return None


def _resolve_alias_from_reg(reg_name: str, regs: dict) -> tuple | None:
    val = regs.get(reg_name)
    if val is None:
        alias = _REG_ALIAS.get(reg_name)
        if alias:
            val = regs.get(alias)
    if isinstance(val, Expr):
        return _expr_to_base_offset(val)
    return None


def _resolve_mem_ref(expr: str, var_by_off: dict) -> str | None:
    m = _MEM_REF_RE.search(expr)
    if not m:
        return None
    sign = 1 if m.group(2) == "+" else -1
    off_str = m.group(3)
    off_val = _parse_hex(off_str) if off_str.startswith("0x") else int(off_str)
    if off_val is None and not off_str.startswith("0x"):  # pragma: no cover - regex guarantees a parseable offset
        return None
    off = off_val * sign
    vinfo = var_by_off.get(off)
    if vinfo:
        return vinfo.get("suggested", vinfo["name"])
    return None


def _parse_hex(s: str) -> int | None:
    try:
        return int(s, 16)
    except (ValueError, TypeError):
        return None


try:
    from triage_web.ssa_engine import SSAMemory
except ImportError:
    try:
        from ssa_engine import SSAMemory
    except ImportError:

        class SSAMemory:
            def store(self, dst, src, regs):
                pass

            def load(self, op):
                return None


try:
    from capstone import CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_ARM, Cs

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


class Disassembler:
    BRANCH_MNEMONICS = {
        "jmp",
        "je",
        "jne",
        "jz",
        "jnz",
        "jg",
        "jge",
        "jl",
        "jle",
        "ja",
        "jae",
        "jb",
        "jbe",
        "js",
        "jns",
        "jo",
        "jno",
        "jp",
        "loop",
    }
    RET_MNEMONICS = {"ret", "retq", "retn", "retf", "iret", "iretd", "iretq", "hlt"}

    def __init__(self, arch="x86_64", bits=64):
        if not HAS_CAPSTONE:
            raise RuntimeError("capstone not installed")
        m = {
            "x86_64": (CS_ARCH_X86, CS_MODE_64),
            "x86": (CS_ARCH_X86, CS_MODE_32),
            "ARM": (CS_ARCH_ARM, CS_MODE_ARM),
            "AArch64": (CS_ARCH_ARM64, CS_MODE_ARM),
        }
        arch_mode = m.get(arch, (CS_ARCH_X86, CS_MODE_64 if bits == 64 else CS_MODE_32))
        self.md = Cs(*arch_mode)
        self.md.detail = True

    def disassemble(self, code: bytes, base: int, max_insns=0, skip_junk=False) -> list[dict]:
        if skip_junk:
            return self._disassemble_skip_junk(code, base, max_insns)
        insns = []
        for i in self.md.disasm(code, base):
            insns.append(
                {
                    "address": i.address,
                    "size": i.size,
                    "mnemonic": i.mnemonic,
                    "op_str": i.op_str,
                    "bytes": i.bytes.hex(),
                }
            )
            if max_insns and len(insns) >= max_insns:
                break
        return insns

    _SHORT_JCC = frozenset(range(0x70, 0x80)) | {0xEB}

    def _row(self, i) -> dict:
        return {
            "address": i.address,
            "size": i.size,
            "mnemonic": i.mnemonic,
            "op_str": i.op_str,
            "bytes": i.bytes.hex(),
        }

    def _disassemble_skip_junk(self, code: bytes, base: int, max_insns: int) -> list[dict]:
        insns: list[dict] = []
        pos = 0
        n = len(code)
        while pos < n:
            emitted = False
            for i in self.md.disasm(code[pos:], base + pos):
                rel = i.address - base
                nxt = rel + i.size
                insns.append(self._row(i))
                emitted = True
                skip = self._junk_jump_disp(code, rel, nxt, n)
                if skip is not None:
                    pos = nxt + skip
                    break
                pos = nxt
                if max_insns and len(insns) >= max_insns:
                    return insns
            if not emitted:
                pos += 1
            if max_insns and len(insns) >= max_insns:
                break
        return insns

    def _junk_jump_disp(self, code: bytes, rel: int, nxt: int, n: int) -> int | None:
        """Displacement of a junk jump at code[rel], or None.

        Junk insertion (samples/junk_insertion): junk blocks are
        reached only by taken jumps, so the bytes between a jump and its
        target hold no real instructions. Forms: eb/7x rel8 (the original
        engine handled displacement 1..6; eb now extends to 10 - the sample
        uses disp 10 for the missed form while keeping 7x at <=6), plus the
        two forms the original missed: 0F 84 (je rel32) and e9 (jmp rel32).
        The displacement is measured from the instruction end, forward only,
        and must land inside the buffer.
        """
        if nxt >= n:
            return None
        b0 = code[rel]
        if b0 in self._SHORT_JCC:
            if b0 == 0xEB:
                lo, hi = 1, 10
            else:
                lo, hi = 1, 6
            if rel + 2 > n:
                return None
            disp = code[rel + 1]
            if lo <= disp <= hi and nxt + disp <= n:
                return disp
            return None
        if b0 == 0x0F and nxt + 1 < n and code[rel + 1] == 0x84:
            if rel + 6 > n:
                return None
            disp = int.from_bytes(code[rel + 2 : rel + 6], "little", signed=True)
            if 1 <= disp <= 10 and nxt + disp <= n:
                return disp
            return None
        if b0 == 0xE9:
            if rel + 5 > n:
                return None
            disp = int.from_bytes(code[rel + 1 : rel + 5], "little", signed=True)
            if 1 <= disp <= 10 and nxt + disp <= n:
                return disp
        return None

    def analyze_function(self, code: bytes, base: int, known_calls: dict[int, str] | None = None) -> dict:
        if known_calls is None:
            known_calls = {}
        insns = []
        stack_vars = {}
        calls = []
        blocks = []
        prev_addr = base
        prologue = None
        epilogue = None
        stack_frame = 0

        for i in self.md.disasm(code, base):
            insn = {
                "address": i.address,
                "size": i.size,
                "mnemonic": i.mnemonic,
                "op_str": i.op_str,
                "bytes": i.bytes.hex(),
            }
            insns.append(insn)

            if i.mnemonic in ("push", "pushq") and i.op_str in ("rbp", "ebp"):
                prologue = i.address

            if i.mnemonic in ("sub", "subq") and i.op_str.split(",")[0].strip() in ("esp", "rsp"):
                try:
                    imm = int(i.op_str.split(",")[1].strip().lstrip("$"), 16)
                    if imm > 0 and imm <= 0x100000:
                        stack_frame = imm
                except (ValueError, IndexError):
                    pass

            for tok in i.op_str.split(","):
                tok = tok.strip()
                m = re.search(r"\[(e?bp|rbp|e?sp|rsp)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", tok, re.IGNORECASE)
                if m:
                    sign = m.group(2)
                    off_str = m.group(3)
                    try:
                        off = int(off_str, 16) if off_str.startswith("0x") else int(off_str)
                        if sign == "-":
                            off = -off
                    except ValueError:  # pragma: no cover - regex only matches 0x-hex or decimal
                        continue
                    base_reg = m.group(1).lower()
                    is_local = (base_reg in ("esp", "rsp", "sp")) or (off < 0)
                    if is_local:
                        var_key = f"local_{(~off + 1) if off < 0 else off:x}"
                        if var_key not in stack_vars:
                            stack_vars[var_key] = {
                                "offset": off,
                                "name": var_key,
                                "accesses": [],
                                "used_by_funcs": set(),
                            }
                        stack_vars[var_key]["accesses"].append(
                            {
                                "at": i.address,
                                "mnemonic": i.mnemonic,
                                "context": f"{i.mnemonic} {i.op_str}",
                            }
                        )
                        if "result_of" not in stack_vars[var_key]:
                            target = None
                            if insns and len(insns) >= 2:
                                prev2 = insns[-2] if len(insns) >= 2 else None
                                if prev2 and prev2["mnemonic"] in ("call", "callq"):
                                    target = _parse_hex(prev2["op_str"].strip())
                                if target is not None:
                                    resolved = known_calls.get(target, "")
                                    if resolved and "stdout" not in resolved:
                                        stack_vars[var_key]["result_of"] = resolved
                        for j in range(len(insns) - 1, max(-1, len(insns) - 6), -1):
                            prev = insns[j]
                            if prev["mnemonic"] in ("call", "callq"):
                                target = _parse_hex(prev["op_str"].strip())
                                if target is not None:
                                    resolved = known_calls.get(target, hex(target))
                                    stack_vars[var_key]["used_by_funcs"].add(resolved)
            if i.mnemonic in ("call", "callq"):
                target = _parse_hex(i.op_str.strip())
                if target is not None:
                    name = known_calls.get(target, "")
                    calls.append(
                        {
                            "from": i.address,
                            "to": target,
                            "name": name,
                            "type": "call",
                        }
                    )

            if i.mnemonic.lower() in self.BRANCH_MNEMONICS | self.RET_MNEMONICS:
                blocks.append([prev_addr, i.address + i.size])
                if i.mnemonic.lower() not in self.RET_MNEMONICS:
                    next_addr = i.address + i.size
                    if next_addr <= base + len(code):
                        blocks.append([next_addr, next_addr])
                        prev_addr = next_addr
                else:
                    prev_addr = i.address + i.size

        for insn in reversed(insns):
            if insn["mnemonic"].lower() in self.RET_MNEMONICS:
                epilogue = insn["address"]
                break

        self._suggest_var_names(stack_vars)

        # Opaque-predicate resolution (samples/opaque_predicates):
        # provably-tautological `and reg,1 / test reg,reg / jcc` guards yield
        # dead ranges (never-executed code) and a per-jcc taken/not-taken
        # verdict. Binaries without such constructs produce empty results, so
        # behavior is unchanged for them.
        var_names = {v["offset"]: v["name"] for v in stack_vars.values()}
        dead_ranges, verdicts = self._find_dead_tautology_ranges(insns, base, var_names)
        if dead_ranges:
            calls = [c for c in calls if not any(dr[0] <= c["from"] < dr[1] for dr in dead_ranges)]

        return {
            "address": base,
            "size": len(code),
            "insns": insns,
            "stack_frame": stack_frame,
            "stack_vars": sorted(
                [
                    {
                        "offset": v["offset"],
                        "name": v["name"],
                        "suggested": v.get("suggested", v["name"]),
                        "accesses": v["accesses"][:20],
                        "used_by_funcs": sorted(v["used_by_funcs"])[:10],
                    }
                    for v in stack_vars.values()
                ],
                key=lambda x: x["offset"],
            ),
            "calls": calls,
            "prologue": prologue,
            "epilogue": epilogue,
            "basic_blocks": blocks,
            "dead_ranges": dead_ranges,
            "branch_verdicts": verdicts,
        }

    # -- opaque-predicate resolution (samples/opaque_predicates) --

    _SUBREG_PARENT = {
        "al": "eax",
        "ah": "eax",
        "ax": "eax",
        "bl": "ebx",
        "bh": "ebx",
        "bx": "ebx",
        "cl": "ecx",
        "ch": "ecx",
        "cx": "ecx",
        "dl": "edx",
        "dh": "edx",
        "dx": "edx",
        "sil": "esi",
        "dil": "edi",
    }

    _PROVER_JCC = {"je", "jz", "jne", "jnz"}

    def _find_dead_tautology_ranges(self, insns: list, base: int, var_names: dict):
        """Detect tautology-guarded dead code (samples/opaque_predicates).

        Pattern: `and R,1` then `test R,R` then je/jz/jne/jnz whose value is
        provably constant by parity algebra. Returns (dead_ranges, verdicts):
        dead_ranges are [start, end) byte ranges that can never execute,
        verdicts map a jcc address to True (always taken) / False (never
        taken). Conservative by construction: registers are killed on any
        unmodeled write or call, only forward branches qualify, and dead
        ranges are capped, so ordinary binaries prove nothing and keep their
        original analysis.
        """
        dead_ranges: list = []
        verdicts: dict = {}
        if len(insns) < 6:
            return dead_ranges, verdicts

        jump_targets = set()
        for insn in insns:
            tok = insn["op_str"].strip()
            if insn["mnemonic"].lower() in self.BRANCH_MNEMONICS | {"jmp", "jmpq"}:
                try:
                    if tok.startswith("0x") or tok.startswith("-0x"):
                        jump_targets.add(int(tok, 16))
                except ValueError:
                    pass
        func_end = insns[-1]["address"] + insns[-1]["size"]

        regs: dict = {}
        pending_test = None  # (insn_index, reg)
        for idx, insn in enumerate(insns):
            mn = insn["mnemonic"].lower()
            ops = insn["op_str"]
            parts = [p.strip() for p in ops.split(",")] if "," in ops else [ops.strip()]
            dst = parts[0].lower() if parts else ""

            if mn in ("call", "callq"):
                regs.clear()  # caller-clobbered; also kills any reg proofs
                pending_test = None
                continue

            writes = self._prover_write_reg(mn, dst)
            if writes:
                # evaluate BEFORE killing: `imul eax, x` reads eax's old value
                val = self._prover_eval_insn(mn, parts, regs, var_names)
                self._prover_kill(regs, writes)
                if val is not None and mn in self._PROVER_MODELED | {"movzx", "movsx", "movsxd"}:
                    regs[writes] = val

            if mn in ("test", "testq") and len(parts) == 2 and parts[0].lower() == parts[1].lower():
                pending_test = (idx, parts[0].lower())
                continue

            if mn in self._PROVER_JCC:
                if pending_test is not None and idx - pending_test[0] <= 2:
                    e = regs.get(pending_test[1])
                    poly = Expr._parity_poly(e) if e is not None else None
                    if poly is not None:
                        try:
                            target = int(ops.strip(), 16)
                        except ValueError:
                            target = None
                        jcc_addr = insn["address"]
                        jcc_end = jcc_addr + insn["size"]
                        if target is not None and target > jcc_addr:
                            always_zero = len(poly) == 0  # value provably even -> test ZF=1
                            taken = (mn in ("je", "jz")) == always_zero
                            verdicts[jcc_addr] = taken
                            dstart = jcc_end if taken else target
                            joins = [t for t in jump_targets if t > dstart]
                            dend = min(joins) if joins else func_end
                            dend = min(dend, dstart + 96, func_end)
                            if dstart < dend:
                                dead_ranges.append([dstart, dend])
                pending_test = None
                continue

            if mn not in ("cmp", "cmpq"):
                pending_test = None
        return dead_ranges, verdicts

    def _prover_kill(self, regs: dict, reg: str):
        """Forget tracked state for `reg` and every alias sharing the hardware register."""
        regs.pop(reg, None)
        alias = _REG_ALIAS.get(reg)
        if alias:
            regs.pop(alias, None)
        for sub, parent in self._SUBREG_PARENT.items():
            if parent == reg or parent == alias:
                regs.pop(sub, None)

    _PROVER_MODELED = {"mov", "movabs", "movzx", "movsx", "add", "sub", "imul", "mul", "xor", "and", "or", "shl", "shr"}

    @staticmethod
    def _prover_write_reg(mn: str, dst: str) -> str | None:
        if mn in Disassembler._PROVER_MODELED | {"movzx", "movsx", "movsxd"}:
            if re.match(r"^[er]?[a-z]{1,3}[0-9]?$", dst):
                return dst
        return None

    def _prover_eval_insn(self, mn: str, parts: list, regs: dict, var_names: dict):
        """Tracked Expr for `mn parts` writing its dst reg, or None."""

        def operand(tok: str):
            tok = re.sub(r"^(byte|word|dword|qword)\s+ptr\s+", "", tok.strip(), flags=re.IGNORECASE).strip()
            m = re.match(r"^\[\s*(?:e?bp|rbp)\s*-\s*(0x[0-9a-fA-F]+|\d+)\s*\]$", tok, re.IGNORECASE)
            if m:
                off = -int(m.group(1), 16) if m.group(1).startswith("0x") else -int(m.group(1))
                name = var_names.get(off)
                return Expr.var(name) if name else None
            if re.match(r"^[er]?[a-z]{1,3}[0-9]?$", tok):
                return regs.get(tok)
            if tok.startswith("0x") or tok.startswith("-0x"):
                v = _parse_hex(tok)
                return Expr.const(v) if v is not None else None
            if tok.lstrip("-").isdigit():
                return Expr.const(int(tok, 10))
            return None

        if mn in ("mov", "movabs") and len(parts) == 2:
            return operand(parts[1])
        if mn in ("movzx", "movsx", "movsxd") and len(parts) == 2:
            src = operand(parts[1])
            if src is None:
                return None
            return Expr.and_(src, Expr.const(0xFF)) if parts[1].strip().lower() in self._SUBREG_PARENT else src
        if mn in ("add", "sub", "xor", "and", "or") and len(parts) == 2:
            a = regs.get(parts[0].lower())
            b = operand(parts[1])
            if a is None or b is None:
                return None
            if mn == "add":
                return Expr.add(a, b)
            if mn == "sub":
                return Expr.sub(a, b)
            if mn == "xor":
                return Expr.xor(a, b)
            if mn == "and":
                return Expr.and_(a, b)
            return None
        if mn in ("imul", "mul") and len(parts) == 2:
            a = regs.get(parts[0].lower())
            b = operand(parts[1])
            if a is None or b is None:
                return None
            return Expr.mul(a, b)
        if mn in ("shl", "shr") and len(parts) == 2:
            a = regs.get(parts[0].lower())
            b = operand(parts[1])
            if a is None or b is None:
                return None
            return Expr.shift(a, b, right=(mn == "shr"))
        return None

    # -- flattened-CFG recovery (samples/control_flow_flattening) --
    #
    # gcc -O0 lowers `while (state != 99) switch (state) {...}` into a
    # dispatcher loop: bounds-checked jump table at the head, case bodies that
    # store the next state and jump back. The true CFG is a linear compare
    # chain, so we resolve the table (read_mem callback - the table lives in
    # .rodata, outside the sliced function bytes), follow the state-successor
    # chain and re-emit the case bodies as nested structured ifs. Anything
    # that does not match the full pattern returns None and the caller falls
    # back to the ordinary linear decompiler.

    _STATE_CMP_RE = re.compile(
        r"^(?:dword|qword)\s+ptr\s+\[\s*(?:rbp|ebp)\s*-\s*(0x[0-9a-fA-F]+|\d+)\s*\]\s*,\s*(0x[0-9a-fA-F]+|\d+)$",
        re.IGNORECASE,
    )
    # matches both bare "[rbp - 8]" (cmp rhs stripping) and
    # "dword ptr [rbp - 8]" (raw mov operands)
    _STATE_MEM_RE = re.compile(
        r"^(?:(?:byte|word|dword|qword)\s+ptr\s+)?\[\s*(?:rbp|ebp)\s*-\s*(0x[0-9a-fA-F]+|\d+)\s*\]$",
        re.IGNORECASE,
    )
    _CHAIN_PASS_OP = {
        "je": "!=",
        "jz": "!=",
        "jne": "==",
        "jnz": "==",
        "jg": "<=",
        "jge": "<",
        "jl": ">=",
        "jle": ">",
        "ja": "<=",
        "jae": "<",
        "jb": ">=",
        "jbe": ">",
    }

    @staticmethod
    def _imm_val(tok: str):
        tok = tok.strip()
        if tok.startswith("0x") or tok.startswith("-0x"):
            return _parse_hex(tok)
        try:
            return int(tok, 10)
        except ValueError:
            return None

    def _recover_flattened_dispatcher(self, analysis: dict, known_calls: dict, read_mem, func_name):
        insns = analysis.get("insns", [])
        if len(insns) < 25 or not callable(read_mem):
            return None
        try:
            return self._recover_flattened_dispatcher_inner(analysis, known_calls, read_mem, func_name, insns)
        except Exception:
            return None

    def _recover_flattened_dispatcher_inner(self, analysis, known_calls, read_mem, func_name, insns):
        address = analysis.get("address", 0)
        func_end = insns[-1]["address"] + insns[-1]["size"]
        var_by_off = {v["offset"]: v for v in analysis.get("stack_vars", [])}
        call_map = {c["from"]: c.get("name", "") for c in analysis.get("calls", [])}
        idx_of = {i["address"]: k for k, i in enumerate(insns)}

        # 1. loop head: `cmp [rbp-X], exit_imm` + `jne <back-edge>` to the
        #    dispatcher head (the while() condition of the flattened loop).
        loop_cmp_idx = None
        loop_head = state_off = exit_imm = None
        for k in range(len(insns) - 1):
            i = insns[k]
            if i["mnemonic"].lower() not in ("cmp", "cmpq"):
                continue
            m = self._STATE_CMP_RE.match(i["op_str"])
            nxt = insns[k + 1]
            if not m or nxt["mnemonic"].lower() != "jne":
                continue
            try:
                tgt = int(nxt["op_str"].strip(), 16)
            except ValueError:
                continue
            if not (address <= tgt < i["address"]):
                continue
            off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
            if -off not in var_by_off:
                continue
            loop_cmp_idx, loop_head = k, tgt
            state_off = -off
            exit_imm = int(m.group(2), 16) if m.group(2).startswith("0x") else int(m.group(2))
            break
        if loop_head is None:
            return None
        # The while() back-edge (loop_head) lands on the dispatcher head, but
        # case bodies jump to the loop CONDITION block - both needed:
        # loop_head starts the table scan, loop_cond fences the body slices.
        loop_cond = insns[loop_cmp_idx]["address"]

        # 2. dispatcher head block: bound checks, jump-table idiom, jmp reg.
        entry_size = None
        rip_leas: list = []
        head_default: set = set()
        hi_imm = None
        saw_js = False
        k = idx_of[loop_head]
        while k < len(insns):
            insn = insns[k]
            mn = insn["mnemonic"].lower().replace("notrack", "").strip()
            ops = insn["op_str"]
            if mn in self.RET_MNEMONICS:
                return None
            if mn in ("cmp", "cmpq"):
                m = self._STATE_CMP_RE.match(ops)
                nxt = insns[k + 1] if k + 1 < len(insns) else None
                nm = nxt["mnemonic"].lower() if nxt else ""
                if m:
                    off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    if -off == state_off and nm in ("jg", "ja", "js", "jb", "jae", "jbe"):
                        val = int(m.group(2), 16) if m.group(2).startswith("0x") else int(m.group(2))
                        if nm in ("jg", "ja") and hi_imm is None:
                            hi_imm = val
                        if nm == "js":
                            saw_js = True  # signed-negative check => lower bound 0
                        try:
                            head_default.add(int(nxt["op_str"].strip(), 16))
                        except ValueError:
                            pass
            elif mn == "lea" and "," in ops:
                last = ops.split(",")[-1].strip()
                m = re.match(r"^\[\s*rip\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]$", last, re.IGNORECASE)
                if m:
                    d = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    rip_leas.append(insn["address"] + insn["size"] + d)
                m = re.match(r"^\[[a-z0-9]+\s*\*\s*(4|8)\s*\]$", last, re.IGNORECASE)
                if m:
                    entry_size = int(m.group(1))
            elif mn == "jmp":
                if ops.strip().split()[-1].lower() in ("rax", "eax"):
                    break
                return None
            k += 1
        if entry_size not in (4, 8) or len(rip_leas) < 2 or hi_imm is None or not saw_js:
            return None

        # 3. read the jump table: entries are base-relative offsets.
        table_addr, base_addr = rip_leas[0], rip_leas[1]
        count = hi_imm + 1  # lower bound is 0 (js guard)
        raw = read_mem(table_addr, entry_size * count)
        if not raw or len(raw) < entry_size * count:
            return None
        selector_target: dict = {}
        for s in range(count):
            off = int.from_bytes(raw[s * entry_size : (s + 1) * entry_size], "little", signed=True)
            t = base_addr + off
            if not (address <= t < func_end):
                return None
            selector_target[s] = t

        # 4. cmp/je selectors beyond the table range (the sample dispatches
        #    state 98 - the "nope" case - through `cmp [state],0x62; je`).
        boundary = min(selector_target.values())
        k = idx_of[loop_head]
        while k < len(insns) and insns[k]["address"] < boundary:
            i = insns[k]
            nxt = insns[k + 1] if k + 1 < len(insns) else None
            if i["mnemonic"].lower() in ("cmp", "cmpq") and nxt is not None and nxt["mnemonic"].lower() == "je":
                m = self._STATE_CMP_RE.match(i["op_str"])
                if m:
                    off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    if -off == state_off:
                        sel = int(m.group(2), 16) if m.group(2).startswith("0x") else int(m.group(2))
                        try:
                            t = int(nxt["op_str"].strip(), 16)
                        except ValueError:
                            t = None
                        if t is not None and address <= t < func_end:
                            selector_target[sel] = t
            k += 1

        # 5. entry selector: the prologue's initial state store.
        entry_sel = None
        for i in insns[: idx_of[loop_head]]:
            if i["mnemonic"].lower() in ("mov", "movabs") and "," in i["op_str"]:
                dst, src = [p.strip() for p in i["op_str"].split(",", 1)]
                m = self._STATE_MEM_RE.match(dst)
                if m:
                    off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    if -off == state_off:
                        entry_sel = self._imm_val(src)
                        break
        if entry_sel is None:
            return None

        # 6. follow the state-successor chain through the case bodies.
        boundaries = sorted(set(selector_target.values()) | head_default | {loop_cond})
        chain = []
        seen = set()
        sel = entry_sel
        while True:
            if sel in seen or sel not in selector_target:
                return None
            seen.add(sel)
            body = self._chain_parse_body(
                insns,
                idx_of,
                selector_target[sel],
                boundaries,
                loop_cond,
                state_off,
                var_by_off,
                known_calls,
                call_map,
                func_end,
            )
            if body is None:
                return None
            chain.append(body)
            if len(chain) > 16:
                return None
            if body["pass"] == exit_imm:
                break
            sel = body["pass"]
        if len(chain) < 3:
            return None

        # 7. render: header + decls + prologue + nested-if chain + exit.
        fname = func_name or f"func_{address:x}"
        out = [
            f"// {fname} @ {hex(address)} - flattened dispatcher recovered as linear chain (control_flow_flattening)",
            f"int {fname}(void)",
            "{",
        ]
        for v in sorted(analysis.get("stack_vars", []), key=lambda x: x["offset"]):
            ctype = self._guess_var_type(v, insns)
            vname = v.get("suggested", v["name"])
            if vname != v["name"]:
                out.append(f"    {ctype} {vname};    // {v['name']}")
            else:
                out.append(f"    {ctype} {vname};")
        if analysis.get("stack_vars"):
            out.append("")

        prologue = []
        for i in insns[: idx_of[loop_head]]:
            mn = i["mnemonic"].lower()
            ops = i["op_str"].strip()
            if mn in ("endbr64", "endbr32", "nop", "nopq"):
                continue
            if mn in ("push", "pushq") and ops in ("rbp", "ebp"):
                continue
            if mn == "mov" and ops in ("rbp, rsp", "ebp, esp"):
                continue
            if mn in ("sub", "subq") and ops.split(",")[0].strip() in ("rsp", "esp"):
                continue
            if mn in ("jmp", "jmpq"):
                break  # entry jump into the dispatcher: recovered away
            prologue.append(i)
        plines, _ = self._render_chain_insns(prologue, var_by_off, known_calls, call_map)
        out.extend("    " + ln for ln in plines)
        if plines:
            out.append("")

        depth = 0
        for b in chain:
            ind = "    " * (depth + 1)
            for ln in b["lines"]:
                out.append(ind + ln)
            if b["cond"]:
                out.append(f"{ind}if ({b['cond']}) {{")
                depth += 1
        while depth:
            depth -= 1
            out.append("    " * (depth + 1) + "}")
        out.append("")

        fail_vals = sorted({b["fail"] for b in chain if b["fail"] is not None})
        if fail_vals:
            out.append(f"    // fail edge(s) to state {fail_vals[0]} pruned: dead on the recovered linear chain")

        ret_imm = None
        for i in insns[loop_cmp_idx + 2 : loop_cmp_idx + 7]:
            mn = i["mnemonic"].lower()
            if mn in ("mov", "movabs") and "," in i["op_str"]:
                dst, src = [p.strip() for p in i["op_str"].split(",", 1)]
                if dst.lower() in ("eax", "rax"):
                    ret_imm = self._imm_val(src)
                    break
            if mn in self.RET_MNEMONICS:
                break
        if ret_imm is not None:
            out.append(f"    return {ret_imm};")
        out.append("}")
        return "\n".join(out)

    def _chain_parse_body(
        self,
        insns,
        idx_of,
        t,
        boundaries,
        loop_head,
        state_off,
        var_by_off,
        known_calls,
        call_map,
        func_end,
    ):
        """Parse one case body: [render slice, check cond, pass/fail state]."""
        k0 = idx_of.get(t)
        if k0 is None:
            return None
        after = [b for b in boundaries if b > t]
        end_addr = min(after) if after else func_end
        slc = []
        k = k0
        while k < len(insns) and insns[k]["address"] < end_addr:
            slc.append(insns[k])
            k += 1
        if len(slc) < 2:
            return None
        tail = slc[-1]
        if tail["mnemonic"].lower().replace("notrack", "").strip() != "jmp":
            return None
        if self._imm_val(tail["op_str"]) != loop_head:
            return None  # every chain body must jump back to the dispatcher
        core = slc[:-1]

        # state store: `mov [rbp-state], reg/imm`
        store_idx = None
        for j, i in enumerate(core):
            if i["mnemonic"].lower() in ("mov", "movabs") and "," in i["op_str"]:
                dst = i["op_str"].split(",")[0].strip()
                m = self._STATE_MEM_RE.match(dst)
                if m:
                    off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    if -off == state_off:
                        store_idx = j
        if store_idx is None:
            return None

        # conditional tail: internal jcc = the byte check (samples uses
        # cmp/jne with both successors inside the body)
        check_idx = None
        for j, i in enumerate(core):
            mn = i["mnemonic"].lower()
            if mn in self.BRANCH_MNEMONICS and mn != "jmp":
                try:
                    tt = int(i["op_str"].strip(), 16)
                except ValueError:
                    continue
                if t < tt < end_addr:
                    check_idx, check_mn, check_target = j, mn, tt
                    break

        if check_idx is not None:
            if check_mn not in self._CHAIN_PASS_OP:
                return None
            cmp_idx = None
            for j in range(max(0, check_idx - 4), check_idx):
                if core[j]["mnemonic"].lower() in ("cmp", "cmpq"):
                    cmp_idx = j
                    break
            if cmp_idx is None:
                return None
            pass_imm = None
            for j in range(check_idx + 1, len(core)):
                if core[j]["address"] >= check_target:
                    break
                if core[j]["mnemonic"].lower() in ("mov", "movabs") and "," in core[j]["op_str"]:
                    pass_imm = self._imm_val(core[j]["op_str"].split(",", 1)[1])
                    break
            fail_imm = None
            for j in range(check_idx + 1, len(core)):
                if core[j]["address"] < check_target:
                    continue
                if core[j]["mnemonic"].lower() in ("mov", "movabs") and "," in core[j]["op_str"]:
                    fail_imm = self._imm_val(core[j]["op_str"].split(",", 1)[1])
                    break
            if pass_imm is None:
                return None
            render_slice = core[:cmp_idx]
            lines, regs = self._render_chain_insns(render_slice, var_by_off, known_calls, call_map)
            if lines is None:
                return None
            cparts = [p.strip() for p in core[cmp_idx]["op_str"].split(",")]
            if len(cparts) != 2:
                return None
            left = self._chain_operand(cparts[0], regs, var_by_off)
            left_s = _expr_str(left) if left is not None else cparts[0]
            if " " in left_s:
                left_s = f"({left_s})"
            cond = f"{left_s} {self._CHAIN_PASS_OP[check_mn]} {cparts[1]}"
            return {"lines": lines, "cond": cond, "pass": pass_imm, "fail": fail_imm}

        # unconditional body: pass value from the store itself or the most
        # recent `mov reg, imm` feeding it
        store = core[store_idx]
        pass_imm = self._imm_val(store["op_str"].split(",", 1)[1])
        if pass_imm is None:
            src_reg = store["op_str"].split(",", 1)[1].strip().lower()
            for j in range(store_idx - 1, -1, -1):
                if core[j]["mnemonic"].lower() in ("mov", "movabs") and "," in core[j]["op_str"]:
                    dst, src = [p.strip() for p in core[j]["op_str"].split(",", 1)]
                    if dst.lower() == src_reg:
                        pass_imm = self._imm_val(src)
                        break
        if pass_imm is None:
            return None
        render_slice = core[:store_idx]
        lines, _regs = self._render_chain_insns(render_slice, var_by_off, known_calls, call_map)
        if lines is None:
            return None
        return {"lines": lines, "cond": None, "pass": pass_imm, "fail": None}

    def _render_chain_insns(self, slc, var_by_off, known_calls, call_map):
        """Render a dispatcher chain body slice to C statement lines.

        Tracks register expressions the same way the parity prover does so
        checks resolve to stack-variable comparisons. Returns (lines, regs);
        (None, None) if an insn cannot be represented safely.
        """

        def strip_size(tok: str) -> str:
            return re.sub(r"^(byte|word|dword|qword)\s+ptr\s+", "", tok.strip(), flags=re.IGNORECASE).strip()

        regs: dict = {}
        lines: list = []
        for insn in slc:
            mn = insn["mnemonic"].lower().replace("notrack", "").strip()
            ops = insn["op_str"]
            parts = [p.strip() for p in ops.split(",")] if "," in ops else [ops.strip()]
            dlow = parts[0].lower() if parts else ""

            def operand(tok: str):
                tok = strip_size(tok)
                m = self._STATE_MEM_RE.match(tok)
                if m:
                    off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                    v = var_by_off.get(-off)
                    return Expr.var(v.get("suggested", v["name"])) if v else None
                if re.match(r"^[er]?[a-z]{1,3}[0-9]?$", tok, re.IGNORECASE):
                    if tok.lower() in regs:
                        return regs[tok.lower()]
                    al = _REG_ALIAS.get(tok.lower())
                    if al and al in regs:
                        return regs[al]
                    sub = self._SUBREG_PARENT.get(tok.lower())
                    if sub:
                        parent = regs.get(sub) or regs.get(_REG_ALIAS.get(sub, ""))
                        if parent is not None:
                            mask = 0xFFFF if tok.lower() in ("ax", "bx", "cx", "dx", "si", "di") else 0xFF
                            return Expr.and_(parent, Expr.const(mask))
                    return None
                iv = self._imm_val(tok)
                return Expr.const(iv) if iv is not None else None

            def reg_value(name: str):
                for key in (name, _REG_ALIAS.get(name, "")):
                    if key and key in regs:
                        return regs[key]
                return None

            try:
                if mn in ("mov", "movabs") and len(parts) == 2:
                    m = self._STATE_MEM_RE.match(strip_size(parts[0]))
                    if m:  # stack store: the only visible assignment
                        off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
                        v = var_by_off.get(-off)
                        e = operand(parts[1])
                        if v is None or e is None:
                            lines.append(f"/* {mn} {ops} */;")
                            continue
                        lines.append(f"{v.get('suggested', v['name'])} = {_expr_str(e)};")
                        continue
                    e = operand(parts[1])
                    self._prover_kill(regs, dlow)
                    if e is not None:
                        regs[dlow] = e
                    continue
                if mn in ("movzx", "movsx", "movsxd") and len(parts) == 2:
                    e = operand(parts[1])
                    self._prover_kill(regs, dlow)
                    if e is not None:
                        regs[dlow] = e
                    continue
                if mn in ("add", "sub", "xor", "and", "or", "imul", "mul", "shl", "shr") and len(parts) == 2:
                    a = reg_value(dlow)
                    b = operand(parts[1])
                    e = None
                    if a is not None and b is not None:
                        if mn == "add":
                            e = Expr.add(a, b)
                        elif mn == "sub":
                            e = Expr.sub(a, b)
                        elif mn == "xor":
                            e = Expr.xor(a, b)
                        elif mn == "and":
                            e = Expr.and_(a, b)
                        elif mn == "or":
                            e = Expr.or_(a, b)
                        elif mn in ("imul", "mul"):
                            e = Expr.mul(a, b)
                        else:
                            e = Expr.shift(a, b, right=(mn == "shr"))
                    self._prover_kill(regs, dlow)
                    if e is not None:
                        regs[dlow] = e
                    continue
                if mn == "lea" and len(parts) == 2:
                    self._prover_kill(regs, dlow)
                    continue
                if mn in ("cmp", "cmpq", "test", "testq"):
                    continue  # consumed by the check condition
                if mn in ("call", "callq"):
                    taddr = _parse_hex(ops.strip())
                    name = call_map.get(insn["address"]) or (known_calls.get(taddr, f"sub_{taddr:x}") if taddr else "")
                    if name:
                        lines.append(f"{name}();")
                    else:
                        lines.append(f"/* call {ops} */;")
                    regs.clear()
                    continue
                lines.append(f"/* {mn} {ops} */;")
            except Exception:
                return None, None
        return lines, regs

    def _chain_operand(self, tok: str, regs: dict, var_by_off: dict):
        """Resolve a cmp operand with a chain-body register state."""

        def strip_size(t: str) -> str:
            return re.sub(r"^(byte|word|dword|qword)\s+ptr\s+", "", t.strip(), flags=re.IGNORECASE).strip()

        tok = strip_size(tok)
        m = self._STATE_MEM_RE.match(tok)
        if m:
            off = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
            v = var_by_off.get(-off)
            return Expr.var(v.get("suggested", v["name"])) if v else None
        if re.match(r"^[er]?[a-z]{1,3}[0-9]?$", tok, re.IGNORECASE):
            for key in (tok.lower(), _REG_ALIAS.get(tok.lower(), "")):
                if key and key in regs:
                    return regs[key]
            sub = self._SUBREG_PARENT.get(tok.lower())
            if sub:
                for key in (sub, _REG_ALIAS.get(sub, "")):
                    if key and key in regs:
                        return Expr.and_(regs[key], Expr.const(0xFF))
        return None

    def decompile_function(
        self,
        analysis: dict,
        known_calls: dict[int, str] | None = None,
        string_map: dict[int, str] | None = None,
        func_name: str | None = None,
        read_mem=None,
    ) -> str:
        """Decompile to pseudo-C.

        `read_mem` (optional callable `(vaddr, size) -> bytes | None`) lets the
        decompiler resolve data outside the sliced function bytes. Only the
        flattened-dispatcher recovery (samples/control_flow_flattening)
        uses it, to read a gcc jump table from .rodata; callers that don't pass
        it get byte-identical output to the pre-flattened-recovery decompiler.
        """
        if known_calls is None:
            known_calls = {}
        if string_map is None:
            string_map = {}

        insns = analysis.get("insns", [])
        sv_raw = {v["offset"]: v for v in analysis.get("stack_vars", [])}
        calls_list = analysis.get("calls", [])
        stack_frame = analysis.get("stack_frame", 0)
        address = analysis.get("address", 0)

        # Flattened-CFG recovery: needs the jump table bytes, so it
        # only ever runs when the caller supplies binary access. It returns
        # None unless the full dispatcher pattern matches.
        if callable(read_mem):
            flat = self._recover_flattened_dispatcher(analysis, known_calls, read_mem, func_name)
            if flat:
                return flat

        # Opaque-predicate resolution (samples/opaque_predicates):
        # skip never-executed insns and replace tautology-guarded branches by
        # their provable verdict. Empty on ordinary binaries -> unchanged.
        dead_ranges = analysis.get("dead_ranges") or []
        verdicts = analysis.get("branch_verdicts") or {}
        dead_addrs = set()
        for dr_s, dr_e in dead_ranges:
            for i in insns:
                if dr_s <= i["address"] < dr_e:
                    dead_addrs.add(i["address"])

        call_map = {c["from"]: c.get("name", "") for c in calls_list}

        ops20 = "".join(i["op_str"] for i in insns[:20])
        is_64 = "rsp" in ops20 or "rbp" in ops20

        var_by_name = {}
        for v in analysis.get("stack_vars", []):
            var_by_name[v["name"]] = v.get("suggested", v["name"])
            var_by_name[v.get("suggested", v["name"])] = v.get("suggested", v["name"])

        var_by_off = {}
        for v in analysis.get("stack_vars", []):
            var_by_off[v["offset"]] = v

        jump_targets = set()
        for insn in insns:
            try:
                tok = insn["op_str"].strip()
                if tok.startswith("0x") or tok.startswith("-0x"):
                    target = int(tok, 16)
                    if insn["mnemonic"].lower() in self.BRANCH_MNEMONICS | {"jmp"}:
                        jump_targets.add(target)
            except (ValueError, AttributeError):
                pass

        func_name = func_name or f"func_{address:x}"
        lines = []

        params = self._detect_params(insns, sv_raw, is_64)
        lines.append(f"// {func_name} @ {hex(address)}")
        if stack_frame:
            lines.append(f"// Stack frame: {stack_frame} bytes")
        has_retval = False
        for i in insns:
            if i["mnemonic"].lower() in ("mov", "movabs") and "," in i["op_str"]:
                dst = i["op_str"].split(",")[0].strip().lower()
                if dst in ("eax", "rax"):
                    has_retval = True
        if not has_retval:
            for i in insns:
                if i["mnemonic"].lower() == "xor" and "," in i["op_str"]:
                    parts = [p.strip().lower() for p in i["op_str"].split(",")]
                    if len(parts) == 2 and parts[0] == parts[1] and parts[0] in ("eax", "rax"):
                        has_retval = True
                        break
        ret_type = "int" if has_retval else "void"
        if has_retval:
            for i in reversed(insns):
                mn = i["mnemonic"].lower()
                if mn in ("ret", "retq", "retn", "retf", "leave", "leaveq", "nop", "endbr64", "endbr32"):
                    continue
                if mn == "call":
                    break
                if mn in ("mov", "movabs") and "," in i["op_str"]:
                    dst = i["op_str"].split(",")[0].strip().lower()
                    if dst in ("rax", "eax"):
                        src = i["op_str"].split(",", 1)[1].strip()
                        m = re.match(r"\[rbp\s*-\s*(0x[0-9a-fA-F]+|\d+)\]", src, re.IGNORECASE)
                        if m:
                            try:
                                off_str = m.group(1)
                                off = -int(off_str, 16) if off_str.startswith("0x") else -int(off_str)
                                v = sv_raw.get(off)
                                if v:
                                    ctype = self._guess_var_type(v, insns)
                                    if ctype != "int":
                                        ret_type = ctype
                            except ValueError:  # pragma: no cover - regex only matches 0x-hex or decimal
                                pass
                        break
                break
        if params:
            lines.append(f"{ret_type} {func_name}({params})")
        else:
            lines.append(f"{ret_type} {func_name}(void)")
        lines.append("{")

        if analysis.get("stack_vars"):
            lines.append("")
            for v in sorted(analysis["stack_vars"], key=lambda x: x["offset"]):
                ctype = self._guess_var_type(v, insns)
                vname = v.get("suggested", v["name"])
                if vname != v["name"]:
                    lines.append(f"    {ctype} {vname};    // {v['name']}")
                else:
                    lines.append(f"    {ctype} {vname};")
            lines.append("")

        regs: dict[str, str] = {}
        mem_state = SSAMemory()

        def _resolve_op(op: str) -> str:
            op = op.strip()
            rv = _reg_lookup(op, regs)
            if rv is not None:
                return rv
            vname = _resolve_mem_ref(op, var_by_off)
            if vname is not None:
                return vname
            if op.startswith("0x"):
                val = _parse_hex(op)
                if val is not None:
                    if val in string_map:
                        return string_map[val]
                    return str(val) if val < 256 else hex(val)
            return op

        call_arg_ranges = set()
        arg_reg_names = ("rdi", "rsi", "rdx", "rcx", "r8", "r9", "edi", "esi", "edx", "ecx", "r8d", "r9d")
        for idx in range(len(insns)):
            if insns[idx]["mnemonic"].lower() in ("call", "callq"):
                start = max(0, idx - 15)
                for j in range(start, idx):
                    jmn = insns[j]["mnemonic"].lower()
                    jops = insns[j]["op_str"]
                    if jmn in ("push", "xor", "lea"):
                        call_arg_ranges.add(j)
                    elif jmn == "mov" and "," in jops:
                        dst = jops.split(",")[0].strip().lower()
                        is_arg_reg = any(dst.startswith(a) for a in arg_reg_names)
                        is_stack = bool(re.search(r"\[e?sp|rsp|e?bp|rbp\]", dst))
                        if is_arg_reg or is_stack:
                            call_arg_ranges.add(j)

        prologue_skip = 0
        for insn in insns[:6]:
            mn_l = insn["mnemonic"].lower()
            ops = insn["op_str"].strip()
            if mn_l in ("push", "nop") and ops in ("ebp", "rbp", "edi", "rdi"):
                prologue_skip += 1
            elif mn_l == "mov" and (ops.startswith("rbp, rsp") or ops.startswith("ebp, esp")):
                prologue_skip += 1
            elif mn_l in ("sub", "subq") and (ops.startswith("esp,") or ops.startswith("rsp,")):
                prologue_skip += 1
            elif mn_l in ("and", "andq") and (ops.startswith("esp,") or ops.startswith("rsp,")):
                prologue_skip += 1
            elif mn_l in ("endbr64", "endbr32"):
                prologue_skip += 1
            else:
                break

        idx = 0
        while idx < len(insns):
            insn = insns[idx]
            addr = insn["address"]
            mn = insn["mnemonic"].lower()
            ops = insn["op_str"]

            if addr in dead_addrs:
                idx += 1
                continue

            if idx < prologue_skip:
                self._update_reg_state(insn, regs, var_by_off, is_64, mem_state)
                idx += 1
                continue

            if idx in call_arg_ranges:
                self._update_reg_state(insn, regs, var_by_off, is_64, mem_state)
                idx += 1
                continue

            if addr in jump_targets:
                lines.append("")
                lines.append(f"  L_{addr:x}:")

            if mn in ("call", "callq"):
                target_name = call_map.get(addr, "")
                if not target_name:
                    try:
                        t = int(ops.strip(), 16)
                        target_name = known_calls.get(t, f"sub_{t:x}")
                    except ValueError:
                        target_name = ops
                if "@@" in target_name:
                    target_name = target_name.split("@@")[0]
                elif "@" in target_name:
                    target_name = target_name.split("@")[0]
                args = self._get_call_args(insns, regs, var_by_off, _resolve_op, idx)
                ret_var = ""
                if idx + 1 < len(insns):
                    next_insn = insns[idx + 1]
                    nm = next_insn["mnemonic"].lower()
                    if nm == "mov" and "," in next_insn["op_str"]:
                        parts = [p.strip() for p in next_insn["op_str"].split(",", 1)]
                        src = parts[1].lower()
                        if src in ("eax", "rax"):
                            m = re.search(
                                r"\[(e?bp|rbp|e?sp|rsp)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", parts[0], re.IGNORECASE
                            )
                            if m:
                                base = m.group(1).lower()
                                sign = 1 if m.group(2) == "+" else -1
                                try:
                                    off_str = m.group(3)
                                    off = sign * (int(off_str, 16) if off_str.startswith("0x") else int(off_str))
                                except ValueError:  # pragma: no cover - regex only matches 0x-hex or decimal
                                    off = 0
                                if base in ("rsp", "esp", "rbp", "ebp", "sp", "bp"):
                                    vinfo = var_by_off.get(off)
                                    if vinfo:
                                        ret_var = vinfo.get("suggested", vinfo["name"])
                if ret_var:
                    if args:
                        lines.append(f"    {ret_var} = {target_name}({', '.join(args)});")
                    else:
                        lines.append(f"    {ret_var} = {target_name}();")
                    regs["rax"] = Expr.var(ret_var)
                    self._update_reg_state(next_insn, regs, var_by_off, is_64, mem_state)
                    idx += 2
                else:
                    if args:
                        lines.append(f"    {target_name}({', '.join(args)});")
                    else:
                        lines.append(f"    {target_name}();")
                    idx += 1
                if target_name:
                    lines.append("")
                self._clear_caller_regs(regs, is_64)
                continue

            if mn in self.RET_MNEMONICS:
                ret_val = regs.get("eax") or regs.get("rax", "")
                if ret_val:
                    if isinstance(ret_val, Expr):
                        ret_val = _expr_str(ret_val)
                    lines.append(f"    return {ret_val};")
                else:
                    lines.append("    return;")
                break

            if mn in self.BRANCH_MNEMONICS and mn != "jmp":
                if addr in verdicts:
                    # provable tautology guard (opaque_predicates): emit the
                    # verdict instead of an if-goto on unresolvable regs
                    if verdicts[addr]:
                        try:
                            t_v = int(ops.strip(), 16)
                            lines.append(
                                f"    goto L_{t_v:x};  // opaque predicate: provably true, dead fallthrough pruned"
                            )
                        except ValueError:  # pragma: no cover - defensive net
                            # verdict targets are hex-validated by
                            # _find_dead_tautology_ranges (engine.py:663-668),
                            # so this re-parse of the same op_str cannot fail
                            pass
                    else:
                        lines.append("    // opaque predicate: provably false, dead branch pruned")
                    idx += 1
                    continue
                try:
                    target = int(ops.strip(), 16)
                    cond = ""
                    for j in range(max(0, idx - 4), idx):
                        jmn = insns[j]["mnemonic"].lower()
                        if jmn in ("cmp", "test", "cmpq", "testq"):
                            cond = insns[j]["op_str"]
                            break
                    op_l = _resolve_op(cond.split(",")[0].strip()) if cond and "," in cond else ""
                    op_r = _resolve_op(cond.split(",")[1].strip()) if cond and "," in cond else ""
                    c_op_map = {
                        "je": "==",
                        "jz": "==",
                        "jne": "!=",
                        "jnz": "!=",
                        "jg": ">",
                        "jge": ">=",
                        "jl": "<",
                        "jle": "<=",
                        "ja": ">",
                        "jae": ">=",
                        "jb": "<",
                        "jbe": "<=",
                        "js": "< 0",
                        "jns": ">= 0",
                    }
                    inv_c_op = {
                        "==": "!=",
                        "!=": "==",
                        ">": "<=",
                        ">=": "<",
                        "<": ">=",
                        "<=": ">",
                        "< 0": ">= 0",
                        ">= 0": "< 0",
                    }
                    c_op = c_op_map.get(mn, "")
                    inverted = False
                    next_idx = idx + 1
                    skipped_reg_setup = []
                    while next_idx < len(insns):
                        nxt = insns[next_idx]
                        nxt_mn = nxt["mnemonic"].lower()
                        nxt_ops = nxt["op_str"]
                        if nxt_mn in ("nop", "endbr64", "endbr32"):
                            next_idx += 1
                            continue
                        if nxt_mn in ("mov", "movabs", "xor") and "," in nxt_ops:
                            dst = nxt_ops.split(",")[0].strip().lower()
                            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                                skipped_reg_setup.append(nxt)
                                next_idx += 1
                                continue
                        break
                    if (
                        next_idx < len(insns)
                        and insns[next_idx]["mnemonic"].lower() == "jmp"
                        and c_op
                        and inv_c_op.get(c_op)
                    ):
                        try:
                            jmp_target = int(insns[next_idx]["op_str"].strip(), 16)
                            inv_op = inv_c_op[c_op]
                            lines.append(f"    if ({op_l} {inv_op} {op_r}) goto L_{jmp_target:x};")
                            inverted = True
                            for si in skipped_reg_setup:
                                self._update_reg_state(si, regs, var_by_off, is_64, mem_state)
                            idx = next_idx + 1
                        except ValueError:
                            pass
                    if not inverted:
                        if cond and c_op:
                            lines.append(f"    if ({op_l} {c_op} {op_r}) goto L_{target:x};")
                        else:
                            lines.append(f"    if (unlikely) goto L_{target:x};")
                except ValueError:
                    lines.append(f"    /* {insn['mnemonic']} {ops} */")
                idx += 1
                continue

            if mn == "jmp":
                try:
                    target = int(ops.strip(), 16)
                    is_fallthrough = idx + 1 < len(insns) and insns[idx + 1]["address"] == target
                    if not is_fallthrough:
                        lines.append(f"    goto L_{target:x};")
                except ValueError:
                    lines.append(f"    /* jmp {ops} */")
                idx += 1
                continue

            if mn in ("nop", "nopq", "leave", "leaveq", "endbr64", "endbr32", "cmp", "cmpq", "test", "testq"):
                self._update_reg_state(insn, regs, var_by_off, is_64, mem_state)
                idx += 1
                continue

            idiom = self._match_strlen_idiom(insns, idx)
            if idiom:
                skip, c_code = idiom
                lines.append(f"    {c_code};")
                for k in range(idx, min(idx + skip, len(insns))):
                    self._update_reg_state(insns[k], regs, var_by_off, is_64, mem_state)
                idx += skip
                continue

            idiom = self._match_memcmp_idiom(insns, idx, regs)
            if idiom:
                skip, c_code = idiom
                lines.append(f"    {c_code};")
                for k in range(idx, min(idx + skip, len(insns))):
                    self._update_reg_state(insns[k], regs, var_by_off, is_64, mem_state)
                idx += skip
                continue

            c_line = self._insn_to_c(insn, regs, var_by_name, var_by_off, is_64, string_map)
            if c_line:
                lines.append(f"    {c_line};")

            self._update_reg_state(insn, regs, var_by_off, is_64, mem_state)
            idx += 1

        lines.append("}")

        body = "\n".join(lines)
        import re as _re

        for m in _re.finditer(r"^(\s{4}\w+\s+\w+;\s*(?://.*)?)$", body, _re.MULTILINE):
            decl_line = m.group(1)
            body_without_decl = body.replace(decl_line, "", 1)
            body_without_decl = body_without_decl.replace("\n\n\n", "\n\n")
            decl_name = decl_line.split()[1].rstrip(";")
            if decl_name not in body_without_decl:
                body = body_without_decl
        body = body.replace("{\n\n", "{\n").replace("\n\n\n", "\n\n")

        return body

    def _get_call_args(self, insns: list, regs: dict, var_by_off: dict, resolve_op, idx: int) -> list:
        args = []
        arg_regs_64 = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
        arg_regs_32 = ["edi", "esi", "edx", "ecx", "r8d", "r9d"]
        reg32_to_64 = dict(zip(arg_regs_32, arg_regs_64, strict=True))
        arg_vals = {}
        for j in range(idx - 1, max(0, idx - 12) - 1, -1):
            jmn = insns[j]["mnemonic"].lower()
            jops = insns[j]["op_str"]
            if jmn in ("call", "callq"):
                break
            if jmn == "mov" and "," in jops:
                parts = [p.strip() for p in jops.split(",", 1)]
                dst = parts[0].lower()
                if not (dst.startswith("r") or dst.startswith("e")):
                    continue
                dst64 = reg32_to_64.get(dst, dst)
                if dst64 in arg_regs_64 and dst64 not in arg_vals:
                    arg_vals[dst64] = resolve_op(parts[1])
        for j in range(idx - 1, max(0, idx - 12) - 1, -1):
            if insns[j]["mnemonic"].lower() in ("call", "callq"):
                break
            if insns[j]["mnemonic"].lower() == "xor" and "," in insns[j]["op_str"]:
                parts = [p.strip().lower() for p in insns[j]["op_str"].split(",")]
                if len(parts) == 2 and parts[0] == parts[1]:
                    r = parts[0]
                    r64 = reg32_to_64.get(r, r)
                    if r64 in arg_regs_64 and r64 not in arg_vals:
                        arg_vals[r64] = "0"
        if arg_vals:
            for r in arg_regs_64:
                if r in arg_vals:
                    args.append(arg_vals[r])
                elif r in regs:
                    rv = regs[r]
                    if isinstance(rv, Expr):
                        rv = _expr_str(rv)
                    args.append(rv)
                else:
                    r32 = [k for k, v in reg32_to_64.items() if v == r]
                    if r32 and r32[0] in regs:
                        rv = regs[r32[0]]
                        if isinstance(rv, Expr):
                            rv = _expr_str(rv)
                        args.append(rv)
                    else:
                        break
        write_order = []
        stack_args = {}
        for j in range(idx - 1, max(0, idx - 6) - 1, -1):
            jmn = insns[j]["mnemonic"].lower()
            jops = insns[j]["op_str"]
            if jmn in ("call", "callq"):
                break
            if jmn == "push":
                push_val = jops.strip()
                if push_val in (
                    "ebp",
                    "rbp",
                    "r15",
                    "r14",
                    "r13",
                    "r12",
                    "rbx",
                    "edi",
                    "rdi",
                    "rsi",
                    "rdx",
                    "rcx",
                    "r8",
                    "r9",
                ):
                    continue
                arg_idx = len(stack_args)
                val = resolve_op(push_val)
                if arg_idx not in stack_args:
                    write_order.append(arg_idx)
                stack_args[arg_idx] = val
            elif jmn == "mov" and "," in jops:
                parts = [p.strip() for p in jops.split(",", 1)]
                dst = parts[0]
                m = re.search(r"\[(e?sp|rsp)(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\]", dst, re.IGNORECASE)
                if m:
                    off_str = m.group(2)
                    if off_str is None:
                        off_val = 0
                    elif off_str.startswith("0x"):
                        off_val = _parse_hex(off_str)
                        if off_val is None:  # pragma: no cover - regex already matched 0x-hex digits
                            continue
                    else:
                        off_val = int(off_str)
                    if off_val > 20:
                        continue
                    arg_idx = off_val // 4
                    val = resolve_op(parts[1])
                    if arg_idx not in stack_args:
                        write_order.append(arg_idx)
                    stack_args[arg_idx] = val
        if not args and stack_args:
            if 0 in stack_args and any(k > 0 for k in stack_args):
                try:
                    pos_0 = write_order.index(0)
                    pos_pos = next(i for i, k in enumerate(write_order) if k > 0)
                    if pos_0 > pos_pos:
                        del stack_args[0]
                except (ValueError, StopIteration):  # pragma: no cover - guards already ensure 0 and a k>0 are present
                    pass
            max_idx = max(stack_args.keys()) + 1 if stack_args else 0
            for k in range(max_idx):
                if k in stack_args:
                    args.append(stack_args[k])
        return args

    def _suggest_var_names(self, stack_vars: dict):
        taken = set()
        for key in sorted(stack_vars, key=lambda k: (str(stack_vars[k].get("offset", 0)), str(k))):
            var = stack_vars[key]
            funcs = var.get("used_by_funcs", set())
            result_of = var.get("result_of", "")
            suggested = key
            if "malloc" in result_of or "calloc" in result_of or "realloc" in result_of:
                suggested = "heap_ptr"
            elif result_of:
                suggested = result_of.split("@@")[0].lower() + "_res"
            elif any("scanf" in f or "gets" in f or "read" in f for f in funcs):
                suggested = "input_buf"
            elif any("printf" in f for f in funcs):
                suggested = "print_arg"
            elif any("strcpy" in f or "memcpy" in f for f in funcs):
                suggested = "src_buf" if "src" in key else "dst_buf"
            elif any("system" in f or "exec" in f for f in funcs):
                suggested = "cmd_str"
            elif any("malloc" in f for f in funcs):
                suggested = "size_arg"
            elif any("free" in f for f in funcs):
                suggested = "heap_ptr"
            if suggested != key and suggested in taken:
                n = 2
                while f"{suggested}_{n}" in taken:
                    n += 1
                suggested = f"{suggested}_{n}"
            taken.add(suggested)
            var["suggested"] = suggested

    @staticmethod
    def _detect_params(insns: list, stack_vars: dict, is_64: bool) -> str:
        params = []
        if not is_64:
            seen = set()
            for insn in insns:
                ops = insn["op_str"]
                m = re.findall(r"\[ebp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]", ops, re.IGNORECASE)
                for off_str in m:
                    if off_str not in seen:
                        seen.add(off_str)
                        off = int(off_str, 16) if off_str.startswith("0x") else int(off_str)
                        idx = (off - 4) // 4
                        params.append((idx, f"arg_{idx}"))
        if params:
            params.sort()
            return ", ".join(f"int arg_{p[0]}" for p in params)
        return ""

    @staticmethod
    def _guess_var_type(var: dict, insns: list) -> str:
        suggested = var.get("suggested", var["name"])
        accesses = var.get("accesses", [])
        used_by = var.get("used_by_funcs", set())
        func_type_map = {
            "strlen": "char*",
            "strcpy": "char*",
            "strcat": "char*",
            "printf": "char*",
            "puts": "char*",
            "gets": "char*",
            "fgets": "char*",
            "read": "char*",
            "write": "char*",
            "send": "char*",
            "recv": "char*",
            "free": "void*",
            "malloc": "size_t",
            "memcpy": "void*",
            "memset": "void*",
            "memmove": "void*",
            "open": "char*",
            "fopen": "char*",
        }
        for func_key, ftype in func_type_map.items():
            if any(func_key in f for f in used_by):
                return ftype
        for a in accesses:
            if a.get("mnemonic", "").lower() == "lea":
                return "char*"
        access_sizes = set()
        for a in accesses:
            ctx = a.get("context", "")
            if "dword ptr" in ctx:
                access_sizes.add(8)
            elif "qword ptr" in ctx:
                access_sizes.add(64)
            elif "word ptr" in ctx:
                access_sizes.add(16)
            elif "byte ptr" in ctx:
                access_sizes.add(8)
        if 64 in access_sizes:
            return "long"
        if any(kw in suggested for kw in ("ptr", "buf", "str", "arg", "src", "dst")):
            return "char*"
        return "int"

    @staticmethod
    def _insn_to_c(
        insn: dict, regs: dict, var_by_name: dict, var_by_off: dict, is_64: bool, string_map: dict | None = None
    ) -> str:
        if string_map is None:
            string_map = {}
        mn = insn["mnemonic"].lower()
        ops = insn["op_str"]

        def _r(op: str) -> str:
            op = op.strip()
            rv = _reg_lookup(op, regs)
            if rv is not None:
                return rv
            vname = _resolve_mem_ref(op, var_by_off)
            if vname is not None:
                return vname
            m = _SIMPLE_MEM_RE.search(op)
            if m:
                inner = m.group(1)
                rv = _reg_lookup(inner, regs)
                if rv is not None:
                    return f"*({rv})"
                return f"*{inner}"
            if op.startswith("0x"):
                val = _parse_hex(op)
                if val is not None:
                    if val in string_map:
                        return string_map[val]
                    return str(val) if val < 256 else hex(val)
            return op

        def _access_width(dst_op: str) -> int:
            m = re.match(r"\s*(byte|word|dword|qword)\s+ptr\s+", dst_op, re.IGNORECASE)
            return _SIZE_PREFIX.get(m.group(1).lower(), 0) if m else 0

        def _fmt_val(val_str: str, width: int) -> str:
            if width == 1:
                try:
                    v = int(val_str)
                    if 32 <= v < 127:
                        return repr(chr(v))
                except (ValueError, TypeError):
                    pass
            return val_str

        if mn == "movsxd" and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            src = parts[1]
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                return ""

        if mn in ("mov", "movabs") and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            src = parts[1]
            aw = _access_width(dst)
            m_ptr = re.search(r"\[([a-z0-9]+(?:\s*\+\s*[a-z0-9]+)?)\]\s*$", dst, re.IGNORECASE)
            m_off = re.search(r"\[([a-z]+)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", dst, re.IGNORECASE)
            if m_off:
                base = m_off.group(1).lower()
                sign = 1 if m_off.group(2) == "+" else -1
                try:
                    off_str = m_off.group(3)
                    off = sign * (int(off_str, 16) if off_str.startswith("0x") else int(off_str))
                except ValueError:  # pragma: no cover - regex only matches 0x-hex or decimal
                    return f"memory[{dst}] = {_fmt_val(_r(src), aw)}"
                if base in ("rsp", "esp", "rbp", "ebp", "sp", "bp"):
                    vinfo = var_by_off.get(off)
                    if vinfo:
                        vname = vinfo.get("suggested", vinfo["name"])
                        rv = _r(src)
                        if rv == vname:
                            return ""
                        return f"{vname} = {_fmt_val(rv, aw)}"
                    return f"STACK_{hex(off)} = {_fmt_val(_r(src), aw)}"
                alias = _resolve_alias_from_reg(base, regs)
                if alias is not None:
                    alias_name, alias_off = alias
                    merged_off = alias_off + off
                    if alias_name in ("rbp", "rsp", "ebp", "esp", "bp", "sp"):
                        vinfo = var_by_off.get(merged_off)
                        if vinfo:
                            vname = vinfo.get("suggested", vinfo["name"])
                            return f"{vname} = {_fmt_val(_r(src), aw)}"
                    return f"{alias_name}[{merged_off}] = {_fmt_val(_r(src), aw)}"
                rv = _reg_lookup(base, regs)
                ptr_name = rv if rv is not None else base
                return f"{ptr_name}[{off}] = {_fmt_val(_r(src), aw)}"
            if m_ptr:
                ptr_raw = m_ptr.group(1).strip()
                alias = _resolve_alias_from_reg(ptr_raw, regs)
                if alias is not None:
                    alias_name, alias_off = alias
                    if alias_name in ("rbp", "rsp", "ebp", "esp", "bp", "sp"):
                        vinfo = var_by_off.get(alias_off)
                        if vinfo:
                            vname = vinfo.get("suggested", vinfo["name"])
                            return f"{vname} = {_fmt_val(_r(src), aw)}"
                    return f"{alias_name}[{alias_off}] = {_fmt_val(_r(src), aw)}"
                if ptr_raw in regs and isinstance(regs[ptr_raw], Expr):
                    ptr_expr = _expr_str(regs[ptr_raw])
                else:
                    rv = _reg_lookup(ptr_raw, regs)
                    ptr_expr = rv if rv is not None else ptr_raw
                return f"*{ptr_expr} = {_fmt_val(_r(src), aw)}"
            if dst in regs or re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                return ""
            return f"{dst} = {_fmt_val(_r(src), aw)}"

        if mn == "lea" and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            src = parts[1]
            if src in regs:
                return f"{dst} = {regs[src]}"
            m = re.search(r"\[([a-z]+)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", src, re.IGNORECASE)
            if m:
                base = m.group(1).lower()
                sign = 1 if m.group(2) == "+" else -1
                try:
                    off_str = m.group(3)
                    off = sign * (int(off_str, 16) if off_str.startswith("0x") else int(off_str))
                except ValueError:  # pragma: no cover - regex only matches 0x-hex or decimal
                    return f"{dst} = &({src})"
                vinfo = var_by_off.get(off)
                if vinfo:
                    vname = vinfo.get("suggested", vinfo["name"])
                    return f"{dst} = &{vname}"
            return f"{dst} = {src}"

        if mn == "xor" and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and parts[0] == parts[1]:
                return f"{parts[0]} = 0"

        if mn in ("add", "sub") and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            if re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                return ""
            op = "+=" if mn == "add" else "-="
            return f"{parts[0]} {op} {_r(parts[1])}"

        if mn == "inc" and re.match(r"^[er]?[a-z0-9]+$", ops.strip(), re.IGNORECASE):
            return ""
        if mn == "dec" and re.match(r"^[er]?[a-z0-9]+$", ops.strip(), re.IGNORECASE):
            return ""
        if mn == "inc":
            return f"{_r(ops)}++"
        if mn == "dec":
            return f"{_r(ops)}--"

        if mn == "neg" and re.match(r"^[er]?[a-z0-9]+$", ops.strip(), re.IGNORECASE):
            return ""
        if mn == "not" and re.match(r"^[er]?[a-z0-9]+$", ops.strip(), re.IGNORECASE):
            return ""

        if mn in ("and", "or") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and parts[0] == parts[1] and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                return ""
            op_sym = "&=" if mn == "and" else "|="
            return f"{parts[0]} {op_sym} {_r(parts[1])}"

        if mn in ("shl", "sal") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                return f"{parts[0]} <<= {_r(parts[1])}"

        if mn in ("shr", "sar") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                return f"{parts[0]} >>= {_r(parts[1])}"

        if mn == "push":
            return ""
        if mn == "pop":
            return f"{ops} = pop()"

        if mn == "nop":
            return ""

        return f"/* {insn['mnemonic']} {ops} */"

    @staticmethod
    def _update_reg_state(insn: dict, regs: dict, var_by_off: dict, is_64: bool, mem_state: "SSAMemory | None" = None):
        mn = insn["mnemonic"].lower()
        ops = insn["op_str"]

        def _op_expr(op: str):
            op = op.strip()
            if mem_state is not None:
                cached = mem_state.load(op)
                if cached is not None:
                    return cached
            vname = _resolve_mem_ref(op, var_by_off)
            if vname is not None:
                return Expr.var(vname)
            if op in regs and isinstance(regs[op], Expr):
                return regs[op]
            alias = _REG_ALIAS.get(op)
            if alias and alias in regs and isinstance(regs[alias], Expr):
                return regs[alias]
            if op.startswith("0x"):
                val = _parse_hex(op)
                if val is not None:
                    return Expr.const(val)
            try:
                return Expr.const(int(op, 0))
            except (ValueError, TypeError):
                pass
            if re.match(r"^[er]?[a-z][a-z0-9]*$", op, re.IGNORECASE):
                return Expr.var(op)
            return Expr.var(op)

        if mn in ("mov", "movabs", "movsxd") and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            src = parts[1]
            if mem_state is not None:
                mem_state.store(dst, src if re.match(r"^[er]?[a-z0-9]+$", src, re.IGNORECASE) else "", regs)
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE) and not dst.startswith("["):
                regs[dst] = _op_expr(src)
                return

        if mn == "lea" and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                regs[dst] = _op_expr(parts[1])
                return

        if mn == "xor" and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and parts[0] == parts[1] and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                regs[parts[0]] = Expr.const(0)
                return

        if mn in ("add", "sub") and "," in ops:
            parts = [p.strip() for p in ops.split(",", 1)]
            dst = parts[0]
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                old = regs.get(dst)
                if isinstance(old, Expr):
                    src_expr = _op_expr(parts[1])
                    regs[dst] = Expr.add(old, src_expr) if mn == "add" else Expr.sub(old, src_expr)
                else:
                    regs.pop(dst, None)
                return
            regs.pop(dst, None)
            return

        if mn == "inc":
            dst = ops.strip()
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                old = regs.get(dst)
                if isinstance(old, Expr):
                    regs[dst] = Expr.add(old, Expr.const(1))
                else:
                    regs.pop(dst, None)
            return

        if mn == "dec":
            dst = ops.strip()
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                old = regs.get(dst)
                if isinstance(old, Expr):
                    regs[dst] = Expr.sub(old, Expr.const(1))
                else:
                    regs.pop(dst, None)
            return

        if mn in ("shl", "sal") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                dst = parts[0]
                shift_val = _parse_hex(parts[1])
                if shift_val is not None:
                    old = regs.get(dst)
                    if isinstance(old, Expr):
                        regs[dst] = Expr.mul(old, Expr.const(1 << shift_val))
                        return
                regs.pop(dst, None)
            return

        if mn in ("shr", "sar") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and re.match(r"^[er]?[a-z0-9]+$", parts[0], re.IGNORECASE):
                regs.pop(parts[0], None)
            return

        if mn in ("and", "or", "mul", "imul", "div", "idiv") and "," in ops:
            dst = ops.split(",")[0].strip()
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                regs.pop(dst, None)

        if mn in ("pop",):
            dst = ops.strip()
            if re.match(r"^[er]?[a-z0-9]+$", dst, re.IGNORECASE):
                regs.pop(dst, None)

    @staticmethod
    def _clear_caller_regs(regs: dict, is_64: bool):
        caller_saved = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
        ext_variants = ["eax", "ecx", "edx", "esi", "edi", "r8d", "r9d", "r10d", "r11d"]
        all_clear = set(caller_saved + ext_variants)
        for r in list(regs.keys()):
            if r.lower() in all_clear:
                regs.pop(r, None)

    @staticmethod
    def _match_strlen_idiom(insns: list, idx: int) -> tuple | None:
        if idx + 4 >= len(insns):
            return None
        i0 = insns[idx]
        i1 = insns[idx + 1]
        i2 = insns[idx + 2]
        m0 = i0["mnemonic"].lower()
        o0 = i0["op_str"].lower()
        is_scas = (
            m0 == "scasb"
            or m0 == "scasw"
            or m0 == "scasd"
            or m0 == "scasq"
            or "scasb" in o0
            or "scasw" in o0
            or "scasd" in o0
            or "scasq" in o0
        )
        if not (m0 in ("repne", "repnz", "repe", "repz") and is_scas):
            return None
        m1 = i1["mnemonic"].lower()
        o1 = i1["op_str"].strip().lower()
        if not (m1 == "not" and o1 in ("ecx", "rcx")):
            return None
        m2 = i2["mnemonic"].lower()
        o2 = i2["op_str"].strip().lower()
        skip = 3
        if m2 == "dec" and o2 in ("ecx", "rcx"):
            pass
        elif m2 == "lea" and "," in i2["op_str"]:
            lea_src = i2["op_str"].split(",")[1].strip().lower()
            if lea_src in ("[ecx - 1]", "[rcx - 1]", "[ecx-1]", "[rcx-1]", "[ecx-0x1]", "[rcx-0x1]"):
                skip = 3
            else:
                return None
        else:
            return None
        ptr_reg = "rdi"
        return (skip, f"strlen({ptr_reg})")

    @staticmethod
    def _match_memcmp_idiom(insns: list, idx: int, regs: dict) -> tuple | None:
        if idx < 1:
            return None
        i0 = insns[idx]
        m0 = i0["mnemonic"].lower()
        o0 = i0["op_str"].lower().strip()
        text = f"{m0} {o0}".strip()
        if "rep" not in m0 or "cmpsb" not in text:
            return None
        window = insns[max(0, idx - 8) : idx]
        mnems = [i["mnemonic"].lower() for i in window]
        if "cld" not in mnems and "std" not in mnems:
            return None

        def _setup(names):
            return any(
                i["mnemonic"].lower() in ("mov", "movabs", "lea") and i["op_str"].split(",")[0].strip().lower() in names
                for i in window
            )

        if not (_setup(("rsi", "esi")) and _setup(("rdi", "edi")) and _setup(("rcx", "ecx"))):
            return None

        def _reg_text(*names):
            for i in reversed(window):
                dst = i["op_str"].split(",")[0].strip().lower()
                if i["mnemonic"].lower() in ("mov", "movabs", "lea") and dst in names:
                    val = _reg_lookup(dst, regs)
                    if val is not None:
                        return val
                    return dst
            return names[0]  # pragma: no cover - unreachable, _setup gates the same predicate

        return (1, f"memcmp({_reg_text('rsi', 'esi')}, {_reg_text('rdi', 'edi')}, {_reg_text('rcx', 'ecx')})")

    def decompile_with_pcode(self, analysis: dict, known_calls=None, string_map=None, func_name="sub_%x") -> str:
        try:
            from .cfg import CFGBuilder, CFGStructurer, DominatorTree
            from .decompile_actions import default_pipeline
            from .emit_c import CCodeGenerator
            from .pcode import Translator
            from .ssa_engine import build_ssa

            insns = analysis.get("insns", [])
            if not insns:
                return "// no instructions"

            translator = Translator()
            pcode_ops = translator.translate(insns, base_addr=analysis.get("address", 0))

            if not pcode_ops:
                return "// p-code translation produced no ops"

            builder = CFGBuilder()
            graph = builder.build(pcode_ops, base_addr=analysis.get("address", 0))

            if not graph.blocks:
                return "// CFG construction produced no blocks"

            ctx = build_ssa(graph)

            pipeline = default_pipeline()
            pipeline.run(ctx)

            domtree = DominatorTree(ctx.graph)
            domtree.compute()
            CFGStructurer(ctx.graph, domtree).structure()

            generator = CCodeGenerator(ctx)
            code = generator.emit()

            if not code.strip():
                return "// no C code generated"

            return code

        except ImportError as e:
            log.warning(f"p-code modules not available: {e}")
            return self.decompile_function(analysis, known_calls, string_map, func_name)
        except Exception as e:
            log.error(f"p-code decompilation failed: {e}")
            import traceback

            log.error(traceback.format_exc())
            return f"// p-code error: {e}"

    def decompile_with_pcode_demo(self, analysis: dict, known_calls=None, string_map=None, func_name="sub_%x") -> str:
        old = self.decompile_function(analysis, known_calls, string_map, func_name)
        new = self.decompile_with_pcode(analysis, known_calls, string_map, func_name)
        return (
            "/* ============ LEGACY DECOMPILER ============ */\n"
            f"{old}\n\n"
            "/* ============ P-CODE DECOMPILER ============ */\n"
            f"{new}\n"
        )


try:
    from triage_web.rop import ROPEngine, ROPGadget
    from triage_web.xref import BasicBlock, XRefDB
except ImportError:
    from rop import ROPEngine, ROPGadget  # noqa: F401
    from xref import BasicBlock, XRefDB  # noqa: F401
