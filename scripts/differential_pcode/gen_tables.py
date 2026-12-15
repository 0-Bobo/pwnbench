"""Derive the x86-64 register table and p-code template table from Ghidra dumps.

Reads the *.ghidra.json ground-truth dumps produced by dump_ghidra_pcode.py and
writes triage_web/pcode_tables.py plus a derivation report. Dev-only tool. The
committed tables are the generated output of this script; regenerate rather
than hand-editing.

Usage: python3 gen_tables.py <dump-dir> <local-dir> <out-file> <report-file>

<local-dir> holds *.local.json files written by dump_local.py; the join gives
each example its capstone operand context so registers Ghidra manipulates
behind the scenes (RSP, RIP, flags) freeze as literals while operand
registers stay bindable.
"""

import collections
import glob
import os
import sys

from dump_local import iter_entries

GP_FAMILIES = [0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38]
R64_FAMILIES = [0x80 + 8 * i for i in range(8)]
FLAG_OFFSETS = {
    0x200: "CF",
    0x202: "PF",
    0x204: "AF",
    0x206: "ZF",
    0x207: "SF",
    0x208: "TF",
    0x209: "IF",
    0x20A: "DF",
    0x20B: "OF",
    0x20D: "NT",
    0x211: "AC",
    0x212: "VIF",
    0x213: "VIP",
    0x214: "ID",
    0x280: "rflags",
}
MACHINERY_OFFSETS = FLAG_OFFSETS.keys() | {0x288}
COMMUTATIVE_OPS = {
    "INT_ADD",
    "INT_MULT",
    "INT_AND",
    "INT_OR",
    "INT_XOR",
    "INT_EQUAL",
    "INT_NOTEQUAL",
    "BOOL_AND",
    "BOOL_OR",
    "BOOL_XOR",
}


def find_pairs(dump_dir, local_dir):
    pairs = []
    for gp in sorted(glob.glob(os.path.join(dump_dir, "*.ghidra.json"))):
        stem = os.path.basename(gp)[: -len(".ghidra.json")]
        lp = os.path.join(local_dir, stem + ".local.json")
        if os.path.exists(lp):
            pairs.append((stem, gp, lp))
        else:
            print(f"no local dump for {stem}, skipped", file=sys.stderr)
    return pairs


def collect_registers(pairs):
    table = {}
    for _stem, gp, _lp in pairs:
        for e in iter_entries(gp):
            for op in e["ops"]:
                for v in [op["o"]] + op["i"]:
                    if v and v[0] == "register":
                        table[(v[1], v[2])] = v[3]
    return table


def _def_sites(rows):
    defs = {}
    for i, op in enumerate(rows):
        if op["o"] is not None:
            defs[(op["o"][0], op["o"][1])] = i
    return defs


def classify_mem(rows):
    """Map each LOAD/STORE op index to its memory-operand descriptor.

    Descriptor: (form, base_offset, index_offset, scale, disp). Form is one of
    b (base only), bd (base + disp), bi (base + index*scale), bis (base +
    index*scale + disp), i (index*scale), is (index*scale + disp), c (constant
    address), or ? (unrecognized construction).
    """
    defs = _def_sites(rows)
    out = {}
    for i, op in enumerate(rows):
        if op["op"] not in ("LOAD", "STORE"):
            continue
        addr = op["i"][1]
        if addr is None:
            out[i] = ("c", None, None, None, None)
            continue
        space, off, _size, _name = addr
        if space == "register":
            out[i] = ("b", off, None, None, None)
        elif space in ("const", "ram"):
            out[i] = ("N", None, None, None, None)
        else:
            out[i] = _classify_addr_expr(rows, defs, space, off)
    return out


def _flatten(rows, defs, v, seen):
    if v is None:
        return []
    space, off, _size, _name = v
    if space == "register":
        return [("r", off)]
    if space == "const":
        return [("c", off)]
    if space != "unique":
        return []
    di = defs.get((space, off))
    if di is None or (space, off) in seen:
        return []
    dop = rows[di]
    seen = seen | {(space, off)}
    if dop["op"] == "INT_MULT" and len(dop["i"]) == 2:
        reg = _reg_of(dop["i"][0]) or _reg_of(dop["i"][1])
        cst = _const_of(dop["i"][0]) or _const_of(dop["i"][1])
        if reg is None or cst is None:
            return []
        return [("m", reg[1], cst[1])]
    if dop["op"] == "INT_ADD" and len(dop["i"]) == 2:
        return _flatten(rows, defs, dop["i"][0], seen) + _flatten(rows, defs, dop["i"][1], seen)
    return []


def _classify_addr_expr(rows, defs, space, off):
    di = defs.get((space, off))
    if di is None:
        return ("?", None, None, None, None)
    leaves = _flatten(rows, defs, rows[di]["o"], frozenset())
    regs = [lf[1] for lf in leaves if lf[0] == "r"]
    muls = [lf for lf in leaves if lf[0] == "m"]
    disp = sum(lf[1] for lf in leaves if lf[0] == "c")
    if len(regs) > 1 or len(muls) > 1 or (regs and regs[0] in muls):
        return ("?", None, None, None, None)
    base = regs[0] if regs else None
    if muls:
        midx, mscale = muls[0][1], muls[0][2]
        if base is None:
            return ("is", None, midx, mscale, disp) if disp else ("i", None, midx, mscale, None)
        if disp:
            return ("bis", base, midx, mscale, disp)
        return ("bi", base, midx, mscale, None)
    if base is not None:
        return ("bd", base, None, None, disp) if disp else ("b", base, None, None, None)
    return ("?", None, None, None, None)


def _reg_of(v):
    return v if v and v[0] == "register" else None


def _const_of(v):
    return v if v and v[0] == "const" else None


def _find_mult(rows, defs, reg):
    di = defs.get((reg[0], reg[1]))
    if di is None:
        return None
    dop = rows[di]
    if dop["op"] == "INT_MULT" and len(dop["i"]) == 2:
        a, b = dop["i"]
        reg2 = _reg_of(a) or _reg_of(b)
        cst = _const_of(a) or _const_of(b)
        if reg2 is not None and cst is not None:
            return (reg2[1], cst[1])
    return None


_FAIL = object()


def family_base(off):
    if off in (0x01, 0x09, 0x11, 0x19):
        return off - 1
    return off


def canonical_operand(off, size):
    """True when a capstone operand can carry this (offset, size) register."""
    if 0x00 <= off <= 0x38 and size in (1, 2, 4, 8):
        return True
    if 0x80 <= off <= 0xB8 and size in (1, 2, 4, 8):
        return True
    if 0x1200 <= off < 0x1600 and size == 16:
        return True
    if 0x1200 <= off < 0x1600 and size in (4, 8):
        return True
    if 0x1100 <= off < 0x1180 and size == 10:
        return True
    if off in (0x110, 0x118, 0x288) and size == 8:
        return True
    return False


class Example:
    """Tokenized p-code rows for one instruction instance.

    Tokens: ("u", n) unique slot, ("r", off, size) literal register,
    ("f", fam, size) operand-boundable register, ("C", pos) const position,
    ("S",) LOAD/STORE space input, ("a", k) computed address varnode of
    mem slot k, ("A", k) literal register address of mem slot k,
    ("m", k, size) folded ram read of slot k, ("b"/"x", k, size) mem base
    or index register, ("d"/"s", k, size) mem displacement or scale const,
    ("L"/"N", size) the instruction address or the address past it.
    Slot descriptors are ("N",) for constant-address operands, ("rb", off)
    for literal-register addresses, and (form, ...) for capstone-bound
    operands with components read from the instruction at bind time.
    """

    def __init__(
        self,
        mnem,
        rows,
        desc_regs=frozenset(),
        imm_val=None,
        addr=0,
        ilen=0,
        desc_pairs=(),
        oc=(),
        rip_di=None,
    ):
        self.mnem = mnem
        self.rows = rows
        self.desc_regs = desc_regs
        self.reg_idx: dict[int, int] = {}
        self.desc_reg_sizes: list[int] = []
        for off, sz in desc_pairs:
            if off not in self.reg_idx:
                self.reg_idx[off] = len(self.desc_reg_sizes)
                self.desc_reg_sizes.append(sz)
        self.anch: dict[int, int] = {}
        self.xa: set[tuple[int, int]] = set()
        self.oc = tuple(oc)
        self.rip_di = rip_di
        self.imm_val = imm_val
        self.addr = addr
        self.ilen = ilen
        self.dead = None
        self.slots = []
        self.slot_size = {}
        self.slot_of_ls = {}
        self.slot_of_ram = {}
        self.slot_of_in = {}
        self.machinery = {}
        self.uniq = {}
        self.uniq_sizes = []
        self.uniq_offs = []
        self.consts = []
        self.tokens = None
        mems = classify_mem(rows)
        if any(d[0] == "?" for d in mems.values()):
            self.dead = "mem-shape"
            return
        for i, d in mems.items():
            if d[0] == "b" and d[1] not in self.desc_regs:
                mems[i] = ("rb", d[1], None, None, None)
        for i, d in mems.items():
            if d[0] not in ("N", "rb"):
                mems[i] = (d[0], None, None, None, None)
        defs = _def_sites(rows)
        for i, desc in mems.items():
            self.slot_of_ls[i] = self._slot(desc)
        for i in self.slot_of_ls:
            addr = rows[i]["i"][1]
            if addr is not None and addr[0] == "unique":
                di = defs.get((addr[0], addr[1]))
                if di is None:
                    self.dead = "addr-undef"
                    return
                k = self.slot_of_ls[i]
                self.machinery[di] = k
                for v in rows[di]["i"]:
                    if v and v[0] == "unique":
                        di2 = defs.get((v[0], v[1]))
                        if di2 is not None and rows[di2]["op"] in ("INT_ADD", "INT_MULT"):
                            self.machinery[di2] = k
        for i, op in reversed(list(enumerate(rows))):
            if i in self.machinery:
                continue
            for j, v in enumerate(op["i"]):
                if not v or v[0] != "unique":
                    continue
                di = defs.get((v[0], v[1]))
                if di is None or di in self.machinery:
                    continue
                if rows[di]["op"] not in ("INT_ADD", "INT_MULT"):
                    continue
                form = _classify_addr_expr(rows, defs, v[0], v[1])
                if form[0] == "?":
                    continue
                k = self._slot((form[0], None, None, None, None))
                self.machinery[di] = k
                self.slot_of_in[(i, j)] = k
                self.slot_size.setdefault(k, rows[di]["o"][2])
                for w in rows[di]["i"]:
                    if w and w[0] == "unique":
                        di2 = defs.get((w[0], w[1]))
                        if di2 is not None and rows[di2]["op"] in ("INT_ADD", "INT_MULT"):
                            self.machinery[di2] = k
                break
        for i, op in enumerate(rows):
            if i in self.machinery:
                continue
            for j, v in enumerate(op["i"]):
                if v and v[0] == "ram":
                    if v[1] in (self.imm_val, self.addr + self.ilen, self.addr):
                        continue
                    k = self._slot(("N", None, None, None, None))
                    self.slot_of_ram[(i, j)] = k
                    self.slot_size.setdefault(k, v[2])
        for i, k in self.slot_of_ls.items():
            op = rows[i]
            size = op["o"][2] if op["op"] == "LOAD" else op["i"][2][2]
            self.slot_size.setdefault(k, size)
        self.tokens = self._build(defs)
        if self.tokens is None:
            self.dead = "token"

    def _slot(self, desc):
        for k, d in enumerate(self.slots):
            if d == desc:
                return k
        self.slots.append(desc)
        return len(self.slots) - 1

    def _vt(self, v, i, j):
        if v is None:
            return None
        space, off, size, _name = v
        if space == "unique":
            key = (off, size)
            if key not in self.uniq:
                self.uniq_sizes.append(size)
                self.uniq_offs.append((off, size))
                self.uniq[key] = len(self.uniq_sizes) - 1
            return ("u", self.uniq[key])
        if space == "register":
            if off in MACHINERY_OFFSETS or not canonical_operand(off, size):
                return ("r", off, size)
            idx = self.reg_idx.get(off)
            if idx is None:
                best = None
                delta = 0
                for cand, ci in self.reg_idx.items():
                    d = off - cand
                    span = self.desc_reg_sizes[ci]
                    if 0 < d < span and (best is None or span < self.desc_reg_sizes[best]):
                        best = ci
                        delta = d
                if best is not None:
                    return ("h", best, size, delta)
                fam = off - 1 if off in (0x01, 0x09, 0x11, 0x19) else off
                idx = self.reg_idx.get(fam)
                if idx is not None:
                    return ("h", idx, size, 1)
                return ("r", off, size)
            if size == self.desc_reg_sizes[idx]:
                cur = self.anch.setdefault(idx, size)
                if cur != size:
                    del self.anch[idx]
                    self.xa.update(((idx, size), (idx, cur)))
            else:
                self.xa.add((idx, size))
            return ("f", idx, size)
        if space == "const":
            if off == self.addr:
                return ("L", size)
            if off == self.addr + self.ilen:
                return ("N", size)
            if self.rip_di is not None and off == self.addr + self.ilen + self.rip_di:
                k = self._slot(("N", None, None, None, None))
                self.slot_size.setdefault(k, size)
                return ("P", k, size)
            self.consts.append((off, size))
            return ("C", len(self.consts) - 1)
        if space == "ram":
            if self.imm_val is not None:
                mask = 1 << (8 * (size or 8))
                if off % mask == self.imm_val % mask:
                    return ("I", size)
            if off == self.addr + self.ilen:
                return ("J", size)
            if off == self.addr:
                return ("K", size)
            k = self._slot(("N", None, None, None, None))
            self.slot_size.setdefault(k, size)
            return ("Q", k, size)

    def _build(self, defs):
        ops = []
        for i, op in enumerate(self.rows):
            if i in self.machinery:
                tok = self._machinery(i)
            elif op["op"] == "STORE":
                k = self.slot_of_ls[i]
                at = self._ls_at(op, k)
                tok = [op["op"], self._vt(op["o"], i, None), [("S", op["i"][0][2]), at, self._vt(op["i"][2], i, 2)]]
            elif op["op"] == "LOAD":
                k = self.slot_of_ls[i]
                at = self._ls_at(op, k)
                tok = [op["op"], self._vt(op["o"], i, None), [("S", op["i"][0][2]), at]]
            else:
                ins = []
                for j, v in enumerate(op["i"]):
                    if (i, j) in self.slot_of_ram:
                        ins.append(("m", self.slot_of_ram[(i, j)], v[2]))
                    elif (i, j) in self.slot_of_in:
                        ins.append(self._vt(v, i, j))
                    else:
                        ins.append(self._vt(v, i, j))
                tok = [op["op"], self._vt(op["o"], i, None), ins]
            if tok is _FAIL:
                return None
            if tok[1] is _FAIL or any(x is _FAIL for x in tok[2]):
                return None
            ops.append(tok)
        return ops

    def _ls_at(self, op, k):
        v = op["i"][1]
        if v is not None and v[0] == "register":
            return ("A", k)
        if v is not None and v[0] == "unique":
            t = self._vt(v, None, None)
            return ("a", k) if t is _FAIL else t
        return ("a", k)

    def _machinery(self, i):
        op = self.rows[i]
        k = self.machinery[i]
        ins = []
        for v in op["i"]:
            if v is None:
                return _FAIL
            if v[0] == "register":
                ins.append(("x" if op["op"] == "INT_MULT" else "b", k, v[2]))
            elif v[0] == "const":
                ins.append(("s" if op["op"] == "INT_MULT" else "d", k, v[2]))
            elif v[0] == "unique":
                ins.append(self._vt(v, i, None))
            else:
                return _FAIL
        out = op["o"]
        if out is None or out[0] != "unique":
            return _FAIL
        return [op["op"], ("U", out[1], out[2]), ins]


class State:
    """Merge target for structurally identical examples of one pattern."""

    def __init__(self, ex):
        self.mnem = ex.mnem
        self.tokens = ex.tokens
        self.n_uniq = len(ex.uniq_sizes)
        self.uniq_sizes = list(ex.uniq_sizes)
        self.uniq_offs = list(ex.uniq_offs)
        self.slot_sizes = [ex.slot_size.get(k) for k in range(len(ex.slots))]
        self.slot_descs = list(ex.slots)
        self.desc_reg_sizes = list(ex.desc_reg_sizes)
        self.anchors = dict(ex.anch)
        self.xa = set(ex.xa)
        self.oc = ex.oc
        self.consts = [{"vals": set(), "sizes": set()} for _ in ex.consts]
        self.examples = 0
        self.add(ex)

    def add(self, ex):
        self.examples += 1
        self.anchors = {k: v for k, v in self.anchors.items() if k in ex.anch and ex.anch[k] == v}
        self.xa |= ex.xa
        for pos, (val, size) in enumerate(ex.consts):
            self.consts[pos]["vals"].add(val)
            self.consts[pos]["sizes"].add(size)

    def matches(self, ex):
        if [len(ex.tokens), len(ex.uniq_sizes), len(ex.slots), len(ex.consts)] != [
            len(self.tokens),
            self.n_uniq,
            len(self.slot_descs),
            len(self.consts),
        ]:
            return False
        if list(ex.uniq_offs) != self.uniq_offs:
            return False
        if list(ex.slots) != self.slot_descs:
            return False
        if [ex.slot_size.get(k) for k in range(len(ex.slots))] != self.slot_sizes:
            return False
        if list(ex.desc_reg_sizes) != self.desc_reg_sizes:
            return False
        if dict(ex.anch) != self.anchors:
            return False
        if set(ex.xa) != self.xa:
            return False
        if tuple(ex.oc) != self.oc:
            return False
        if len(self.tokens) != len(ex.tokens):
            return False
        counter = [0]
        for (name, out, ins), (name2, out2, ins2) in zip(self.tokens, ex.tokens, strict=True):
            if name != name2 or len(ins) != len(ins2):
                return False
            if not _tok_eq(out, out2, counter):
                return False
            for a, b in zip(ins, ins2, strict=True):
                if not _tok_eq(a, b, counter):
                    return False
        return counter[0] == len(self.consts)


def _tok_eq(a, b, counter):
    if isinstance(a, tuple) and a and a[0] == "C":
        if not (isinstance(b, tuple) and b and b[0] == "C"):
            return False
        counter[0] += 1
        return True
    return a == b


def _frozen(tok, imm_pos, consts):
    if tok is None:
        return None
    if isinstance(tok, int):
        return ["u", tok]
    kind = tok[0]
    if kind == "C":
        pos = tok[1]
        c = consts[pos]
        size = next(iter(c["sizes"]))
        if pos in imm_pos:
            return ["i", 0, size]
        val = next(iter(c["vals"]))
        return ["c", val, size]
    return [tok[0], *tok[1:]]


def finalize(state):
    """Vote const positions and derive the pattern key and template body.

    Const positions with one distinct value become literals; varying ones
    bind to immediate operand 0. Returns None when a position saw mixed
    varnode sizes, which would make the binding ambiguous.
    """
    imm_pos = {p for p, c in enumerate(state.consts) if len(c["vals"]) > 1}
    for c in state.consts:
        if len(c["sizes"]) != 1:
            return None
    body = [
        [
            name,
            _frozen(out, imm_pos, state.consts),
            [_frozen(t, imm_pos, state.consts) for t in ins],
        ]
        for name, out, ins in state.tokens
    ]
    written, regs = [], []
    for out, ins in [(e[1], e[2]) for e in body]:
        for t in [out, *ins]:
            if isinstance(t, list) and t[0] in ("f", "h"):
                regs.append(("r", t[2]))
        if isinstance(out, list) and out[0] in ("f", "h"):
            written.append(("r", out[2]))
    mems = [["m", k, state.slot_sizes[k], list(state.slot_descs[k])] for k in range(len(state.slot_descs))]
    store_slots = sorted({t[1] for e in body if e[0] == "STORE" for t in e[2] if t[0] in ("a", "A")})
    store_mems = [mems[k] for k in store_slots]
    other_mems = [m for k, m in enumerate(mems) if k not in store_slots]
    has_imm_tok = any(t is not None and t[0] == "i" for e in body for t in [e[1], *e[2]])
    imms = [("i",)] if has_imm_tok else []
    key = tuple(store_mems) + tuple(sorted(written)) + tuple(other_mems) + tuple(sorted(regs)) + tuple(imms)
    pattern = [list(d) for d in key]
    pattern += [["A", k, v] for k, v in sorted(state.anchors.items())]
    pattern += [["XA", i, s] for i, s in sorted(state.xa)]
    if state.oc:
        pattern.append(["O", *state.oc])
    return key, {
        "pattern": pattern,
        "uniq": [list(o) for o in state.uniq_offs],
        "ops": body,
    }


def _load_local_filtered(path, needed):
    """Map address to (mnemonic, descs) for one dump, kept to needed addresses."""
    locmap = {}
    for e in iter_entries(path):
        if e["a"] in needed:
            locmap[e["a"]] = (e["m"], e.get("d") or e.get("operands", []))
    return locmap


def _desc_regs(descs):
    regs = set()
    for d in descs:
        if d.get("t") == "r":
            regs.add(_family_base(d["o"]))
        elif d.get("t") == "m":
            for key in ("bo", "io"):
                if d.get(key) is not None:
                    regs.add(_family_base(d[key]))
    return frozenset(regs)


def _family_base(off):
    return off - 1 if off in (0x01, 0x09, 0x11, 0x19) else off


def build_templates(pairs):
    """Group examples, merge states per pattern, return template map and stats.

    Dumps are streamed one binary at a time and examples drop their raw op
    rows once tokenized, so peak memory stays bounded by the largest single
    dump rather than the whole corpus.
    """
    stats = collections.Counter()
    per_mnem = collections.defaultdict(collections.Counter)
    groups = collections.defaultdict(list)
    unmatched = 0
    nbins = nins = 0
    for _stem, gp, lp in pairs:
        needed = {e["a"] for e in iter_entries(gp)}
        locmap = _load_local_filtered(lp, needed)
        del needed
        nbins += 1
        for e in iter_entries(gp):
            nins += 1
            m = e["m"]
            per_mnem[m]["total"] += 1
            base = m
            loc = locmap.get(e["a"])
            if loc is None or loc[0].split()[-1].upper() != base.upper():
                per_mnem[m]["unmatched"] += 1
                unmatched += 1
                continue
            imm_val = next((dd["v"] for dd in loc[1] if dd.get("t") == "i"), None)
            desc_pairs = tuple((d["o"], d["s"]) for d in loc[1] if d.get("t") == "r")
            oc = next((tuple(dd["b"]) for dd in loc[1] if dd.get("t") == "oc"), ())
            rips = [dd.get("di") or 0 for dd in loc[1] if dd.get("t") == "m" and dd.get("rip")]
            rip_di = rips[0] if len(rips) == 1 else None
            ex = Example(
                base,
                e["ops"],
                _desc_regs(loc[1]),
                imm_val,
                e["a"],
                e["n"],
                desc_pairs,
                oc=oc,
                rip_di=rip_di,
            )
            if ex.dead:
                per_mnem[m]["dead"] += 1
                stats["dead:" + ex.dead] += 1
                continue
            ex.rows = None
            regs = tuple(
                sorted(("r", t[2]) for name, out, ins in ex.tokens for t in [out, *ins] if t and t[0] in ("f", "h"))
            )
            mems = tuple(sorted(("m", ex.slot_size.get(k), ex.slots[k][0]) for k in range(len(ex.slots))))
            groups[(base, regs, mems)].append(ex)
        del locmap
    stats["unmatched-with-local"] = unmatched
    by_key = collections.defaultdict(list)
    rejected = 0
    for (m, _regs, _mems), exs in groups.items():
        sts = []
        for ex in exs:
            for st in sts:
                if st.matches(ex):
                    st.add(ex)
                    break
            else:
                sts.append(State(ex))
        for st in sts:
            got = finalize(st)
            if got is None:
                rejected += st.examples
                per_mnem[m]["rejected"] += st.examples
                continue
            key, body = got
            by_key[m].append((key, body, st.examples))
    templates = {}
    for m, lst in by_key.items():
        lst.sort(key=lambda x: -x[2])
        templates[m] = [body for _key, body, _n in lst]
    return templates, per_mnem, stats, rejected, nbins, nins


def format_registers(table):
    lines = ["{"]
    for (off, size), name in sorted(table.items()):
        lines.append(f'    (0x{off:X}, {size}): "{name}",')
    lines.append("}")
    return "\n".join(lines)


def write_tables(out_path, table, templates, nbins, nins):
    header = (
        '"""Generated x86-64 register and p-code template tables.\n'
        "\n"
        f"Derived from Ghidra 12.2 x86-64 p-code dumps over {nbins} binaries and {nins}\n"
        "instructions by scripts/differential_pcode/gen_tables.py. Regenerate\n"
        "rather than hand-editing.\n"
        '"""\n\n'
    )
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        f.write("REGISTERS = " + format_registers(table) + "\n\n")
        f.write("TEMPLATES = " + repr(templates) + "\n")


def write_report(report_path, per_mnem, stats, rejected, nbins, nins, ntemplates):
    dead_total = sum(v for k, v in stats.items() if k.startswith("dead:"))
    lines = [
        "p-code template derivation report",
        f"binaries: {nbins}",
        f"instructions: {nins}",
        f"templates: {ntemplates}",
        f"rejected examples (mixed const sizes): {rejected}",
        f"dead examples: {dead_total}",
    ]
    for k, v in sorted(stats.items()):
        lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append(f"{'mnemonic':<16} {'total':>9} {'merged':>9} {'special':>7} {'dead':>7} {'rej':>7}")
    for m, c in sorted(per_mnem.items(), key=lambda kv: -kv[1]["total"]):
        merged = c["total"] - c["unmatched"] - c["dead"] - c["rejected"]
        lines.append(f"{m:<16} {c['total']:>9} {merged:>9} {c['unmatched']:>7} {c['dead']:>7} {c['rejected']:>7}")
    with open(report_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def main(argv):
    if len(argv) != 5:
        print(__doc__)
        return 2
    dump_dir, local_dir, out_path, report_path = argv[1], argv[2], argv[3], argv[4]
    pairs = find_pairs(dump_dir, local_dir)
    if not pairs:
        print("no ghidra/local dump pairs found", file=sys.stderr)
        return 2
    table = {k: v for k, v in collect_registers(pairs).items() if v is not None}
    print(f"registers derived={len(table)}", file=sys.stderr, flush=True)
    templates, per_mnem, stats, rejected, nbins, nins = build_templates(pairs)
    print("templates built", file=sys.stderr, flush=True)
    ntemplates = sum(len(v) for v in templates.values())
    write_tables(out_path, table, templates, nbins, nins)
    write_report(report_path, per_mnem, stats, rejected, nbins, nins, ntemplates)
    dead_total = sum(v for k, v in stats.items() if k.startswith("dead:"))
    print(
        f"binaries={nbins} instructions={nins} templates={ntemplates} mnemonics={len(per_mnem)}"
        f" rejected={rejected} dead={dead_total}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
