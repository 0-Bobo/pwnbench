"""Local p-code dump: capstone-with-detail disassembly through triage_web's Translator.

Linux-only developer tool pairing with dump_ghidra_pcode.py and compare.py.
Requires no Ghidra; runs anywhere the package's dependencies install.

Usage:
  python dump_local.py <binary> <out.json> [--max-insns N]

Emits the same JSON schema as dump_ghidra_pcode.py: {"binary", "count",
"truncated", "entries": [{"a": addr, "m": mnemonic, "n": length, "ops":
[{"op": NAME, "o": varnode, "i": [varnodes]}]}]} with varnode =
[space, offset, size, regname-or-null]. Per instruction the entry also
carries typed capstone operand descriptors under "d" for debugging.
"""

from __future__ import annotations

import argparse
import json
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

from triage_web.loader import BinaryLoader
from triage_web.pcode import REGISTERS, Translator, opcode_bytes

REGISTERS_BY_NAME = {name.lower(): key for key, name in REGISTERS.items()}


def _reg_off(name: str | None) -> int | None:
    if name is None:
        return None
    key = REGISTERS_BY_NAME.get(name.lower())
    return key[0] if key else None


def _family_off(name: str) -> int:
    off = _reg_off(name)
    if off in (0x01, 0x09, 0x11, 0x19):
        return off - 1
    return off or 0


def _mem_form(base: str | None, index: str | None, disp: int) -> str:
    if base is None and index is None:
        return "c" if disp else "b"
    if index is None and disp == 0:
        return "b"
    if index is None:
        return "bd"
    if disp == 0:
        return "bi"
    return "bis"


SHF_EXECINSTR = 0x4


def _descriptors(insn) -> list[dict]:
    out = []
    for op in insn.operands:
        if op.type == 1:  # X86_OP_REG
            out.append({"t": "r", "o": _family_off(insn.reg_name(op.reg).upper()), "s": op.size})
        elif op.type == 2:  # X86_OP_IMM
            out.append({"t": "i", "v": op.imm, "s": op.size})
        else:  # X86_OP_MEM
            mem = op.mem
            base = insn.reg_name(mem.base).upper() if mem.base else None
            if base is None and mem.segment:
                base = insn.reg_name(mem.segment).upper() + "_OFFSET"
            index = insn.reg_name(mem.index).upper() if mem.index else None
            if base in ("FS", "GS"):
                base += "_OFFSET"
            if index in ("FS", "GS"):
                index += "_OFFSET"
            if mem.base and base == "RIP":
                out.append(
                    {
                        "t": "m",
                        "f": "N",
                        "rip": True,
                        "bo": None,
                        "io": None,
                        "sc": mem.scale,
                        "di": mem.disp,
                        "s": op.size,
                    }
                )
            else:
                out.append(
                    {
                        "t": "m",
                        "f": _mem_form(base, index, mem.disp),
                        "bo": _reg_off(base),
                        "io": _reg_off(index),
                        "sc": mem.scale,
                        "di": mem.disp,
                        "s": op.size,
                    }
                )
    out.append({"t": "oc", "b": opcode_bytes(insn.bytes)})
    return out


def _varnode(vn) -> list | None:
    if vn is None:
        return None
    name = REGISTERS.get((vn.offset, vn.size)) if vn.space.name == "register" else None
    return [vn.space.name, vn.offset, vn.size, name]


def _serialize_op(op) -> dict:
    entry = {"op": op.opcode.name, "o": _varnode(op.output), "i": [_varnode(v) for v in op.inputs]}
    if op.opcode.name in ("BRANCH", "CALL"):
        entry["t"] = op.addr
    return entry


# Ghidra's x86-64 sleigh names differ from capstone on condition codes and
# a few mnemonics; normalize before matching against derived tables.
_SLEIGH_CC = {
    "e": "z",
    "ne": "nz",
    "b": "c",
    "ae": "nc",
}
_SLEIGH_RENAME = {"movabs": "mov", "sal": "shl"}
_LOCK_TAG = {"lock": ".LOCK", "rep": ".REP", "repne": ".REPNE"}


def _sleigh_mnemonic(mnem: str) -> str:
    head, _, rest = mnem.rpartition(" ")
    if head:
        return rest + _LOCK_TAG.get(head, "")
    for prefix in ("cmov", "set", "j"):
        if mnem.startswith(prefix) and len(mnem) > len(prefix):
            suffix = mnem[len(prefix) :]
            return prefix + _SLEIGH_CC.get(suffix, suffix)
    return _SLEIGH_RENAME.get(mnem, mnem)


# Ghidra's ELF loader places ET_DYN images whose program headers declare no
# preferred base (min PT_LOAD p_vaddr == 0) at its default image base
# 0x100000; mirror that so local and Ghidra addresses join per instruction.
_GHIDRA_PIE_BASE = 0x100000


def _load_delta(binary_path: str) -> int:
    with open(binary_path, "rb") as f:
        elf = ELFFile(f)
        if elf.header.e_type != "ET_DYN":
            return 0
        vmin = min(p["p_vaddr"] for p in elf.iter_segments() if p["p_type"] == "PT_LOAD")
    return _GHIDRA_PIE_BASE if vmin == 0 else 0


def dump_binary(binary_path: str, out_path: str, max_insns: int, descs_only: bool = False) -> int:
    loader = BinaryLoader(binary_path)
    delta = _load_delta(binary_path)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    translator = Translator()

    # Entries stream straight to disk in chunks; holding a 1.5M-instruction
    # dump in Python dicts costs gigabytes and gets the process OOM-killed.
    chunk = 8192
    written = 0
    truncated = False
    with open(out_path, "w", encoding="utf-8") as out:
        out.write('{"binary":' + json.dumps(binary_path) + ',"entries":[')
        section_iter = (
            s for s in loader.get_sections() if (s["flags"] & SHF_EXECINSTR) and s["type"] == "SHT_PROGBITS"
        )
        pending: list[dict] = []
        first = [True]
        try:
            with open(binary_path, "rb") as f:
                for sec in section_iter:
                    if written >= max_insns:
                        truncated = True
                        break
                    f.seek(sec["offset"])
                    code = f.read(sec["size"])
                    for insn in md.disasm(code, sec["vaddr"] + delta):
                        if written + len(pending) >= max_insns:
                            truncated = True
                            break
                        pending.append(
                            {
                                "address": insn.address,
                                "size": insn.size,
                                "mnemonic": _sleigh_mnemonic(insn.mnemonic),
                                "op_str": insn.op_str,
                                "operands": _descriptors(insn),
                            }
                        )
                        if len(pending) >= chunk:
                            written += _write_chunk(out, pending, translator, descs_only, first)
                            pending = []
                    if truncated:
                        break
            if pending:
                written += _write_chunk(out, pending, translator, descs_only, first)
            out.write("]," + json.dumps({"count": written, "truncated": truncated})[1:-1] + "}")
        finally:
            loader.close()
    return written


def _write_chunk(out, insns: list[dict], translator: Translator, descs_only: bool, first: list[bool]) -> int:
    per_insn: list[list] = []
    if not descs_only:
        translator.translate(insns, base_addr=0, per_insn=per_insn)
    for i, insn in enumerate(insns):
        entry = {
            "a": insn["address"],
            "m": insn["mnemonic"],
            "n": insn["size"],
            "d": insn["operands"],
            "ops": [_serialize_op(op) for op in per_insn[i]] if not descs_only else [],
        }
        out.write(("" if first[0] else ",") + json.dumps(entry, separators=(",", ":")))
        first[0] = False
    return len(insns)


def _array_end(s: str) -> int:
    """Return the index just past the first complete top-level JSON array.

    Depth-scans objects and arrays while honoring string escapes, so any
    trailer the writer appends after the entries array is ignored without
    assuming a key order.
    """
    depth = 0
    in_str = False
    esc = False
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def iter_entries(path: str):
    """Yield entry dicts from a dump file without loading the file whole.

    The writer emits compact entry objects separated by ',{"a":' with no
    string value able to contain that sequence, so entries can be split
    while streaming. Parsing a multi-hundred-MB dump this way keeps
    generator memory flat instead of OOM-killing the process.
    """
    buf = ""
    header_done = False
    empty_entries = False
    with open(path, encoding="utf-8") as f:
        for chunk in iter(lambda: f.read(1 << 20), ""):
            if empty_entries:
                continue
            buf += chunk
            if not header_done:
                idx = buf.find('"entries":[')
                if idx < 0:
                    continue
                buf = buf[idx + len('"entries":[') :]
                header_done = True
                if buf.lstrip().startswith("]"):
                    empty_entries = True
                    buf = ""
                    continue
            parts = buf.split('},{"a":')
            buf = parts.pop()
            for p in parts:
                if not p.startswith("{"):
                    p = '{"a":' + p
                yield json.loads(p + "}")
    if header_done and buf and not empty_entries:
        p = buf if buf.startswith("{") else '{"a":' + buf
        end = _array_end(p)
        if end < 0:
            return
        yield json.loads(p[:end])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary")
    parser.add_argument("out")
    parser.add_argument("--max-insns", type=int, default=1500000)
    parser.add_argument("--descs-only", action="store_true")
    args = parser.parse_args()
    count = dump_binary(args.binary, args.out, args.max_insns, args.descs_only)
    print("dumped:", args.binary, count, "instructions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
