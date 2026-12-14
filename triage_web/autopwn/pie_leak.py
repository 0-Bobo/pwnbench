"""PIE leak-and-compute helpers.

A PIE target offers no static base to build a ret2libc chain against, so the
chain addresses must be computed from a leak. This module derives the pieces
that computation needs from the binary alone:

- ``pie_probe`` - the registry gate probe: is the target PIE (ET_DYN), and
  does it carry an exploitable format-string sink (a printf/vprintf call
  printing a buffer, not a rodata literal)?
- ``collect_static_addrs`` - the link-time code addresses that land on the
  stack (function starts and call return sites), the candidates a leaked
  stack value can be subtracted from.
- ``compute_base`` - the base vote: ``base = leak - static address`` must be
  page-aligned, and two distinct static addresses must agree on the same
  base before it is trusted. No unique cross-checked candidate means no
  base: the caller fails honestly instead of guessing.

The emitted exploit script (``strat_ret2libc._emit_script``) keeps its
runtime vote in lockstep with ``compute_base`` so the two agree on what
counts as a derivable base.
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from triage_web.engine import Disassembler
from triage_web.loader import BinaryLoader

log = logging.getLogger(__name__)

# The sweep output has to reach us: printf/vprintf write stdout. The
# sprintf-family formats into memory and is useless for a leak.
_SWEEP_PRINTF = {"printf", "vprintf"}

# Userspace bounds for the base vote (x86-64 canonical low half): leaked
# values outside are stack/libc noise or nils, and a base this small or this
# large is never a mapped module.
_V_MIN, _V_MAX = 0x1000, 1 << 47


@dataclass(frozen=True)
class PieProbe:
    is_pie: bool
    fmt_sink: int | None


def is_pie_bytes(raw: bytes) -> bool:
    """ET_DYN (PIE): gadget/PLT addresses need a leaked base at runtime.

    Same e_type read as strat_srop.is_pie, kept local so this helper stays a
    leaf module with no strategy imports.
    """
    return len(raw) >= 0x12 and struct.unpack_from("<H", raw, 0x10)[0] == 3


def _walk_functions(ldr: BinaryLoader, disasm: Disassembler) -> Iterator[tuple[str, int, list[dict]]]:
    """Yield (name, start, instructions) per function, bounded like the
    ret-site scan (first 0x800 bytes of each body)."""
    ordered = sorted(ldr.get_functions(), key=lambda t: t[1])
    for idx, (name, addr) in enumerate(ordered):
        end = ordered[idx + 1][1] if idx + 1 < len(ordered) else addr + 0x800
        code = ldr.read_vaddr(addr, min(end - addr, 0x800))
        if not code:
            continue
        try:
            yield name, addr, list(disasm.disassemble(code, addr))
        except Exception:  # a malformed body must not sink the scan
            log.debug("pie_leak: disassembly failed for %s at %#x", name, addr)
            continue


def find_fmt_sink(ldr: BinaryLoader, disasm: Disassembler | None, imports: set[str] | frozenset[str]) -> int | None:
    """Link-time address of the first exploitable format-string call site: a
    printf/vprintf PLT call whose format argument comes from a register or a
    stack slot (user-controllable), not from a rip-relative rodata literal.

    Fail-closed by design: sites whose rdi setup is missing or rip-relative
    are skipped, and None declines the pie leak-compute path. A literal that
    still carries %p directives is a harmless over-acceptance - the runtime
    vote validates whatever leaks, and a literal without any yields an
    honest PIE_LEAK_FAIL instead of a wrong base.
    """
    if disasm is None:
        return None
    stubs = {
        i.get("address") or 0
        for i in ldr.get_imports()
        if i["name"].split("@")[0] in _SWEEP_PRINTF and i.get("address")
    }
    if not stubs:
        return None
    for _name, _addr, insns in _walk_functions(ldr, disasm):
        rdi_src: str | None = None
        for ins in insns:
            if ins["mnemonic"].startswith("call"):
                try:
                    target = int(ins["op_str"].strip(), 16)
                except ValueError:
                    target = None
                if target in stubs and rdi_src is not None and "[rip" not in rdi_src:
                    return ins["address"]
            parts = ins["op_str"].split(",", 1)
            if len(parts) == 2 and parts[0].strip() == "rdi" and ins["mnemonic"] in ("mov", "lea"):
                rdi_src = parts[1]
    return None


def collect_static_addrs(ldr: BinaryLoader, disasm: Disassembler | None) -> list[int]:
    """Sorted link-time code addresses that land on the stack: function
    starts and the return site of every call (the value the call pushes).
    Empty (no disassembly) declines the pie leak-compute path."""
    if disasm is None:
        return []
    addrs: set[int] = set()
    for _name, addr, insns in _walk_functions(ldr, disasm):
        addrs.add(addr)
        for ins in insns:
            if ins["mnemonic"].startswith("call"):
                addrs.add(ins["address"] + ins["size"])
    return sorted(addrs)


def compute_base(leaks: list[int] | set[int], static_addrs: list[int]) -> int | None:
    """Vote the PIE load base from leaked values and known static addresses.

    A candidate base must be page-aligned and confirmed by two distinct
    static addresses - i.e. two independent leaked values agree on it.
    Exactly one confirmed candidate wins; zero or several returns None (the
    caller must not guess a base).
    """
    votes: dict[int, set[int]] = {}
    for v in set(leaks):
        if not (_V_MIN < v < _V_MAX):
            continue
        for s in static_addrs:
            base = v - s
            if _V_MIN < base < _V_MAX and base & 0xFFF == 0:
                votes.setdefault(base, set()).add(s)
    confirmed = [b for b, ss in sorted(votes.items()) if len(ss) >= 2]
    return confirmed[0] if len(confirmed) == 1 else None


def pie_probe(path: str | Path) -> PieProbe | None:
    """Gate probe for the registry score fn: (is_pie, fmt_sink vaddr), or
    None when the binary cannot be analyzed. Non-PIE targets short-circuit
    (the score never needs the sink for them), like strat_srop.srop_probe
    this opens its own loader."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    if not is_pie_bytes(raw):
        return PieProbe(is_pie=False, fmt_sink=None)
    try:
        ldr = BinaryLoader(str(path))
    except Exception:
        return None
    try:
        info = ldr.get_info()
        disasm = None
        if info["format"] == "ELF" and info["arch"] == "x86_64":
            try:
                disasm = Disassembler(arch=info["arch"], bits=info["bits"])
            except Exception:
                disasm = None
        imports = {i["name"].split("@")[0] for i in ldr.get_imports()}
        return PieProbe(is_pie=True, fmt_sink=find_fmt_sink(ldr, disasm, imports))
    finally:
        ldr.close()
