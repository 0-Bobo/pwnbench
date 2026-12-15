"""Dump per-instruction p-code ground truth from a Ghidra installation.

Linux-only developer tool. Requires a Ghidra install with PyGhidra
(pip install pyghidra) and a JDK; never a runtime dependency of the product.
Set GHIDRA_INSTALL_DIR and JAVA_HOME (or pass --ghidra-install-dir /
--java-home). Recommended: export _JAVA_OPTIONS="-Xmx6g" so the JVM heap is
bounded; unbounded heap OOM-kills large analyses.

Usage:
  python dump_ghidra_pcode.py --ghidra-install-dir /opt/ghidra_12.2_PUBLIC \
      --project-dir /tmp/ghidra-projects --out-dir dumps/ bin1 bin2 ...

One JSON per binary: {"binary", "count", "truncated", "entries":
[{"a": addr, "m": mnemonic, "n": length, "ops": [{"op": NAME, "o": varnode,
"i": [varnodes]}]}]} with varnode = [space, offset, size, regname-or-null].
MAX_INSNS caps instructions per binary (default 1500000); hitting the cap
sets "truncated": true. Existing outputs are skipped, so reruns resume.
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def _configure(args: argparse.Namespace) -> None:
    if args.ghidra_install_dir:
        os.environ.setdefault("GHIDRA_INSTALL_DIR", args.ghidra_install_dir)
    if args.java_home:
        os.environ.setdefault("JAVA_HOME", args.java_home)
    import pyghidra

    pyghidra.start()


def _opcode_names() -> dict[int, str]:
    from ghidra.program.model.pcode import PcodeOp

    names: dict[int, str] = {}
    for name in dir(PcodeOp):
        if not name.isupper() or name.startswith("_"):
            continue
        try:
            value = getattr(PcodeOp, name)
        except (AttributeError, TypeError):
            continue
        if isinstance(value, int):
            names[value] = name
    return names


def _varnode(vn, program) -> list | None:
    if vn is None:
        return None
    addr = vn.getAddress()
    space = addr.getAddressSpace().getName()
    reg = program.getRegister(vn.getAddress(), vn.getSize())
    return [space, addr.getOffset(), vn.getSize(), reg.getName() if reg else None]


def dump_binary(binary_path: str, out_dir: str, project_dir: str, names: dict[int, str], max_insns: int) -> bool:
    import pyghidra

    name = os.path.basename(binary_path)
    out_path = os.path.join(out_dir, name + ".ghidra.json")
    if os.path.exists(out_path):
        print("skip existing:", name)
        return True
    with pyghidra.open_program(binary_path, project_location=project_dir, analyze=True) as flat:
        program = flat.getCurrentProgram()
        listing = program.getListing()
        entries = []
        truncated = False
        for insn in listing.getInstructions(True):
            if len(entries) >= max_insns:
                truncated = True
                break
            ops = []
            for op in insn.getPcode():
                ops.append(
                    {
                        "op": names.get(op.getOpcode(), str(op.getOpcode())),
                        "o": _varnode(op.getOutput(), program),
                        "i": [_varnode(v, program) for v in op.getInputs()],
                    }
                )
            entries.append(
                {
                    "a": insn.getAddress().getOffset(),
                    "m": insn.getMnemonicString(),
                    "n": insn.getLength(),
                    "ops": ops,
                }
            )
        data = {"binary": name, "count": len(entries), "truncated": truncated, "entries": entries}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
        print("dumped:", name, len(entries), "instructions", "(truncated)" if truncated else "")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binaries", nargs="+", help="binaries to analyze")
    parser.add_argument("--out-dir", required=True, help="output directory for *.ghidra.json")
    parser.add_argument("--project-dir", required=True, help="Ghidra project directory (created if missing)")
    parser.add_argument("--ghidra-install-dir", default=os.environ.get("GHIDRA_INSTALL_DIR", ""))
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME", ""))
    parser.add_argument("--max-insns", type=int, default=int(os.environ.get("MAX_INSNS", "1500000")))
    args = parser.parse_args()
    os.makedirs(args.project_dir, exist_ok=True)
    os.makedirs(args.out_dir, exist_ok=True)
    _configure(args)
    names = _opcode_names()
    failed = []
    for binary in args.binaries:
        try:
            if not dump_binary(binary, args.out_dir, args.project_dir, names, args.max_insns):
                failed.append(binary)
        except Exception as e:  # keep going; failures reported at exit
            print("FAILED:", binary, repr(e))
            failed.append(binary)
    if failed:
        print(f"{len(failed)} failed:", *failed, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
