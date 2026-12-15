"""Differential comparison of local p-code against Ghidra ground truth.

Usage:
  python compare.py <local_dir> <ghidra_dir> [--report out.md] [--examples 10]
  python compare.py <local.json> <ghidra.json> [more pairs...]

Each *.ghidra.json in the ghidra dir is joined with <name>.local.json in the
local dir (or pass explicit file pairs). Dumps are joined per instruction
address; an instruction agrees when its normalized op sequences are equal.

Normalization contract (mirrors docs/ENGINEERING.md):
  - const/register/ram varnodes compare by (space, offset, size); unique and
    stack-space varnodes compare by presence only.
  - LOAD/STORE: the leading space-id const input is dropped on both sides.
  - conditional jumps: the suite-pinned lifter re-materializes the branch
    predicate while Ghidra reads flag registers; ops defining the CBRANCH
    condition are collapsed on both sides, so jcc compare as (CBRANCH, target).
  - CALL/CALLIND: Ghidra pushes the return address and routes through temps;
    the suite-pinned shape carries the target on the op instead. Both sides
    normalize to the call op with its target.
  - RETURN: Ghidra carries the RIP temp; normalized to the bare op.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
from collections import defaultdict

from dump_local import _serialize_op, iter_entries

from triage_web.pcode import Translator

ALIAS = {
    "JE": "JZ",
    "JNE": "JNZ",
    "JAE": "JNB",
    "JBE": "JNA",
    "JA": "JNBE",
    "JGE": "JNL",
    "JLE": "JNG",
    "JG": "JNLE",
    "JL": "JNGE",
    "SETE": "SETZ",
    "SETNE": "SETNZ",
    "SETAE": "SETNB",
    "SETBE": "SETNA",
    "SETA": "SETNBE",
    "SETGE": "SETNL",
    "SETLE": "SETNG",
    "SETG": "SETNLE",
    "SETL": "SETNGE",
    "CMOVE": "CMOVZ",
    "CMOVNE": "CMOVNZ",
    "CMOVAE": "CMOVNB",
    "CMOVBE": "CMOVNA",
    "CMOVA": "CMOVNBE",
    "CMOVGE": "CMOVNL",
    "CMOVLE": "CMOVNG",
    "CMOVG": "CMOVNLE",
    "CMOVL": "CMOVNGE",
}


def _canonical(m: str) -> str:
    m = m.upper()
    return ALIAS.get(m, m)


def _is_jcc(m: str) -> bool:
    return m.startswith("J") and m != "JMP"


_COMMUTATIVE = frozenset({"INT_ADD", "INT_MULT", "INT_AND", "INT_OR", "INT_XOR"})


def _vn(v) -> tuple | None:
    if v is None:
        return None
    space, off, size = v[0], v[1], v[2]
    if space == "const":
        return ("c", off % (1 << (8 * (size or 8))), size)
    if space == "register":
        return ("r", off, size)
    if space == "unique":
        return ("u", size)
    if space == "ram":
        return ("m", off, size)
    return ("s", size)


def _collapse_cond(ops: list[dict]) -> list[dict]:
    cbranch = None
    for op in ops:
        if op["op"] == "CBRANCH":
            cbranch = op
            break
    if cbranch is None:
        return ops
    cond_keys = set()
    for v in cbranch["i"] or []:
        if v and v[0] == "unique":
            cond_keys.add((v[1], v[2]))
    for _ in range(10):
        changed = False
        kept = []
        for op in ops:
            out = op["o"]
            if op is not cbranch and out and out[0] == "unique" and (out[1], out[2]) in cond_keys:
                changed = True
                for v in op["i"] or []:
                    if v and v[0] == "unique":
                        cond_keys.add((v[1], v[2]))
                continue
            kept.append(op)
        ops = kept
        if not changed:
            break
    return ops


def _normalize(entry: dict) -> list[tuple]:
    mnem = _canonical(entry["m"])
    ops = entry["ops"]
    if _is_jcc(mnem):
        ops = _collapse_cond(ops)
    seq = []
    for op in ops:
        name = op["op"]
        ins = list(op["i"] or [])
        if name in ("LOAD", "STORE") and ins:
            ins = ins[1:]
        if name == "CALL":
            tgt = None
            if ins and ins[0] and ins[0][0] in ("const", "ram"):
                tgt = ins[0][1]
            if tgt is None:
                tgt = op.get("t")
            return [("CALL", tgt)]
        if name == "CALLIND":
            return [("CALLIND", _vn(ins[0]) if ins else None)]
        if name == "RETURN":
            return [("RETURN",)]
        if name == "BRANCH":
            tgt = ins[0][1] if ins and ins[0] else op.get("t")
            return [("BRANCH", tgt)]
        if name == "CBRANCH":
            tgt = None
            for v in ins:
                if v and v[0] in ("const", "ram"):
                    tgt = v[1]
                    break
            return [("CBRANCH", tgt)]
        ivns = tuple(_vn(v) for v in ins)
        if name in _COMMUTATIVE:
            ivns = tuple(sorted(ivns))
        seq.append((name, _vn(op["o"]), ivns))
    return seq


_TRANSLATOR = Translator()


def _retranslate(entries: list[dict]) -> None:
    """Rebuild ops from typed descriptors so the compare measures the live tables."""
    insns = [{"address": e["a"], "mnemonic": e["m"], "operands": e["d"], "size": e["n"]} for e in entries if e.get("d")]
    if not insns:
        return
    per_insn: list[list] = []
    _TRANSLATOR.translate(insns, per_insn=per_insn)
    it = iter(per_insn)
    for e in entries:
        if e.get("d"):
            e["ops"] = [_serialize_op(op) for op in next(it)]


def compare_streams(local_entries, ghidra_entries) -> dict:
    """Join two entry streams per address without materializing either dump.

    The ghidra side reduces to normalized op sequences; each local entry is
    compared as it streams and its matched ghidra entry is dropped, so peak
    memory stays near the normalized size of the larger dump.
    """
    lentries = list(local_entries)
    _retranslate(lentries)
    gmap: dict[int, tuple] = {}
    for e in ghidra_entries:
        gmap[e["a"]] = (e["m"], _canonical(e["m"]), _normalize(e), {op["op"] for op in e["ops"]})
    joined = agree = local_only = 0
    mismatches = []
    mnem_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # total, agree
    op_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # ghidra insns, local insns, agree
    for e in lentries:
        g = gmap.pop(e["a"], None)
        if g is None:
            local_only += 1
            continue
        joined += 1
        graw, gm, gseq, gnames = g
        lseq = _normalize(e)
        ok = gseq == lseq
        agree += ok
        lnames = {op["op"] for op in e["ops"]}
        mnem_stats[gm][0] += 1
        mnem_stats[gm][1] += ok
        for n in gnames:
            op_stats[n][0] += 1
        for n in lnames:
            op_stats[n][1] += 1
        if ok:
            for n in gnames:
                op_stats[n][2] += 1
        elif len(mismatches) < 10000:
            mismatches.append({"addr": e["a"], "ghidra_m": graw, "local_m": e["m"], "g": gseq, "l": e["ops"]})
    return {
        "joined": joined,
        "agree": agree,
        "pct": (100.0 * agree / joined) if joined else 0.0,
        "ghidra_only": len(gmap),
        "local_only": local_only,
        "mnem_stats": dict(mnem_stats),
        "op_stats": dict(op_stats),
        "mismatches": mismatches,
    }


def compare_pair(local: dict, ghidra: dict) -> dict:
    return compare_streams(local["entries"], ghidra["entries"])


def _merge_totals(per_binary: dict[str, dict]) -> dict:
    mnem: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    op: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    tot = {"joined": 0, "agree": 0, "ghidra_only": 0, "local_only": 0}
    for r in per_binary.values():
        for k in tot:
            tot[k] += r[k]
        for m, (n, a) in r["mnem_stats"].items():
            mnem[m][0] += n
            mnem[m][1] += a
        for o, (g, ln, a) in r["op_stats"].items():
            op[o][0] += g
            op[o][1] += ln
            op[o][2] += a
    joined = tot["joined"]
    return {
        **tot,
        "pct": (100.0 * tot["agree"] / joined) if joined else 0.0,
        "mnem_stats": dict(mnem),
        "op_stats": dict(op),
    }


def _fmt_report(name: str, totals: dict, per_binary: dict[str, dict], examples: list, max_examples: int) -> str:
    lines = [f"# p-code differential report: {name}", ""]
    lines.append(f"- instructions joined: {totals['joined']}")
    lines.append(f"- agreement: {totals['agree']}/{totals['joined']} = {totals['pct']:.3f}%")
    lines.append(f"- ghidra-only addresses: {totals['ghidra_only']}")
    lines.append(f"- local-only addresses: {totals['local_only']}")
    lines.append("")
    lines.append("## per-binary")
    lines.append("| binary | joined | agree | pct | ghidra-only | local-only |")
    lines.append("|---|---|---|---|---|---|")
    for b in sorted(per_binary):
        r = per_binary[b]
        lines.append(
            f"| {b} | {r['joined']} | {r['agree']} | {r['pct']:.3f} | {r['ghidra_only']} | {r['local_only']} |"
        )
    lines.append("")
    lines.append("## per-mnemonic (worst first)")
    lines.append("| mnemonic | joined | agree | pct |")
    lines.append("|---|---|---|---|")
    rows = sorted(totals["mnem_stats"].items(), key=lambda kv: (kv[1][1] / kv[1][0] if kv[1][0] else 1.0, -kv[1][0]))
    for m, (n, a) in rows:
        pct = 100.0 * a / n if n else 100.0
        lines.append(f"| {m} | {n} | {a} | {pct:.2f} |")
    lines.append("")
    lines.append("## per-opcode")
    lines.append("| opcode | ghidra insns | local insns | agree insns |")
    lines.append("|---|---|---|---|")
    for o, (g, ln, a) in sorted(totals["op_stats"].items(), key=lambda kv: -kv[1][0]):
        lines.append(f"| {o} | {g} | {ln} | {a} |")
    lines.append("")
    lines.append(f"## first {max_examples} mismatches")
    for ex in examples[:max_examples]:
        binary = ex.get("binary", "")
        lines.append(f"### {binary}:{hex(ex['addr'])} ghidra={ex['ghidra_m']} local={ex['local_m']}")
        lines.append("```json")
        lines.append("ghidra: " + json.dumps(ex["g"]))
        lines.append("local:  " + json.dumps(ex["l"]))
        lines.append("```")
    return "\n".join(lines) + "\n"


def _pairs_from_args(args: argparse.Namespace) -> list[tuple[str, str, str]]:
    pairs = []
    if os.path.isdir(args.paths[0]) and os.path.isdir(args.paths[1]):
        local_dir, ghidra_dir = args.paths
        for gp in sorted(glob.glob(os.path.join(ghidra_dir, "*.ghidra.json"))):
            base = os.path.basename(gp)[: -len(".ghidra.json")]
            lp = os.path.join(local_dir, base + ".local.json")
            if os.path.exists(lp):
                pairs.append((base, lp, gp))
        return pairs
    if len(args.paths) % 2 != 0:
        raise SystemExit("file mode needs an even number of paths (local ghidra pairs)")
    for i in range(0, len(args.paths), 2):
        base = os.path.basename(args.paths[i])[: -len(".local.json")]
        pairs.append((base, args.paths[i], args.paths[i + 1]))
    return pairs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", help="<local_dir> <ghidra_dir> or pairs of files")
    parser.add_argument("--report", default="", help="write a markdown report here")
    parser.add_argument("--examples", type=int, default=10)
    args = parser.parse_args()

    pairs = _pairs_from_args(args)
    if not pairs:
        raise SystemExit("no comparable pairs found")
    per_binary = {}
    for name, lp, gp in pairs:
        per_binary[name] = compare_streams(iter_entries(lp), iter_entries(gp))
    totals = _merge_totals(per_binary)
    examples = []
    for name in sorted(per_binary):
        for ex in per_binary[name]["mismatches"]:
            ex["binary"] = name
            examples.append(ex)
    label = ", ".join(n for n, _l, _g in pairs) if len(pairs) <= 3 else f"{len(pairs)} binaries"
    report = _fmt_report(label, totals, per_binary, examples, args.examples)
    if args.report:
        with open(args.report, "w", encoding="utf-8", newline="\n") as f:
            f.write(report)
    else:
        print(report)
    print(
        f"TOTAL {totals['agree']}/{totals['joined']} = {totals['pct']:.3f}% "
        f"({len(per_binary)} binaries, ghidra-only {totals['ghidra_only']}, local-only {totals['local_only']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
