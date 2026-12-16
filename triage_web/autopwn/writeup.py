from __future__ import annotations

import re
from pathlib import Path

from triage_web.autopwn import cwe_db

_SCRIPT_STRATEGIES = {"ret2win", "z3", "format_string", "uaf", "angr", "ret2libc", "menu_ret2libc"}

_CWE_IDS = {
    "ret2win": "121",
    "ret2libc": "121",
    "rop_syscall": "121",
    "stackcmp": "121",
    "stack_leak": "121",
    "format_string": "134",
    "uaf": "416",
    "secretleak": "338",
    "gdb_answers": "200",
    "menu_ret2libc": "121",
    "argv_checker": "20",
}

_SEVERITY = {
    "ret2win": "high",
    "ret2libc": "high",
    "rop_syscall": "high",
    "stackcmp": "high",
    "stack_leak": "high",
    "uaf": "high",
    "format_string": "high",
    "angr": "medium",
    "z3": "medium",
    "keygen": "medium",
    "brute": "medium",
    "argv_transform": "medium",
    "secretleak": "medium",
    "gdb_answers": "medium",
    "static_strings": "info",
    "emulate": "info",
    "uncalled_fn": "info",
    "smc": "info",
    "vm": "info",
    "remote_quiz": "info",
    "menu_ret2libc": "high",
    "argv_checker": "medium",
}

_VULN_CLASS = {
    "ret2win": "stack buffer overflow (ret2win)",
    "ret2libc": "stack buffer overflow (ret2libc: no in-binary win target; uses a leaked and identified glibc build)",
    "rop_syscall": (
        "stack buffer overflow (raw-syscall ROP: no libc; chain built from in-binary syscall gadgets "
        "to open/read/write the flag)"
    ),
    "format_string": "format string vulnerability",
    "uaf": "use-after-free (dangling callback)",
    "angr": "memory-safety bug recovered via symbolic execution",
    "z3": "key-check guard recovered via constraint solving (no memory-safety bug)",
    "keygen": "weak key-check guard (hard-coded compare, no memory-safety bug)",
    "brute": "weak/brute-forceable secret (no memory-safety bug)",
    "emulate": "flag recovered via emulation, not vulnerability exploitation",
    "static_strings": "flag string compiled into the binary (no exploitation needed)",
    "smc": "self-modifying/packed code, statically unwrapped (no memory-safety bug)",
    "vm": "custom VM-interpreter bytecode decode (not a memory-safety bug)",
    "stackcmp": "stack buffer overflow clobbering an adjacent constant-compare guard",
    "secretleak": "unseeded rand()-derived secret, predictable and replayable",
    "remote_quiz": "remote service protocol replayed programmatically (no memory-safety bug)",
    "uncalled_fn": "flag-printing function compiled in but unreachable from any input path (no memory-safety bug)",
    "argv_transform": ("argv[1] checked through a per-character transform against a hard-coded table (weak checker)"),
    "gdb_answers": (
        "flag value materialized only at runtime and recoverable from register/memory state "
        "(weak checker, no memory-safety bug)"
    ),
    "stack_leak": "stack buffer overflow on an executable stack; leaked return address runs shellcode",
    "menu_ret2libc": (
        "stack buffer overflow behind a menu loop (ret2libc: GOT leak via the menu, then "
        "system(/bin/sh) on a second pass)"
    ),
    "argv_checker": (
        "stdin checked with a per-character arithmetic transform against a hard-coded target "
        "table (weak checker, no memory-safety bug)"
    ),
}

_REMEDIATION = {
    "ret2win": (
        "Build with stack canaries and -fstack-protector-strong, "
        "and bound every write to the size of its destination buffer."
    ),
    "ret2libc": (
        "Same fix as ret2win: canaries + bounded writes. "
        "A missing win-function doesn't stop exploitation if libc itself can be leaked and identified."
    ),
    "rop_syscall": (
        "Same fix as ret2win: canaries + bounded writes. Statically linking libc and stripping symbols "
        "removes convenience targets but not the bug; enable PIE/ASLR and seccomp so a raw open/read/write "
        "chain cannot reach the flag."
    ),
    "format_string": (
        "Never pass attacker-controlled data as a printf-family format argument; use a constant format string."
    ),
    "uaf": (
        "Clear every pointer to an object immediately after free(), "
        "or adopt an allocator with use-after-free hardening."
    ),
    "angr": (
        "The path was recovered symbolically, not read from source; "
        "confirm the underlying memory-safety defect manually before trusting the fix."
    ),
    "z3": (
        "Replace the hard-coded key-check guard with a cryptographically sound comparison, "
        "or remove the shortcut path entirely."
    ),
    "keygen": "Avoid compiling secrets or keys directly into the binary.",
    "brute": "Increase the secret's length or entropy so brute-force is infeasible within a realistic time budget.",
    "emulate": (
        "No code was exploited; "
        "review whether the emulated logic should be exposed to the caller unauthenticated at all."
    ),
    "static_strings": (
        "No code was exploited; the flag was recoverable with plain `strings`. Compile secrets out of release binaries."
    ),
    "smc": (
        "Self-modifying or packed code only slows analysis, it is not a security boundary; "
        "audit the unwrapped logic directly."
    ),
    "vm": "A custom bytecode VM is obscurity, not security; audit the interpreter and its bytecode semantics directly.",
    "stackcmp": (
        "Same fix as ret2win: canaries + bounded writes; keep the compare guard in a separate "
        "object so an overflowing buffer cannot reach the constant being compared."
    ),
    "secretleak": (
        "Seed the PRNG from a cryptographically secure source (or drop rand() for security-relevant "
        "values entirely); an unseeded rand() repeats the same sequence on every run."
    ),
    "remote_quiz": (
        "Randomize the service's task generation and rate-limit connections so a scripted "
        "replay of the protocol cannot shortcut the challenge."
    ),
    "uncalled_fn": (
        "No code was exploited; the flag lives in a function no input path ever calls. "
        "Remove dead flag-printing code from release builds instead of relying on it never being reached."
    ),
    "argv_transform": (
        "A per-character transform leaks one position at a time; compare a salted hash of the expected "
        "input instead so the answer cannot be recovered position-by-position."
    ),
    "stack_leak": (
        "Same fix as ret2win: canaries + bounded writes. Link with -z noexecstack so the leaked "
        "return address cannot redirect execution to injected shellcode."
    ),
    "gdb_answers": (
        "Compare a salted hash of the expected value instead of a value the program derives and holds "
        "in registers or memory; the checked secret must never be materialized before the comparison passes."
    ),
    "menu_ret2libc": (
        "Same fix as ret2win: canaries + bounded writes. Also validate the menu choice before "
        "reusing the loop, since the extra iteration is what gives the attacker a second pass."
    ),
    "argv_checker": (
        "Compare a salted hash of the expected input instead of a per-character arithmetic "
        "transform so each position cannot be verified independently."
    ),
}


def _overview(result: dict, recon: dict, name: str) -> str:
    strategy = result.get("strategy")
    seconds = result.get("seconds", 0)
    if result.get("success"):
        fmt = f" ({recon.get('arch')}/{recon.get('format')})" if recon.get("format") else ""
        if result.get("flag"):
            return (
                f"Pwnbench ran its autopwn pipeline against `{name}`{fmt} and recovered the flag "
                f"using the `{strategy}` strategy in {seconds}s. The sections below cover the "
                "target's protections, why that strategy was chosen over the alternatives Pwnbench "
                "considered, and the exact exploit or derivation used, followed by the full "
                "attempt timeline for reproducibility."
            )
        return (
            f"Pwnbench ran its autopwn pipeline against `{name}`{fmt} and proved the exploit "
            f"mechanism using the `{strategy}` strategy in {seconds}s without recovering a real "
            "flag (no remote endpoint or real flag artifact supplied the value). The sections "
            "below cover the target's protections, why that strategy was chosen over the "
            "alternatives Pwnbench considered, and what the winning run observed, followed by "
            "the full attempt timeline."
        )
    attempts_n = len(result.get("attempts") or [])
    return (
        f"Pwnbench ran its autopwn pipeline against `{name}` and did not recover a flag after "
        f"exhausting {attempts_n} strategy attempt(s) in {seconds}s. The recon, ranked plan "
        "and per-strategy failure detail below are the handoff for continuing the solve by hand."
    )


def generate_writeup(result: dict) -> str:
    recon = result.get("recon") or {}
    name = Path(result.get("path", "target")).name
    strategy = result.get("strategy")
    success = bool(result.get("success"))
    seconds = result.get("seconds", 0)

    lines: list[str] = [f"# {name}: autopwn writeup", "", _overview(result, recon, name), ""]

    lines += ["## Summary", ""]
    lines.append(f"- Binary: `{result.get('path', '?')}`")
    if recon.get("format"):
        lines.append(f"- Format: {recon.get('arch', '?')} {recon.get('bits', '?')}-bit {recon.get('format', '?')}")
    protections = recon.get("protections") or {}
    if protections:
        lines.append("- Protections: " + ", ".join(f"{k} {v}" for k, v in protections.items()))

    vuln_class = _VULN_CLASS.get(strategy or "")
    cwe_entry = None
    cwe_id = _CWE_IDS.get(strategy or "")
    if cwe_id:
        cwe_entry = cwe_db.lookup(cwe_id)
    if cwe_entry:
        vuln_class = f"{vuln_class}; CWE-{cwe_entry.id}: {cwe_entry.name}"
    if success:
        if result.get("flag"):
            lines.append(f"- Flag: `{result.get('flag')}`")
        else:
            lines.append("- Flag: none recovered (mechanism proven; no real flag source)")
        lines.append(f"- Winning strategy: `{strategy}` in {seconds}s")
        severity = _SEVERITY.get(strategy or "")
        if severity:
            lines.append(f"- Severity: {severity}")
        if vuln_class:
            lines.append(f"- Vulnerability class: {vuln_class}")
    else:
        lines.append(f"- Solved: no (every strategy exhausted in {seconds}s)")
    lines.append("")

    plans = recon.get("plans") or []
    winner_plan = next((p for p in plans if p.get("name") == strategy), None)
    why = winner_plan.get("why") if winner_plan else None
    if why or vuln_class:
        lines += ["## Vulnerability Analysis", ""]
        if why:
            lines += [
                "Pwnbench's classifier ranked this strategy above the others it considered "
                f"for the following reason: {why}",
                "",
            ]
        if vuln_class:
            lines.append(f"This places the finding in the following class: {vuln_class}.")
            remediation = _REMEDIATION.get(strategy or "")
            if remediation:
                lines.append(f"Suggested remediation: {remediation}")
            if cwe_entry and cwe_entry.mitigations:
                lines.append(f"MITRE-listed mitigation (CWE-{cwe_entry.id}): {cwe_entry.mitigations[0]}")
            lines.append("")

    attempts = result.get("attempts") or []
    proof = (result.get("proof") or "").rstrip()
    if proof:
        if strategy in _SCRIPT_STRATEGIES:
            lines += [
                "## Exploit",
                "",
                "The script below reproduces the solve end-to-end against the target binary "
                "(or the remote instance it was run against); replaying it independently "
                "confirms the result without relying on this report.",
                "",
                "```python",
                proof,
                "```",
                "",
            ]
        elif strategy == "smc":
            lines += [
                "## Decoded image",
                "",
                "The self-modifying-code layer was statically decoded (header repair, "
                f"stub-derived unwrap) without ever executing the target: `{proof}`.",
                "",
            ]
        else:
            winner = next((a for a in attempts if a.get("flag")), None)
            evidence = ((winner or {}).get("detail") or proof).rstrip()
            if result.get("flag"):
                intro = f"The `{strategy}` strategy recovered the flag"
            else:
                intro = f"The `{strategy}` strategy completed the exploit mechanism (no flag recovered)"
            elapsed = (winner or {}).get("seconds")
            if elapsed:
                intro += f" in {elapsed}s"
            confidence = (winner or {}).get("confidence")
            if confidence:
                intro += f" (confidence: {confidence})"
            lines += ["## Evidence", "", intro + ". The winning attempt reported:", "", "```", evidence, "```", ""]
            if strategy == "static_strings":
                m = re.search(r"(\d+) candidate", evidence)
                if m:
                    lines += [
                        f"The binary carried {m.group(1)} flag-pattern candidate(s); the top-ranked candidate "
                        "is the flag in the summary above.",
                        "",
                    ]

    if attempts:
        lines += [
            "## Attempt Timeline",
            "",
            f"Pwnbench attempted {len(attempts)} strategy/strategies in ranked order, "
            "stopping at the first one that produced a flag. Each row is one attempt in run order:",
            "",
            "| # | strategy | result | elapsed | detail |",
            "|---|---|---|---|---|",
        ]
        for i, a in enumerate(attempts, 1):
            detail = a.get("detail") or ""
            if a.get("flag"):
                outcome = "✓ flag"
            elif detail.lower().startswith("skipped"):
                outcome = "- skipped"
            elif a.get("ok"):
                outcome = "✓ ran, no flag"
            else:
                outcome = "✗ no flag"
            detail = detail.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {i} | {a.get('strategy', '?')} | {outcome} | {a.get('seconds') or 0}s | {detail} |")
        lines.append("")

    if result.get("notes"):
        lines += ["## Notes", "", result["notes"], ""]

    return "\n".join(lines).rstrip() + "\n"


def default_writeup_path(result: dict) -> Path:
    target = Path(result.get("path", "target"))
    return target.with_name(f"{target.stem}-writeup.md")
