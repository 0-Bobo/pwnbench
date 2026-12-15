#!/usr/bin/env python3
"""Third-party license inventory + copyleft gate for the MIT core (Phase 38).

Runs `pip-licenses` inside the current environment, writes the inventory table
(markdown) to --output for upload as a CI artifact, and applies the copyleft
policy:

  --core       gate mode: exit non-zero if ANY installed dependency license
               contains a copyleft token (GPL/LGPL/AGPL). Run against the
               core-only environment (`uv sync --no-dev`): this is the hard
               MIT-core gate.
  --flag-only  advisory mode: same scan, but copyleft hits are reported without
               failing. Run against the full extras environment
               (`uv sync --all-extras --dev`); the repo knowingly ships copyleft
               runtime-optional backends (unicorn GPL-2.0, keystone-engine
               GPL-2.0, py7zr LGPL-2.1) behind HAS_* feature flags.

The gate is a case-insensitive substring match for "gpl", which covers GPL,
LGPL and AGPL spellings across metadata variance (e.g. "GNU General Public
License v2", "GPL-2.0-only", "LGPLv2.1").
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

COPYLEFT_TOKEN = "gpl"


def _licenses_table(fmt: str) -> str:
    # Via sys.executable -m so it works without the venv on PATH (CI `uv run`
    # activates it; a bare `python scripts/...` locally does not).
    result = subprocess.run(
        [sys.executable, "-m", "piplicenses", f"--format={fmt}"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        # Some PyPI metadata carries cp1252 bytes (curly quotes); never crash the
        # inventory over a mis-encoded license string.
        errors="replace",
    )
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="pip-licenses inventory + copyleft gate")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--core", action="store_true", help="fail on any copyleft license (MIT core gate)")
    mode.add_argument("--flag-only", action="store_true", help="report copyleft licenses without failing")
    parser.add_argument("--output", default="licenses.md", help="markdown inventory output path (CI artifact)")
    args = parser.parse_args()

    packages = json.loads(_licenses_table("json"))
    offenders = sorted(
        (p["Name"], p["Version"], p["License"]) for p in packages if COPYLEFT_TOKEN in p.get("License", "").lower()
    )

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_licenses_table("markdown"), encoding="utf-8")
    print(f"license inventory: {len(packages)} package(s) -> {out}")

    if not offenders:
        print("copyleft scan: clean")
        return 0
    for name, version, license in offenders:
        print(f"  {name}=={version}: {license}")
    if args.core:
        print(
            f"FAIL: {len(offenders)} copyleft license(s) in the MIT core dependency set, the core must stay permissive",
            file=sys.stderr,
        )
        return 1
    print(
        f"FLAG (non-failing): {len(offenders)} copyleft license(s) among the runtime-optional extras "
        "(expected and accepted: see DISTRIBUTION.md: py7zr LGPL-2.1, pwntools mixed MIT/GPL, "
        "paramiko LGPL-2.1 (transitive of pwntools), pyvex BSD-2-Clause AND GPL-2.0-only (transitive of angr))"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
