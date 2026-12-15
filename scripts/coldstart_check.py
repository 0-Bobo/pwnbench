#!/usr/bin/env python3
"""Cold-start wall-time check for the Phase 38 distribution promise.

DISTRIBUTION.md ("Cold-start promise"): a cold machine goes from one artifact
to a working UI in <= 5 minutes. This script times the whole flow as a single
command: in CI: create a clean venv, pip install the wheel, boot the server
on 127.0.0.1, receive HTTP 200 from /, and fails when the measured wall time
exceeds the promised threshold.

stdlib only by design: the CI `coldstart` job runs it with the bare system
python3, because a cold machine has neither uv nor the project environment.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time


def measure(command: list[str], timeout: float) -> tuple[float, int | None]:
    """Run `command`, return (elapsed seconds, returncode).

    A command still running at `timeout` is killed; its returncode comes back
    as None because there is no honest exit status for a killed process.
    Child stdout/stderr stream straight through so CI logs show the install
    and server output live. Returncode 127 means the command could not be
    started at all (OSError, e.g. interpreter missing): the POSIX
    command-not-found convention.
    """
    start = time.perf_counter()
    try:
        result = subprocess.run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return time.perf_counter() - start, None
    except OSError:
        return time.perf_counter() - start, 127
    return time.perf_counter() - start, result.returncode


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="time a cold-start command and fail if it exceeds the DISTRIBUTION.md promise"
    )
    parser.add_argument(
        "--threshold-seconds",
        type=float,
        default=300.0,
        help="the cold-start promise in seconds (default: 300 = the 5-minute promise from DISTRIBUTION.md)",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=None,
        help="kill the command at this wall time (default: the threshold: a hung cold start IS a broken promise)",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="the cold-start flow to time, after -- (e.g. -- bash coldstart_flow.sh)",
    )
    args = parser.parse_args(argv)

    # REMAINDER may keep the "--" separator depending on where it appears.
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if not args.command:
        parser.error("no command given: pass the cold-start flow after --")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    timeout = args.timeout_seconds if args.timeout_seconds is not None else args.threshold_seconds
    elapsed, returncode = measure(args.command, timeout=timeout)

    if returncode is None:
        print(
            f"FAIL: cold start hung past its kill timeout ({timeout:g}s)",
            file=sys.stderr,
        )
        return 1
    if returncode == 127:
        print(
            f"FAIL: cold-start command could not be started after {elapsed:.1f}s",
            file=sys.stderr,
        )
        return 1
    print(f"cold start: {elapsed:.1f}s (promise: <= {args.threshold_seconds:g}s)")
    if returncode != 0:
        print(f"FAIL: cold-start command exited {returncode}", file=sys.stderr)
        return 1
    if elapsed > args.threshold_seconds:
        print(
            f"FAIL: cold start took {elapsed:.1f}s: over the {args.threshold_seconds:g}s promise",
            file=sys.stderr,
        )
        return 1
    print(f"PASS: {elapsed:.1f}s <= {args.threshold_seconds:g}s promise")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
