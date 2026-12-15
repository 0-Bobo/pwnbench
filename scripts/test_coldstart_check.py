from __future__ import annotations

import sys

import coldstart_check

# Fast real subprocesses stand in for the CI cold-start flow, the point is
# the timing/threshold logic, not the flow itself (CI exercises that).


def test_default_threshold_is_the_distributions_300s_promise():
    args = coldstart_check.parse_args(["--", "bash", "flow.sh"])
    assert args.threshold_seconds == 300.0
    assert args.timeout_seconds is None  # kill timeout defaults to the threshold


def test_fast_command_within_threshold_passes():
    rc = coldstart_check.main(["--threshold-seconds", "60", "--", sys.executable, "-c", "print('smoke ok')"])
    assert rc == 0


def test_command_sleeping_past_tiny_threshold_fails():
    # Finishes (before its kill timeout) but over the promise: the wall-time
    # comparison must fail it.
    rc = coldstart_check.main(
        [
            "--threshold-seconds",
            "0.05",
            "--timeout-seconds",
            "10",
            "--",
            sys.executable,
            "-c",
            "import time; time.sleep(0.2)",
        ]
    )
    assert rc == 1


def test_hung_command_is_killed_at_timeout_and_fails():
    rc = coldstart_check.main(
        [
            "--threshold-seconds",
            "300",
            "--timeout-seconds",
            "0.05",
            "--",
            sys.executable,
            "-c",
            "import time; time.sleep(30)",
        ]
    )
    assert rc == 1


def test_failing_command_fails_even_when_fast():
    rc = coldstart_check.main(["--threshold-seconds", "60", "--", sys.executable, "-c", "import sys; sys.exit(3)"])
    assert rc == 1
