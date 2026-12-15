from __future__ import annotations

import inspect

from triage_web import server
from triage_web.autopwn import solve
from triage_web.autopwn.writeup import _VULN_CLASS, generate_writeup


def _result(**overrides):
    base = {
        "path": "/ctf/samples/unsolved",
        "success": False,
        "flag": None,
        "strategy": None,
        "seconds": 12.5,
        "proof": "",
        "attempts": [],
        "notes": "",
        "recon": {},
    }
    base.update(overrides)
    return base


def test_generate_writeup_shows_the_attempt_timeline_with_elapsed_and_miss_reasons():
    result = _result(
        attempts=[
            {"strategy": "smc", "ok": False, "seconds": 0.4, "detail": "mangled ELF e_ident (anti-tooling)"},
            {"strategy": "angr", "ok": False, "seconds": 11.2, "detail": "no success state reached"},
            {"strategy": "brute", "ok": False, "seconds": 0.0, "detail": "skipped - time budget exhausted"},
        ],
    )
    md = generate_writeup(result)
    assert "## Attempt Timeline" in md
    assert "| 1 | smc | ✗ no flag | 0.4s |" in md
    assert "| 2 | angr | ✗ no flag | 11.2s |" in md
    assert "| 3 | brute | - skipped |" in md
    assert "mangled ELF e_ident (anti-tooling)" in md
    assert "no success state reached" in md
    assert "time budget exhausted" in md


def test_generate_writeup_surfaces_the_winning_strategy_evidence():
    result = _result(
        success=True,
        flag="flag{MEMbuilt_42}",
        strategy="emulate",
        seconds=3.2,
        proof="stdout=flag{MEMbuilt_42}",
        attempts=[
            {
                "strategy": "static_strings",
                "ok": False,
                "seconds": 0.1,
                "detail": "no flag-pattern string in the binary",
            },
            {
                "strategy": "emulate",
                "ok": True,
                "seconds": 3.2,
                "detail": "flag recovered from emulated memory, never printed to stdout (stdout='')",
                "flag": "flag{MEMbuilt_42}",
            },
        ],
    )
    md = generate_writeup(result)
    assert "## Evidence" in md
    assert "## How the flag was found" not in md
    assert "| 2 | emulate | ✓ flag | 3.2s |" in md
    assert "| 1 | static_strings | ✗ no flag | 0.1s |" in md
    assert "flag recovered from emulated memory, never printed to stdout (stdout='')" in md
    assert "in 3.2s" in md


def test_generate_writeup_lists_static_string_candidates():
    result = _result(
        success=True,
        flag="flag{ab}",
        strategy="static_strings",
        seconds=0.2,
        proof="2 candidate(s)",
        attempts=[
            {"strategy": "static_strings", "ok": True, "seconds": 0.2, "detail": "2 candidate(s)", "flag": "flag{ab}"},
        ],
    )
    md = generate_writeup(result)
    assert "## Evidence" in md
    assert "2 candidate(s)" in md
    assert "`flag{ab}`" in md


def test_generate_writeup_assigns_a_severity():
    high = _result(
        success=True,
        flag="flag{a}",
        strategy="ret2win",
        seconds=1.0,
        proof="win()",
        attempts=[{"strategy": "ret2win", "ok": True, "seconds": 1.0, "detail": "win() hit", "flag": "flag{a}"}],
    )
    info = _result(
        success=True,
        flag="flag{ab}",
        strategy="static_strings",
        seconds=0.2,
        proof="1 candidate(s)",
        attempts=[
            {
                "strategy": "static_strings",
                "ok": True,
                "seconds": 0.2,
                "detail": "1 candidate(s)",
                "flag": "flag{ab}",
            },
        ],
    )
    unknown = _result(
        success=True,
        flag="flag{c}",
        strategy="mystery",
        seconds=1.0,
        proof="hit",
        attempts=[{"strategy": "mystery", "ok": True, "seconds": 1.0, "detail": "hit", "flag": "flag{c}"}],
    )
    assert "Severity: high" in generate_writeup(high)
    assert "Severity: info" in generate_writeup(info)
    assert "Severity" not in generate_writeup(unknown)


def test_writeup_vuln_class_covers_the_stackcmp_secretleak_and_remote_quiz_strategies():
    assert "stackcmp" in _VULN_CLASS
    assert "secretleak" in _VULN_CLASS
    assert "remote_quiz" in _VULN_CLASS


def test_default_budget_allows_a_full_strategy_sweep():
    assert inspect.signature(solve).parameters["budget_s"].default == 1200.0
    assert inspect.signature(server.api_autopwn).parameters["budget_s"].default == 1200.0
    assert inspect.signature(server.api_autopwn_stream).parameters["budget_s"].default == 1200.0
