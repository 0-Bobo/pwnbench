"""The flag-from-binary solve option (``find_binary_flag``).

Sections: solve() positive (binary carries the flag, the run captured
nothing, option on: reported as binary-derived, never as a captured flag) →
solve() negative (option off, same masked run: unchanged, still silent) →
solve() unchanged-default (option on, nothing flag-shaped in the binary:
exactly as silent as today) → option off leaves captured solves untouched →
server API plumbing (both autopwn endpoints expose the param, default off).

The run is forced to capture nothing with ``only=["definitely_not_a_real_strategy"]``:
the plan list collapses to one forced unknown row that crashes, which is the
masked/overwritten-flag end state the option exists for.

Run: UV_PROJECT_ENVIRONMENT=.uv uv run python -m pytest tests/test_solve_binary_flag.py -q
"""

from __future__ import annotations

import inspect

from triage_web.autopwn import solve

FLAG = "SMDCC{br0ws3r_st0ry}"
FLAG_PATTERN = r"SMDCC\{[^}]+\}"
_MASKED = ["definitely_not_a_real_strategy"]


def _write_binary(tmp_path, body: bytes) -> str:
    # \x7fELF magic so the solve takes the real staged path; the flag body sits
    # after padding, the way it would in rodata.
    p = tmp_path / "chall"
    p.write_bytes(b"\x7fELF" + b"\x00" * 64 + body + b"\x00" * 32)
    return str(p)


def _run_solve(path, tmp_path, *, find_binary_flag: bool, only=None):
    events: list[dict] = []
    res = solve(
        path,
        only=only,
        budget_s=10.0,
        flag_pattern=FLAG_PATTERN,
        find_binary_flag=find_binary_flag,
        on_event=events.append,
    )
    return res, events


def test_find_binary_flag_reports_binary_derived_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    path = _write_binary(tmp_path, FLAG.encode())
    res, events = _run_solve(path, tmp_path, find_binary_flag=True, only=_MASKED)

    assert res.success is False
    assert res.flag is None
    assert res.strategy is None
    assert res.binary_flag == FLAG
    assert res.binary_flag_reason
    # the binary-derived flag is a separate report, never a captured one
    assert all(e.get("kind") != "strategy_done" or not e.get("flag") for e in events)
    hits = [e for e in events if e.get("kind") == "binary_flag"]
    assert len(hits) == 1
    assert hits[0]["flag"] == FLAG
    assert hits[0]["reason"] == res.binary_flag_reason
    dones = [e for e in events if e.get("kind") == "done"]
    assert len(dones) == 1
    assert dones[0]["result"]["flag"] is None
    assert dones[0]["result"]["binary_flag"] == FLAG
    assert events.index(hits[0]) < events.index(dones[0])
    assert "flag found in the binary" in res.summary()


def test_find_binary_flag_off_keeps_silent_behavior(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    path = _write_binary(tmp_path, FLAG.encode())
    res, events = _run_solve(path, tmp_path, find_binary_flag=False, only=_MASKED)

    assert res.success is False
    assert res.flag is None
    assert res.binary_flag is None
    assert res.binary_flag_reason == ""
    assert not [e for e in events if e.get("kind") == "binary_flag"]
    assert "flag found in the binary" not in res.summary()


def test_find_binary_flag_on_nothing_found_stays_silent(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    path = _write_binary(tmp_path, b"just some regular strings here")
    res, events = _run_solve(path, tmp_path, find_binary_flag=True, only=_MASKED)

    assert res.success is False
    assert res.flag is None
    assert res.binary_flag is None
    assert res.binary_flag_reason == ""
    assert not [e for e in events if e.get("kind") == "binary_flag"]
    assert "flag found in the binary" not in res.summary()


def test_option_off_leaves_captured_solves_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))
    path = _write_binary(tmp_path, FLAG.encode())
    res, events = _run_solve(path, tmp_path, find_binary_flag=False)

    # today's behavior, unchanged: the static-string capture still finishes the solve
    assert res.success is True
    assert res.flag == FLAG
    assert res.binary_flag is None
    assert not [e for e in events if e.get("kind") == "binary_flag"]


def test_api_endpoints_expose_find_binary_flag_default_off():
    from triage_web import server

    for fn in (server.api_autopwn, server.api_autopwn_stream):
        assert inspect.signature(fn).parameters["find_binary_flag"].default is False


def test_binary_string_flag_needs_a_path() -> None:
    from triage_web.autopwn import _binary_string_flag

    assert _binary_string_flag(None, FLAG_PATTERN) is None
    assert _binary_string_flag("", FLAG_PATTERN) is None


def test_binary_string_flag_swallows_scan_failures(monkeypatch) -> None:
    from triage_web.autopwn import _binary_string_flag

    def boom(path, flag_pattern=None):
        raise RuntimeError("synthetic scan failure")

    monkeypatch.setattr("triage_web.autopwn.strat_static_strings.solve_static_strings", boom)
    assert _binary_string_flag("/var/empty/challenge", FLAG_PATTERN) is None


def test_binary_string_flag_rejects_off_pattern_flags(monkeypatch) -> None:
    from triage_web.autopwn import _binary_string_flag

    class _Res:
        ok = True
        flag = "totally-not-our-flag-format"
        reason = "static strings"

    monkeypatch.setattr(
        "triage_web.autopwn.strat_static_strings.solve_static_strings",
        lambda path, flag_pattern=None: _Res(),
    )
    assert _binary_string_flag("/var/empty/challenge", FLAG_PATTERN) is None
