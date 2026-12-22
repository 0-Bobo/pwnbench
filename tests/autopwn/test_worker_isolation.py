"""Isolated solver calls: the child absorbs native solver crashes."""

from __future__ import annotations

import ast
import inspect
import json
import re

import pytest

from triage_web.autopwn import registry, strat_ret2win
from triage_web.autopwn.runner import ProcResult
from triage_web.autopwn.worker import _decode, _encode


def test_the_native_solver_strategies_route_through_solver_call():
    # the invariant that matters: the server process never calls angr or z3
    # directly, only registry.solver_call (child interpreter). ret2win keeps
    # its orchestration in process; only its symbolic probe is isolated
    # (asserted by the source check below).
    for fn, banned in (
        (registry._run_angr, "solve_with_angr("),
        (registry._run_z3, "solve_z3("),
    ):
        src = inspect.getsource(fn)
        assert "solver_call(" in src, f"{fn.__name__} must ship the solver call out"
        assert banned not in src, f"{fn.__name__} still calls {banned} in the server process"

    ret2win_src = inspect.getsource(strat_ret2win._find_offset)
    assert "solver_call(" in ret2win_src
    assert "_symbolic_offset(path)" not in ret2win_src


def _proc(**kw) -> ProcResult:
    defaults = {
        "returncode": 0,
        "stdout": b"",
        "stderr": b"",
        "timed_out": False,
        "seconds": 1.0,
        "cmd": "",
        "runnable": True,
    }
    defaults.update(kw)
    return ProcResult(**defaults)


@pytest.mark.parametrize(
    ("proc", "reason_contains"),
    [
        (_proc(timed_out=True), "timed out"),
        (_proc(returncode=-11, stdout=b"Segmentation fault\n"), "contained"),
        (_proc(returncode=1, stdout=b"no json here\n"), "contained"),
        (_proc(runnable=False, stderr=b"solver scripts require Linux"), "Linux"),
        (_proc(stdout=b'{"unexpected": "shape"}\n'), "malformed worker result"),
    ],
)
def test_solver_failures_come_back_as_typed_results(monkeypatch, proc, reason_contains):
    import triage_web.autopwn.runner as runner_mod
    from triage_web.autopwn.strat_z3 import Z3Result

    # late binding: the reload test in test_angr_strategy re-executes the
    # strat modules, so module-level imports would pin stale class objects
    # and isinstance would compare against a dead class in full-suite order.
    monkeypatch.setattr(runner_mod, "run_script", lambda src, **kw: proc)
    result = registry.solver_call("triage_web.autopwn.strat_z3:solve_z3", Z3Result, budget=60.0, path="/bin/check")
    assert isinstance(result, Z3Result)
    assert result.ok is False
    assert reason_contains in result.reason


def test_solver_call_payload_names_the_ref_and_clamps_the_budget(monkeypatch):
    seen = {}

    def fake_run_script(src, **kw):
        seen["src"] = src
        seen.update(kw)
        return _proc(stdout=b'{"ok": false}\n')

    import triage_web.autopwn.runner as runner_mod
    from triage_web.autopwn.strat_z3 import Z3Result

    monkeypatch.setattr(runner_mod, "run_script", fake_run_script)
    registry.solver_call(
        "triage_web.autopwn.strat_z3:solve_z3",
        Z3Result,
        budget=500.0,  # above the cap
        path="/bin/check",
        run=False,
    )
    assert seen["timeout"] == registry._ISOLATED_CAP
    assert "run_solver_payload" in seen["src"]
    m = re.search(r"json\.loads\((\".*?\")\)\)\n", seen["src"])
    payload = json.loads(ast.literal_eval(m.group(1)))
    assert payload["ref"] == "triage_web.autopwn.strat_z3:solve_z3"
    assert payload["kwargs"]["path"] == "/bin/check"
    assert payload["kwargs"]["run"] is False


def test_solver_call_decodes_bytes_and_dataclass_round_trip(monkeypatch):
    from triage_web.autopwn.strat_ret2win import Ret2WinResult

    expected = Ret2WinResult(ok=True, flag="CTF{iso}", stdout=b"\x00\x01raw", offset=72)

    def fake_run_script(src, **kw):
        # the child prints exactly what run_solver_payload would print
        return _proc(stdout=(json.dumps(_encode(expected)) + "\n").encode())

    import triage_web.autopwn.runner as runner_mod

    monkeypatch.setattr(runner_mod, "run_script", fake_run_script)
    result = registry.solver_call(
        "triage_web.autopwn.strat_ret2win:solve_ret2win", Ret2WinResult, budget=30.0, path="/bin/check"
    )
    assert isinstance(result, Ret2WinResult)
    assert result == expected


def test_solver_call_raw_results_fold_failures_to_none(monkeypatch):
    import triage_web.autopwn.runner as runner_mod

    # ret2win's symbolic probe ships as a plain int|None: a good child
    # returns the decoded int, every failure path folds to None.
    monkeypatch.setattr(
        runner_mod,
        "run_script",
        lambda src, **kw: _proc(stdout=(json.dumps(_encode(72)) + "\n").encode()),
    )
    assert registry.solver_call("triage_web.autopwn.strat_ret2win:_symbolic_offset", None, budget=45.0, path="p") == 72

    for bad in (
        _proc(timed_out=True),
        _proc(returncode=-11),
        _proc(runnable=False, stderr=b"boom"),
        _proc(stdout=b"no json here\n"),
    ):
        monkeypatch.setattr(runner_mod, "run_script", lambda src, p=bad, **kw: p)
        result = registry.solver_call("triage_web.autopwn.strat_ret2win:_symbolic_offset", None, budget=45.0, path="p")
        assert result is None

    # a bare `null` line is the probe's real "no offset found" answer
    monkeypatch.setattr(runner_mod, "run_script", lambda src, **kw: _proc(stdout=b"null\n"))
    result = registry.solver_call("triage_web.autopwn.strat_ret2win:_symbolic_offset", None, budget=45.0, path="p")
    assert result is None


def test_run_solver_payload_executes_a_ref_in_process(capsys):
    # the function's real runs happen in child processes coverage never sees,
    # so exercise its body directly: ref parse, kwargs decode, result encode.
    from triage_web.autopwn.worker import run_solver_payload

    run_solver_payload({"ref": "json:dumps", "kwargs": {"obj": {"a": 1}}})
    # dumps returns a JSON *string*, so the printed line is that string encoded
    assert json.loads(capsys.readouterr().out) == '{"a": 1}'


def test_solver_children_prefer_the_native_mirror_interpreter(monkeypatch):
    import triage_web.autopwn.runner as runner_mod
    from triage_web.autopwn.strat_z3 import Z3Result

    seen: dict = {}

    def fake_run_script(src, **kw):
        seen.update(kw)
        return _proc(stdout=(json.dumps(_encode(Z3Result(True, flag="f"))) + "\n").encode())

    monkeypatch.setattr(runner_mod, "run_script", fake_run_script)
    monkeypatch.setenv("TRIAGE_SOLVER_PYTHON", "/opt/fast/bin/python")
    registry.solver_call("triage_web.autopwn.strat_z3:solve_z3", Z3Result, budget=60.0, path="/bin/check")
    assert seen["python"] == "/opt/fast/bin/python"


def test_fast_child_python_falls_back_when_no_mirror(monkeypatch):
    monkeypatch.delenv("TRIAGE_SOLVER_PYTHON", raising=False)
    monkeypatch.setattr(registry.os.path, "expanduser", lambda _: "/nonexistent-home")
    assert registry._fast_child_python() is None


def test_worker_encode_decode_round_trips_bytes_tuples_and_dataclasses():
    from triage_web.autopwn.strat_angr import AngrResult

    r = AngrResult(
        ok=True,
        stdin=b"in\x00put",
        flag="CTF{r}",
        stdout=b"out\x4ex",
        log=["a", "b"],
        confidence="verified",
    )
    restored = _decode(_encode(r))
    assert restored == r
    assert restored.stdin == b"in\x00put"
    assert isinstance(restored.log, list)
    # bare bytes inside kwargs ride the same way
    assert _decode(_encode({"m": (b"x", b"y"), "n": 3})) == {"m": [b"x", b"y"], "n": 3}
