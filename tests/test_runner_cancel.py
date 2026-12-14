from __future__ import annotations

import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from triage_web.autopwn import runner
from triage_web.autopwn.runner import _kill_tree, _popen, run_script


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX process groups")
def test_popen_kills_the_process_when_cancel_is_set() -> None:
    ev = threading.Event()
    ev.set()
    started = time.monotonic()
    res = _popen([sys.executable, "-c", "import time; time.sleep(30)"], b"", 60, cancel=ev)
    assert res.cancelled is True
    assert time.monotonic() - started < 20


def test_popen_without_cancel_completes_normally() -> None:
    res = _popen([sys.executable, "-c", "print('triage-ok')"], b"", 30)
    assert res.cancelled is False
    assert "triage-ok" in res.text


def test_popen_reports_a_missing_binary() -> None:
    res = _popen(["triage-definitely-missing-binary-xyz"], b"", 10)
    assert res.runnable is False
    assert res.returncode is None
    assert res.text.strip()


@pytest.mark.skipif(sys.platform != "linux", reason="solver scripts run under /bin/bash")
def test_run_script_cancels_midflight() -> None:
    ev = threading.Event()
    threading.Timer(2.0, ev.set).start()
    started = time.monotonic()
    res = run_script("import time\ntime.sleep(120)", timeout=180, cancel=ev)
    assert res.cancelled is True
    assert time.monotonic() - started < 60


class _FakeProc:
    def __init__(self) -> None:
        self.pid = 4242
        self.killed = False

    def poll(self) -> int | None:
        return None

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired("cmd", timeout)


def test_kill_tree_returns_early_for_a_finished_process() -> None:
    class Done:
        pid = 1

        def poll(self) -> int:
            return 0

    _kill_tree(Done())


def test_kill_tree_runs_the_process_group_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[int] = []
    shim = SimpleNamespace(getpgid=lambda pid: pid + 1, killpg=lambda pgid, sig: killed.append(pgid))
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "os", shim)
    monkeypatch.setattr(runner.signal, "SIGKILL", 9, raising=False)
    proc = _FakeProc()
    _kill_tree(proc)
    assert killed == [4243]


def test_kill_tree_survives_a_stuck_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    shim = SimpleNamespace(getpgid=lambda pid: pid + 1, killpg=lambda pgid, sig: None)
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "os", shim)
    monkeypatch.setattr(runner.signal, "SIGKILL", 9, raising=False)
    _kill_tree(_FakeProc())


def test_popen_second_communicate_polls_past_the_first_second() -> None:
    res = _popen([sys.executable, "-c", "import time; time.sleep(1.5); print('late-ok')"], b"", 20)
    assert res.cancelled is False
    assert "late-ok" in res.text
