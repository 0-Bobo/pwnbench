"""Isolated secretleak worker lifecycle: stub children, dispatch, shutdown, registry."""

from __future__ import annotations

import os
import time

import pytest
from _autopwn_helpers import _secret_cmp_path


def _secretleak_stub_ok_child(path, timeout, result_queue):
    from triage_web.autopwn.strat_secretleak import SecretLeakResult

    result_queue.put(("ok", SecretLeakResult(True, "flag{stub}", b"stubsecret", "make_code")))


def _secretleak_stub_crash_child(path, timeout, result_queue):
    try:
        raise RuntimeError("simulated companion-libc crash")
    except BaseException as exc:
        result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


def _secretleak_stub_hang_child(path, timeout, result_queue):

    time.sleep(60)


def _secretleak_stub_hard_crash_child(path, timeout, result_queue):

    os._exit(1)  # simulates a native segfault: dies with no queue write and ignores SIGTERM


def _secretleak_stub_malformed_child(path, timeout, result_queue):
    result_queue.put("not-a-tuple")


def _secretleak_stub_ignore_sigterm_child(path, timeout, result_queue):
    import signal

    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(60)


def test_isolated_worker_returns_the_real_result_for_a_fast_child():
    from triage_web.autopwn import registry

    tag, payload = registry._run_isolated(_secretleak_stub_ok_child, ("dummy", 5.0), 10.0)
    assert tag == "ok"
    assert payload.flag == "flag{stub}"


@pytest.mark.slow
def test_isolated_worker_times_out_an_overrunning_child():
    from triage_web.autopwn import registry

    tag, payload = registry._run_isolated(_secretleak_stub_hang_child, ("dummy", 5.0), 2.0)
    assert tag == "timeout"
    assert payload is None


def test_isolated_worker_reports_a_hard_crash_distinctly_from_a_timeout():
    from triage_web.autopwn import registry

    tag, payload = registry._run_isolated(_secretleak_stub_hard_crash_child, ("dummy", 5.0), 10.0)
    assert tag == "crashed"
    assert "1" in payload


def test_isolated_worker_rejects_a_malformed_queue_payload():
    from triage_web.autopwn import registry

    tag, payload = registry._run_isolated(_secretleak_stub_malformed_child, ("dummy", 5.0), 10.0)
    assert tag == "error"
    assert "not-a-tuple" in payload


@pytest.mark.slow
def test_isolated_worker_does_not_hang_on_a_sigterm_ignoring_child():
    import time as _time

    from triage_web.autopwn import registry

    started = _time.monotonic()
    tag, _payload = registry._run_isolated(_secretleak_stub_ignore_sigterm_child, ("dummy", 5.0), 2.0)
    elapsed = _time.monotonic() - started
    assert tag == "timeout"
    assert elapsed < 15.0  # bounded by terminate()+kill() grace periods, not the 60s sleep


def test_run_secretleak_dispatch_rejects_a_worker_result_of_the_wrong_type(monkeypatch):
    from triage_web.autopwn import registry

    monkeypatch.setattr(registry, "_run_isolated", lambda child, args, timeout_s: ("ok", "not-a-secretleakresult"))
    ctx = registry.RunCtx(path="dummy", flag_pattern=None, remaining=5.0)
    att = registry._run_secretleak(ctx)
    assert not att.ok
    assert "unexpected result" in att.detail
    assert "not-a-secretleakresult" in att.detail


class _StubAlwaysAliveProcess:
    """Fakes a worker that survives terminate() but dies to kill(), exercises the
    kill()-fallback branch deterministically, independent of host OS signal semantics."""

    def __init__(self):
        self.terminate_called = False
        self.kill_called = False
        self.join_calls = 0
        self.exitcode = None

    def is_alive(self):
        return not self.kill_called

    def terminate(self):
        self.terminate_called = True

    def join(self, timeout=None):
        self.join_calls += 1
        if self.terminate_called and not self.kill_called:
            return  # still alive after terminate(): forces the kill() branch
        if self.kill_called:
            self.exitcode = -9

    def kill(self):
        self.kill_called = True


def test_shutdown_isolated_falls_back_to_kill_when_terminate_does_not_stop_the_child():
    from triage_web.autopwn import registry

    proc = _StubAlwaysAliveProcess()
    exitcode = registry._shutdown_isolated(proc, registry._ISOLATION_CTX.Queue())
    assert proc.terminate_called
    assert proc.kill_called
    assert exitcode == -9


def test_run_secretleak_dispatch_returns_a_normal_attempt_on_a_stubbed_success(monkeypatch):
    from triage_web.autopwn import registry

    monkeypatch.setattr(registry, "_secretleak_child", _secretleak_stub_ok_child)
    ctx = registry.RunCtx(path="dummy", flag_pattern=None, remaining=5.0)
    att = registry._run_secretleak(ctx)
    assert att.ok
    assert att.flag == "flag{stub}"
    assert "make_code" in att.detail


def test_secretleak_contains_a_crash_in_a_stubbed_worker_as_a_non_fatal_attempt(monkeypatch):
    from triage_web.autopwn import registry

    monkeypatch.setattr(registry, "_secretleak_child", _secretleak_stub_crash_child)
    ctx = registry.RunCtx(path="dummy", flag_pattern=None, remaining=5.0)
    att = registry._run_secretleak(ctx)
    assert att.ok is False
    assert "crashed" in att.detail
    assert "RuntimeError" in att.detail


def test_run_secretleak_dispatch_contains_a_timeout_as_a_non_fatal_attempt(monkeypatch):
    from triage_web.autopwn import registry

    monkeypatch.setattr(registry, "_run_isolated", lambda child, args, timeout_s: ("timeout", None))
    ctx = registry.RunCtx(path="dummy", flag_pattern=None, remaining=5.0)
    att = registry._run_secretleak(ctx)
    assert att.ok is False
    assert "timed out" in att.detail


def test_secretleak_is_registered_and_dispatches_via_run_strategy(monkeypatch):
    from triage_web.autopwn import registry

    monkeypatch.setattr(registry, "_secretleak_child", _secretleak_stub_ok_child)
    ctx = registry.RunCtx(path="dummy", flag_pattern=None, remaining=5.0)
    att = registry.run_strategy("secretleak", ctx)
    assert att.strategy == "secretleak"
    assert att.ok


def test_secretleak_appears_in_plan_for_a_matching_view():
    from triage_web.autopwn.registry import build_view, plan
    from triage_web.loader import BinaryLoader

    ldr = BinaryLoader(str(_secret_cmp_path()))
    try:
        view = build_view(ldr)
        names = [p.name for p in plan(view)]
        assert "secretleak" in names
    finally:
        ldr.close()
