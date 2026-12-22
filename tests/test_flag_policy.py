from __future__ import annotations

import json
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

import triage_web.autopwn as ap
from triage_web.autopwn import Attempt, strat_ret2win
from triage_web.autopwn import runner as autopwn_runner
from triage_web.autopwn.remote_session import RemoteSession, pop_shell_and_read_flag

FAKE_ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 8
# Numeric public IP: _is_safe_host DNS-resolves hostnames, so a name would make
# these tests depend on live resolution. A literal address stays offline-safe.
PUBLIC_HOST = "93.184.216.34"


class _ShellServer:
    """Loopback TCP stand-in for a remote service: replies to every line with
    a flag-pattern response, optionally greeting with a shell banner first.
    Records every line it receives so tests can assert the payload replay."""

    def __init__(self, *, banner: bool = False, flag_line: bytes = b"flag{remote_mock_value}\n") -> None:
        self.flag_line = flag_line
        self.banner = banner
        self.seen_lines: list[bytes] = []
        self.seen_payloads: list[bytes] = []
        self._lock = threading.Lock()
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(4)
        self.port: int = self._listener.getsockname()[1]
        self._conns: list[socket.socket] = []
        self._closed = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        self._listener.settimeout(0.2)
        while not self._closed.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.settimeout(5.0)
            with self._lock:
                if self._closed.is_set():
                    conn.close()
                    break
                self._conns.append(conn)
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            if self.banner:
                try:
                    conn.sendall(b"sh-5.2$ ")
                except OSError:
                    return
            buf = b""
            while True:
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    with self._lock:
                        self.seen_lines.append(line)
                        self.seen_payloads.append(line)
                    try:
                        conn.sendall(self.flag_line)
                    except OSError:
                        return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        for conn in list(self._conns):
            try:
                conn.close()
            except OSError:
                pass
        try:
            self._listener.close()
        except OSError:
            pass


@pytest.fixture
def results_env(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "results.jsonl"))


def _fake_strategy(flag: str | None = None, ok: bool = True, detail: str = "win function reached; shell spawned"):
    def fake(name, ctx):
        att = Attempt(name, ok, 0.1, detail)
        att.flag = flag
        return att

    return fake


def _write_target(tmp_path, name="targetme", extra: bytes = b""):
    target = tmp_path / name
    target.write_bytes(FAKE_ELF + extra)
    return target


# --- mechanism vs flag-hunt mode (Task A) -----------------------------------


def test_mechanism_mode_reports_completion_without_flag(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path)
    events: list[dict] = []
    monkeypatch.setattr(ap, "run_strategy", _fake_strategy(flag=None))

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0, on_event=events.append)

    assert res.success is True
    assert res.flag is None
    assert "mechanism proven; real flag not recovered - no remote endpoint" in res.attempts[0]["detail"]
    assert all(e.get("kind") != "flag_staged" for e in events)
    assert res.summary().startswith(f"[+] {target}: mechanism proven, no flag collected")
    blob = json.dumps(res.__dict__, default=str)
    assert "flag{" not in blob


def test_mechanism_mode_consults_staging_but_stages_nothing(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path)
    staged: list[str | None] = []
    real_stage = autopwn_runner.stage_dummy_flag

    def spy_stage(p):
        out = real_stage(p)
        staged.append(out)
        return out

    monkeypatch.setattr(autopwn_runner, "stage_dummy_flag", spy_stage)
    monkeypatch.setattr(ap, "run_strategy", _fake_strategy(flag=None))

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0)

    assert staged == [None]  # staging considered, heuristic declined: binary references no flag artifacts
    assert res.success is True and res.flag is None
    assert autopwn_runner._SYNTHETIC_ENV.get("FLAG") is None


def test_real_flag_artifact_next_to_binary_is_used_and_reported(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path)
    (target.parent / "flag").write_text("flag{real_artifact_value}\n", encoding="utf-8")
    staged: list[str | None] = []
    real_stage = autopwn_runner.stage_dummy_flag

    def spy_stage(p):
        out = real_stage(p)
        staged.append(out)
        return out

    monkeypatch.setattr(autopwn_runner, "stage_dummy_flag", spy_stage)
    monkeypatch.setattr(ap, "run_strategy", _fake_strategy(flag="flag{real_artifact_value}"))
    events: list[dict] = []

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0, on_event=events.append)

    assert res.success is True
    assert res.flag == "flag{real_artifact_value}"
    assert staged == [None]  # a real artifact suppresses staging entirely
    assert all(e.get("kind") != "flag_staged" for e in events)
    assert ap._flag_hunt_target(str(target), None) is True


def test_staged_scaffold_completes_mechanism_with_note(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path, extra=b"\x00flag.txt\x00\x00flag\x00")
    events: list[dict] = []

    def fake(name, ctx):
        try:
            staged_value = (Path(ctx.path).parent / "flag").read_text(encoding="utf-8").strip()
        except OSError:
            staged_value = "flag{fallback_staged}"
        att = Attempt(name, True, 0.1, "win function reached; shell spawned")
        att.flag = staged_value
        return att

    monkeypatch.setattr(ap, "run_strategy", fake)

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0, on_event=events.append)

    assert res.success is True
    assert res.flag is None
    assert (
        "mechanism proven against staged flag; real flag not recovered - no remote endpoint"
        in res.attempts[0]["detail"]
    )
    assert res.attempts[0]["confidence"] == "unconfirmed"
    assert any(e.get("kind") == "flag_staged" for e in events)
    blob = json.dumps(res.__dict__, default=str)
    assert "flag{" not in blob  # the staged value never leaks into the report


def test_flag_hunt_rejects_staged_value_and_keeps_hunting(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path, extra=b"\x00flag.txt\x00flag{in_binary_real_value}\x00")
    monkeypatch.setattr(ap, "_evidence_oracle_flag", lambda *a, **k: None)

    def fake(name, ctx):
        att = Attempt(name, True, 0.1, "static hit" if name != "ret2win" else "win function reached; shell spawned")
        if name == "ret2win":
            # Claims the staged scaffold's value: must be rejected, hunt continues.
            try:
                att.flag = (Path(ctx.path).parent / "flag").read_text(encoding="utf-8").strip()
            except OSError:
                att.flag = "flag{not_staged_after_all}"
        else:
            att.flag = "flag{in_binary_real_value}"
        return att

    monkeypatch.setattr(ap, "run_strategy", fake)

    staged_run = ap.solve(str(target), only=["ret2win"], budget_s=20.0)
    assert staged_run.success is False
    assert staged_run.flag is None
    assert "rejected synthetic staged value" in staged_run.notes
    assert json.dumps(staged_run.attempts).count("flag{") == 0

    recovered = ap.solve(str(target), only=["static_strings"], budget_s=20.0)
    assert recovered.success is True
    assert recovered.flag == "flag{in_binary_real_value}"


def test_mechanism_mode_rejects_unsourced_flag(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path)
    monkeypatch.setattr(ap, "run_strategy", _fake_strategy(flag="flag{unsourced_value}"))

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0)

    # the mechanism completed, so the run finishes as a success: only the flag
    # claim is dropped, and the attempt records why
    assert res.success is True
    assert res.flag is None
    att = res.attempts[0]
    assert att["ok"] is True
    assert "rejected flag-shaped output" in att["detail"]
    assert "mechanism mode" in att["detail"]
    assert att["confidence"] == "unconfirmed"
    assert "flag{unsourced_value}" not in res.notes
    assert json.dumps(res.__dict__, default=str).count("flag{") == 0


def test_writeup_reports_mechanism_completion_without_claiming_a_flag():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/x/crackme_pwnme",
        "success": True,
        "flag": None,
        "strategy": "ret2win",
        "seconds": 1.5,
        "proof": "win function reached",
        "attempts": [
            {
                "strategy": "ret2win",
                "ok": True,
                "flag": None,
                "seconds": 1.0,
                "confidence": "unconfirmed",
                "detail": "mechanism proven; real flag not recovered - no remote endpoint",
            }
        ],
        "notes": "",
        "recon": {"arch": "x86_64", "bits": 64, "format": "ELF", "plans": [{"name": "ret2win", "why": "w"}]},
    }
    md = generate_writeup(result)
    assert "recovered the flag" not in md
    assert "mechanism" in md
    assert "none recovered" in md
    assert "Winning strategy: `ret2win`" in md


def test_mechanism_mode_gates_evidence_oracle_finish(results_env, monkeypatch, tmp_path):
    target = _write_target(tmp_path)
    monkeypatch.setattr(ap, "_evidence_oracle_flag", lambda *a, **k: "flag{evidence_noise}")
    monkeypatch.setattr(ap, "run_strategy", _fake_strategy(flag=None, ok=False, detail="no completion"))

    res = ap.solve(str(target), only=["ret2win"], budget_s=20.0)

    assert res.success is False
    assert res.flag is None
    assert "no completion" in res.notes


def test_summary_flag_success_line_is_unchanged():
    res = ap.SolveResult(
        path="x",
        success=True,
        flag="flag{a}",
        strategy="static_strings",
        seconds=2.0,
        attempts=[{"ok": True, "confidence": "solved", "flag": "flag{a}"}],
    )
    assert res.summary() == "[+] x: flag{a}  (via static_strings, solved, 2.0s)"


# --- remote endpoint policy ---------------------------------------------------


def test_find_remote_contract_is_unchanged(tmp_path):
    target = _write_target(tmp_path)
    assert autopwn_runner.find_remote(target) is None
    (tmp_path / "description.md").write_text(f"nc {PUBLIC_HOST} 9001\n", encoding="utf-8")
    assert autopwn_runner.find_remote(target) == (PUBLIC_HOST, 9001)


def test_find_remote_still_rejects_loopback_and_private_hosts(tmp_path):
    target = _write_target(tmp_path)
    for host in ("127.0.0.1", "10.0.0.5", "192.168.1.10"):
        (tmp_path / "description.md").write_text(f"nc {host} 1337\n", encoding="utf-8")
        assert autopwn_runner.find_remote(target) is None, host


def test_description_md_remote_puts_the_run_in_flag_hunt_mode(tmp_path):
    target = _write_target(tmp_path)
    (tmp_path / "description.md").write_text(f"nc {PUBLIC_HOST} 9001\n", encoding="utf-8")
    assert ap._flag_hunt_target(str(target), None) is True
    assert ap._flag_hunt_target(str(target), ("h", 1)) is True
    plain_dir = tmp_path / "plain_dir"
    plain_dir.mkdir()
    assert ap._flag_hunt_target(str(_write_target(plain_dir, name="plain")), None) is False
    assert ap._flag_hunt_target(None, None) is False  # no path, no remote: nothing to hunt


# --- RemoteSession + pop_shell_and_read_flag (Task B) -------------------------


def test_remote_session_roundtrip_and_closed_detection():
    server = _ShellServer()
    session = RemoteSession()
    try:
        session.connect("127.0.0.1", server.port, deadline=time.monotonic() + 5.0)
        session.send_line(b"ping")
        assert session.recv_until(b"flag{", timeout=5.0) == b"flag{remote_mock_value}\n"
        session.send_line(b"ping2")
        session.drain(1.0)
    finally:
        session.close()
        server.close()
    # closed detection works regardless of who hung up first
    assert session.closed is True


def test_remote_session_detects_server_side_close():
    server = _ShellServer()
    session = RemoteSession()
    try:
        session.connect("127.0.0.1", server.port, deadline=time.monotonic() + 5.0)
        server.close()  # hang up from the server side
        time.sleep(0.3)
        session.drain(1.0)  # recv observes the FIN / reset
        assert session.closed is True
    finally:
        session.close()


def test_remote_session_enforces_total_deadline():
    server = _ShellServer()
    try:
        session = RemoteSession()
        session.connect("127.0.0.1", server.port, deadline=time.monotonic() + 2.0)
        started = time.monotonic()
        out = session.recv_until(b"never-arrives", timeout=30.0)
        elapsed = time.monotonic() - started
        assert out == b""
        assert elapsed < 10.0  # session deadline (2s) wins over the 30s recv timeout
    finally:
        session.close()
        server.close()


def test_remote_session_rejects_past_deadline_and_unconnected_send():
    session = RemoteSession()
    with pytest.raises(ValueError):
        session.connect("127.0.0.1", 1, deadline=time.monotonic() - 1.0)
    with pytest.raises(OSError):
        session.send_line(b"x")


def test_pop_shell_reads_flag_with_banner():
    server = _ShellServer(banner=True, flag_line=b"flag{pop_flag_value}\n")
    session = RemoteSession()
    try:
        session.connect("127.0.0.1", server.port, deadline=time.monotonic() + 10.0)
        res = pop_shell_and_read_flag(session, timeout=8.0)
        assert res.ok is True
        assert res.flag == "flag{pop_flag_value}"
        assert res.shell_seen is True
        assert b"flag{pop_flag_value}" in res.transcript
    finally:
        session.close()
        server.close()


def test_pop_shell_reads_flag_without_banner():
    server = _ShellServer(banner=False, flag_line=b"flag{pop_flag_value}\n")
    session = RemoteSession()
    try:
        session.connect("127.0.0.1", server.port, deadline=time.monotonic() + 10.0)
        res = pop_shell_and_read_flag(session, timeout=8.0)
        assert res.ok is True
        assert res.flag == "flag{pop_flag_value}"
        assert res.shell_seen is False
    finally:
        session.close()
        server.close()


class _ScriptedSock:
    """Socket stand-in for the transport-failure branches: recv pops scripted
    results (an exception raises, bytes return), then keeps timing out so the
    deadline logic runs its course."""

    def __init__(self, recvs, send_error=False, shutdown_error=False, close_error=False):
        self._recvs = list(recvs)
        self._send_error = send_error
        self._shutdown_error = shutdown_error
        self._close_error = close_error

    def recv(self, _n):
        if self._recvs:
            item = self._recvs.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        raise TimeoutError()

    def sendall(self, _payload):
        if self._send_error:
            raise OSError("transport died on send")

    def shutdown(self, _how):
        if self._shutdown_error:
            raise OSError("already dead")

    def close(self):
        if self._close_error:
            raise OSError("close refuses too")


def test_recv_until_marks_eof_on_transport_error_and_peer_close():
    session = RemoteSession()
    session._sock = _ScriptedSock([OSError("reset by peer")])
    session.deadline = time.monotonic() + 5.0
    assert session.recv_until(b"x", timeout=2.0) == b""
    assert session.eof is True

    session = RemoteSession()
    session._sock = _ScriptedSock([b""])
    session.deadline = time.monotonic() + 5.0
    assert session.recv_until(b"x", timeout=2.0) == b""
    assert session.eof is True


def test_recv_until_stops_when_the_session_closes_mid_loop():
    session = RemoteSession()
    session.deadline = time.monotonic() + 5.0

    class _VanishingSock:
        def recv(self, _n):
            session._sock = None  # transport torn down underneath the read loop
            return b"noise"

    session._sock = _VanishingSock()
    assert session.recv_until(b"x", timeout=2.0) == b"noise"


def test_drain_stops_when_peer_closes_and_when_session_is_closed():
    session = RemoteSession()
    session._sock = _ScriptedSock([b""])
    session.deadline = time.monotonic() + 5.0
    assert session.drain(timeout=2.0) == b""
    assert session.eof is True
    assert session.drain(timeout=2.0) == b""  # already-closed session: immediate stop
    session.close()
    assert session.drain(timeout=2.0) == b""  # closed session: sock gone, stop before recv


def test_send_line_marks_eof_and_reraises_on_transport_error():
    session = RemoteSession()
    session._sock = _ScriptedSock([], send_error=True)
    with pytest.raises(OSError):
        session.send_line(b"id")
    assert session.eof is True


def test_close_swallows_shutdown_and_close_failures():
    session = RemoteSession()
    session._sock = _ScriptedSock([], shutdown_error=True, close_error=True)
    session.close()  # must not raise even when both calls fail
    assert session._sock is None


def test_session_context_manager_closes_on_exit():
    with RemoteSession() as session:
        session._sock = _ScriptedSock([])
    assert session._sock is None


def test_pop_shell_reports_transport_failure_in_reason():
    # recv_until absorbs recv-side transport errors (eof + empty buffer), so the
    # OSError that reaches pop_shell's handler comes from send_line in a follow-up
    session = RemoteSession()
    session._sock = _ScriptedSock([b"plain banner"], send_error=True)
    session.deadline = time.monotonic() + 5.0
    res = pop_shell_and_read_flag(session, timeout=2.0)
    assert res.ok is False
    assert res.flag is None
    assert "transport died on send" in res.reason


def test_pop_shell_sees_banner_but_no_flag_output():
    session = RemoteSession()
    session._sock = _ScriptedSock([b"$ ", OSError()])  # transport dies on the first follow-up drain
    session.deadline = time.monotonic() + 0.5  # short deadline burns the follow-up loop fast
    res = pop_shell_and_read_flag(session, timeout=2.0)
    assert res.ok is False
    assert res.shell_seen is True
    assert res.reason == "shell detected but no flag-pattern output came back"


def test_pop_shell_without_banner_loses_the_transport_mid_followup():
    session = RemoteSession()
    session._sock = _ScriptedSock([b"plain banner", OSError("reset")])
    session.deadline = time.monotonic() + 5.0
    res = pop_shell_and_read_flag(session, timeout=2.0)
    assert res.ok is False
    assert res.shell_seen is False
    assert res.reason == "no shell banner detected and no flag-pattern output from the follow-up commands"
    assert b"plain banner" in res.transcript


def test_replay_sends_payload_and_collects_remote_flag():
    server = _ShellServer(flag_line=b"flag{replay_flag_value}\n")
    try:
        res = strat_ret2win._replay_and_read_flag(
            "127.0.0.1", server.port, offset=72, win_addr=0x401256, bits=64, timeout=10.0
        )
        assert res.ok is True
        assert res.flag == "flag{replay_flag_value}"
        assert server.seen_lines[0] == b"A" * 72 + struct.pack("<Q", 0x401256)
    finally:
        server.close()


def test_replay_reports_connection_failure():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead_port = probe.getsockname()[1]
    probe.close()
    res = strat_ret2win._replay_and_read_flag(
        "127.0.0.1", dead_port, offset=72, win_addr=0x401256, bits=64, timeout=5.0
    )
    assert res.ok is False
    assert res.flag is None
    assert "session replay failed" in res.reason


# --- solve-level remote replay (Task B wiring) --------------------------------


def test_solve_replays_payload_remote_and_reports_remote_flag(results_env, monkeypatch, autopwn_samples, tmp_path):
    server = _ShellServer(flag_line=b"flag{remote_replay_value}\n")
    target = autopwn_samples["ret2win"]
    monkeypatch.setattr(ap, "_evidence_oracle_flag", lambda *a, **k: None)
    monkeypatch.setattr(
        strat_ret2win,
        "run_script",
        lambda *a, **k: autopwn_runner.ProcResult(
            0, b"", b"", False, 0.1, "mocked runner; real work happens in the session replay"
        ),
    )

    try:
        res = ap.solve(
            str(target),
            only=["ret2win"],
            budget_s=60.0,
            remote=("127.0.0.1", server.port),
        )
    finally:
        server.close()

    assert res.success is True
    assert res.flag == "flag{remote_replay_value}"  # the REMOTE value, never a staged one
    detail = res.attempts[0]["detail"]
    assert "session replay at 127.0.0.1" in detail
    assert server.seen_lines and server.seen_lines[0].startswith(b"A")  # payload was replayed
    assert ap._flag_hunt_target(str(target), ("127.0.0.1", server.port)) is True
