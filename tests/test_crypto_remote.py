from __future__ import annotations

import ast
import io
import logging
import re
import socket
import threading
import time
import tokenize
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import server
from triage_web.crypto import remote, rsa_dialog

P = 2**61 - 1
Q = 2**89 - 1
E = 65537
N = P * Q
PHI = (P - 1) * (Q - 1)
D = pow(E, -1, PHI)

BANNER = f"p = {P}\nq = {Q}\ne = {E}\n[#] Invia il modulo pubblico (n):"


def framed(*blocks: bytes) -> list:
    chunks: list = []
    for block in blocks:
        chunks.append(block)
        chunks.append(TimeoutError())
    return chunks


def wait_until(predicate, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition not met in time")


class BlockingSock:
    def __init__(self):
        self._gate = threading.Event()
        self.sent = b""
        self.shutdown_called = False
        self.closed = False

    def settimeout(self, _t):
        pass

    def recv(self, _n):
        self._gate.wait(5.0)
        return b""

    def sendall(self, data):
        self.sent += data

    def shutdown(self, _how):
        self.shutdown_called = True
        self._gate.set()

    def close(self):
        self.closed = True


class FakeSock:
    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.sent = b""
        self.closed = False

    def settimeout(self, _t):
        pass

    def recv(self, _n):
        if not self._chunks:
            return b""
        item = self._chunks.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def sendall(self, data):
        self.sent += data

    def shutdown(self, _how):
        pass

    def close(self):
        self.closed = True


class ScriptedService:
    def __init__(self, steps):
        self._steps = list(steps)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self.received_lines: list[bytes] = []
        self.error: BaseException | None = None
        self._conn: socket.socket | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            conn, _addr = self._sock.accept()
            self._conn = conn
            conn.settimeout(5.0)
            for step in self._steps:
                if step[0] == "send":
                    conn.sendall(step[1])
                elif step[0] == "recv_line":
                    buf = b""
                    while not buf.endswith(b"\n"):
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    self.received_lines.append(buf)
                elif step[0] == "close":
                    conn.close()
        except BaseException as exc:
            self.error = exc

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._thread.join(timeout=5.0)
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
        self._sock.close()
        if self.error is not None:
            raise self.error


@pytest.fixture(autouse=True)
def _fast_remote_timings(monkeypatch):
    remote.close_all()
    monkeypatch.setattr(remote, "QUIET_S", 0.05)
    monkeypatch.setattr(remote, "RECV_TIMEOUT_S", 0.3)
    yield
    remote.close_all()


def test_parse_target_accepts_colon_and_space_separated_host_port() -> None:
    assert remote.parse_target("host.example:10300") == ("host.example", 10300)
    assert remote.parse_target("host.example 10300") == ("host.example", 10300)


@pytest.mark.parametrize(
    "target",
    [
        "",
        "nc host 80",
        "http://host:80",
        "user@host:80",
        "[::1]:80",
        "host:0",
        "host:65536",
        "host:abc",
        "a" * 254 + ":80",
        "host:80\n",
    ],
)
def test_parse_target_rejects_malformed_targets(target: str) -> None:
    with pytest.raises(remote.RemoteError):
        remote.parse_target(target)


def test_resolve_public_accepts_only_global_non_multicast_non_reserved_addresses(monkeypatch) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 0))])
    assert remote.resolve_public("host.example", 80) == ["93.184.216.34"]


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.1",
        "224.0.0.1",
        "192.0.2.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "fe80::1",
        "fc00::1",
    ],
)
def test_resolve_public_rejects_every_non_public_class(monkeypatch, address: str) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", (address, 0))])
    with pytest.raises(remote.RemoteError):
        remote.resolve_public("host.example", 80)


def test_resolve_public_rejects_deprecated_site_local_ipv6(monkeypatch) -> None:
    answer = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fec0::1", 80, 0, 0))]
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *a, **k: answer)
    with pytest.raises(remote.RemoteError):
        remote.resolve_public("fake.example", 80)


@pytest.mark.parametrize("failure", [UnicodeError("label empty or too long"), OSError("resolver failed")])
def test_resolve_public_reports_any_resolver_failure(monkeypatch, failure) -> None:
    def _raise(*a, **k):
        raise failure

    monkeypatch.setattr(remote.socket, "getaddrinfo", _raise)
    with pytest.raises(remote.RemoteError, match="could not be resolved"):
        remote.resolve_public("a..b", 80)


@pytest.mark.parametrize("failure", [ConnectionResetError(), OSError("socket failed")])
def test_a_receive_failure_closes_the_session_and_frees_the_slot(monkeypatch, failure) -> None:
    fake = FakeSock([failure])
    monkeypatch.setattr(remote, "resolve_public", lambda host, port: ["192.0.2.1"])
    monkeypatch.setattr(remote, "_dial", lambda address, port: fake)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert (result["state"], result["reason"]) == ("closed", "connection lost")
    assert fake.closed
    with pytest.raises(remote.NoSession):
        remote.send({"line": "x"})


def test_resolve_public_rejects_a_mixed_public_and_private_answer(monkeypatch) -> None:
    monkeypatch.setattr(
        remote.socket,
        "getaddrinfo",
        lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 0)), (0, 0, 0, "", ("127.0.0.1", 0))],
    )
    with pytest.raises(remote.RemoteError):
        remote.resolve_public("host.example", 80)


def test_resolve_public_rejects_gaierror_and_empty_answer(monkeypatch) -> None:
    def boom(*_a, **_k):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(remote.socket, "getaddrinfo", boom)
    with pytest.raises(remote.RemoteError):
        remote.resolve_public("does-not-resolve.invalid", 80)

    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [])
    with pytest.raises(remote.RemoteError):
        remote.resolve_public("host.example", 80)


def test_resolve_public_keeps_at_most_four_addresses(monkeypatch) -> None:
    answers = [(0, 0, 0, "", (f"93.184.216.{i}", 0)) for i in range(1, 7)]
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: answers)
    assert len(remote.resolve_public("host.example", 80)) == remote.MAX_ADDRESSES


def test_start_defaults_to_dry_run_and_never_dials(monkeypatch) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 0))])

    def boom(*_a, **_k):
        raise AssertionError("_dial must not be called during a dry run")

    monkeypatch.setattr(remote, "_dial", boom)
    result = remote.start({"target": "host.example:80"})
    assert result["dry_run"] is True
    assert result["addresses"] == ["93.184.216.34"]
    assert "limits" in result


@pytest.mark.parametrize("bad_dry_run", [None, 0, "false"])
def test_start_rejects_a_non_boolean_dry_run(monkeypatch, bad_dry_run) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 0))])
    with pytest.raises(remote.RemoteError):
        remote.start({"target": "host.example:80", "dry_run": bad_dry_run})


def test_start_connects_and_solves_the_banner_to_n_round(monkeypatch) -> None:
    with ScriptedService([("send", BANNER.encode()), ("recv_line",)]) as svc:
        monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
        result = remote.start({"target": f"fake.example:{svc.port}", "dry_run": False})
        assert result["state"] == "waiting"
        assert [e for e in result["transcript"] if e["dir"] == "recv"]
        sent = [e for e in result["transcript"] if e["dir"] == "sent"]
        assert sent == [{"dir": "sent", "auto": True, "text": str(N)}]
    assert svc.received_lines == [str(N).encode() + b"\n"]


SENTENCE_BANNER = (
    "+--------------------------------------------+\n"
    "|     Benvenuto al RESTLESS SOOPER ARMY!     |\n"
    "+--------------------------------------------+\n"
    f"Questo è un fattore primo (p): {P}\n"
    f"Questo è l'altro fattore primo (q): {Q}\n"
    f"Questo è l'esponente pubblico (e): {E}\n"
    "\n"
    "[#] Invia il modulo pubblico (n): "
)


def test_start_solves_the_sentence_embedded_banner_wording_to_n(monkeypatch) -> None:
    with ScriptedService([("send", SENTENCE_BANNER.encode()), ("recv_line",)]) as svc:
        monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
        result = remote.start({"target": f"fake.example:{svc.port}", "dry_run": False})
        sent = [e for e in result["transcript"] if e["dir"] == "sent"]
        assert sent == [{"dir": "sent", "auto": True, "text": str(N)}]
    assert svc.received_lines == [str(N).encode() + b"\n"]


@pytest.fixture
def api_client() -> TestClient:
    return TestClient(server.app)


def test_connect_route_defaults_to_a_dry_run(api_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", ("93.184.216.34", 0))])
    r = api_client.post("/api/crypto/remote/connect", json={"target": "host.example:80"})
    assert r.status_code == 200
    assert r.json()["dry_run"] is True


def test_connect_route_rejects_a_foreign_origin_before_resolving(api_client: TestClient, monkeypatch) -> None:
    def boom(*_a, **_k):
        raise AssertionError("resolve_public must not be called for a rejected origin")

    monkeypatch.setattr(remote, "resolve_public", boom)
    r = api_client.post(
        "/api/crypto/remote/connect",
        json={"target": "host.example:80"},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403


def test_connect_route_rejects_an_untrusted_host_header(api_client: TestClient) -> None:
    r = api_client.post(
        "/api/crypto/remote/connect",
        json={"target": "host.example:80"},
        headers={"Host": "evil.example"},
    )
    assert r.status_code == 400


def test_connect_route_rejects_a_non_json_content_type(api_client: TestClient) -> None:
    r = api_client.post(
        "/api/crypto/remote/connect",
        content=b"{}",
        headers={"Content-Type": "text/plain"},
    )
    assert r.status_code == 415


def test_connect_route_rejects_an_oversize_body(api_client: TestClient) -> None:
    big = b'{"target": "' + b"a" * remote.MAX_BODY_BYTES + b'"}'
    r = api_client.post(
        "/api/crypto/remote/connect",
        content=big,
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_connect_route_rejects_an_actual_body_over_the_cap_with_a_false_content_length(
    api_client: TestClient,
) -> None:
    big = b'{"target": "' + b"a" * remote.MAX_BODY_BYTES + b'"}'
    r = api_client.post(
        "/api/crypto/remote/connect",
        content=big,
        headers={"Content-Type": "application/json", "Content-Length": "10"},
    )
    assert r.status_code == 413


def test_connect_route_rejects_invalid_json_as_a_400(api_client: TestClient) -> None:
    r = api_client.post(
        "/api/crypto/remote/connect",
        content=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 400


def test_connect_route_rejects_get(api_client: TestClient) -> None:
    r = api_client.get("/api/crypto/remote/connect")
    assert r.status_code == 405


def test_connect_route_rejects_a_non_public_target_without_leaking_the_address(
    api_client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(remote.socket, "getaddrinfo", lambda *_a, **_k: [(0, 0, 0, "", ("10.0.0.1", 0))])
    r = api_client.post("/api/crypto/remote/connect", json={"target": "host.example:80"})
    assert r.status_code == 400
    assert "10.0.0.1" not in r.json()["detail"]


# ---------------------------------------------------------------------------
# Task 2 - full dialog, continuation, limits, single slot, idle expiry
# ---------------------------------------------------------------------------


def _start_waiting_session(monkeypatch, chunks):
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = FakeSock(chunks)
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "waiting", result
    return sock, result


def test_remote_end_to_end_answers_n_phi_and_d_then_stops_at_an_unrecognised_prompt(monkeypatch) -> None:
    phi_prompt = "Invia phi(n):"
    d_prompt = "Invia l'esponente privato (d):"
    unrecognised = "Che ore sono?"
    sock, result = _start_waiting_session(
        monkeypatch,
        framed(BANNER.encode(), phi_prompt.encode(), d_prompt.encode(), unrecognised.encode()),
    )
    sent = [e["text"] for e in result["transcript"] if e["dir"] == "sent"]
    assert sent == [str(N), str(PHI), str(D)]
    assert result["state"] == "waiting"
    assert result["reason"] == "unrecognised prompt"
    assert sock.sent == f"{N}\n{PHI}\n{D}\n".encode()


def test_send_continues_the_dialog_and_a_closed_peer_then_raises_no_session(monkeypatch) -> None:
    _sock, waiting = _start_waiting_session(monkeypatch, framed(BANNER.encode(), b"Che ore sono?"))
    assert waiting["reason"] == "unrecognised prompt"
    result = remote.send({"line": "42"})
    assert {"dir": "sent", "auto": False, "text": "42"} in result["transcript"]
    assert result["state"] == "closed"
    assert result["reason"] == "closed by remote"
    with pytest.raises(remote.NoSession):
        remote.send({"line": "x"})


def test_a_repeated_identical_prompt_stops_after_exactly_one_extra_answer(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = FakeSock(framed(BANNER.encode(), BANNER.encode()))
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "waiting"
    assert result["reason"] == "prompt repeated after an answer"
    sent = [e for e in result["transcript"] if e["dir"] == "sent"]
    assert sent == [
        {"dir": "sent", "auto": True, "text": str(N)},
        {"dir": "sent", "auto": True, "text": str(N)},
    ]


def test_block_size_limit_closes_the_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = FakeSock([b"x" * (remote.MAX_BLOCK_BYTES + 1)])
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "closed"
    assert result["reason"] == "limit: block size"


def test_total_session_bytes_limit_closes_the_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    rounds = [f"r{i}-".encode() + b"x" * 59990 + b"\n(n):" for i in range(5)]
    chunks = framed(BANNER.encode(), *rounds)
    sock = FakeSock(chunks)
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "closed"
    assert result["reason"] == "limit: received bytes"


def test_max_sends_limit_closes_the_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    rounds = [f"r{i} (n):".encode() for i in range(remote.MAX_SENDS + 20)]
    chunks = framed(BANNER.encode(), *rounds)
    sock = FakeSock(chunks)
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "closed"
    assert result["reason"] == "limit: sends"


def test_turn_deadline_limit_closes_the_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    monkeypatch.setattr(remote, "TURN_DEADLINE_S", 5.0)
    clock = [0.0]

    def fake_monotonic():
        clock[0] += 10.0
        return clock[0]

    monkeypatch.setattr(remote.time, "monotonic", fake_monotonic)
    sock = FakeSock([])
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "closed"
    assert result["reason"] == "limit: time"


def test_non_utf8_bytes_become_replacement_characters_without_raising(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    chunk = (
        f"p = {P}\nq = {Q}\ne = {E}\n".encode()
        + b"\x1b[31m\x07\xe8\xff\x1b[0m\n"
        + b"[#] Invia il modulo pubblico (n):"
    )
    sock = FakeSock(framed(chunk))
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    recv_text = result["transcript"][0]["text"]
    assert "�" in recv_text
    assert "\x1b" not in recv_text
    assert "\x07" not in recv_text
    assert result["transcript"][-1] == {"dir": "sent", "auto": True, "text": str(N)}


def test_send_validation_errors_do_not_require_an_active_session() -> None:
    with pytest.raises(remote.RemoteError):
        remote.send({"line": "a" * (remote.MAX_REPLY_BYTES + 1)})
    with pytest.raises(remote.RemoteError):
        remote.send({"line": "bad\nline"})
    with pytest.raises(remote.RemoteError):
        remote.send({"line": "bad\rline"})
    with pytest.raises(remote.RemoteError):
        remote.send({"line": "bad\x00line"})
    with pytest.raises(remote.RemoteError):
        remote.send({"line": "ok", "extra": 1})
    with pytest.raises(remote.RemoteError):
        remote.send({"line": 5})


def test_send_accepts_an_empty_line_and_continues_the_turn(monkeypatch) -> None:
    sock, _ = _start_waiting_session(monkeypatch, framed(b"Che ore sono?"))
    result = remote.send({"line": ""})
    assert {"dir": "sent", "auto": False, "text": ""} in result["transcript"]
    assert sock.sent == b"\n"


def test_single_flight_lock_raises_busy_for_start_and_send_while_a_turn_is_blocked(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = BlockingSock()
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    thread = threading.Thread(target=remote.start, args=({"target": "fake.example:1", "dry_run": False},), daemon=True)
    thread.start()
    try:
        wait_until(lambda: remote._exclusive.locked())
        with pytest.raises(remote.Busy):
            remote.start({"target": "fake.example:1", "dry_run": False})
        with pytest.raises(remote.Busy):
            remote.send({"line": "x"})
    finally:
        sock.shutdown(None)
        thread.join(timeout=5.0)


def test_close_interrupts_a_blocked_turn_and_closes_the_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = BlockingSock()
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    thread = threading.Thread(target=remote.start, args=({"target": "fake.example:1", "dry_run": False},), daemon=True)
    thread.start()
    wait_until(lambda: remote._exclusive.locked())
    result = remote.close({})
    thread.join(timeout=5.0)
    assert result["state"] == "closed"
    assert result["reason"] == "closed by user"
    assert sock.shutdown_called


def test_close_with_no_session_raises_no_session() -> None:
    with pytest.raises(remote.NoSession):
        remote.close({})


def test_idle_timer_is_armed_while_waiting_and_expiry_closes_the_session(monkeypatch) -> None:
    sock, _ = _start_waiting_session(monkeypatch, framed(b"Che ore sono?"))
    session = remote._current["session"]
    assert session.idle_timer is not None
    assert session.idle_timer.interval == remote.SESSION_IDLE_S
    remote._idle_expired(session)
    assert remote._current["session"] is None
    assert sock.closed


def test_close_cancels_the_idle_timer(monkeypatch) -> None:
    _sock, _ = _start_waiting_session(monkeypatch, framed(b"Che ore sono?"))
    timer = remote._current["session"].idle_timer
    remote.close({})
    timer.join(timeout=1.0)
    assert not timer.is_alive()


def test_close_all_leaves_no_idle_timer_running(monkeypatch) -> None:
    _sock, _ = _start_waiting_session(monkeypatch, framed(b"Che ore sono?"))
    timer = remote._current["session"].idle_timer
    remote.close_all()
    timer.join(timeout=1.0)
    assert not timer.is_alive()


def test_lifespan_closes_remote_sessions_on_shutdown(monkeypatch) -> None:
    import asyncio

    from triage_web import tmpstore

    monkeypatch.setattr(tmpstore, "sweep_stale", lambda: None)
    monkeypatch.setattr(tmpstore, "cleanup", lambda: None)
    called = []
    monkeypatch.setattr(remote, "close_all", lambda: called.append(True))

    async def run():
        async with server._lifespan(server.app):
            pass

    asyncio.run(run())
    assert called == [True]


def test_no_log_record_contains_banner_text_or_fixture_numbers(monkeypatch, caplog) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = FakeSock(framed(BANNER.encode()))
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    with caplog.at_level(logging.DEBUG):
        remote.start({"target": "fake.example:1", "dry_run": False})
    for record in caplog.records:
        message = record.getMessage()
        assert str(P) not in message
        assert str(Q) not in message
        assert "Restless Sooper Army" not in message


def test_could_not_connect_error_does_not_leak_the_resolved_address(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["93.184.216.34"])

    def boom(_address, _port):
        raise OSError("refused")

    monkeypatch.setattr(remote, "_dial", boom)
    with pytest.raises(remote.RemoteError) as exc:
        remote.start({"target": "host.example:80", "dry_run": False})
    assert "93.184.216.34" not in str(exc.value)


def test_send_and_close_routes_reject_get(api_client: TestClient) -> None:
    assert api_client.get("/api/crypto/remote/send").status_code == 405
    assert api_client.get("/api/crypto/remote/close").status_code == 405


def test_send_route_without_a_session_is_404(api_client: TestClient) -> None:
    r = api_client.post("/api/crypto/remote/send", json={"line": "x"})
    assert r.status_code == 404


def test_close_route_without_a_session_is_404(api_client: TestClient) -> None:
    r = api_client.post("/api/crypto/remote/close", json={})
    assert r.status_code == 404


def test_send_route_rejects_a_bad_line_with_400(api_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = FakeSock(framed(b"Che ore sono?"))
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    r = api_client.post("/api/crypto/remote/connect", json={"target": "fake.example:1", "dry_run": False})
    assert r.status_code == 200
    r = api_client.post("/api/crypto/remote/send", json={"line": "bad\nline"})
    assert r.status_code == 400


def test_connect_route_is_409_while_a_turn_is_blocked(api_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = BlockingSock()
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    thread = threading.Thread(
        target=api_client.post,
        args=("/api/crypto/remote/connect",),
        kwargs={"json": {"target": "fake.example:1", "dry_run": False}},
        daemon=True,
    )
    thread.start()
    try:
        wait_until(lambda: remote._exclusive.locked())
        r = api_client.post("/api/crypto/remote/connect", json={"target": "fake.example:1", "dry_run": False})
        assert r.status_code == 409
    finally:
        sock.shutdown(None)
        thread.join(timeout=5.0)


def test_socket_appears_only_in_remote_py_among_crypto_modules() -> None:
    pkg_dir = Path(remote.__file__).resolve().parent
    hits = [p.name for p in sorted(pkg_dir.glob("*.py")) if re.search(r"\bsocket\b", p.read_text(encoding="utf-8"))]
    assert hits == ["remote.py"]


def test_remote_and_rsa_dialog_have_no_comments_or_docstrings() -> None:
    for mod in (remote, rsa_dialog):
        path = Path(mod.__file__)
        src = path.read_text(encoding="utf-8")
        tokens = tokenize.generate_tokens(io.StringIO(src).readline)
        assert not any(tok.type == tokenize.COMMENT for tok in tokens), mod.__name__
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assert ast.get_docstring(node) is None, mod.__name__


# ---------------------------------------------------------------------------
# Coverage-closing unit tests for direct-call validation branches
# ---------------------------------------------------------------------------


def test_parse_payload_accepts_an_empty_body_as_an_empty_object() -> None:
    assert remote.parse_payload(b"") == {}


def test_parse_payload_rejects_invalid_json() -> None:
    with pytest.raises(remote.RemoteError):
        remote.parse_payload(b"{not json")


def test_parse_payload_rejects_a_json_array() -> None:
    with pytest.raises(remote.RemoteError):
        remote.parse_payload(b"[1, 2]")


def test_parse_target_rejects_a_non_string() -> None:
    with pytest.raises(remote.RemoteError):
        remote.parse_target(123)


def test_start_rejects_a_non_dict_payload() -> None:
    with pytest.raises(remote.RemoteError):
        remote.start([])


def test_start_rejects_unknown_fields() -> None:
    with pytest.raises(remote.RemoteError):
        remote.start({"target": "host.example:1", "bogus": 1})


def test_start_rejects_a_non_string_target() -> None:
    with pytest.raises(remote.RemoteError):
        remote.start({"target": 123})


def test_send_rejects_a_non_dict_payload() -> None:
    with pytest.raises(remote.RemoteError):
        remote.send([])


def test_close_rejects_a_non_empty_payload() -> None:
    with pytest.raises(remote.RemoteError):
        remote.close({"x": 1})


def test_connecting_again_replaces_a_previous_waiting_session(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    socks = [FakeSock([TimeoutError()]), FakeSock([TimeoutError()])]
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: socks.pop(0))
    first = remote.start({"target": "fake.example:1", "dry_run": False})
    assert first["state"] == "waiting"
    first_sock = remote._current["session"].sock
    second = remote.start({"target": "fake.example:1", "dry_run": False})
    assert second["state"] == "waiting"
    assert first_sock.closed is True


def test_idle_expired_does_nothing_while_the_lock_is_held(monkeypatch) -> None:
    _sock, _ = _start_waiting_session(monkeypatch, [TimeoutError()])
    session = remote._current["session"]
    remote._exclusive.acquire()
    try:
        remote._idle_expired(session)
    finally:
        remote._exclusive.release()
    assert remote._current["session"] is session


def test_run_turn_returns_closed_when_the_session_is_already_cancelled() -> None:
    session = remote._Session(FakeSock([]))
    session.cancelled = True
    result = remote._run_turn(session)
    assert result["state"] == "closed"
    assert result["reason"] == "closed by user"


def test_a_recognised_prompt_with_no_known_value_waits_with_a_named_reason(monkeypatch) -> None:
    _sock, result = _start_waiting_session(monkeypatch, framed(b"Invia l'esponente privato (d):"))
    assert result["reason"] == "missing value for d"


class _SendFailSock(FakeSock):
    def sendall(self, _data):
        raise OSError("boom")


def test_run_turn_ends_closed_when_the_automatic_send_fails(monkeypatch) -> None:
    monkeypatch.setattr(remote, "resolve_public", lambda *_a, **_k: ["127.0.0.1"])
    sock = _SendFailSock(framed(BANNER.encode()))
    monkeypatch.setattr(remote, "_dial", lambda *_a, **_k: sock)
    result = remote.start({"target": "fake.example:1", "dry_run": False})
    assert result["state"] == "closed"
    assert result["reason"] == "could not send"


def test_send_ends_closed_when_the_socket_write_fails(monkeypatch) -> None:
    sock, _ = _start_waiting_session(monkeypatch, framed(b"Che ore sono?"))

    def boom(_data):
        raise OSError("boom")

    sock.sendall = boom
    result = remote.send({"line": "42"})
    assert result["state"] == "closed"
    assert result["reason"] == "could not send"
