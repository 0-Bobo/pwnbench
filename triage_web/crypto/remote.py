from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import socket
import threading
import time

from triage_web.crypto.rsa_dialog import compute, labelled_values, looks_like_prompt, merge_values, prompt_target

CONNECT_TIMEOUT_S = 5.0
RECV_TIMEOUT_S = 8.0
QUIET_S = 0.4
TURN_DEADLINE_S = 90.0
RECV_CHUNK = 4096
MAX_BLOCK_BYTES = 65536
MAX_SESSION_BYTES = 262144
MAX_SENDS = 128
MAX_REPLY_BYTES = 4096
MAX_BODY_BYTES = 8192
MAX_ADDRESSES = 4
SESSION_IDLE_S = 300

_HOST_RE = r"[A-Za-z0-9.-]{1,253}"
_TARGET_RE = re.compile(r"^(" + _HOST_RE + r")[: ]([0-9]{1,5})$")
_ALLOWED_START_KEYS = {"target", "dry_run"}
_ALLOWED_SEND_KEYS = {"line"}


class RemoteError(ValueError):
    pass


class Busy(RemoteError):
    pass


class NoSession(RemoteError):
    pass


class _TurnEnd(Exception):
    def __init__(self, state: str, reason: str):
        super().__init__(reason)
        self.state = state
        self.reason = reason


class _Session:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.values: dict[str, int] = {}
        self.transcript: list[dict] = []
        self.answered = 0
        self.sends = 0
        self.received_bytes = 0
        self.last_prompt: str | None = None
        self.last_answer: str | None = None
        self.cancelled = False
        self.idle_timer: threading.Timer | None = None
        self.deadline = 0.0


_current: dict[str, _Session | None] = {"session": None}
_exclusive = threading.Lock()


def parse_payload(body: bytes) -> dict:
    try:
        value = json.loads(body or b"{}")
    except (ValueError, RecursionError):
        raise RemoteError("request body is not valid JSON") from None
    if not isinstance(value, dict):
        raise RemoteError("payload must be a JSON object")
    return value


def parse_target(text: str) -> tuple[str, int]:
    if not isinstance(text, str):
        raise RemoteError("target must be a string")
    match = _TARGET_RE.fullmatch(text)
    if not match:
        raise RemoteError("malformed target")
    host, port_text = match.group(1), match.group(2)
    port = int(port_text)
    if not (1 <= port <= 65535):
        raise RemoteError("port out of range")
    return host, port


def _canonical(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def resolve_public(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise RemoteError(f"{host} could not be resolved") from None
    if not infos:
        raise RemoteError(f"{host} could not be resolved")
    addresses: list[str] = []
    for *_rest, sockaddr in infos:
        ip = _canonical(ipaddress.ip_address(sockaddr[0]))
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "is_site_local", False):
            raise RemoteError(f"{host} does not resolve to a public address")
        text = str(ip)
        if text not in addresses:
            addresses.append(text)
    return addresses[:MAX_ADDRESSES]


def _dial(address: str, port: int) -> socket.socket:
    return socket.create_connection((address, port), CONNECT_TIMEOUT_S)


def _limits() -> dict:
    return {
        "connect_timeout_s": CONNECT_TIMEOUT_S,
        "recv_timeout_s": RECV_TIMEOUT_S,
        "quiet_s": QUIET_S,
        "turn_deadline_s": TURN_DEADLINE_S,
        "recv_chunk": RECV_CHUNK,
        "max_block_bytes": MAX_BLOCK_BYTES,
        "max_session_bytes": MAX_SESSION_BYTES,
        "max_sends": MAX_SENDS,
        "max_reply_bytes": MAX_REPLY_BYTES,
        "max_body_bytes": MAX_BODY_BYTES,
        "max_addresses": MAX_ADDRESSES,
        "session_idle_s": SESSION_IDLE_S,
    }


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _scrub(text: str) -> str:
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", text))


def _read_block(session: _Session) -> bytes | None:
    block = b""
    timeout = RECV_TIMEOUT_S
    while True:
        remaining = session.deadline - time.monotonic()
        if remaining <= 0:
            raise _TurnEnd("closed", "limit: time")
        try:
            session.sock.settimeout(min(timeout, remaining))
            chunk = session.sock.recv(RECV_CHUNK)
        except TimeoutError:
            return block if block else None
        except OSError:
            reason = "closed by user" if session.cancelled else "connection lost"
            raise _TurnEnd("closed", reason) from None
        if chunk == b"":
            if session.cancelled:
                raise _TurnEnd("closed", "closed by user")
            raise _TurnEnd("closed", "closed by remote")
        block += chunk
        session.received_bytes += len(chunk)
        if session.received_bytes > MAX_SESSION_BYTES:
            raise _TurnEnd("closed", "limit: received bytes")
        if len(block) > MAX_BLOCK_BYTES:
            raise _TurnEnd("closed", "limit: block size")
        candidate = block.decode("utf-8", errors="replace")
        timeout = QUIET_S if looks_like_prompt(candidate) else RECV_TIMEOUT_S


def _response(session: _Session, state: str, reason: str) -> dict:
    return {
        "summary": f"{state}: {reason}",
        "status": "ok",
        "dry_run": False,
        "state": state,
        "reason": reason,
        "answered": session.answered,
        "transcript": list(session.transcript),
    }


def _cancel_idle_timer(session: _Session) -> None:
    timer = session.idle_timer
    session.idle_timer = None
    if timer is not None:
        timer.cancel()


def _idle_expired(session: _Session) -> None:
    if not _exclusive.acquire(blocking=False):
        return
    try:
        if _current["session"] is session:
            _finish(session, "closed", "idle timeout")
    finally:
        _exclusive.release()


def _arm_idle_timer(session: _Session) -> None:
    _cancel_idle_timer(session)
    timer = threading.Timer(SESSION_IDLE_S, _idle_expired, args=(session,))
    timer.daemon = True
    session.idle_timer = timer
    timer.start()


def _finish(session: _Session, state: str, reason: str) -> dict:
    _cancel_idle_timer(session)
    with contextlib.suppress(OSError):
        session.sock.close()
    if _current["session"] is session:
        _current["session"] = None
    return _response(session, state, reason)


def _waiting(session: _Session, reason: str) -> dict:
    _arm_idle_timer(session)
    return _response(session, "waiting", reason)


def _run_turn(session: _Session) -> dict:
    session.deadline = time.monotonic() + TURN_DEADLINE_S
    try:
        while True:
            if session.cancelled:
                raise _TurnEnd("closed", "closed by user")
            block = _read_block(session)
            if block is None:
                return _waiting(session, "no data from server")
            text = _scrub(block.decode("utf-8", errors="replace"))
            session.transcript.append({"dir": "recv", "auto": False, "text": text})
            session.values = merge_values(session.values, labelled_values(text))
            target = prompt_target(text)
            if target is None:
                reason = "unrecognised prompt" if looks_like_prompt(text) else "no prompt recognised"
                return _waiting(session, reason)
            answer = compute(target, session.values)
            if answer is None:
                return _waiting(session, f"missing value for {target}")
            answer_text = str(answer)
            is_repeat = text == session.last_prompt and answer_text == session.last_answer
            if session.sends >= MAX_SENDS:
                raise _TurnEnd("closed", "limit: sends")
            try:
                session.sock.sendall(answer_text.encode("ascii") + b"\n")
            except OSError:
                raise _TurnEnd("closed", "could not send") from None
            session.sends += 1
            session.answered += 1
            session.transcript.append({"dir": "sent", "auto": True, "text": answer_text})
            if is_repeat:
                return _waiting(session, "prompt repeated after an answer")
            session.last_prompt = text
            session.last_answer = answer_text
    except _TurnEnd as end:
        return _finish(session, end.state, end.reason)


def start(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise RemoteError("payload must be an object")
    extra = set(payload) - _ALLOWED_START_KEYS
    if extra:
        raise RemoteError("unknown field(s): " + ", ".join(sorted(extra)))
    target = payload.get("target")
    if not isinstance(target, str):
        raise RemoteError("target must be a string")
    dry_run = payload.get("dry_run", True)
    if not isinstance(dry_run, bool):
        raise RemoteError("dry_run must be a boolean")
    host, port = parse_target(target)
    addresses = resolve_public(host, port)
    if dry_run:
        return {
            "summary": f"{host}:{port}: {len(addresses)} public address(es), not connected",
            "status": "ok",
            "dry_run": True,
            "target": f"{host}:{port}",
            "addresses": addresses,
            "limits": _limits(),
        }
    if not _exclusive.acquire(blocking=False):
        raise Busy("a session is already in progress")
    try:
        previous = _current["session"]
        if previous is not None:
            _finish(previous, "closed", "replaced by a new connection")
        sock = None
        for address in addresses:
            try:
                sock = _dial(address, port)
                break
            except OSError:
                continue
        if sock is None:
            raise RemoteError("could not connect")
        session = _Session(sock)
        _current["session"] = session
        return _run_turn(session)
    finally:
        _exclusive.release()


def send(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise RemoteError("payload must be an object")
    extra = set(payload) - _ALLOWED_SEND_KEYS
    if extra:
        raise RemoteError("unknown field(s): " + ", ".join(sorted(extra)))
    line = payload.get("line")
    if not isinstance(line, str):
        raise RemoteError("line must be a string")
    encoded = line.encode("utf-8")
    if len(encoded) > MAX_REPLY_BYTES:
        raise RemoteError("reply too large")
    if any(not ch.isprintable() for ch in line):
        raise RemoteError("reply must be a single printable line")
    if not _exclusive.acquire(blocking=False):
        raise Busy("a session is already in progress")
    try:
        session = _current["session"]
        if session is None:
            raise NoSession("no session in progress")
        _cancel_idle_timer(session)
        try:
            session.sock.sendall(encoded + b"\n")
        except OSError:
            return _finish(session, "closed", "could not send")
        session.sends += 1
        session.transcript.append({"dir": "sent", "auto": False, "text": line})
        session.last_prompt = None
        session.last_answer = None
        return _run_turn(session)
    finally:
        _exclusive.release()


def close(payload: dict) -> dict:
    if payload:
        raise RemoteError("close takes no fields")
    session = _current["session"]
    if session is None:
        raise NoSession("no session in progress")
    session.cancelled = True
    with contextlib.suppress(OSError):
        session.sock.shutdown(socket.SHUT_RDWR)
    acquired = _exclusive.acquire(timeout=5.0)
    try:
        return _finish(session, "closed", "closed by user")
    finally:
        if acquired:
            _exclusive.release()


def close_all() -> None:
    session = _current["session"]
    _current["session"] = None
    if session is not None:
        _cancel_idle_timer(session)
        with contextlib.suppress(OSError):
            session.sock.close()
