from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass, field

from triage_web.autopwn.runner import extract_flags

_NUM_LIST_RE = re.compile(r"\[\s*(-?\d+(?:\s*,\s*-?\d+)*)\s*\]")
_PACK_RE = re.compile(r"restituiscimi\s+(0x[0-9a-fA-F]+)\s+packed\s+a\s+(32|64)-bit")
_RECV_CHUNK = 65536
_GREETING_WAIT_S = 2.0
_IDLE_POLL_S = 0.2


@dataclass
class RemoteQuizResult:
    ok: bool
    flag: str | None = None
    reason: str = ""
    steps: int = 0
    log: list[str] = field(default_factory=list)
    stdout: str = ""


def _sum_reply(text: str) -> tuple[bytes, int] | None:
    m = _NUM_LIST_RE.search(text)
    if not m:
        return None
    total = sum(int(part) for part in m.group(1).split(","))
    return str(total).encode() + b"\n", m.end()


def _pack_reply(text: str) -> tuple[bytes, int] | None:
    m = _PACK_RE.search(text)
    if not m:
        return None
    return int(m.group(1), 16).to_bytes(int(m.group(2)) // 8, "little"), m.end()


def _next_reply(pending: bytes) -> tuple[bytes, int] | None:
    text = pending.decode("utf-8", "replace")
    return _pack_reply(text) or _sum_reply(text)


def _recv_once(sock: socket.socket) -> bytes | None:
    try:
        return sock.recv(_RECV_CHUNK)
    except TimeoutError:
        return None


def _play(host: str, port: int, deadline: float, flag_pattern: str | None, transcript: bytearray) -> int:
    answered = 0
    pending = bytearray()
    with socket.create_connection((host, port), timeout=min(10.0, max(1.0, deadline - time.monotonic()))) as sock:
        sock.settimeout(_GREETING_WAIT_S)
        greeting = _recv_once(sock)
        if greeting:
            transcript += greeting
            pending += greeting
        else:
            sock.sendall(b"\n")
        while time.monotonic() < deadline:
            reply = _next_reply(bytes(pending))
            if reply is not None:
                payload, end = reply
                sock.sendall(payload)
                answered += 1
                del pending[:end]
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(min(_IDLE_POLL_S, remaining))
            chunk = _recv_once(sock)
            if chunk is None:
                continue
            if not chunk:
                break
            transcript += chunk
            pending += chunk
            if extract_flags(bytes(transcript), flag_pattern):
                break
    return answered


def solve_remote_quiz(
    host: str,
    port: int,
    *,
    flag_pattern: str | None = None,
    timeout: float = 60.0,
) -> RemoteQuizResult:
    transcript = bytearray()
    reason = ""
    try:
        answered = _play(host, port, time.monotonic() + timeout, flag_pattern, transcript)
    except OSError as exc:
        answered = 0
        reason = f"{host}:{port}: {exc}"
    out = bytes(transcript)
    flags = extract_flags(out, flag_pattern)
    if flags:
        return RemoteQuizResult(True, flags[0], steps=answered, stdout=out.decode("utf-8", "replace"))
    if not reason:
        tail = out[-300:].decode("utf-8", "replace")
        if answered:
            reason = f"answered {answered} task(s) with no flag; transcript tail: {tail!r}"
        else:
            reason = f"no quiz dialogue from {host}:{port}; transcript: {out[:200]!r}"
    return RemoteQuizResult(False, reason=reason, steps=answered, stdout=out.decode("utf-8", "replace"))
