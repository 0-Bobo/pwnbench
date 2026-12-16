from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass

from triage_web.autopwn.runner import extract_flags

_RECV_CHUNK = 65536
_IDLE_POLL_S = 0.2
_GREETING_WAIT_S = 3.0
_FOLLOWUP_GAP_S = 1.5

_DEFAULT_SHELL_MARKERS = (b"$ ", b"# ", b"> ")

# What a human types after landing in a shell: first the common flag spots
# plus a listing (so the transcript shows what IS there), then the wider
# filesystem sweep with an identity echo as a sanity line.
_SHELL_FOLLOWUPS = (
    b"cat flag flag.txt /flag* 2>/dev/null; ls -la",
    b"cat /flag /flag.txt /home/*/flag* 2>/dev/null; id",
)


@dataclass
class ShellFlagResult:
    ok: bool
    flag: str | None = None
    reason: str = ""
    shell_seen: bool = False
    transcript: bytes = b""


def _markers_pattern(markers: tuple[bytes, ...]) -> re.Pattern[bytes]:
    alts = b"|".join(re.escape(m) for m in markers)
    return re.compile(b"(" + alts + b")")


class RemoteSession:
    """Raw-socket interactive session with a total-deadline contract.

    Same protocol style as strat_remote_quiz's driver (monotonic deadlines,
    short recv polls so the deadline stays enforceable), but reusable: any
    strategy that lands a payload and needs recv/send rounds afterwards can
    drive one of these. One-shot pipes stay on runner.run_remote."""

    def __init__(self) -> None:
        self._sock: socket.socket | None = None
        self.deadline = 0.0
        self.host = ""
        self.port = 0
        self.eof = False

    @property
    def closed(self) -> bool:
        return self.eof or self._sock is None

    def connect(self, host: str, port: int, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError(f"deadline already passed for {host}:{port}")
        self._sock = socket.create_connection((host, port), timeout=min(10.0, remaining))
        self._sock.settimeout(_IDLE_POLL_S)
        self.host = host
        self.port = port
        self.deadline = deadline

    def _budget(self, timeout: float) -> float:
        return max(0.0, min(timeout, self.deadline - time.monotonic()))

    def recv_until(self, pattern: bytes | re.Pattern[bytes], timeout: float = 5.0) -> bytes:
        """Recv until ``pattern`` matches the accumulated buffer, the timeout
        runs out (bounded by the session deadline), or the peer closes. The
        buffer is returned either way so callers can inspect partial output."""
        buf = bytearray()
        end = time.monotonic() + timeout
        while True:
            if self._budget(end - time.monotonic()) <= 0:
                break
            sock = self._sock
            if sock is None:
                break
            try:
                chunk = sock.recv(_RECV_CHUNK)
            except TimeoutError:
                continue
            except OSError:
                self.eof = True
                break
            if not chunk:
                self.eof = True
                break
            buf += chunk
            if self._matched(buf, pattern):
                break
        return bytes(buf)

    @staticmethod
    def _matched(buf: bytearray, pattern: bytes | re.Pattern[bytes]) -> bool:
        if isinstance(pattern, re.Pattern):
            return pattern.search(bytes(buf)) is not None
        return buf.find(pattern) >= 0

    def send_line(self, data: bytes) -> None:
        if self._sock is None:
            raise OSError("session is not connected")
        payload = data if data.endswith(b"\n") else data + b"\n"
        try:
            self._sock.sendall(payload)
        except OSError:
            self.eof = True
            raise

    def drain(self, timeout: float = 1.0) -> bytes:
        """Collect whatever arrives within ``timeout`` (bounded by the session
        deadline); stops early when the peer closes."""
        out = bytearray()
        end = time.monotonic() + timeout
        while True:
            if self._budget(end - time.monotonic()) <= 0:
                break
            sock = self._sock
            if sock is None:
                break
            try:
                chunk = sock.recv(_RECV_CHUNK)
            except TimeoutError:
                continue
            except OSError:
                self.eof = True
                break
            if not chunk:
                self.eof = True
                break
            out += chunk
        return bytes(out)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def __enter__(self) -> RemoteSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def pop_shell_and_read_flag(
    session: RemoteSession,
    *,
    flag_pattern: str | None = None,
    shell_markers: tuple[bytes, ...] = _DEFAULT_SHELL_MARKERS,
    timeout: float = 8.0,
) -> ShellFlagResult:
    """Drive a session whose payload already landed: watch for a shell
    banner, then ask the box for the flag the way a human would. Stops at
    the first flag-pattern match; the transcript comes back either way for
    the attempt log. Never raises: transport failures land in ``reason``."""
    transcript = bytearray()
    shell_seen = False
    flag: str | None = None
    try:
        greeting = session.recv_until(_markers_pattern(shell_markers), timeout=min(_GREETING_WAIT_S, timeout))
        transcript += greeting
        shell_seen = any(m in greeting for m in shell_markers)
        deadline = time.monotonic() + timeout
        for cmd in _SHELL_FOLLOWUPS:
            if time.monotonic() >= deadline or session.closed:
                break
            session.send_line(cmd)
            while time.monotonic() < deadline and not session.closed:
                got = session.drain(min(_FOLLOWUP_GAP_S, max(0.1, deadline - time.monotonic())))
                transcript += got
                hits = extract_flags(bytes(transcript), flag_pattern)
                if hits:
                    flag = hits[0]
                    break
                if not got and session.closed:
                    break
            if flag is not None:
                break
    except OSError as exc:
        return ShellFlagResult(
            False,
            reason=f"{session.host}:{session.port}: {exc}",
            shell_seen=shell_seen,
            transcript=bytes(transcript),
        )
    if flag is not None:
        return ShellFlagResult(True, flag=flag, shell_seen=shell_seen, transcript=bytes(transcript))
    reason = (
        "shell detected but no flag-pattern output came back"
        if shell_seen
        else "no shell banner detected and no flag-pattern output from the follow-up commands"
    )
    return ShellFlagResult(False, reason=reason, shell_seen=shell_seen, transcript=bytes(transcript))
