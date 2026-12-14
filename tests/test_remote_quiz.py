from __future__ import annotations

import socket
import threading

from triage_web.autopwn.registry import RunCtx, run_strategy
from triage_web.autopwn.strat_remote_quiz import _next_reply, _pack_reply, _sum_reply, solve_remote_quiz


class _QuizServer:
    def __init__(self):
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def _accept(self):
        try:
            conn, _ = self._sock.accept()
        finally:
            self._sock.close()
        conn.settimeout(5)
        return conn

    @staticmethod
    def _read_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return buf
            buf += chunk
        return buf

    @classmethod
    def _read_line(cls, conn):
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = conn.recv(256)
            if not chunk:
                break
            buf += chunk
        return buf.decode("utf-8", "replace").strip()

    def _serve(self):
        raise NotImplementedError


class _SumQuizServer(_QuizServer):
    def _serve(self):
        with self._accept() as conn:
            try:
                if not self._read_exact(conn, 1):
                    return
                for step in range(1, 11):
                    nums = [step * 7, step * 11, 1234]
                    conn.sendall(f"[+] Step {step} : somma questi numeri\n{nums}\n\nSomma? : ".encode())
                    if self._read_line(conn) != str(sum(nums)):
                        return
                conn.sendall(b"flag{quiz1_synthetic}\n")
            except OSError:
                return


class _PackQuizServer(_QuizServer):
    def _serve(self):
        with self._accept() as conn:
            try:
                for step in range(100):
                    bits = 32 if step % 2 == 0 else 64
                    value = 0x73437C + step if bits == 32 else 0x73437C00BEEF + step
                    conn.sendall(f"restituiscimi 0x{value:x} packed a {bits}-bit\n[+] Result : ".encode())
                    if self._read_exact(conn, bits // 8) != value.to_bytes(bits // 8, "little"):
                        return
                conn.sendall(b"flag{quiz2_synthetic}\n")
            except OSError:
                return


def test_sum_parser_answers_the_number_list_only():
    text = "[+] Step 4 : somma questi numeri\n[10, 22, -2]\n\nSomma? : "
    reply, end = _sum_reply(text)
    assert reply == b"30\n"
    assert _next_reply(text[end:].encode()) is None


def test_sum_parser_ignores_the_step_header_bracket():
    assert _next_reply(b"[+] Step 2 : somma questi numeri\n\nSomma? : ") is None


def test_sum_parser_handles_a_single_number_list():
    reply, _ = _sum_reply("[7]")
    assert reply == b"7\n"


def test_pack_parser_answers_raw_little_endian_bytes_32_bit():
    reply, _ = _pack_reply("restituiscimi 0x73437C packed a 32-bit\n[+] Result : ")
    assert reply == b"\x7c\x43\x73\x00"
    assert b"\n" not in reply


def test_pack_parser_answers_raw_little_endian_bytes_64_bit():
    reply, _ = _pack_reply("restituiscimi 0x73437c00beef packed a 64-bit\n[+] Result : ")
    assert reply == (0x73437C00BEEF).to_bytes(8, "little")


def test_pack_parser_ignores_partial_tasks():
    assert _pack_reply("restituiscimi 0x734") is None


def test_quiz_solver_sums_ten_steps_for_the_flag():
    srv = _SumQuizServer()
    srv.start()
    r = solve_remote_quiz("127.0.0.1", srv.port, timeout=15.0)
    assert r.ok and r.flag == "flag{quiz1_synthetic}"
    assert r.steps == 10


def test_quiz_solver_packs_hundred_raw_replies_for_the_flag():
    srv = _PackQuizServer()
    srv.start()
    r = solve_remote_quiz("127.0.0.1", srv.port, timeout=15.0)
    assert r.ok and r.flag == "flag{quiz2_synthetic}"
    assert r.steps == 100


def test_quiz_solver_reports_a_dead_endpoint():
    r = solve_remote_quiz("127.0.0.1", 1, timeout=5.0)
    assert not r.ok and r.flag is None and r.reason


def test_run_strategy_remote_quiz_answers_a_sum_quiz():
    srv = _SumQuizServer()
    srv.start()
    att = run_strategy(
        "remote_quiz", RunCtx(path="", flag_pattern=None, remaining=30.0, remote=("127.0.0.1", srv.port))
    )
    assert att.ok and att.flag == "flag{quiz1_synthetic}" and att.strategy == "remote_quiz"


def test_run_strategy_remote_quiz_without_remote_fails_cleanly():
    att = run_strategy("remote_quiz", RunCtx(path="", flag_pattern=None, remaining=10.0))
    assert not att.ok and att.flag is None and "no remote endpoint" in att.detail


def test_remote_quiz_strategy_is_registered_remote_capable():
    from triage_web.autopwn.registry import STRATEGIES, is_remote_capable

    strat = next(s for s in STRATEGIES if s.name == "remote_quiz")
    assert strat.remote_capable is True
    assert is_remote_capable("remote_quiz")


def test_solve_plays_the_quiz_without_a_local_binary(monkeypatch, tmp_path):
    import triage_web.autopwn as ap

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    srv = _PackQuizServer()
    srv.start()
    res = ap.solve(None, remote=("127.0.0.1", srv.port), budget_s=60.0)
    assert res.success and res.flag == "flag{quiz2_synthetic}"
    assert res.strategy == "remote_quiz"
    assert [p["name"] for p in res.plans] == ["remote_quiz"]
    assert "remote-only" in res.recon["error"]
