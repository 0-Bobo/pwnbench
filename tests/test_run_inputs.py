from __future__ import annotations

import struct

from triage_web.autopwn import Attempt, SolveResult, solve


def _ok(name: str):
    def _run(ctx):
        return Attempt(name, True, 0.1, "hit", "flag{deadbeef}")

    return _run


def test_runctx_defaults_are_empty():
    from triage_web.autopwn.registry import RunCtx

    ctx = RunCtx(path="x", flag_pattern=None, remaining=10.0)
    assert ctx.args == ()
    assert ctx.stdin == ""


def test_solve_threads_args_and_stdin_into_runctx(monkeypatch, tmp_path):
    bin_path = tmp_path / "t.bin"
    bin_path.write_bytes(b"\x7fELFjunk")
    captured: list[object] = []
    monkeypatch.setattr(
        "triage_web.autopwn.run_strategy",
        lambda name, ctx: captured.append(ctx) or Attempt(name, False, 0.0, "skip"),
    )
    monkeypatch.setattr("triage_web.autopwn.runner.stage_dummy_flag", lambda _p: None)
    res = solve(str(bin_path), only=["emulate"], args=["--seed", "42"], stdin="AAAA\n")
    assert isinstance(res, SolveResult)
    assert captured
    for ctx in captured:
        assert ctx.args == ("--seed", "42")
        assert ctx.stdin == "AAAA\n"


def test_solve_defaults_keep_args_and_stdin_empty(monkeypatch, tmp_path):
    bin_path = tmp_path / "t.bin"
    bin_path.write_bytes(b"\x7fELFjunk")
    captured: list[object] = []
    monkeypatch.setattr(
        "triage_web.autopwn.run_strategy",
        lambda name, ctx: captured.append(ctx) or Attempt(name, False, 0.0, "skip"),
    )
    monkeypatch.setattr("triage_web.autopwn.runner.stage_dummy_flag", lambda _p: None)
    solve(str(bin_path), only=["emulate"])
    assert all(ctx.args == () and ctx.stdin == "" for ctx in captured)


def test_stdin_fuzz_script_tries_user_stdin_first_and_passes_args(tmp_path, monkeypatch):
    from triage_web.autopwn import strat_stdin_fuzz

    captured: dict[str, object] = {}

    class FakeProc:
        stdout = b"FUZZ-TRIED 1\n"
        stderr = b""

    def fake_run_script(script, timeout=30.0):
        captured["script"] = script
        return FakeProc()

    monkeypatch.setattr(strat_stdin_fuzz, "run_script", fake_run_script)
    r = strat_stdin_fuzz.solve_stdin_fuzz(str(tmp_path / "b"), args=("--n", "3"), stdin="AAAAAAAA", timeout=30.0)
    assert not r.ok
    script = str(captured["script"])
    assert "ARGS = ('--n', '3')" in script
    user_b64 = __import__("base64").b64encode(b"AAAAAAAA").decode()
    import re as _re

    assert _re.search(r"RECIPES = \['" + user_b64 + r"'", script), script[:400]
    assert "subprocess.run" in script


def test_gdb_answers_passes_args_and_user_stdin_to_tracer(monkeypatch, tmp_path):
    from triage_web.autopwn import strat_gdb_answers
    from triage_web.autopwn.tracer import TraceResult

    bin_path = tmp_path / "b"
    # Minimal but well-formed ELF64/x86_64 header: the loader must classify it
    # (fmt=="ELF", arch=="x86_64") on every platform - an all-zeros body makes
    # LIEF bail on some builds and the gate refuses before tracing.
    bin_path.write_bytes(
        struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\x00" * 9,  # ELFCLASS64, LSB
            2,  # e_type = ET_EXEC
            62,  # e_machine = EM_X86_64
            1,  # e_version
            0,
            0,
            0,
            0,  # entry, phoff, shoff, flags
            64,
            56,
            0,
            64,
            0,
            0,  # ehsize, phentsize, phnum, shentsize, shnum, shstrndx
        )
    )
    calls: list[dict] = []

    class FakeAdapter:
        def run(self, binary, **kwargs):
            data = (binary.parent / kwargs["stdin"]).read_bytes()
            calls.append({**kwargs, "data": data})
            return TraceResult([], 0, 0.1, "completed", "", 0)

    monkeypatch.setattr("triage_web.autopwn.tracer.gdb_probe", lambda: "native")
    monkeypatch.setattr(strat_gdb_answers, "TraceAdapter", FakeAdapter)
    r = strat_gdb_answers.solve_gdb_answers(str(bin_path), args=("--k", "9"), stdin="BBBB")
    assert not r.ok
    assert calls
    assert all(c["argv"] == ("--k", "9") for c in calls)
    assert calls[0]["data"].startswith(b"BBBB")
