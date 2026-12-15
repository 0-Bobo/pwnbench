"""Remote autopwn service: canned plans, artifact marking, report writing."""

from __future__ import annotations

from triage_web.autopwn.runner import ProcResult


def _canned_plan(name: str, score: int, why: str = "forced") -> dict:
    return {"name": name, "score": score, "why": why}


def test_svc01_format_string_selected_over_emulate_when_remote(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("format_string", 10)]}
    )
    dispatched: list[str] = []

    def fake_run_strategy(name, ctx):
        dispatched.append(name)
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    res = ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert dispatched == ["format_string"]
    assert [p["name"] for p in res.plans] == ["format_string"]


def test_svc01_format_string_no_remote_keeps_emulate_local(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("format_string", 10)]}
    )
    dispatched: list[str] = []

    def fake_run_strategy(name, ctx):
        dispatched.append(name)
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    res = ap.solve(str(autopwn_samples["memflag"]), budget_s=10)
    assert dispatched[0] == "emulate"
    assert "emulate" in [p["name"] for p in res.plans]


def test_svc01_format_string_threads_remote_into_runctx(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(ap, "recon", lambda path, **kw: {"plans": [_canned_plan("format_string", 50)]})
    captured: dict = {}

    def fake_run_strategy(name, ctx):
        captured["ctx"] = ctx
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert captured["ctx"].remote == ("1.2.3.4", 1337)


def test_svc01_run_format_string_forwards_remote_endpoint(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_fmt
    from triage_web.autopwn.registry import RunCtx, _run_format_string

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_fmt.FmtResult(ok=False)

    monkeypatch.setattr(strat_fmt, "solve_format_string", fake_solve)
    ctx = RunCtx(path=str(autopwn_samples["memflag"]), flag_pattern=None, remaining=30.0, remote=("1.2.3.4", 1337))
    _run_format_string(ctx)
    assert captured["host"] == "1.2.3.4"
    assert captured["port"] == 1337


def test_svc01_format_string_codegen_uses_remote_endpoint():
    from triage_web.autopwn import strat_fmt

    info = {"arch": "x86_64", "bits": 64}
    remote_script = strat_fmt._emit_probe_script("chall", info, False, "1.2.3.4", 1337)
    assert "remote('1.2.3.4', 1337)" in remote_script
    assert "process(" not in remote_script

    local_script = strat_fmt._emit_probe_script("chall", info, False, "127.0.0.1", None)
    assert "process(" in local_script
    assert "remote(" not in local_script


def test_svc01_runctx_remote_defaults_none(autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn.registry import RunCtx

    assert RunCtx(path="x", flag_pattern=None, remaining=1.0).remote is None
    res = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=10)
    assert res.success


def test_svc01_ret2win_selected_over_emulate_when_remote(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("ret2win", 10)]}
    )
    dispatched: list[str] = []

    def fake_run_strategy(name, ctx):
        dispatched.append(name)
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    res = ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert dispatched == ["ret2win"]
    assert [p["name"] for p in res.plans] == ["ret2win"]


def test_svc01_run_ret2win_forwards_remote_endpoint(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_ret2win
    from triage_web.autopwn.registry import RunCtx, _run_ret2win

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_ret2win.Ret2WinResult(ok=False)

    monkeypatch.setattr(strat_ret2win, "solve_ret2win", fake_solve)
    ctx = RunCtx(path=str(autopwn_samples["memflag"]), flag_pattern=None, remaining=30.0, remote=("1.2.3.4", 1337))
    _run_ret2win(ctx)
    assert captured["host"] == "1.2.3.4"
    assert captured["port"] == 1337


def test_svc01_ret2win_codegen_uses_remote_endpoint():
    from triage_web.autopwn import strat_ret2win

    info = {"arch": "x86_64", "bits": 64}
    remote_script = strat_ret2win._emit_script("chall", info, 0x401234, 72, "1.2.3.4", 1337)
    assert "remote(HOST, PORT)" in remote_script
    assert "'1.2.3.4', 1337" in remote_script
    assert "process(" not in remote_script

    local_script = strat_ret2win._emit_script("chall", info, 0x401234, 72)
    assert "process(exe)" in local_script
    assert "remote(" not in local_script


def test_svc01_ret2win_remote_script_keeps_the_shell_fallback():
    from triage_web.autopwn import strat_ret2win

    info = {"arch": "x86_64", "bits": 64}
    remote_script = strat_ret2win._emit_script("chall", info, 0x401234, 72, "1.2.3.4", 1337)
    assert "cat flag* 2>/dev/null; id" in remote_script
    assert remote_script.count("remote(HOST, PORT)") >= 2


def test_svc01_uaf_selected_over_emulate_when_remote(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("uaf", 10)]}
    )
    dispatched: list[str] = []

    def fake_run_strategy(name, ctx):
        dispatched.append(name)
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    res = ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert dispatched == ["uaf"]
    assert [p["name"] for p in res.plans] == ["uaf"]


def test_svc01_run_uaf_forwards_remote_endpoint(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_uaf
    from triage_web.autopwn.registry import RunCtx, _run_uaf

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_uaf.UafResult(ok=False)

    monkeypatch.setattr(strat_uaf, "solve_uaf", fake_solve)
    ctx = RunCtx(path=str(autopwn_samples["memflag"]), flag_pattern=None, remaining=30.0, remote=("1.2.3.4", 1337))
    _run_uaf(ctx)
    assert captured["host"] == "1.2.3.4"
    assert captured["port"] == 1337


def test_svc01_uaf_codegen_uses_remote_endpoint():
    from triage_web.autopwn import strat_uaf

    remote_script = strat_uaf._emit_exploit("chall", 0x401234, 0x28, 1337, False, {}, host="1.2.3.4")
    assert "HOST, PORT = '1.2.3.4', 1337" in remote_script

    local_script = strat_uaf._emit_exploit("chall", 0x401234, 0x28, 8765, False, {})
    assert "HOST, PORT = '127.0.0.1', 8765" in local_script


def test_svc01_remote_empty_plan_dispatches_nothing(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("angr", 10)]}
    )

    def must_not_dispatch(name, ctx):
        raise AssertionError(f"must not dispatch {name!r} on an empty remote plan")

    monkeypatch.setattr(ap, "run_strategy", must_not_dispatch)
    res = ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert res.plans == []
    assert res.attempts == []
    assert not res.success


def test_svc01_remote_precedence_over_static_ranking(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap

    monkeypatch.setattr(
        ap, "recon", lambda path, **kw: {"plans": [_canned_plan("emulate", 90), _canned_plan("format_string", 10)]}
    )
    dispatched: list[str] = []

    def fake_run_strategy(name, ctx):
        dispatched.append(name)
        return ap.Attempt(name, False, 0.0, "captured for inspection")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    ap.solve(str(autopwn_samples["memflag"]), remote=("1.2.3.4", 1337), budget_s=10)
    assert dispatched == ["format_string"]


def test_svc01_no_remote_plan_byte_identical(autopwn_samples):
    import triage_web.autopwn as ap

    a = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30)
    b = ap.solve(str(autopwn_samples["memflag"]), only=["emulate"], budget_s=30, remote=None)
    assert (a.success, a.flag, a.strategy, [p["name"] for p in a.plans]) == (
        b.success,
        b.flag,
        b.strategy,
        [p["name"] for p in b.plans],
    )


def test_svc02_runctx_server_cmd_defaults_none():
    from triage_web.autopwn.registry import RunCtx

    assert RunCtx(path="x", flag_pattern=None, remaining=1.0).server_cmd is None


def test_svc02_run_format_string_forwards_server_cmd(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_fmt
    from triage_web.autopwn.registry import RunCtx, _run_format_string

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_fmt.FmtResult(ok=False)

    monkeypatch.setattr(strat_fmt, "solve_format_string", fake_solve)
    ctx = RunCtx(
        path=str(autopwn_samples["memflag"]),
        flag_pattern=None,
        remaining=30.0,
        remote=("1.2.3.4", 1337),
        server_cmd="FLAG=x socat ...",
    )
    _run_format_string(ctx)
    assert captured["server_cmd"] == "FLAG=x socat ..."


def test_svc02_run_ret2win_forwards_server_cmd(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_ret2win
    from triage_web.autopwn.registry import RunCtx, _run_ret2win

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_ret2win.Ret2WinResult(ok=False)

    monkeypatch.setattr(strat_ret2win, "solve_ret2win", fake_solve)
    ctx = RunCtx(
        path=str(autopwn_samples["memflag"]),
        flag_pattern=None,
        remaining=30.0,
        remote=("1.2.3.4", 1337),
        server_cmd="FLAG=x socat ...",
    )
    _run_ret2win(ctx)
    assert captured["server_cmd"] == "FLAG=x socat ..."


def test_svc02_run_uaf_forwards_server_cmd(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_uaf
    from triage_web.autopwn.registry import RunCtx, _run_uaf

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_uaf.UafResult(ok=False)

    monkeypatch.setattr(strat_uaf, "solve_uaf", fake_solve)
    ctx = RunCtx(
        path=str(autopwn_samples["memflag"]),
        flag_pattern=None,
        remaining=30.0,
        remote=("1.2.3.4", 1337),
        server_cmd="FLAG=x socat ...",
    )
    _run_uaf(ctx)
    assert captured["server_cmd"] == "FLAG=x socat ..."


def test_svc02_run_format_string_omits_server_cmd_when_unset(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_fmt
    from triage_web.autopwn.registry import RunCtx, _run_format_string

    captured: dict = {}

    def fake_solve(path, **kw):
        captured.update(kw)
        return strat_fmt.FmtResult(ok=False)

    monkeypatch.setattr(strat_fmt, "solve_format_string", fake_solve)
    ctx = RunCtx(path=str(autopwn_samples["memflag"]), flag_pattern=None, remaining=30.0, remote=("1.2.3.4", 1337))
    _run_format_string(ctx)
    assert "server_cmd" not in captured


def test_svc02_solve_format_string_colocates_server_cmd(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_fmt

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"", b"", False, 0.0, "")

    monkeypatch.setattr(strat_fmt, "run_script", fake_run_script)
    monkeypatch.setattr(strat_fmt, "target_kind", lambda path: "elf")
    monkeypatch.setattr(strat_fmt.platform, "system", lambda: "Linux")
    strat_fmt.solve_format_string(
        str(autopwn_samples["memflag"]), host="1.2.3.4", port=1337, server_cmd="FLAG=x socat ..."
    )
    assert captured["server_cmd"] == "FLAG=x socat ..."
    assert captured["server_port"] == 1337


def test_svc02_solve_format_string_no_server_cmd_keeps_bare_run_script(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_fmt

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"", b"", False, 0.0, "")

    monkeypatch.setattr(strat_fmt, "run_script", fake_run_script)
    monkeypatch.setattr(strat_fmt, "target_kind", lambda path: "elf")
    monkeypatch.setattr(strat_fmt.platform, "system", lambda: "Linux")
    strat_fmt.solve_format_string(str(autopwn_samples["memflag"]), host="1.2.3.4", port=1337)
    assert "server_cmd" not in captured
    assert "server_port" not in captured


def test_svc02_solve_ret2win_colocates_server_cmd(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_ret2win

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"", b"", False, 0.0, "")

    monkeypatch.setattr(strat_ret2win, "run_script", fake_run_script)
    monkeypatch.setattr(strat_ret2win, "target_kind", lambda path: "elf")
    strat_ret2win.solve_ret2win(
        str(autopwn_samples["ret2win"]), host="1.2.3.4", port=1337, server_cmd="FLAG=x socat ..."
    )
    assert captured["server_cmd"] == "FLAG=x socat ..."
    assert captured["server_port"] == 1337


def test_svc02_solve_ret2win_no_server_cmd_keeps_bare_run_script(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_ret2win

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"", b"", False, 0.0, "")

    monkeypatch.setattr(strat_ret2win, "run_script", fake_run_script)
    monkeypatch.setattr(strat_ret2win, "target_kind", lambda path: "elf")
    strat_ret2win.solve_ret2win(str(autopwn_samples["ret2win"]), host="1.2.3.4", port=1337)
    assert "server_cmd" not in captured
    assert "server_port" not in captured


def test_svc02_uaf_run_selftest_uses_explicit_server_cmd_over_self_test_cmd(monkeypatch):
    from triage_web.autopwn import strat_uaf

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"flag{hit}", b"", False, 0.0, "")

    def must_not_build_self_test_cmd(path):
        raise AssertionError("explicit server_cmd must take priority over the self-test command")

    monkeypatch.setattr(strat_uaf, "run_script", fake_run_script)
    monkeypatch.setattr(strat_uaf, "_server_shell_cmd", must_not_build_self_test_cmd)
    flag = strat_uaf._run_selftest(
        "/bin/chall",
        "print('exploit')",
        30.0,
        [],
        spawn_local_server=False,
        server_cmd="FLAG=x socat ...",
        server_port=4444,
    )
    assert flag == "flag{hit}"
    assert captured["server_cmd"] == "FLAG=x socat ..."
    assert captured["server_port"] == 4444


def test_svc02_uaf_run_selftest_still_spawns_local_server_without_explicit_cmd(monkeypatch):
    from triage_web.autopwn import strat_uaf

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"flag{hit}", b"", False, 0.0, "")

    monkeypatch.setattr(strat_uaf, "run_script", fake_run_script)
    flag = strat_uaf._run_selftest("/bin/chall", "print('exploit')", 30.0, [], spawn_local_server=True)
    assert flag == "flag{hit}"
    assert captured["server_cmd"] == strat_uaf._server_shell_cmd("/bin/chall")
    assert captured["server_port"] == 8765


def test_svc02_uaf_run_selftest_no_server_without_cmd_or_spawn(monkeypatch):
    from triage_web.autopwn import strat_uaf

    captured: dict = {}

    def fake_run_script(script, **kwargs):
        captured.update(kwargs)
        return ProcResult(0, b"flag{hit}", b"", False, 0.0, "")

    monkeypatch.setattr(strat_uaf, "run_script", fake_run_script)
    flag = strat_uaf._run_selftest("/bin/chall", "print('exploit')", 30.0, [], spawn_local_server=False)
    assert flag == "flag{hit}"
    assert captured["server_cmd"] is None
    assert captured["server_port"] is None


def test_svc02_solve_uaf_threads_server_cmd_into_run_selftest(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_uaf

    captured: dict = {}

    def fake_run_selftest(path, script, timeout, log, *, spawn_local_server, server_cmd=None, server_port=None):
        captured["spawn_local_server"] = spawn_local_server
        captured["server_cmd"] = server_cmd
        captured["server_port"] = server_port
        return None

    monkeypatch.setattr(strat_uaf, "_run_selftest", fake_run_selftest)
    monkeypatch.setattr(strat_uaf.platform, "system", lambda: "Linux")
    strat_uaf.solve_uaf(str(autopwn_samples["uaf_service"]), host="1.2.3.4", port=4444, server_cmd="FLAG=x socat ...")
    assert captured["spawn_local_server"] is False
    assert captured["server_cmd"] == "FLAG=x socat ..."
    assert captured["server_port"] == 4444
