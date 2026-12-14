import os
import time

from triage_web.autopwn import registry
from triage_web.autopwn.registry import RunCtx, StaticView


def _view(**over) -> StaticView:
    base = {
        "path": "dummy",
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset(),
        "func_names": frozenset(),
        "strings_lc": "",
        "wins": (),
        "smc_reason": None,
    }
    return StaticView(**{**base, **over})


def _ctx(**over) -> RunCtx:
    base = {"path": "dummy", "flag_pattern": None, "remaining": 60.0}
    return RunCtx(**{**base, **over})


def test_score_uncalled_fn_rejects_non_elf():
    assert registry._score_uncalled_fn(_view(fmt="PE")) is None


def test_score_stack_leak_needs_rwe_stack():
    assert registry._score_stack_leak(_view(imports=frozenset({"gets"}), gnu_stack="RW")) is None


def test_score_stack_leak_flags_rwe_stack_with_sink():
    scored = registry._score_stack_leak(_view(imports=frozenset({"gets"}), gnu_stack="RWX"))
    assert scored is not None
    assert scored[0] == 82


def test_score_argv_transform_rejects_view_without_cmp_imports():
    assert registry._score_argv_transform(_view(strings_lc="correct")) is None


def test_score_static_strings_pe_without_flag_gets_the_cheap_scan_row():
    scored = registry._score_static_strings(_view(fmt="PE"))
    assert scored is not None
    assert scored[0] == 30


def test_score_gdb_answers_none_for_non_elf():
    assert registry._score_gdb_answers(_view(fmt="PE")) is None


def test_score_gdb_answers_none_when_gdb_missing(monkeypatch):
    from triage_web.autopwn import tracer

    monkeypatch.setattr(tracer, "gdb_probe", lambda: "missing")
    view = _view(imports=frozenset({"getchar"}))
    assert registry._score_gdb_answers(view) is None


def test_score_gdb_answers_scores_when_gdb_present(monkeypatch):
    from triage_web.autopwn import tracer

    monkeypatch.setattr(tracer, "gdb_probe", lambda: "gdb")
    view = _view(imports=frozenset({"getchar"}))
    scored = registry._score_gdb_answers(view)
    assert scored is not None
    assert scored[0] == 74


def test_run_stdin_fuzz_reports_recipe(monkeypatch):
    from triage_web.autopwn import strat_stdin_fuzz as sf

    def fake_solve(path, **kw):
        return sf.StdinFuzzResult(ok=True, flag="flag{f}", recipe="1,2,3", reason="done")

    monkeypatch.setattr(sf, "solve_stdin_fuzz", fake_solve)
    att = registry.run_strategy("stdin_fuzz", _ctx(args=("a",), stdin="1"))
    assert att.strategy == "stdin_fuzz"
    assert att.ok
    assert att.flag == "flag{f}"
    assert "recipe='1,2,3'" in att.detail


def test_run_stdin_fuzz_without_recipe(monkeypatch):
    from triage_web.autopwn import strat_stdin_fuzz as sf

    def fake_solve(path, **kw):
        return sf.StdinFuzzResult(ok=False, reason="no dice")

    monkeypatch.setattr(sf, "solve_stdin_fuzz", fake_solve)
    att = registry.run_strategy("stdin_fuzz", _ctx())
    assert not att.ok
    assert att.detail == "no dice"


def test_run_uncalled_fn_reports_candidates(monkeypatch):
    from triage_web.autopwn import strat_uncalled_fn as su

    def fake_solve(path, **kw):
        return su.UncalledFnResult(ok=True, flag="flag{u}", candidates=["win"], uncalled=["win"], reason="r")

    monkeypatch.setattr(su, "solve_uncalled_fn", fake_solve)
    att = registry.run_strategy("uncalled_fn", _ctx(flag_pattern="flag{"))
    assert att.ok
    assert att.flag == "flag{u}"
    assert "uncalled=1" in att.detail


def test_run_uncalled_fn_without_candidates(monkeypatch):
    from triage_web.autopwn import strat_uncalled_fn as su

    def fake_solve(path, **kw):
        return su.UncalledFnResult(ok=False, reason="nothing")

    monkeypatch.setattr(su, "solve_uncalled_fn", fake_solve)
    att = registry.run_strategy("uncalled_fn", _ctx())
    assert not att.ok
    assert att.detail == "nothing"


def test_run_smc_reports_dynamic_dump(monkeypatch):
    from triage_web.autopwn import strat_smc as sm

    def fake_solve(path, **kw):
        return sm.SmcResult(
            ok=True,
            flag="flag{s}",
            transform="xor",
            decoded_path="decoded.bin",
            dump_path="dump.bin",
            antidebug_patched=True,
            reason="unwrapped",
        )

    monkeypatch.setattr(sm, "solve_smc", fake_solve)
    att = registry.run_strategy("smc", _ctx(remaining=10.0))
    assert att.ok
    assert "dump.bin" in att.detail
    assert "anti-debug neutralised" in att.detail


def test_run_stack_leak_reports_exchanges(monkeypatch):
    from triage_web.autopwn import strat_stack_leak as sl

    seen = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return sl.StackLeakResult(ok=True, flag="flag{sl}", reason="leaked", io_log=["a", "b"])

    monkeypatch.setattr(sl, "solve_stack_leak", fake_solve)
    att = registry.run_strategy("stack_leak", _ctx(remote=("1.2.3.4", 9999), server_cmd="run.sh"))
    assert att.ok
    assert att.flag == "flag{sl}"
    assert "2 exchange(s)" in att.detail
    assert seen["host"] == "1.2.3.4"
    assert seen["port"] == 9999
    assert seen["server_cmd"] == "run.sh"


def test_run_stack_leak_without_io_log(monkeypatch):
    from triage_web.autopwn import strat_stack_leak as sl

    monkeypatch.setattr(sl, "solve_stack_leak", lambda path, **kw: sl.StackLeakResult(ok=False, reason="nope"))
    att = registry.run_strategy("stack_leak", _ctx())
    assert not att.ok
    assert att.detail == "nope"


def test_run_ret2libc_with_server_cmd_and_libc_id(monkeypatch):
    from triage_web.autopwn import strat_ret2libc as sr

    seen = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return sr.Ret2LibcResult(
            ok=True,
            flag="flag{r}",
            leak_fn="puts",
            offset=40,
            libc_id="libc6_2.35",
            bundled_libc="libc.so.6",
            log=["canary leaked: yes"],
            script="exploit.py",
            reason="chained",
        )

    monkeypatch.setattr(sr, "solve_ret2libc", fake_solve)
    att = registry.run_strategy("ret2libc", _ctx(companions={"libc": "libc.so.6"}, server_cmd="svc.sh"))
    assert att.ok
    assert "libc=libc6_2.35" in att.detail
    assert "bundled=libc.so.6" in att.detail
    assert "canary=leaked" in att.detail
    assert seen["server_cmd"] == "svc.sh"
    assert seen["companions"] == {"libc": "libc.so.6"}


def test_run_rop_syscall_reports_gadgets_and_chain(monkeypatch):
    from triage_web.autopwn import strat_rop_syscall as srs

    seen = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return srs.RopSyscallResult(ok=True, flag="flag{rop}", reason="ok", gadgets={"pop": 4}, chain_path="c.py")

    monkeypatch.setattr(srs, "solve_rop_syscall", fake_solve)
    att = registry.run_strategy("rop_syscall", _ctx(remote=("h", 1), server_cmd="s", flag_pattern="flag{"))
    assert att.ok
    assert "gadgets=1" in att.detail
    assert "chain=c.py" in att.detail
    assert seen["remote"] == ("h", 1)
    assert seen["server_cmd"] == "s"


def test_run_rop_syscall_without_gadgets(monkeypatch):
    from triage_web.autopwn import strat_rop_syscall as srs

    monkeypatch.setattr(srs, "solve_rop_syscall", lambda path, **kw: srs.RopSyscallResult(ok=False, reason="bad"))
    att = registry.run_strategy("rop_syscall", _ctx())
    assert not att.ok
    assert att.detail == "bad"


def test_run_argv_transform_reports_candidates(monkeypatch):
    from triage_web.autopwn import strat_argv_transform as sa

    seen = {}

    def fake_solve(path, flag_pattern, **kw):
        seen["flag_pattern"] = flag_pattern
        return sa.ArgvTransformResult(ok=True, flag="flag{a}", candidates=["a"], per_position=[["a"]], reason="r")

    monkeypatch.setattr(sa, "solve_argv_transform", fake_solve)
    att = registry.run_strategy("argv_transform", _ctx(flag_pattern="flag{"))
    assert att.ok
    assert "candidates=1" in att.detail
    assert seen["flag_pattern"] == "flag{"


def test_run_argv_transform_without_candidates(monkeypatch):
    from triage_web.autopwn import strat_argv_transform as sa

    monkeypatch.setattr(sa, "solve_argv_transform", lambda path, fp, **kw: sa.ArgvTransformResult(ok=False, reason="x"))
    att = registry.run_strategy("argv_transform", _ctx())
    assert not att.ok
    assert att.detail == "x"


def test_run_vm_solves_with_bytecode_companion(monkeypatch):
    from triage_web.autopwn import strat_vm as sv

    seen = {}

    def fake_solve(path, bytecode, **kw):
        seen["bytecode"] = bytecode
        return sv.VmResult(ok=True, flag="flag{vm}", stdout="hello", reason="ok")

    monkeypatch.setattr(sv, "solve_vm", fake_solve)
    att = registry.run_strategy("vm", _ctx(companions={"bytecode": "prog.vm"}))
    assert att.ok
    assert att.flag == "flag{vm}"
    assert "stdout='hello'" in att.detail
    assert seen["bytecode"] == "prog.vm"


def test_run_remote_quiz_requires_remote():
    att = registry.run_strategy("remote_quiz", _ctx())
    assert not att.ok
    assert att.detail == "no remote endpoint"


def test_run_remote_quiz_reports_steps(monkeypatch):
    from triage_web.autopwn import strat_remote_quiz as srq

    seen = {}

    def fake_solve(host, port, **kw):
        seen["host"] = host
        seen["port"] = port
        return srq.RemoteQuizResult(ok=True, flag="flag{q}", steps=3, reason="quiz done")

    monkeypatch.setattr(srq, "solve_remote_quiz", fake_solve)
    att = registry.run_strategy("remote_quiz", _ctx(remote=("h", 1337), flag_pattern="flag{"))
    assert att.ok
    assert "answered 3 task(s)" in att.detail
    assert seen["host"] == "h"
    assert seen["port"] == 1337


def test_run_remote_quiz_without_steps(monkeypatch):
    from triage_web.autopwn import strat_remote_quiz as srq

    monkeypatch.setattr(srq, "solve_remote_quiz", lambda host, port, **kw: srq.RemoteQuizResult(ok=False, reason="meh"))
    att = registry.run_strategy("remote_quiz", _ctx(remote=("h", 1)))
    assert not att.ok
    assert att.detail == "meh"


def test_run_static_strings_reports_candidates(monkeypatch):
    from triage_web.autopwn import strat_static_strings as ss

    def fake_solve(path, **kw):
        return ss.StaticStringsResult(ok=True, flag="flag{st}", candidates=["flag{st}"], reason="r")

    monkeypatch.setattr(ss, "solve_static_strings", fake_solve)
    att = registry.run_strategy("static_strings", _ctx(flag_pattern="flag{"))
    assert att.ok
    assert "1 candidate(s)" in att.detail


def test_run_static_strings_without_candidates(monkeypatch):
    from triage_web.autopwn import strat_static_strings as ss

    monkeypatch.setattr(ss, "solve_static_strings", lambda path, **kw: ss.StaticStringsResult(ok=False, reason="none"))
    att = registry.run_strategy("static_strings", _ctx())
    assert not att.ok
    assert att.detail == "none"


def test_run_gdb_answers_reports_candidates(monkeypatch):
    from triage_web.autopwn import strat_gdb_answers as sg

    seen = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return sg.GdbAnswersResult(ok=True, flag="flag{g}", candidates=["c"], reason="r")

    monkeypatch.setattr(sg, "solve_gdb_answers", fake_solve)
    att = registry.run_strategy("gdb_answers", _ctx(args=("a",), stdin="in"))
    assert att.ok
    assert "candidates=1" in att.detail
    assert seen["args"] == ("a",)
    assert seen["stdin"] == "in"


def test_run_gdb_answers_without_candidates(monkeypatch):
    from triage_web.autopwn import strat_gdb_answers as sg

    monkeypatch.setattr(
        sg, "solve_gdb_answers", lambda path, **kw: sg.GdbAnswersResult(ok=False, flag=None, candidates=[], reason="n")
    )
    att = registry.run_strategy("gdb_answers", _ctx())
    assert not att.ok
    assert att.detail == "n"


def _crash_child(path, timeout, result_queue):
    os._exit(2)


def test_run_isolated_reports_early_worker_crash():
    tag, payload = registry._run_isolated(_crash_child, ("x", 1.0), 30.0)
    assert tag == "crashed"
    assert "exited with code 2" in payload


def test_score_argv_transform_positive_with_cmp_import():
    scored = registry._score_argv_transform(_view(strings_lc="correct", imports=frozenset({"strcmp"})))
    assert scored is not None
    assert scored[0] == 25


def test_score_menu_ret2libc_needs_leak_fn_import():
    assert registry._score_menu_ret2libc(_view(imports=frozenset({"sprintf", "scanf"}))) is None


def test_score_menu_ret2libc_needs_puts_or_printf():
    assert registry._score_menu_ret2libc(_view(imports=frozenset({"read"}))) is None


def test_score_menu_ret2libc_positive():
    scored = registry._score_menu_ret2libc(_view(strings_lc="%d menu", imports=frozenset({"gets", "puts", "scanf"})))
    assert scored is not None
    assert scored[0] == 73


def test_score_argv_checker_positive():
    scored = registry._score_argv_checker(_view(strings_lc="correct", imports=frozenset({"scanf"})))
    assert scored is not None
    assert scored[0] == 72


def test_run_argv_checker_reports_answer(monkeypatch):
    from triage_web.autopwn import strat_argv_checker as sac

    seen = {}

    def fake_solve(path, flag_pattern, timeout=120.0):
        seen["flag_pattern"] = flag_pattern
        seen["timeout"] = timeout
        return sac.ArgvCheckerResult(ok=True, flag="flag{ac}", answer="deadbeef", reason="solved")

    monkeypatch.setattr(sac, "solve_argv_checker", fake_solve)
    att = registry.run_strategy("argv_checker", _ctx(flag_pattern="flag{"))
    assert att.strategy == "argv_checker"
    assert att.ok
    assert att.flag == "flag{ac}"
    assert "answer='deadbeef'" in att.detail
    assert seen["flag_pattern"] == "flag{"


def test_run_argv_checker_without_answer(monkeypatch):
    from triage_web.autopwn import strat_argv_checker as sac

    monkeypatch.setattr(
        sac, "solve_argv_checker", lambda path, fp, timeout=120.0: sac.ArgvCheckerResult(ok=False, reason="stuck")
    )
    att = registry.run_strategy("argv_checker", _ctx())
    assert not att.ok
    assert att.detail == "stuck"


def test_run_menu_ret2libc_reports_offset_and_libc(monkeypatch):
    from triage_web.autopwn import strat_menu_ret2libc as smr

    seen = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return smr.MenuRet2LibcResult(ok=True, flag="flag{m}", offset=40, libc_id="libc6", script="m.py", reason="ok")

    monkeypatch.setattr(smr, "solve_menu_ret2libc", fake_solve)
    att = registry.run_strategy("menu_ret2libc", _ctx(remote=("h", 4242), server_cmd="m.sh"))
    assert att.strategy == "menu_ret2libc"
    assert att.ok
    assert "offset=40" in att.detail
    assert "libc=libc6" in att.detail
    assert seen["host"] == "h"
    assert seen["server_cmd"] == "m.sh"


def test_run_menu_ret2libc_without_finding(monkeypatch):
    from triage_web.autopwn import strat_menu_ret2libc as smr

    monkeypatch.setattr(
        smr, "solve_menu_ret2libc", lambda path, **kw: smr.MenuRet2LibcResult(ok=False, reason="no menu")
    )
    att = registry.run_strategy("menu_ret2libc", _ctx())
    assert not att.ok
    assert att.detail == "no menu"


def _hang_child(path, timeout, result_queue):
    time.sleep(60)


def test_run_isolated_reports_worker_timeout():
    tag, payload = registry._run_isolated(_hang_child, ("x", 1.0), 1.0)
    assert tag == "timeout"
    assert payload is None


# ---------------------------------------------------------------------------
# Phase 36: dynamic-evidence score boosts
# ---------------------------------------------------------------------------


def test_plan_boosts_only_strategies_the_evidence_targets():
    base_view = _view(imports=frozenset({"strcmp", "scanf"}), strings_lc="correct password")
    evidence = (
        {"kind": "cmp_value", "addr": "0x401100", "value": {"a": "x", "b": "FLAG{ok}", "result": 29}, "note": "strcmp"},
        {"kind": "decrypted_buffer", "addr": "0x11000000", "value": "flag{MEMbuilt_42}", "size": 17},
        {"kind": "syscall", "addr": "0x401234", "value": {"fd": 1, "count": 8}, "note": "write"},
        # rows that must NOT contribute: unflag-shaped buffer, non-write syscall, junk
        {"kind": "decrypted_buffer", "addr": "0x11000010", "value": "just a string"},
        {"kind": "syscall", "addr": "0x401240", "value": 2, "note": "open"},
        "not-a-dict",
    )
    view = _view(imports=frozenset({"strcmp", "scanf"}), strings_lc="correct password", evidence=evidence)
    targets = set()
    for row in evidence:
        if isinstance(row, dict):
            targets.update(registry._evidence_targets(row))
    # routing: cmp_value → answer strategies; flag-shaped buffer → runtime-memory;
    # write syscall → ret2libc family; the two noise rows contribute nothing
    assert {"argv_checker", "gdb_answers"} <= targets
    assert {"smc", "emulate"} <= targets
    assert registry._evidence_targets({"kind": "decrypted_buffer", "value": "no flags here"}) == ()
    assert registry._evidence_targets({"kind": "syscall", "note": "open"}) == ()
    base = {p.name: p for p in registry.plan(base_view)}
    boosted = {p.name: p for p in registry.plan(view)}
    assert set(base) == set(boosted)  # evidence never creates plans
    for name, base_plan in base.items():
        got = boosted[name]
        if name in targets:
            assert got.score == base_plan.score + registry._EVIDENCE_BOOST
            assert got.why.startswith(base_plan.why + "; dynamic evidence: ")
        else:
            assert got == base_plan  # score AND why byte-identical


def test_plan_without_evidence_is_byte_identical_to_the_pre_phase36_view(autopwn_samples):
    # Regression proof for the milestone invariant "evidence absence leaves every
    # score byte-identical": a view built the pre-Phase-36 way (no evidence kwarg)
    # must equal the explicit evidence=() view, and the pinned pre-change score
    # for memflag's top plan must not have moved.
    from dataclasses import asdict

    from triage_web.autopwn.registry import build_view
    from triage_web.loader import BinaryLoader

    path = str(autopwn_samples["memflag"])
    ldr = BinaryLoader(path)
    try:
        old_view = build_view(ldr)
        new_view = build_view(ldr, evidence=())
    finally:
        ldr.close()
    assert old_view == new_view
    assert [asdict(p) for p in registry.plan(old_view)] == [asdict(p) for p in registry.plan(new_view)]
    scores = {p.name: p.score for p in registry.plan(old_view)}
    assert scores["emulate"] == 90


# --- Phase 46: pie_ret2libc -----------------------------------------------------------------


def test_score_pie_ret2libc_skips_non_pie(monkeypatch):
    from triage_web.autopwn import pie_leak

    monkeypatch.setattr(pie_leak, "pie_probe", lambda p: pie_leak.PieProbe(is_pie=False, fmt_sink=None))
    view = _view(imports=frozenset({"gets", "puts", "printf"}))
    assert registry._score_pie_ret2libc(view) is None


def test_score_pie_ret2libc_skips_without_a_fmt_sink(monkeypatch):
    from triage_web.autopwn import pie_leak

    monkeypatch.setattr(pie_leak, "pie_probe", lambda p: pie_leak.PieProbe(is_pie=True, fmt_sink=None))
    assert registry._score_pie_ret2libc(_view(imports=frozenset({"gets", "puts", "printf"}))) is None


def test_score_pie_ret2libc_ranks_below_ret2libc(monkeypatch):
    from triage_web.autopwn import pie_leak

    monkeypatch.setattr(pie_leak, "pie_probe", lambda p: pie_leak.PieProbe(is_pie=True, fmt_sink=0x1182))
    view = _view(imports=frozenset({"gets", "puts", "printf"}))
    scored = registry._score_pie_ret2libc(view)
    assert scored is not None and scored[0] == 63
    plain = registry._score_ret2libc(view)
    assert plain is not None and plain[0] == 65


def test_score_pie_ret2libc_needs_stdin_and_printf_family():
    # an argv-only channel cannot carry the %p sweep; a write-only stdout
    # cannot be swept back
    assert registry._score_pie_ret2libc(_view(imports=frozenset({"puts", "write"}))) is None


def test_plan_orders_pie_ret2libc_after_ret2libc(monkeypatch):
    from triage_web.autopwn import pie_leak

    monkeypatch.setattr(pie_leak, "pie_probe", lambda p: pie_leak.PieProbe(is_pie=True, fmt_sink=0x1182))
    plans = registry.plan(_view(imports=frozenset({"gets", "puts", "printf"})))
    names = [p.name for p in plans]
    assert names.index("ret2libc") < names.index("pie_ret2libc")


def test_evidence_syscall_rows_boost_the_pie_variant_too():
    view = _view(imports=frozenset({"gets", "puts", "printf"}), evidence=({"kind": "syscall", "note": "write"},))
    boosts = registry._evidence_boosts(view)
    assert "ret2libc" in boosts and "pie_ret2libc" in boosts


def test_run_pie_ret2libc_clamps_budget_and_reports(monkeypatch):
    from triage_web.autopwn import strat_ret2libc

    seen: dict = {}

    def fake_solve(path, **kw):
        seen.update(kw)
        return strat_ret2libc.Ret2LibcResult(True, flag="flag{pie}", leak_fn="puts", offset=24)

    monkeypatch.setattr(strat_ret2libc, "solve_ret2libc", fake_solve)
    att = registry._run_pie_ret2libc(_ctx(path="t", remaining=15.0, remote=("1.2.3.4", 1337)))
    assert att.strategy == "pie_ret2libc" and att.ok and att.flag == "flag{pie}"
    assert seen["timeout"] == 20.0 and seen["pie_leak"] is True
    assert seen["host"] == "1.2.3.4" and seen["port"] == 1337
    assert "leak=puts offset=24" in att.detail
