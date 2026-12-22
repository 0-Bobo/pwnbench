"""run_autopwn_report composition: evidence, writeups, telemetry shapes."""

from __future__ import annotations


def test_run_strategy_dispatches_each_backend(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import (
        registry,
        strat_angr,
        strat_emulate,
        strat_fmt,
        strat_keygen,
        strat_ret2win,
        strat_uaf,
    )

    p = str(autopwn_samples["memflag"])
    monkeypatch.setattr(strat_emulate, "emulate_for_flag", lambda *a, **k: strat_emulate.EmulateResult(True, "flag{e}"))
    # angr and z3 ship their solver call to a child interpreter
    # (registry.solver_call); the fake dispatches on the ref. ret2win stays
    # in process and only its symbolic probe is isolated.
    fake_results = {
        "triage_web.autopwn.strat_angr:solve_with_angr": strat_angr.AngrResult(True, b"in", "flag{a}"),
    }
    monkeypatch.setattr(registry, "solver_call", lambda ref, result_cls, **k: fake_results.get(ref))
    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(True, "flag{r}", "win", 1, 8, "s"),
    )
    monkeypatch.setattr(
        strat_fmt, "solve_format_string", lambda *a, **k: strat_fmt.FmtResult(True, "flag{f}", script="s")
    )
    kg = strat_keygen.KeygenResult(True, key="cafe", win="win", win_addr=1, flag="flag{k}")
    monkeypatch.setattr(strat_keygen, "solve_keygen", lambda *a, **k: kg)
    uf = strat_uaf.UafResult(True, flag="flag{u}", flag_func=0x402536, struct_size=0x28, script="s")
    monkeypatch.setattr(strat_uaf, "solve_uaf", lambda *a, **k: uf)
    from triage_web.autopwn import strat_brute, strat_z3

    fake_results["triage_web.autopwn.strat_z3:solve_z3"] = strat_z3.Z3Result(
        True, flag="flag{z}", key="c0de", win="win"
    )
    monkeypatch.setattr(
        strat_brute, "solve_brute", lambda *a, **k: strat_brute.BruteResult(True, flag="flag{b}", key="ab")
    )

    assert ap._run_strategy("emulate", p, None, 10).flag == "flag{e}"
    assert ap._run_strategy("angr", p, None, 10).flag == "flag{a}"
    assert ap._run_strategy("keygen", p, None, 10).flag == "flag{k}"
    assert ap._run_strategy("uaf", p, None, 10).flag == "flag{u}"
    assert ap._run_strategy("ret2win", p, None, 10).flag == "flag{r}"
    assert ap._run_strategy("format_string", p, None, 10).flag == "flag{f}"
    assert ap._run_strategy("z3", p, None, 10).flag == "flag{z}"
    assert ap._run_strategy("brute", p, None, 10).flag == "flag{b}"
    assert not ap._run_strategy("bogus", p, None, 10).ok


def test_run_ret2win_composes_recovered_finding_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_ret2win

    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(
            ok=False, win="win", win_addr=0x401234, offset=72, script="s", reason="exploit ran but produced no flag"
        ),
    )
    att = ap._run_strategy("ret2win", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert att.flag is None
    assert "win=win@0x401234 offset=72" in att.detail
    assert "exploit ran but produced no flag" in att.detail
    assert "win=win@0x401234 offset=72" in att.detail[:120]


def test_run_ret2win_falls_back_to_reason_when_nothing_recovered(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_ret2win

    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(
            ok=False, reason='no win function / system("/bin/sh") site found'
        ),
    )
    att = ap._run_strategy("ret2win", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert att.detail == 'no win function / system("/bin/sh") site found'
    assert "win=" not in att.detail and "offset=" not in att.detail


def test_run_ret2win_composes_win_without_offset_when_only_win_is_recovered(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_ret2win

    monkeypatch.setattr(
        strat_ret2win,
        "solve_ret2win",
        lambda path, **k: strat_ret2win.Ret2WinResult(
            ok=False, win="win", win_addr=0x401234, offset=None, reason="could not determine the overflow offset"
        ),
    )
    att = ap._run_strategy("ret2win", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "win=win@0x401234" in att.detail
    assert "offset=" not in att.detail
    assert "could not determine the overflow offset" in att.detail


def test_ret2win_real_fixture_recovers_a_short_front_loaded_finding(autopwn_samples):
    import triage_web.autopwn as ap

    att = ap._run_strategy("ret2win", str(autopwn_samples["ret2win"]), None, 60)
    assert "win=win" in att.detail
    assert "offset=40" in att.detail
    assert "offset=40" in att.detail[:120]


def test_run_keygen_composes_the_recovered_key_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_keygen

    monkeypatch.setattr(
        strat_keygen,
        "solve_keygen",
        lambda *a, **k: strat_keygen.KeygenResult(
            ok=True,
            key="deadbeef",
            key_int=0xDEADBEEF,
            win="win",
            win_addr=0x401234,
            flag=None,
            reason="recovered the key but could not obtain the flag here, run the target with it",
        ),
    )
    att = ap._run_strategy("keygen", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "key='deadbeef'" in att.detail
    assert "recovered the key" in att.detail


def test_run_z3_composes_the_recovered_key_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import registry, strat_z3

    monkeypatch.setattr(
        registry,
        "solver_call",
        lambda ref, result_cls, **k: strat_z3.Z3Result(
            ok=True,
            key="c0de",
            key_int=0xC0DE,
            win="win",
            flag=None,
            script="s",
            reason="recovered a satisfying key but no flag here, run the target with it",
        ),
    )
    att = ap._run_strategy("z3", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "key='c0de'" in att.detail
    assert "recovered a satisfying key" in att.detail


def test_run_stackcmp_composes_the_recovered_offsets_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_stackcmp

    monkeypatch.setattr(
        strat_stackcmp,
        "solve_stackcmp",
        lambda *a, **k: strat_stackcmp.StackCmpResult(
            ok=False,
            buf_off=16,
            cmp_off=32,
            const=0xDEADBEEF,
            reason="overwrote the guard but no flag printed",
        ),
    )
    att = ap._run_strategy("stackcmp", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "buf_off=16" in att.detail and "cmp_off=32" in att.detail
    assert "0xdeadbeef" in att.detail
    assert "overwrote the guard" in att.detail


def test_stackcmp_dispatch(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_stackcmp

    monkeypatch.setattr(
        strat_stackcmp,
        "solve_stackcmp",
        lambda *a, **k: strat_stackcmp.StackCmpResult(
            True, flag="flag{stackcmp}", buf_off=16, cmp_off=32, const=0xDEADBEEF
        ),
    )
    att = ap._run_strategy("stackcmp", str(autopwn_samples["memflag"]), None, 20)
    assert att.strategy == "stackcmp"
    assert att.ok and att.flag == "flag{stackcmp}"
    assert "buf_off=16" in att.detail and "cmp_off=32" in att.detail

    monkeypatch.setattr(
        strat_stackcmp,
        "solve_stackcmp",
        lambda *a, **k: strat_stackcmp.StackCmpResult(False, reason="not a stackcmp target"),
    )
    miss = ap._run_strategy("stackcmp", str(autopwn_samples["memflag"]), None, 20)
    assert not miss.ok and miss.detail == "not a stackcmp target"


def test_run_uaf_composes_the_recovered_struct_info_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_uaf

    monkeypatch.setattr(
        strat_uaf,
        "solve_uaf",
        lambda *a, **k: strat_uaf.UafResult(
            ok=False,
            flag_func=0x1234,
            struct_size=0x40,
            port=8080,
            websocket=False,
            route="fd",
            script="s",
            reason="generated the exploit and ran it against a local instance but got no flag back",
        ),
    )
    att = ap._run_strategy("uaf", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "0x1234" in att.detail and "dangling callback" in att.detail
    assert "a file descriptor" in att.detail
    assert "generated the exploit" in att.detail


def test_run_uaf_falls_back_to_reason_when_nothing_recovered(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_uaf

    monkeypatch.setattr(
        strat_uaf,
        "solve_uaf",
        lambda *a, **k: strat_uaf.UafResult(ok=False, reason="no free()+getenv(): not the dangling-callback shape"),
    )
    att = ap._run_strategy("uaf", str(autopwn_samples["memflag"]), None, 30)
    assert att.detail == "no free()+getenv(): not the dangling-callback shape"
    assert "dangling callback" not in att.detail


def test_run_uaf_composes_without_struct_size_when_only_flag_func_is_recovered(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_uaf

    monkeypatch.setattr(
        strat_uaf,
        "solve_uaf",
        lambda *a, **k: strat_uaf.UafResult(
            ok=False,
            flag_func=0x5000,
            struct_size=None,
            port=None,
            websocket=False,
            route="unknown",
            reason="generated the exploit and ran it against a local instance but got no flag back",
        ),
    )
    att = ap._run_strategy("uaf", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "0x5000" in att.detail and "dangling callback" in att.detail
    assert "generated the exploit" in att.detail
    assert "struct size" not in att.detail


def test_run_brute_composes_the_recovered_prefix_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_brute

    monkeypatch.setattr(
        strat_brute,
        "solve_brute",
        lambda *a, **k: strat_brute.BruteResult(
            ok=False,
            key="abc",
            tries=4096,
            reason="recovered a likely prefix 'abc' but the checker never confirmed a full key",
        ),
    )
    att = ap._run_strategy("brute", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "key='abc'" in att.detail
    assert "recovered a likely prefix" in att.detail


def test_run_emulate_composes_the_captured_stdout_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(
            ok=False,
            stdout=b"checking key...\nwrong key\n",
            reason="no flag in output or memory after emulation",
        ),
    )
    att = ap._run_strategy("emulate", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "stdout=" in att.detail and "checking key" in att.detail
    assert "no flag in output or memory after emulation" in att.detail


def test_run_emulate_says_the_flag_came_from_memory_not_stdout(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(
            ok=True,
            flag="flag{MEMbuilt_42}",
            stdout=b"nothing to see here\n",
            memory_hits=["flag{MEMbuilt_42}"],
        ),
    )
    att = ap._run_strategy("emulate", str(autopwn_samples["memflag"]), None, 30)
    assert att.ok and att.flag == "flag{MEMbuilt_42}"
    assert "recovered from emulated memory" in att.detail
    assert "never printed to stdout" in att.detail
    assert "nothing to see here" in att.detail


def test_run_emulate_shows_stdout_when_the_flag_was_actually_printed(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(
            ok=True,
            flag="flag{printed}",
            stdout=b"key: nope, wrong key\nflag{printed}\n",
        ),
    )
    att = ap._run_strategy("emulate", str(autopwn_samples["memflag"]), None, 30)
    assert att.ok and att.flag == "flag{printed}"
    assert "recovered from emulated memory" not in att.detail
    assert "stdout=" in att.detail and "flag{printed}" in att.detail


def test_run_emulate_falls_back_to_reason_when_no_stdout_was_captured(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(ok=False, reason="unicorn not installed"),
    )
    att = ap._run_strategy("emulate", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert att.detail == "unicorn not installed"
    assert "stdout=" not in att.detail


def test_run_emulate_surfaces_tls_divergence_notes_in_the_detail(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_emulate

    note = "GS/FS-relative read resolved via synthetic TLS base; vanilla run aborted or returned junk"
    monkeypatch.setattr(
        strat_emulate,
        "emulate_for_flag",
        lambda *a, **k: strat_emulate.EmulateResult(
            ok=True,
            flag="flag{gs_teb_ok}",
            memory_hits=["flag{gs_teb_ok}"],
            notes=(note,),
        ),
    )
    att = ap._run_strategy("emulate", str(autopwn_samples["memflag"]), None, 30)
    assert att.ok and att.flag == "flag{gs_teb_ok}"
    assert "synthetic TLS base" in att.detail
    assert "vanilla run aborted" in att.detail


def test_run_format_string_composes_the_recovered_leak_with_the_no_flag_reason(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_fmt

    monkeypatch.setattr(
        strat_fmt,
        "solve_format_string",
        lambda *a, **k: strat_fmt.FmtResult(
            ok=False,
            leak="7ffee1 400123 7f8a9c",
            reason="started the service and probed %p offsets but saw no flag in the stack leak",
        ),
    )
    att = ap._run_strategy("format_string", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert "leak=" in att.detail and "7ffee1" in att.detail
    assert "probed %p offsets" in att.detail


def test_run_format_string_falls_back_to_reason_when_nothing_was_leaked(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import strat_fmt

    monkeypatch.setattr(
        strat_fmt,
        "solve_format_string",
        lambda *a, **k: strat_fmt.FmtResult(ok=False, reason="no printf-family call site found"),
    )
    att = ap._run_strategy("format_string", str(autopwn_samples["memflag"]), None, 30)
    assert not att.ok
    assert att.detail == "no printf-family call site found"
    assert "leak=" not in att.detail


def test_solveresult_summary_both_ways():
    from triage_web.autopwn import SolveResult

    good = SolveResult("p", True, "flag{x}", "emulate", 1.2)
    bad = SolveResult("p", False, None, None, 3.4, notes="everything failed")
    assert good.summary().startswith("[+]") and "flag{x}" in good.summary()
    assert bad.summary().startswith("[-]") and "everything failed" in bad.summary()
