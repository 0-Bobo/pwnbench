from __future__ import annotations

import pytest

from triage_web.autopwn import strat_ret2libc
from triage_web.autopwn.runner import ProcResult

FAKE = object()


class Match:
    id = "libc6_2.35-0ubuntu3.13"
    ambiguous = False
    candidates: list = []


class Ambiguous:
    id = None
    ambiguous = True
    candidates = ["libc6_2.35", "libc6_2.36"]


def _patch_common(monkeypatch: pytest.MonkeyPatch, stdout: bytes, runnable=True) -> None:
    monkeypatch.setattr(
        strat_ret2libc,
        "run_script",
        lambda script, **kw: ProcResult(0, stdout, b"", False, 0.1, "cmd", runnable=runnable),
    )


def test_ret2libc_declines_a_non_x86_64_target(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    monkeypatch.setattr(strat_ret2libc.BinaryLoader, "get_info", lambda self: {"format": "ELF", "arch": "i386"})
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2win"]))
    assert not r.ok and "i386" in r.reason


def test_ret2libc_declines_when_no_overflow_offset_is_found(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    monkeypatch.setattr(strat_ret2libc, "_find_offset", lambda *a, **k: None)
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert not r.ok and "could not determine the overflow offset" in r.reason


def test_ret2libc_notes_the_offline_target_kind(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    monkeypatch.setattr(strat_ret2libc, "target_kind", lambda p: "pe")
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert not r.ok and "script generated; run it where the binary executes" in r.reason


def test_ret2libc_tolerates_a_malformed_leak_line(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"LEAK: not-hex\n")
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert not r.ok


def test_ret2libc_identifies_the_libc_from_the_leak(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"LEAK: deadbeef\n")
    monkeypatch.setattr(strat_ret2libc, "identify", lambda leaks, allow_network=True: Match())
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert r.libc_id == "libc6_2.35-0ubuntu3.13"


def test_ret2libc_logs_an_ambiguous_libc_match(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"LEAK: deadbeef\n")
    monkeypatch.setattr(strat_ret2libc, "identify", lambda leaks, allow_network=True: Ambiguous())
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert any("ambiguous" in entry for entry in r.log)


def test_ret2libc_reports_a_flag_from_the_exploit_output(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"flag{libc_strike}\n")
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert r.ok and r.flag == "flag{libc_strike}"


def test_ret2libc_reports_an_unrunnable_script(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"", runnable=False)
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert not r.ok and "cannot run it here" in r.reason


def test_ret2libc_surfaces_the_technique_and_second_leak(monkeypatch: pytest.MonkeyPatch, autopwn_samples) -> None:
    _patch_common(monkeypatch, b"TECHNIQUE: csu\nLEAK2: cafebabe\n")
    r = strat_ret2libc.solve_ret2libc(str(autopwn_samples["ret2libc"]))
    assert any("leak chain technique: csu" in entry for entry in r.log)
    assert any("second leak" in entry for entry in r.log)


# --- Phase 46: pie leak-and-compute ---------------------------------------------------------


def test_pie_leak_compute_base_votes_and_fails_closed() -> None:
    from triage_web.autopwn.pie_leak import compute_base

    base = 0x555554000000
    addrs = [0x1169, 0x1267, 0x1300]
    leaks = [base + 0x1169, base + 0x1267, 0x7FFD12345678]  # two leaks agree, one is stack junk
    assert compute_base(leaks, addrs) == base
    assert compute_base([], addrs) is None
    assert compute_base([base + 0x1169], addrs) is None  # a single vote is not a confirmed base
    ambiguous = [base + 0x1169, base + 0x1267, 0x555555000000 + 0x1169, 0x555555000000 + 0x1267]
    assert compute_base(ambiguous, addrs) is None  # two confirmed candidates: refuse to guess


def test_pie_leak_probe_reads_vuln_pie_and_skips_non_pie(vuln_samples) -> None:
    from triage_web.autopwn.pie_leak import pie_probe

    probe = pie_probe(str(vuln_samples["vuln_pie"]))
    assert probe is not None and probe.is_pie and probe.fmt_sink is not None
    plain = pie_probe(str(vuln_samples["vuln_canary"]))
    assert plain is not None and not plain.is_pie


def test_ret2libc_pie_leak_declines_without_a_sweep_capable_printf(
    monkeypatch: pytest.MonkeyPatch, vuln_samples
) -> None:
    monkeypatch.setattr(strat_ret2libc, "_pick_win", lambda ldr, disasm, want: (None, None))
    monkeypatch.setattr(
        strat_ret2libc.BinaryLoader,
        "get_imports",
        lambda self: [{"name": "read"}, {"name": "puts"}, {"name": "strcpy"}],
    )
    r = strat_ret2libc.solve_ret2libc(str(vuln_samples["vuln_pie"]), pie_leak=True)
    assert not r.ok and "needs a printf/vprintf import" in r.reason


def test_ret2libc_pie_leak_declines_without_a_derivable_sink(monkeypatch: pytest.MonkeyPatch, vuln_samples) -> None:
    monkeypatch.setattr(strat_ret2libc, "_pick_win", lambda ldr, disasm, want: (None, None))
    monkeypatch.setattr(strat_ret2libc, "find_fmt_sink", lambda *a, **k: None)
    r = strat_ret2libc.solve_ret2libc(str(vuln_samples["vuln_pie"]), pie_leak=True)
    assert not r.ok and "no exploitable format-string sink" in r.reason


def test_ret2libc_pie_leak_emits_the_sweep_script(monkeypatch: pytest.MonkeyPatch, vuln_samples) -> None:
    captured: dict = {}

    def fake_run_script(script, **kw):
        captured["script"] = script
        captured.update(kw)
        return ProcResult(0, b"", b"", False, 0.1, "cmd")

    monkeypatch.setattr(strat_ret2libc, "_pick_win", lambda ldr, disasm, want: (None, None))
    monkeypatch.setattr(strat_ret2libc, "_find_offset", lambda *a, **k: 64)
    monkeypatch.setattr(strat_ret2libc, "run_script", fake_run_script)
    r = strat_ret2libc.solve_ret2libc(str(vuln_samples["vuln_pie"]), pie_leak=True)
    assert r.leak_fn == "printf"  # vuln_pie imports no puts; the sweep printf is the leak fn
    assert any(line.startswith("pie leak-compute:") for line in r.log)
    script = captured["script"]
    assert "PIE_STATIC_ADDRS = set([" in script
    assert 'b"%p" * 32' in script
    assert "PIE_LEAK_FAIL" in script
    assert "PIE_REMOTE" not in script  # the sweep replaces the remote-PIE refusal


def test_ret2libc_pie_leak_reports_the_computed_chain(monkeypatch: pytest.MonkeyPatch, vuln_samples) -> None:
    stdout = (
        b"PIEBASE: 0x555554000000 (computed from the format-string sweep)\n"
        b"LEAK: 7ffff7e32e70\n"
        b"LIBC: libc6_2.35-0ubuntu3.8 base: 0x7ffff7dc0000\n"
        b"STRIKE: libc-gadget\n"
        b"flag{pie_rebased}\n"
    )
    monkeypatch.setattr(strat_ret2libc, "_pick_win", lambda ldr, disasm, want: (None, None))
    monkeypatch.setattr(strat_ret2libc, "_find_offset", lambda *a, **k: 64)
    monkeypatch.setattr(
        strat_ret2libc, "run_script", lambda script, **kw: ProcResult(0, stdout, b"", False, 0.1, "cmd")
    )
    r = strat_ret2libc.solve_ret2libc(str(vuln_samples["vuln_pie"]), pie_leak=True)
    assert r.ok and r.flag == "flag{pie_rebased}"
    assert any(line.startswith("PIE load base: 0x555554000000") for line in r.log)
    assert r.libc_id == "libc6_2.35-0ubuntu3.8"


def test_ret2libc_pie_leak_fail_marker_replaces_the_generic_reason(
    monkeypatch: pytest.MonkeyPatch, vuln_samples
) -> None:
    stdout = (
        b"PIE_LEAK_FAIL: 24 parsed leak values, 0 cross-checked base candidates"
        b" - the load base is not derivable; not guessing\n"
    )
    monkeypatch.setattr(strat_ret2libc, "_pick_win", lambda ldr, disasm, want: (None, None))
    monkeypatch.setattr(strat_ret2libc, "_find_offset", lambda *a, **k: 64)
    monkeypatch.setattr(
        strat_ret2libc, "run_script", lambda script, **kw: ProcResult(0, stdout, b"", False, 0.1, "cmd")
    )
    r = strat_ret2libc.solve_ret2libc(str(vuln_samples["vuln_pie"]), pie_leak=True)
    assert not r.ok and "the load base is not derivable" in r.reason


def test_ret2libc_pie_leak_additions_stay_off_the_default_script() -> None:
    script = strat_ret2libc._emit_script("/bin/true", 40, "puts", "127.0.0.1", None)
    assert "PIE_STATIC_ADDRS" not in script
    assert 'b"%p" * 32' not in script
    assert "PIE_LEAK_FAIL" not in script
