"""Strategy registry ordering, scorer applicability, capa folding and caching."""

from __future__ import annotations

import pytest
from _autopwn_helpers import _view

from triage_web.autopwn import recon


def test_registry_capa_capabilities_reprioritise_strategies():
    from triage_web.autopwn.registry import _score_smc, _score_z3, plan

    v = _view(capa=frozenset({"executable/pe/section/unpacked", "self-modifying code"}))
    assert _score_smc(v) == (62, _score_smc(v)[1])
    assert any("capa" in s.why for s in plan(v) if s.name == "smc")

    v2 = _view(imports=frozenset({"fgets"}), capa=frozenset({"hash data using crc32"}))
    assert _score_z3(v2)[0] == 68

    assert _score_smc(_view()) is None


def test_z3_solves_a_constant_compare_guard(autopwn_samples):
    from triage_web.autopwn.strat_z3 import solve_z3

    r = solve_z3(str(autopwn_samples["keygate"]), run=False)
    assert r.ok and r.key_int == 0xDEADBEEF
    assert r.win == "win" and "process(" in r.script


def test_z3_solves_an_arithmetic_chain_guard(autopwn_samples):
    from triage_web.autopwn.strat_z3 import solve_z3

    r = solve_z3(str(autopwn_samples["arith_check"]), timeout=10)
    assert r.ok and r.key_int == 0x1337 and r.flag == "flag{arith_z3_solved}"


@pytest.mark.slow
def test_brute_solves_a_short_digit_pin(autopwn_samples):
    from triage_web.autopwn.strat_brute import solve_brute

    r = solve_brute(str(autopwn_samples["brute_pin"]), timeout=90)
    assert r.ok and r.key == "42" and r.flag == "flag{brute_42}"


def test_brute_reports_cleanly_without_a_runtime(monkeypatch, autopwn_samples):
    from triage_web.autopwn import strat_brute

    monkeypatch.setattr(strat_brute.platform, "system", lambda: "Darwin")
    r = strat_brute.solve_brute(str(autopwn_samples["keycheck"]))
    assert not r.ok and "no runtime" in r.reason


def test_recon_folds_in_capa_capabilities(monkeypatch, autopwn_samples):
    from triage_web.autopwn import capa_scan

    def fake_caps(_p, *, on_start=None):
        if on_start:
            on_start()
        return frozenset({"anti-analysis", "self-modifying code"})

    monkeypatch.setattr(capa_scan, "capabilities", fake_caps)
    events: list[dict] = []
    rec = recon(str(autopwn_samples["memflag"]), use_capa=True, on_event=events.append)
    assert set(rec["capa"]) == {"anti-analysis", "self-modifying code"}
    assert events == [{"kind": "capa_running"}]
    smc = [p for p in rec["plans"] if p["name"] == "smc"]
    assert smc and "capa" in smc[0]["why"]

    assert "capa" not in recon(str(autopwn_samples["memflag"]))


def test_solve_threads_capa_into_the_plan(monkeypatch, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web.autopwn import capa_scan

    monkeypatch.setattr(capa_scan, "capabilities", lambda _p, **_k: frozenset({"encode data using xor"}))
    monkeypatch.setattr(ap, "_run_strategy", lambda name, *a, **k: ap.Attempt(name, False, 0.0, "skip"))
    res = ap.solve(str(autopwn_samples["keycheck"]), use_capa=True, budget_s=10)
    z3 = [p for p in res.recon["plans"] if p["name"] == "z3"]
    assert z3 and z3[0]["score"] == 68


def test_capa_scan_caches_by_file_and_skips_on_start(monkeypatch, tmp_path):
    from triage_web.autopwn import capa_scan

    bin_path = tmp_path / "sample.bin"
    bin_path.write_bytes(b"\x7fELF" + b"\x00" * 64)
    monkeypatch.setattr(capa_scan, "_CACHE_DIR", tmp_path / "cache")
    capa_scan._MEM.clear()

    calls = {"extract": 0, "start": 0}

    def _extract(_p):
        calls["extract"] += 1
        return frozenset({"foo"})

    def _start():
        calls["start"] += 1

    monkeypatch.setattr(capa_scan, "_extract", _extract)

    first = capa_scan.capabilities(str(bin_path), on_start=_start)
    assert first == frozenset({"foo"}) and calls == {"extract": 1, "start": 1}

    assert capa_scan.capabilities(str(bin_path), on_start=_start) == frozenset({"foo"})
    assert calls == {"extract": 1, "start": 1}

    capa_scan._MEM.clear()
    assert capa_scan.capabilities(str(bin_path), on_start=_start) == frozenset({"foo"})
    assert calls == {"extract": 1, "start": 1}

    bin_path.write_bytes(b"\x7fELF" + b"\x01" * 128)
    capa_scan.capabilities(str(bin_path))
    assert calls["extract"] == 2


def test_registry_scorers_return_none_when_inapplicable():
    from triage_web.autopwn.registry import _score_brute, _score_emulate, _score_z3

    pe = _view(fmt="PE", imports=frozenset({"fgets"}))
    assert _score_emulate(pe) is None
    assert _score_brute(pe) is None
    assert _score_z3(_view()) is None
    assert _score_z3(_view(arch="ARM", imports=frozenset({"fgets"}))) is None
