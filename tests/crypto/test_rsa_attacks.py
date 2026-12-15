"""RSA attacks: small-e, plan ranking, run_plans and oracle grading."""

from __future__ import annotations

import pytest
from _crypto_helpers import _make_rsa_common_modulus

from triage_web.crypto.classify import (
    build_view,
)
from triage_web.crypto.registry import plan, run_plans
from triage_web.crypto.strategies import (
    attack_rsa_small_e,
    integer_nthroot,
    result_row,
)

# ---------------------------------------------------------------------------
# Strategies + registry: the tracer attack and the ranked plan
# ---------------------------------------------------------------------------


def test_integer_nthroot_newton_semantics() -> None:
    assert integer_nthroot(0, 3) == (0, True)
    assert integer_nthroot(1, 5) == (1, True)
    assert integer_nthroot(27, 3) == (3, True)
    assert integer_nthroot(28, 3) == (3, False)
    assert integer_nthroot(10**60, 3) == (10**20, True)
    assert integer_nthroot(10**60 + 1, 3) == (10**20, False)
    assert integer_nthroot(2**40, 2) == (2**20, True)
    with pytest.raises(ValueError):
        integer_nthroot(-1, 3)
    with pytest.raises(ValueError):
        integer_nthroot(8, 0)


def test_result_row_defaults_carry_the_full_vocabulary() -> None:
    row = result_row("rsa_small_e", True, "recovered")
    assert row == {
        "strategy": "rsa_small_e",
        "ok": True,
        "seconds": 0.0,
        "detail": "recovered",
        "flag": None,
        "params": {},
    }


def test_attack_rsa_small_e_recovers_the_no_wrap_plaintext_byte_exact(
    rsa_no_wrap: dict,
) -> None:
    view = build_view(b"", rsa_no_wrap["text"])
    row = attack_rsa_small_e(b"", view, {"small_e_window": 65536})
    assert row["strategy"] == "rsa_small_e"
    assert row["ok"] is True
    assert row["flag"] == rsa_no_wrap["plaintext"]
    assert row["params"] == {"m": rsa_no_wrap["m"], "i": 0}
    assert rsa_no_wrap["m"].to_bytes(len(rsa_no_wrap["plaintext"]), "big") == (rsa_no_wrap["plaintext"].encode())


def test_attack_rsa_small_e_recovers_the_wrap_case_within_the_budget(
    rsa_wrap: dict,
) -> None:
    view = build_view(b"", rsa_wrap["text"])
    assert rsa_wrap["i_expected"] <= 1 << 12  # ~2^11 class, far inside 2^16
    row = attack_rsa_small_e(b"", view, {"small_e_window": 65536})
    assert row["ok"] is True
    assert row["flag"] == rsa_wrap["plaintext"]
    assert row["params"] == {"m": rsa_wrap["m"], "i": rsa_wrap["i_expected"]}
    assert f"recovered m at i={rsa_wrap['i_expected']}" in row["detail"]


def test_attack_rsa_small_e_window_exhaustion_fails_honestly(rsa_wrap: dict) -> None:
    view = build_view(b"", rsa_wrap["text"])
    row = attack_rsa_small_e(b"", view, {"small_e_window": 4})
    assert row["ok"] is False
    assert row["flag"] is None
    assert "wrap window exhausted" in row["detail"]
    assert "[0, 4]" in row["detail"]  # names the exhausted window
    assert "budget, not a guarantee" in row["detail"]


def test_attack_rsa_small_e_without_a_triple_is_an_honest_no_op() -> None:
    view = build_view(b"", "no integers in this prose at all, just words")
    row = attack_rsa_small_e(b"", view, {"small_e_window": 10})
    assert row["ok"] is False
    assert "no small-e" in row["detail"]


# ---------------------------------------------------------------------------
# plan(): the ranking table (RSA family + fallback pair)
# ---------------------------------------------------------------------------


def test_plan_ranks_the_rsa_family_and_never_the_fallbacks_on_an_rsa_handout(
    rsa_wrap: dict,
) -> None:
    view = build_view(b"", rsa_wrap["text"])
    plans = plan(view)
    names = [p["name"] for p in plans]
    # A wrap-fixture modulus is large enough that the Wiener precondition
    # (e < N^(1/4)/3) honestly holds: the deferred wiener row ranks above
    # rsa_small_e; the RSA family still leads the plan.
    assert names[0] == "wiener"
    assert "rsa_small_e" in names[:2]
    assert all(row["name"] not in ("xor_single", "caesar") for row in plans)
    small = next(p for p in plans if p["name"] == "rsa_small_e")
    assert small["score"] == 80
    assert "wrap shape" in small["why"]


def test_plan_puts_rsa_small_e_first_when_the_wiener_gate_is_silent() -> None:
    # A tiny modulus keeps isqrt(isqrt(N))//3 below e=3, so only the
    # small-e row fires: plans[0] is rsa_small_e (c = 8^3 is a perfect
    # cube, the no-wrap shape).
    view = build_view(b"", "n = 4703\ne = 3\nc = 512\n")
    plans = plan(view)
    assert plans[0]["name"] == "rsa_small_e"
    assert plans[0]["score"] == 80
    assert "no-wrap" in plans[0]["why"]


def test_plan_ranks_common_modulus_first_on_a_shared_modulus_pair() -> None:
    n = 997 * 1031
    m = 424242
    text = f"n = {n}\ne1 = 7\nc1 = {pow(m, 7, n)}\ne2 = 11\nc2 = {pow(m, 11, n)}\n"
    plans = plan(build_view(b"", text))
    assert plans[0]["name"] == "common_modulus"
    assert plans[0]["score"] == 88


def test_plan_ranks_hastad_first_on_enough_broadcasts() -> None:
    moduli = [1013 * 1019, 1033 * 1039, 1051 * 1063]
    m = 987654
    cs = [pow(m, 3, n) for n in moduli]
    text = "e = 3\n" + "\n".join(
        f"n{i + 1} = {n}\nc{i + 1} = {c}" for i, (n, c) in enumerate(zip(moduli, cs, strict=True))
    )
    plans = plan(build_view(b"", text))
    assert plans[0]["name"] == "hastad_broadcast"
    assert plans[0]["score"] == 85


def test_plan_falls_back_to_the_cheap_pair_with_why_strings() -> None:
    # A no-signal input: uniform-letter prose is NOT English-shaped (the
    # caesar gate's IC band stays silent) and fully printable (the
    # xor_single binary-shape gate stays silent): nothing ranks, so the
    # cheap fallback pair plans. Both names are registered since 31-02, so
    # run_plans executes them as real strategy runs (never not-registered).
    view = build_view(b"", "qwertyuiopasdfghjklzxcvbnm" * 3)
    plans = plan(view)
    assert [(p["name"], p["score"]) for p in plans] == [("xor_single", 30), ("caesar", 25)]
    assert "no recognized structure" in plans[0]["why"]
    assert "no recognized structure" in plans[1]["why"]
    _plans, results = run_plans(view, None)
    assert [r["strategy"] for r in results] == ["xor_single", "caesar"]
    assert all("not registered" not in r["detail"] for r in results)


def test_plan_is_score_desc_sorted() -> None:
    n = 997 * 1031
    m = 424242
    text = f"n = {n}\ne1 = 7\nc1 = {pow(m, 7, n)}\ne2 = 11\nc2 = {pow(m, 11, n)}\n"
    plans = plan(build_view(b"", text))
    scores = [p["score"] for p in plans]
    assert scores == sorted(scores, reverse=True)


# ---------------------------------------------------------------------------
# run_plans: execution + oracle grading (annotation, never suppression)
# ---------------------------------------------------------------------------


def test_run_plans_executes_the_registered_strategies_with_honest_failures(
    rsa_wrap: dict,
) -> None:
    view = build_view(b"", rsa_wrap["text"])
    plans, results = run_plans(view, None)
    assert [p["name"] for p in plans] == [r["strategy"] for r in results]
    small = next(r for r in results if r["strategy"] == "rsa_small_e")
    assert small["ok"] is True
    assert small["flag"] == rsa_wrap["plaintext"]
    assert small["params"]["m"] == rsa_wrap["m"]
    assert small["seconds"] >= 0.0
    # Since 31-03 every ranking row carries a run: the wiener row on a wrap
    # handout (e = 3 cannot carry a small-d keypair) answers with the
    # honest convergent-exhaustion row, never a wrong d and never a crash.
    wiener = next(r for r in results if r["strategy"] == "wiener")
    assert wiener["ok"] is False
    assert wiener["flag"] is None
    assert "NO verified (k, d)" in wiener["detail"]
    assert "not registered" not in wiener["detail"]


def test_run_plans_not_registered_branch_stays_honest(monkeypatch: pytest.MonkeyPatch) -> None:
    # The defensive unknown-strategy branch (the registry.py:543-547
    # analog) is unreachable through plan() since every ranking row carries
    # a run: kept for a future score row landing before its strategy, and
    # exercised here by dropping the run from the registry map directly.
    from triage_web.crypto import registry

    text, _expected = _make_rsa_common_modulus()
    view = build_view(b"", text)
    monkeypatch.delitem(registry._BY_NAME, "common_modulus")
    _plans, results = run_plans(view, None)
    row = next(r for r in results if r["strategy"] == "common_modulus")
    assert row["ok"] is False
    assert "not registered" in row["detail"]
    assert row["params"] == {}


def test_grading_pair_flips_confidence_without_changing_the_row_set(
    rsa_wrap: dict,
) -> None:
    view = build_view(b"", rsa_wrap["text"])
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, "^flag\\{[a-z0-9_]+\\}$")
    # The oracle never gates discovery: identical plans and row sets.
    assert plans_none == plans_pat
    assert [r["strategy"] for r in results_none] == [r["strategy"] for r in results_pat]
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    small_none = next(r for r in results_none if r["strategy"] == "rsa_small_e")
    small_pat = next(r for r in results_pat if r["strategy"] == "rsa_small_e")
    assert small_none["confidence"] == "shape-only"
    assert small_pat["confidence"] == "verified"
    # Non-flag rows keep shape-only under the pattern too.
    deferred_pat = [r for r in results_pat if r["strategy"] != "rsa_small_e"]
    assert all(r["confidence"] == "shape-only" for r in deferred_pat)


def test_hostile_flag_pattern_grades_false_and_never_suppresses(rsa_wrap: dict) -> None:
    view = build_view(b"", rsa_wrap["text"])
    _plans, results = run_plans(view, "^[$")  # unbalanced character class
    assert results  # rows still surface
    assert all(r["confidence"] == "shape-only" for r in results)
