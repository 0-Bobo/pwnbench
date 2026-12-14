"""Small-factor attacks: trial division, rho, factorint shapes, fermat targets."""

from __future__ import annotations

import pytest
from _crypto_helpers import _crafted_view, _is_probable_prime, _make_fermat_target, _wiener_prime

from triage_web import crypto
from triage_web.crypto.classify import (
    Triple,
    build_view,
)
from triage_web.crypto.registry import plan, run_plans
from triage_web.crypto.strategies import (
    attack_factor_small,
)

# ---------------------------------------------------------------------------
# factor_small: the Fermat -> Pollard-rho -> factorint
# ladder, the hostile-N refusal matrix, and the deterministic budget
# exhaustion (assert iteration counts, never timings)
# ---------------------------------------------------------------------------


_FACTOR_CAPS = {
    "max_input_bytes": 1048576,
    "factor_max_bits": 64,
    "fermat_max_iters": 1000000,
    "rho_max_iters": 4194304,
    "lll_max_dim": 32,
    "mt_max_seed": 1048576,
    "small_e_window": 65536,
    "strategy_timeout_s": 10,
}


def _make_rho_target(bits: int = 64) -> tuple[str, dict]:
    """Balanced-but-far-apart semiprime: same-size primes with a >= 2^24
    gap so the Fermat rung cannot reach them within a small budget and
    Pollard rho (expected O(sqrt(p)) at the bit size) wins."""
    p = _wiener_prime(bits // 2, [0])
    q = _wiener_prime(bits // 2, [1 << 25])  # far walk, distinct and distant
    n = p * q
    return f"factor me\nn = {n}\n", {"n": n, "p": p, "q": q}


def _make_factorint_shape_target() -> tuple[str, dict]:
    """A ~48-bit far-apart semiprime the hand rungs miss within small
    budgets: the factorint front door's shape."""
    p = _wiener_prime(24, [0])
    q = _wiener_prime(24, [1 << 22])
    n = p * q
    return f"factor me\nn = {n}\n", {"n": n, "p": p, "q": q}


def test_attack_factor_small_fermat_rung_recovers_close_primes() -> None:
    text, expected = _make_fermat_target()
    view = build_view(b"", text)
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["strategy"] == "factor_small"
    assert row["ok"] is True
    assert row["params"]["method"] == "fermat"
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]
    assert {row["params"]["p"], row["params"]["q"]} == {expected["p"], expected["q"]}
    assert 1 <= row["params"]["iterations"] <= 8  # the measured 1-iteration class
    assert "Fermat near-square" in row["detail"]


def test_attack_factor_small_rho_rung_recovers_balanced_semiprime() -> None:
    text, expected = _make_rho_target()
    view = build_view(b"", text)
    caps = dict(_FACTOR_CAPS, fermat_max_iters=5000)  # the far-apart pair exhausts it fast
    row = attack_factor_small(b"", view, caps)
    assert row["ok"] is True
    assert row["params"]["method"] == "rho"
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]
    assert {row["params"]["p"], row["params"]["q"]} == {expected["p"], expected["q"]}
    assert 0 < row["params"]["iterations"] <= 4194304
    assert "Pollard rho" in row["detail"]


def test_attack_factor_small_factorint_rung_wins_when_hand_rungs_miss() -> None:
    text, expected = _make_factorint_shape_target()
    view = build_view(b"", text)
    caps = dict(_FACTOR_CAPS, fermat_max_iters=8, rho_max_iters=200)
    row = attack_factor_small(b"", view, caps)
    assert row["ok"] is True
    assert row["params"]["method"] == "factorint"
    assert row["params"]["iterations"] == 0  # factorint exposes no count
    assert {row["params"]["p"], row["params"]["q"]} == {expected["p"], expected["q"]}
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]


def test_attack_factor_small_ladder_exhaustion_without_sympy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The same shape with the flag False: the factorint rung is SKIPPED
    # (the laziness/degradation rule: the hand rungs are the fallback
    # path) and the honest exhaustion row names both budgets.
    text, _expected = _make_factorint_shape_target()
    view = build_view(b"", text)
    caps = dict(_FACTOR_CAPS, fermat_max_iters=8, rho_max_iters=200)
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    row = attack_factor_small(b"", view, caps)
    assert row["ok"] is False
    assert row["flag"] is None
    assert "ladder exhausted honestly" in row["detail"]
    assert "Fermat spent 8 iterations" in row["detail"]
    assert "Pollard rho spent 200 iterations" in row["detail"]
    assert "HAS_SYMPY False" in row["detail"]


@pytest.mark.parametrize(
    ("n_value", "fragment"),
    [
        (0, "N = 0 fails the entry gate"),
        (1, "N = 1 fails the entry gate"),
        (-7, "N = -7 fails the entry gate"),
        (1 << 40, "is even"),
    ],
)
def test_attack_factor_small_hostile_n_matrix(n_value: int, fragment: str) -> None:
    # Crafted views (the handout regex cannot produce a negative N): each
    # hostile shape refuses with its OWN distinct, honest row.
    view = _crafted_view((Triple(n=n_value, e=0, c=0),))
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["ok"] is False
    assert fragment in row["detail"]


def test_attack_factor_small_refuses_oversized_n_naming_the_cap() -> None:
    # 65-bit N: refused at RUN with the cap named (the score side refuses
    # at plan time: asserted in the score test below).
    n = (1 << 65) | 0x1FD3  # 66-bit odd
    view = _crafted_view((Triple(n=n, e=0, c=0),))
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["ok"] is False
    assert "66-bit" in row["detail"]
    assert "TRIAGE_CRYPTO_FACTOR_MAX_BITS" in row["detail"]


def test_attack_factor_small_refuses_without_a_candidate() -> None:
    view = build_view(b"", "prose only, no integers at all")
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["ok"] is False
    assert "no modulus candidate" in row["detail"]


def test_attack_factor_small_prime_n_reports_the_factorint_truth() -> None:
    # A prime N walks Fermat to its honest (n+1)/2 exit, degenerates rho to
    # the trivial gcd, and factorint answers {N: 1}: the honest row names
    # the non-semiprime shape instead of pretending p*q == N.
    n = 4703  # prime (the 31-01 tiny handout's modulus)
    assert _is_probable_prime(n)
    view = _crafted_view((Triple(n=n, e=0, c=0),))
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["ok"] is False
    assert "not a two-prime semiprime shape" in row["detail"]


def test_factor_candidates_include_labeled_n_and_bare_ints() -> None:
    # The candidate order the score gate and the attack share: triple
    # moduli first, then labeled n-values (a handout that only says
    # "n = ..." builds no triple), then bare large integers.
    fermat_text, expected = _make_fermat_target()
    bare = (1 << 70) | 0x1FD3  # unlabeled 71-bit odd integer
    text = f"{fermat_text}{bare}\n"
    view = build_view(b"", text)
    assert view.triples == ()
    assert len(view.bare_ints) == 1
    row = attack_factor_small(b"", view, dict(_FACTOR_CAPS))
    assert row["ok"] is True
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]  # candidates[0] wins


def test_pollard_rho_brent_exhaustion_sites_are_deterministic() -> None:
    # The helper-direct shape: every budget site
    # inside the rho inner loops fires deterministically under a small
    # cap: exhaustion during the r-doubling power phase (cap 3), and
    # during the degenerate-cycle backtrack (cap T-1 where T is the full
    # walk's total on a prime modulus). Iteration counts asserted, never
    # timings.
    from triage_web.crypto.strategies import _pollard_rho_brent

    assert _pollard_rho_brent(997 * 1031, 3) == (None, 3)  # power-phase exhaustion
    full = _pollard_rho_brent(4703, 10**6)
    assert full[0] is None  # a prime only ever yields the trivial gcd
    part = _pollard_rho_brent(4703, full[1] - 1)
    assert part == (None, full[1] - 1)  # backtrack-phase exhaustion


def test_score_factor_small_rows_and_budget_refusals() -> None:
    fermat_text, _ = _make_fermat_target()
    fermat_plans = plan(build_view(b"", fermat_text))
    assert fermat_plans[0]["name"] == "factor_small"
    assert fermat_plans[0]["score"] == 75
    assert "close-prime modulus" in fermat_plans[0]["why"]
    rho_text, _ = _make_rho_target()
    rho_plans = plan(build_view(b"", rho_text))
    assert rho_plans[0]["name"] == "factor_small"
    assert rho_plans[0]["score"] == 70
    assert "TRIAGE_CRYPTO_FACTOR_MAX_BITS" in rho_plans[0]["why"]
    # Out-of-budget: the score gate refuses (no row at plan time), the
    # run-side twin refusal is asserted above.
    oversized = f"n = {(1 << 65) | 0x1FD3}\n"
    assert all(p["name"] != "factor_small" for p in plan(build_view(b"", oversized)))
    even = f"n = {1 << 40}\n"
    assert all(p["name"] != "factor_small" for p in plan(build_view(b"", even)))


def test_factor_small_oracle_grading_pair_identical_rows() -> None:
    # factor_small recovers numbers, not flag material (flag stays None):
    # the annotation-only contract still holds: the row set is identical
    # with and without a pattern.
    text, _expected = _make_fermat_target()
    view = build_view(b"", text)
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, "^flag\\{[a-z0-9_]+\\}$")
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_pat = next(r for r in results_pat if r["strategy"] == "factor_small")
    assert row_pat["confidence"] == "shape-only"
