"""Wiener small-d attack targets and bounds."""

from __future__ import annotations

import math

import pytest
from _crypto_helpers import _crafted_view, _generate_prime, _wiener_prime
from fastapi.testclient import TestClient

from triage_web import crypto
from triage_web.crypto.classify import (
    Triple,
    build_view,
)
from triage_web.crypto.registry import plan, run_plans
from triage_web.crypto.strategies import (
    attack_wiener,
)


def _make_wiener(bits: int) -> tuple[str, dict]:
    """The wiener fixture: d drawn below the Wiener bound BY CONSTRUCTION
    (d < isqrt(isqrt(N)) // 3), e computed from the d*phi arithmetic
    (e = d^-1 mod phi: necessarily ~N^(3/4) or larger, which is exactly
    why the ranking heuristic's e-bound cannot rank real small-d handouts;
    see _wiener_precondition). Recovery is asserted on direct attack calls."""
    counter = [0]
    p = _wiener_prime(bits // 2, counter)
    q = _wiener_prime(bits // 2, counter)
    n = p * q
    assert n.bit_length() == bits  # the forced-top-bits guarantee
    phi = (p - 1) * (q - 1)
    bound = math.isqrt(math.isqrt(n)) // 3
    d = max(bound // 2, 3)
    while math.gcd(d, phi) != 1:
        d -= 1
    assert d >= 3
    e = pow(d, -1, phi)
    plaintext = b"flag{wiener_recovered_31}"
    m = int.from_bytes(plaintext, "big")
    c = pow(m, e, n)
    text = f"wiener handout\nn = {n}\ne = {e}\nc = {c}\n"
    return text, {
        "n": n,
        "e": e,
        "c": c,
        "d": d,
        "p": p,
        "q": q,
        "bound": bound,
        "plaintext": plaintext.decode(),
    }


def _make_wiener_negative() -> tuple[str, dict]:
    """The negative control: d ~ N/2: far beyond the bound. Its public
    exponent is huge, so the score gate excludes ranking, and the direct
    run must come back with the honest no-candidate-verified refusal."""
    while True:
        p = _generate_prime(256)
        q = _generate_prime(256)
        n = p * q
        phi = (p - 1) * (q - 1)
        d = (n // 2) | 1
        while math.gcd(d, phi) != 1:
            d += 2
        if d >= n:
            continue
        e = pow(d, -1, phi)
        break
    plaintext = b"flag{unrecoverable_by_wiener}"
    m = int.from_bytes(plaintext, "big")
    c = pow(m, e, n)
    text = f"large-d handout\nn = {n}\ne = {e}\nc = {c}\n"
    return text, {"n": n, "e": e, "c": c, "d": d, "p": p, "q": q}


@pytest.mark.parametrize("bits", [512, 1024, 2048])
def test_attack_wiener_recovers_d_p_q_with_the_integer_bound(bits: int) -> None:
    # The 2048-bit case is the OverflowError regression tripwire: float
    # N**0.25 raises there; only integer isqrt-isqrt arithmetic survives.
    text, expected = _make_wiener(bits)
    view = build_view(b"", text)
    assert expected["d"] < expected["bound"]  # below the bound BY CONSTRUCTION
    row = attack_wiener(b"", view, {})
    assert row["strategy"] == "wiener"
    assert row["ok"] is True
    assert row["params"]["d"] == expected["d"]
    # the quadratic's (p, q) order is its own, factors compared as a set
    assert {row["params"]["p"], row["params"]["q"]} == {expected["p"], expected["q"]}
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]
    # d verified by pow(c, d, N) == m, the fixture-side mathematical check.
    assert pow(expected["c"], row["params"]["d"], expected["n"]) == int.from_bytes(
        expected["plaintext"].encode(), "big"
    )
    assert row["flag"] == expected["plaintext"]


def test_wiener_negative_control_ranks_but_never_returns_a_wrong_d() -> None:
    text, _expected = _make_wiener_negative()
    view = build_view(b"", text)
    assert any(p["name"] == "wiener" for p in plan(view))
    # Direct run: no candidate verifies: the honest refusal names the bound.
    row = attack_wiener(b"", view, {})
    assert row["ok"] is False
    assert row["flag"] is None
    assert row["params"] == {}
    assert "NO verified (k, d)" in row["detail"]
    assert "isqrt(isqrt(N))" in row["detail"]


def test_attack_wiener_domain_gate_refuses_out_of_domain_input() -> None:
    # N <= 3 or e < 2: the shared predicate refuses at run entry (defense
    # in depth behind classification), naming the gate.
    view = _crafted_view((Triple(n=2, e=5, c=1),))
    row = attack_wiener(b"", view, {})
    assert row["ok"] is False
    assert "N > 3, e >= 2" in row["detail"]


def test_attack_wiener_candidate_cap_stops_and_reports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from triage_web.crypto import strategies

    text, _expected = _make_wiener(512)
    view = build_view(b"", text)
    monkeypatch.setattr(strategies, "WIENER_MAX_CANDIDATES", 1)
    row = attack_wiener(b"", view, {})
    assert row["ok"] is False
    assert "candidate cap 1 exhausted" in row["detail"]
    assert "budget-first bound" in row["detail"]


def test_attack_wiener_recovers_d_p_q_without_a_ciphertext() -> None:
    # A c-less triple (c == 0): the CF recovery depends only on (N, e), so
    # d/p/q still verify and the row carries flag=None (nothing to grade).
    _text, expected = _make_wiener(512)
    view = _crafted_view((Triple(n=expected["n"], e=expected["e"], c=0),))
    row = attack_wiener(b"", view, {})
    assert row["ok"] is True
    assert row["flag"] is None
    assert row["params"]["d"] == expected["d"]


def test_wiener_ranked_row_parity_on_the_wrap_handout(rsa_wrap: dict) -> None:
    # Wiener ranks on the wrap handout (the committed conservative shape)
    # and cannot recover there (e = 3 provably cannot carry a small-d
    # keypair): its graded row keeps shape-only with and without a
    # pattern, and the row set is identical.
    view = build_view(b"", rsa_wrap["text"])
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, "^flag\\{[a-z0-9_]+\\}$")
    assert plans_none == plans_pat
    w_none = next(r for r in results_none if r["strategy"] == "wiener")
    w_pat = next(r for r in results_pat if r["strategy"] == "wiener")
    assert w_none["confidence"] == "shape-only"
    assert w_pat["confidence"] == "shape-only"
    assert (w_none["ok"], w_none["detail"], w_none["params"]) == (
        w_pat["ok"],
        w_pat["detail"],
        w_pat["params"],
    )


@pytest.mark.parametrize("bits", [256, 512, 1024])
def test_wiener_real_handouts_rank_first_and_recover(bits: int) -> None:
    text, expected = _make_wiener(bits)
    view = build_view(b"", text)
    plans = plan(view)
    assert plans[0]["name"] == "wiener"
    assert plans[0]["score"] == 82
    assert any(s.startswith("wiener:") for s in view.signals)
    assert "rsa" in view.families
    _plans, results = run_plans(view, None)
    row = next(r for r in results if r["strategy"] == "wiener")
    assert row["ok"] is True
    assert row["params"]["d"] == expected["d"]
    assert {row["params"]["p"], row["params"]["q"]} == {expected["p"], expected["q"]}
    assert row["flag"] == expected["plaintext"]


def test_wiener_real_route_verifies_the_flag(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    text, _expected = _make_wiener(512)
    r = app_client.post("/api/crypto/analyze", data={"text": text, "flag_pattern": "^flag\\{[a-z0-9_]+\\}$"})
    assert r.status_code == 200
    body = r.json()
    assert body["plans"][0]["name"] == "wiener"
    row = next(row for row in body["results"] if row["strategy"] == "wiener")
    assert row["ok"] is True
    assert row["confidence"] == "verified"


def test_wiener_real_gate_boundaries() -> None:
    from triage_web.crypto.classify import _wiener_candidate

    n2048 = (1 << 2047) | 1
    assert _wiener_candidate(n2048, n2048) is False
    assert _wiener_candidate(n2048, (1 << 1500)) is False
    assert _wiener_candidate(n2048, (1 << 1536) + 1) is True
    assert _wiener_candidate(n2048, 65537) is True
    assert _wiener_candidate(3, 5) is False
    assert _wiener_candidate(2048, 1) is False
