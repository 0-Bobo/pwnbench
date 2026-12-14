"""RSA modulus attacks: hastad broadcast and common modulus."""

from __future__ import annotations

from _crypto_helpers import _crafted_view, _generate_prime, _make_rsa_common_modulus

from triage_web.crypto.classify import (
    ChallengeView,
    StructureSignals,
    TextStats,
    Triple,
    build_view,
)
from triage_web.crypto.registry import plan, run_plans
from triage_web.crypto.strategies import (
    _extended_gcd,
    attack_common_modulus,
    attack_hastad_broadcast,
)


def _make_hastad(n_broadcasts: int = 3) -> tuple[str, dict]:
    """The hastad fixture: one m broadcast under e = 3 across distinct
    primes-pair moduli with m^3 < min(N_i) enforced (the NO-WRAP shape:
    a wrapped broadcast belongs to rsa_small_e's window)."""
    e = 3
    plaintext = b"flag{hastad_recovered_31}"
    m = int.from_bytes(plaintext, "big")
    assert (m**e).bit_length() < 2 * 320  # the 320-bit prime halves clear m^e
    moduli: list[int] = []
    while len(moduli) < n_broadcasts:
        n = _generate_prime(320) * _generate_prime(320)
        if n in moduli:
            continue
        moduli.append(n)
    cs = [pow(m, e, n) for n in moduli]
    text = (
        "hastad broadcast handout\ne = 3\n"
        + "\n".join(f"n{i + 1} = {n}\nc{i + 1} = {c}" for i, (n, c) in enumerate(zip(moduli, cs, strict=True)))
        + "\n"
    )
    return text, {"m": m, "e": e, "moduli": moduli, "cs": cs, "plaintext": plaintext.decode()}


def test_extended_gcd_signed_coefficients() -> None:
    g, x, y = _extended_gcd(7, 11)
    assert (g, 7 * x + 11 * y) == (1, 1)
    assert x < 0 < y or y < 0 < x  # signs split, the measured s1=-3/s2=2 class


def test_attack_common_modulus_recovers_m_through_the_sign_branch() -> None:
    text, expected = _make_rsa_common_modulus()
    view = build_view(b"", text)
    row = attack_common_modulus(b"", view, {})
    assert row["strategy"] == "common_modulus"
    assert row["ok"] is True
    assert row["params"]["m"] == expected["m"]
    # The egcd identity: e1*s1 + e2*s2 == gcd == 1, signs split.
    s1, s2 = row["params"]["s1"], row["params"]["s2"]
    assert expected["e1"] * s1 + expected["e2"] * s2 == 1
    assert s1 < 0 < s2 or s2 < 0 < s1  # the negative-exponent branch executed
    assert row["flag"] == expected["plaintext"]


def test_attack_common_modulus_refuses_without_a_pair() -> None:
    view = build_view(b"", "no triples here at all, just words")
    row = attack_common_modulus(b"", view, {})
    assert row["ok"] is False
    assert "no same-modulus pair" in row["detail"]


def test_attack_common_modulus_refuses_non_coprime_exponents_honestly() -> None:
    # Direct run() call on a crafted view (the handout regex cannot produce
    # a negative or fractional shape, so the non-coprime pair is built
    # directly): honest ok=false naming the gcd, and the score gate keeps
    # it out of the plan.
    n = 997 * 1031
    view = ChallengeView(
        data=b"",
        ints={},
        triples=(Triple(n=n, e=4, c=12), Triple(n=n, e=6, c=15)),
        bare_ints=(),
        pem_blocks=(),
        signals=(),
        families=(),
        text_stats=TextStats(0.0, 0.0, 0.0, 0.0, 0),
        flag_shaped=False,
        structure=StructureSignals(),
        ignored=(),
    )
    assert all(p["name"] != "common_modulus" for p in plan(view))  # score gate silent
    row = attack_common_modulus(b"", view, {})
    assert row["ok"] is False
    assert "every exponent pair shares a factor (gcd 2)" in row["detail"]


def test_attack_common_modulus_refuses_a_non_invertible_ciphertext_honestly() -> None:
    # A ciphertext sharing a factor with N: pow(c, -1, N) raises ValueError
    # inside the signed-exponent branch: translated into the honest
    # refusal, never a traceback (reachable only on crafted views; the
    # classifier's labeled ints can carry this shape, and the attack owns
    # the honesty).
    n = 165  # 3 * 5 * 11
    view = ChallengeView(
        data=b"",
        ints={},
        triples=(Triple(n=n, e=3, c=21), Triple(n=n, e=5, c=15)),  # gcd(c2, n) = 5
        bare_ints=(),
        pem_blocks=(),
        signals=(),
        families=(),
        text_stats=TextStats(0.0, 0.0, 0.0, 0.0, 0),
        flag_shaped=False,
        structure=StructureSignals(),
        ignored=(),
    )
    row = attack_common_modulus(b"", view, {})
    assert row["ok"] is False
    assert "not invertible mod N" in row["detail"]


def test_attack_hastad_broadcast_refuses_an_inexact_root_honestly() -> None:
    # One tampered broadcast: the CRT residue is no longer a perfect cube:
    # the exact-flag check refuses before any wrap logic runs.
    n1, n2, n3 = 1013 * 1019, 1033 * 1039, 1051 * 1063
    triples = (
        Triple(n=n1, e=3, c=pow(2, 3, n1)),
        Triple(n=n2, e=3, c=pow(2, 3, n2)),
        Triple(n=n3, e=3, c=pow(2, 3, n3) + 1),  # tampered
    )
    row = attack_hastad_broadcast(b"", _crafted_view(triples), {})
    assert row["ok"] is False
    assert "not a perfect 3-th power" in row["detail"]


def test_attack_hastad_broadcast_refuses_the_wrap_shape_honestly() -> None:
    # m^3 >= min(N_i): the CRT residue is still an exact cube (no wrap ever
    # happened: c = m^3 mod n reconstructs m^3 exactly when m^3 < prod),
    # but the post-hoc no-wrap precondition fails and the boundary
    # refuses honestly instead of claiming a broadcast solve.
    m = 10
    triples = tuple(Triple(n=n, e=3, c=m**3 % n) for n in (101, 103, 107))
    row = attack_hastad_broadcast(b"", _crafted_view(triples), {})
    assert row["ok"] is False
    assert "min(N_i)" in row["detail"]
    assert "rsa_small_e" in row["detail"]


def test_attack_hastad_broadcast_recovers_m_via_crt_and_exact_root() -> None:
    text, expected = _make_hastad()
    view = build_view(b"", text)
    row = attack_hastad_broadcast(b"", view, {})
    assert row["strategy"] == "hastad_broadcast"
    assert row["ok"] is True
    assert row["params"]["m"] == expected["m"]
    assert row["flag"] == expected["plaintext"]
    assert "3 pairwise-coprime moduli" in row["detail"]


def test_attack_hastad_broadcast_refuses_without_enough_broadcasts() -> None:
    # Two broadcasts under e = 3: the >= e gate is unmet: the score gate
    # stays silent and the direct run refuses honestly.
    text, _expected = _make_hastad(n_broadcasts=3)
    lines = text.strip().splitlines()
    truncated = "\n".join(lines[:5]) + f"\n{lines[5]}\n"  # keep only n1/c1
    view = build_view(b"", truncated)
    assert all(p["name"] != "hastad_broadcast" for p in plan(view))
    row = attack_hastad_broadcast(b"", view, {})
    assert row["ok"] is False
    assert "no same-small-e broadcast group" in row["detail"]


def test_attack_hastad_broadcast_refuses_non_coprime_moduli_honestly() -> None:
    # Moduli sharing a factor (3x11, 3x13, 3x17, pairwise gcd >= 3): the
    # CRT precondition is verified before folding and refuses honestly.
    m = 2
    moduli = [33, 39, 51]
    triples = tuple(Triple(n=n, e=3, c=pow(m, 3, n)) for n in moduli)
    view = ChallengeView(
        data=b"",
        ints={},
        triples=triples,
        bare_ints=(),
        pem_blocks=(),
        signals=(),
        families=(),
        text_stats=TextStats(0.0, 0.0, 0.0, 0.0, 0),
        flag_shaped=False,
        structure=StructureSignals(),
        ignored=(),
    )
    row = attack_hastad_broadcast(b"", view, {})
    assert row["ok"] is False
    assert "share the factor 3" in row["detail"]


def test_common_modulus_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    text, _expected = _make_rsa_common_modulus()
    view = build_view(b"", text)
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, "^flag\\{[a-z0-9_]+\\}$")
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "common_modulus")
    row_pat = next(r for r in results_pat if r["strategy"] == "common_modulus")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"
    assert plans_none[0]["name"] == "common_modulus"  # 88 leads even with wiener 82
    assert plans_none[0]["score"] == 88


def test_hastad_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    text, _expected = _make_hastad()
    view = build_view(b"", text)
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, "^flag\\{[a-z0-9_]+\\}$")
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "hastad_broadcast")
    row_pat = next(r for r in results_pat if r["strategy"] == "hastad_broadcast")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"
    assert plans_none[0]["name"] == "hastad_broadcast"  # 85 above wiener 82
    assert plans_none[0]["score"] == 85
