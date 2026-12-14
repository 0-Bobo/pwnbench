"""Lane C1 v2 auto-strategies: keyed-substitution and transposition climbs,
the RSA partial-information family, and the Beaufort deepening. Every
fixture is deterministic (seeded alphabets, fixed prose, fixed primes) so
the assertions are exact: a recovery test demands the fixture's own key
back, and a refusal test demands the measured statistic that declined it."""

import dataclasses

import pytest
from sympy import nextprime

from triage_web.crypto import tools_classical as tc
from triage_web.crypto.classify import Triple, build_view
from triage_web.crypto.lattice import (
    LatticeRefused,
    _hg_root_scan,
    _lll_exact,
    _poly_gcd_frac,
    coppersmith_small_root,
)
from triage_web.crypto.registry import STRATEGIES, plan, run_plans
from triage_web.crypto.strategies import (
    _own_pair_share,
    _run_trigram_rate,
    _score_rsa_batch_gcd,
    _score_rsa_known_high_bits,
    _score_rsa_stereotyped,
    _score_substitution_auto,
    _score_transposition_auto,
    _substitution_cycle_polish,
    _substitution_quality,
    _top_bigram_rate,
    attack_caesar,
    attack_rsa_batch_gcd,
    attack_rsa_known_high_bits,
    attack_rsa_stereotyped,
    attack_substitution_auto,
    attack_transposition_auto,
    attack_vigenere,
)

ALPHABET = "abcdefghijklmnopqrstuvwxyz"

PROSE = (
    "the quiet harbor town woke slowly under a pale morning sky fishermen carried "
    "their nets along the wet stone pier while gulls argued over scraps a bell rang "
    "once and the whole village turned toward the sea the lazy keeper watched a fox "
    "and read the next text until the zero hour salt wind moved through the "
    "narrow streets past shuttered windows and painted doors children chased each "
    "other around the well counting steps and laughing an old captain watched from "
    "the tavern bench smoking a short pipe his map of the northern coast lay open "
    "on the table marked with tiny crosses where wrecks slept in the sand tide "
    "tables hung beside the door and every hour the water crawled farther from the "
    "breakwater by noon the market square smelled of bread smoke and tar carts "
    "rattled in from the hills loaded with wool and apples the keeper of the "
    "lighthouse climbed his stairs and lit the lamp though the sun still stood high "
    "above the water and the gulls turned back toward the rocks when the bell rang "
    "again the whole fleet put out to sea and the harbor lay silent until dusk"
)


def _view(text: str, **kw):
    v = build_view(text.encode("latin-1"), text)
    return dataclasses.replace(v, **kw) if kw else v


def _shift_text(text: str, k: int) -> str:
    """Caesar-shift the lowercase letters, keep everything else - enough to
    build a gate fixture without depending on the interactive primitive."""
    return "".join(chr((ord(ch) - 97 + k) % 26 + 97) if ch.islower() else ch for ch in text)


def _keyed_ciphertext() -> tuple[str, str]:
    """Keyed-substitution fixture: the keyword CRYPT opens the cipher
    alphabet and the remaining letters run REVERSED after it, so only one
    letter maps to itself and the text is neither a shift nor affine.
    Returns (ciphertext, permutation)."""
    tail = "".join(ch for ch in reversed(ALPHABET) if ch not in "crypt")
    perm = "crypt" + tail
    enc = str.maketrans(ALPHABET, perm.upper())
    pt = PROSE + " flag{substitute_me_2026}"
    return pt.translate(enc), perm.upper()


def test_registry_carries_the_five_v2_rows():
    names = [s.name for s in STRATEGIES]
    for expected in (
        "substitution_auto",
        "transposition_auto",
        "rsa_batch_gcd",
        "rsa_stereotyped",
        "rsa_known_high_bits",
    ):
        assert expected in names
    assert len(STRATEGIES) == 23


def test_substitution_gate_defers_shift_text_to_caesar():
    plans = plan(_view(_shift_text(PROSE, 7)))
    scored = {p["name"]: p["score"] for p in plans}
    assert "substitution_auto" not in scored
    assert scored.get("caesar", 0) > 60


def test_transposition_gate_declines_substituted_text():
    ct, _ = _keyed_ciphertext()
    plans = plan(_view(ct))
    scored = {p["name"]: p["score"] for p in plans}
    assert "transposition_auto" not in scored
    assert "substitution_auto" in scored


def test_substitution_auto_recovers_keyed_alphabet():
    ct, perm = _keyed_ciphertext()
    row = attack_substitution_auto(b"", _view(ct), {})
    assert row["ok"] is True
    # the fixture cipher is uppercase and _substitution_apply preserves case
    assert "flag{substitute_me_2026}" in (row.get("flag") or "").lower()
    # exact key: position perm[i] of the winning alphabet decrypts to ALPHABET[i]
    key = row["params"]["key"]
    assert all(key[ord(perm[i]) - 65] == ALPHABET[i] for i in range(26))
    assert "floor 0.4" in row["detail"]


def test_substitution_auto_refuses_transposed_text():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    row = attack_substitution_auto(b"", _view(ct), {})
    assert row["ok"] is False
    assert "acceptance floor" in row["detail"]


def test_transposition_auto_recovers_columnar_key():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    row = attack_transposition_auto(b"", _view(ct, crib="harbor"), {})
    assert row["ok"] is True
    assert row["params"]["cipher"] == "columnar"
    assert row["params"]["keylen"] == 6
    assert row["params"]["key"] == "BEACDF"
    assert "harbor" in (row.get("flag") or "")
    assert "floor 0.4" in row["detail"]


def test_transposition_auto_recovers_rail_fence():
    pt = PROSE + " the light burned all night flag{rail_2026}"
    ct = tc.rail_fence(pt, 4, 0, "encrypt")["output"]
    row = attack_transposition_auto(b"", _view(ct), {})
    assert row["ok"] is True
    assert row["params"]["cipher"] == "rail_fence"
    assert row["params"]["rails"] == 4
    assert "flag{rail_2026}" in (row.get("flag") or "")


def test_transposition_auto_refuses_keyed_substitution():
    ct, _ = _keyed_ciphertext()
    row = attack_transposition_auto(b"", _view(ct), {})
    assert row["ok"] is False
    assert "acceptance floor" in row["detail"]


def test_caesar_refuses_transposition_profile():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    row = attack_caesar(b"", _view(ct), {})
    assert row["ok"] is False
    assert "rearrangement profile" in row["detail"]


def test_rsa_batch_gcd_recovers_both_plaintexts():
    p = 2147483647
    q1, q2 = nextprime(2**32 + 15), nextprime(2**33 + 9)
    n1, n2 = p * q1, p * q2
    e = 65537
    m1 = int.from_bytes(b"flag{a}", "big")
    m2 = int.from_bytes(b"flag{b}", "big")
    data = f"n1 = {n1}\ne = {e}\nc1 = {pow(m1, e, n1)}\nn2 = {n2}\ne = {e}\nc2 = {pow(m2, e, n2)}\n"
    row = attack_rsa_batch_gcd(b"", _view(data), {})
    assert row["ok"] is True
    assert row["params"]["shared"] == p
    assert (row.get("flag") or "") == "flag{a}"
    assert row["detail"].count("plaintext recovered") == 2


def test_rsa_batch_gcd_refuses_independent_moduli():
    p, r = 2147483647, nextprime(2**40 + 7)
    q1, q2 = nextprime(2**32 + 15), nextprime(2**33 + 9)
    e = 65537
    data = (
        f"n1 = {p * q1}\ne = {e}\nc1 = {pow(12345, e, p * q1)}\nn2 = {r * q2}\ne = {e}\nc2 = {pow(67890, e, r * q2)}\n"
    )
    row = attack_rsa_batch_gcd(b"", _view(data), {})
    assert row["ok"] is False
    assert "independent" in row["detail"]


def test_rsa_stereotyped_brute_forces_short_unknown():
    p = nextprime(2**85 + 10**6)
    q = nextprime(2**87 + 10**7)
    n = p * q
    m = int.from_bytes(b"flag{9}", "big")
    assert m**3 < n  # no wrap: the brute identity checks are exact integers
    data = f"n = {n}\ne = 3\nc = {pow(m, 3, n)}\n"
    row = attack_rsa_stereotyped(b"", _view(data, crib="flag{"), {})
    assert row["ok"] is True
    assert (row.get("flag") or "") == "flag{9}"
    assert row["params"]["mode"] == "brute"
    assert row["params"]["unknown_bytes"] == 2


def test_rsa_stereotyped_coppersmith_recovers_longer_unknown():
    p = nextprime(2**119 + 3**30)
    q = nextprime(2**121 + 7**25)
    n = p * q
    m = int.from_bytes(b"flag{TEST}", "big")
    assert m**3 < n
    data = f"n = {n}\ne = 3\nc = {pow(m, 3, n)}\n"
    row = attack_rsa_stereotyped(b"", _view(data, crib="flag{"), {})
    assert row["ok"] is True
    assert (row.get("flag") or "") == "flag{TEST}"
    assert row["params"]["mode"] == "coppersmith"
    assert row["params"]["unknown_bytes"] == 5


def test_rsa_stereotyped_refuses_beyond_the_envelope():
    p = nextprime(2**63 + 10**6)
    q = nextprime(2**65 + 3**20)
    n = p * q
    m = int.from_bytes(b"flag{WRAPPED}", "big")
    assert m**3 > n  # wrapped: no length inside the brute window can verify
    data = f"n = {n}\ne = 3\nc = {pow(m, 3, n)}\n"
    row = attack_rsa_stereotyped(b"", _view(data, crib="flag{"), {})
    assert row["ok"] is False
    assert "unverified through every unknown length" in row["detail"]


def test_rsa_known_high_bits_recovers_the_prime():
    p = nextprime(2**256 + 2**100)
    q = nextprime(2**258 + 2**99)
    n = p * q
    e = 65537
    c = pow(int.from_bytes(b"flag{hi}", "big"), e, n)
    p_high = p >> (p.bit_length() - 161)
    data = f"n = {n}\ne = {e}\np_high = {p_high}\nc = {c}\n"
    row = attack_rsa_known_high_bits(b"", _view(data), {})
    assert row["ok"] is True
    assert row["params"]["p"] * row["params"]["q"] == n
    assert (row.get("flag") or "") == "flag{hi}"


def test_rsa_known_high_bits_refuses_without_a_leak():
    p = nextprime(2**256 + 2**100)
    q = nextprime(2**258 + 2**99)
    n = p * q
    e = 65537
    data = f"n = {n}\ne = {e}\nc = {pow(424242, e, n)}\n"
    row = attack_rsa_known_high_bits(b"", _view(data), {})
    assert row["ok"] is False
    assert "no unconsumed integer" in row["detail"]


def test_vigenere_deepens_into_beaufort():
    pt = PROSE + " the tide turned flag{beaufort_mode}"
    ct = tc.polyalphabetic(pt, "arctic", "beaufort", "encrypt", True)["output"]
    row = attack_vigenere(b"", _view(ct), {})
    assert row["ok"] is True
    assert row["params"]["mode"] == "beaufort"
    assert row["params"]["key"] == "arctic"
    assert row["params"]["keylen"] == 6
    assert "flag{beaufort_mode}" in (row.get("flag") or "")


def test_variant_beaufort_solves_as_negated_vigenere_key():
    # variant_beaufort encrypts c = p - k, so the plain vigenere schedule
    # with the negated key already decrypts it: the first pass absorbs the
    # schedule into the key and no fallback row is needed (and none fires -
    # only the beaufort reflection genuinely requires the fallback).
    pt = PROSE + " the tide turned flag{variant_mode}"
    ct = tc.polyalphabetic(pt, "arctic", "variant_beaufort", "encrypt", True)["output"]
    row = attack_vigenere(b"", _view(ct), {})
    assert row["ok"] is True
    negated = "".join(ALPHABET[(26 - (ord(ch) - 97)) % 26] for ch in "arctic")
    assert row["params"]["key"] == negated
    assert row["params"]["keylen"] == 6
    assert "mode" not in row["params"]
    assert "flag{variant_mode}" in (row.get("flag") or "")


def test_run_plans_precedence_on_keyed_text():
    # On a keyed-substitution handout caesar outranks substitution_auto and
    # gets the first shot; the registry chain is honest end to end: caesar
    # declines the profile, substitution_auto then claims and solves it.
    ct, _ = _keyed_ciphertext()
    plans, results = run_plans(_view(ct), None)
    assert plans, "plan() must score the keyed-substitution handout"
    assert {r["strategy"] for r in results} <= {s.name for s in STRATEGIES}
    assert plans[0]["name"] == "caesar"
    by_name = {r["strategy"]: r for r in results}
    assert by_name["caesar"]["ok"] is False
    assert by_name["substitution_auto"]["ok"] is True


# --- lattice helpers behind the RSA partial-information strategies ------


def test_lll_exact_refuses_a_basis_beyond_the_work_gate():
    m = 20
    # 900-bit entries without the random module: a fixed wide base plus
    # small deterministic offsets keeps every entry's bit length identical
    basis = [[(1 << 899) + i * m + k for k in range(m)] for i in range(m)]
    with pytest.raises(LatticeRefused) as exc:
        _lll_exact([row[:] for row in basis])
    assert "exceeds LLL_MAX_WORK" in str(exc.value)


def test_lll_exact_refuses_a_rank_deficient_basis():
    basis = [[2, 0, 0], [0, 3, 0], [0, 0, 0]]
    with pytest.raises(LatticeRefused) as exc:
        _lll_exact(basis)
    assert "rank-deficient" in str(exc.value)


def test_coppersmith_rejects_nonpositive_modulus_and_bound():
    with pytest.raises(ValueError) as exc:
        coppersmith_small_root([1, 0, 1], 0, 8)
    assert "must be positive" in str(exc.value)
    with pytest.raises(ValueError):
        coppersmith_small_root([1, 0, 1], 97, 0)


def test_coppersmith_returns_none_for_a_constant_polynomial():
    assert coppersmith_small_root([5], 97, 8) is None


def test_coppersmith_refuses_a_degree_the_dim_cap_cannot_house():
    coeffs = [1] + [0] * 39 + [1]  # degree 40: even one shift exceeds 32 rows
    with pytest.raises(LatticeRefused) as exc:
        coppersmith_small_root(coeffs, 10**9 + 7, 2**12)
    assert "Howgrave-Graham envelope" in str(exc.value)


def _linear_row(root: int, bound: int) -> list[int]:
    # row encoding of the polynomial x - root under sum(row[k] * (x/bound)^k):
    # only the k >= 1 coefficients carry the bound factor
    return [-root, bound]


def test_hg_root_scan_reverifies_gcd_roots_when_beta_is_one():
    bound = 1 << 12
    rows = [_linear_row(3, bound), _linear_row(3, bound)]
    # root 3 annihilates both rows but not f = x - 5 (mod 97): refused
    assert _hg_root_scan(rows, 2, bound, [(-5) % 97, 1], 97, check_mod_n=True, limit=2) is None
    # against f = x - 3 the same gcd root verifies and is returned
    assert _hg_root_scan(rows, 2, bound, [(-3) % 97, 1], 97, check_mod_n=True, limit=2) == 3


def test_hg_root_scan_accepts_unverified_roots_in_divisor_mode():
    bound = 1 << 12
    rows = [_linear_row(3, bound), _linear_row(3, bound)]
    # beta < 1: the root satisfies an unknown divisor of f, so no f check runs
    assert _hg_root_scan(rows, 2, bound, [(-5) % 97, 1], 97, check_mod_n=False, limit=2) == 3


def test_hg_root_scan_passes_degenerate_rows_through_the_exact_gcd():
    bound = 1 << 12
    rows = [[0, 0], _linear_row(3, bound)]
    assert _hg_root_scan(rows, 2, bound, [(-3) % 97, 1], 97, check_mod_n=True, limit=2) == 3


def test_poly_gcd_of_two_zero_polynomials_is_empty():
    assert _poly_gcd_frac([0], [0]) == []


# --- honest refusals: every declined handout names the statistic that declined it


def test_substitution_gate_declines_affine_explainable_text():
    # atbash keeps the English IC but the affine family explains it, and the
    # gate declines rather than letting the climb double-claim a cheaper row
    atbash = PROSE.translate(str.maketrans(ALPHABET, ALPHABET[::-1]))
    assert _score_substitution_auto(_view(atbash)) is None


def test_substitution_attack_refuses_short_text():
    row = attack_substitution_auto(b"", _view("only a few letters"), {})
    assert row["ok"] is False
    assert "too few letters" in row["detail"]


def test_transposition_gate_scores_columnar_text():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    score, why = _score_transposition_auto(_view(ct))
    assert score == 63
    assert "transposition profile" in why


def test_transposition_gate_declines_shift_explainable_text():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    assert _score_transposition_auto(_view(_shift_text(ct, 7))) is None


def test_transposition_gate_declines_affine_explainable_text():
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    atbash = ct.translate(str.maketrans(ALPHABET, ALPHABET[::-1]))
    assert _score_transposition_auto(_view(atbash)) is None


def test_transposition_attack_refuses_short_text():
    row = attack_transposition_auto(b"", _view("a short handout note"), {})
    assert row["ok"] is False
    assert "too few letters" in row["detail"]


def test_transposition_attack_refuses_when_columns_run_thin():
    body = "".join(ch for ch in PROSE if ch.isalpha())[:70]
    ct = tc.columnar(body, "CRANE", "encrypt", "X")["output"]
    assert len(ct) == 70
    row = attack_transposition_auto(b"", _view(ct), {})
    assert row["ok"] is False
    assert "false positive" in row["detail"]


def test_transposition_attack_refuses_evidence_free_english():
    # a clean recovery with no flag and no crib is uncorroborated: refuse it
    ct = tc.columnar(PROSE, "QUARTZ", "encrypt", "X")["output"]
    row = attack_transposition_auto(b"", _view(ct), {})
    assert row["ok"] is False
    assert "false positive" in row["detail"]


# --- RSA partial-information gates and honest refusals


def test_rsa_gates_score_their_handouts():
    p = 2147483647
    q1, q2 = nextprime(2**32 + 15), nextprime(2**33 + 9)
    triples = [
        Triple(n=p * q1, e=65537, c=12345),
        Triple(n=p * q2, e=65537, c=67890),
    ]
    view = _view("", triples=triples)
    score, why = _score_rsa_batch_gcd(view)
    assert score == 76
    assert "pairwise gcd" in why

    small_n = nextprime(2**85 + 10**6) * nextprime(2**87 + 10**7)
    c = pow(int.from_bytes(b"flag{9}", "big"), 3, small_n)
    stereo_view = _view(
        f"N = {small_n}\ne = 3\nc = {c}\ncrib = flag{{",
        triples=[Triple(n=small_n, e=3, c=c)],
        crib="flag{",
    )
    score, why = _score_rsa_stereotyped(stereo_view)
    assert score == 84
    assert "e=3 with known prefix" in why

    ph = nextprime(2**256 + 2**100)
    pq = nextprime(2**258 + 2**99)
    n = ph * pq
    leak = ph >> 96
    known_view = _view(f"N = {n}\np_high = {leak}", triples=[Triple(n=n, e=65537, c=42)])
    score, why = _score_rsa_known_high_bits(known_view)
    assert score == 83
    assert "partial-prime shape" in why


def test_rsa_batch_gcd_refuses_a_single_modulus():
    n = nextprime(2**32 + 15) * nextprime(2**40 + 7)
    row = attack_rsa_batch_gcd(b"", _view("", triples=[Triple(n=n, e=65537, c=5)]), {})
    assert row["ok"] is False
    assert "at least two" in row["detail"]


def test_rsa_batch_gcd_refuses_uninvertible_exponents():
    p = 2147483647
    q1, q2 = nextprime(2**32 + 15), nextprime(2**33 + 9)
    triples = [
        Triple(n=p * q1, e=4, c=12345),
        Triple(n=p * q2, e=4, c=67890),
    ]
    row = attack_rsa_batch_gcd(b"", _view("", triples=triples), {})
    assert row["ok"] is False
    assert "0/2 usable" in row["detail"]


def test_rsa_stereotyped_refusal_ladder():
    n = nextprime(2**85 + 10**6) * nextprime(2**87 + 10**7)
    c = pow(int.from_bytes(b"flag{9}", "big"), 3, n)
    no_crib = attack_rsa_stereotyped(b"", _view(f"N = {n}\ne = 3\nc = {c}"), {})
    assert no_crib["ok"] is False
    assert "no crib" in no_crib["detail"]

    big_e = attack_rsa_stereotyped(b"", _view(f"N = {n}\ne = 65537\nc = {c}", crib="flag{"), {})
    assert big_e["ok"] is False
    assert "no small-exponent triple" in big_e["detail"]

    non_ascii = attack_rsa_stereotyped(b"", _view(f"N = {n}\ne = 3\nc = {c}", crib="flag{é"), {})
    assert non_ascii["ok"] is False
    assert "is not ASCII" in non_ascii["detail"]

    oversized = attack_rsa_stereotyped(
        b"",
        _view(f"N = {n}\ne = 3\nc = {c}", crib="flag{" + "x" * 60),
        {},
    )
    assert oversized["ok"] is False
    assert "leaves no room for an unknown" in oversized["detail"]


def test_rsa_stereotyped_coppersmith_rejects_a_lying_crib():
    # the crib is true of nothing here: every unknown length either refuses or
    # comes back rootless, and the row reports each attempt instead of guessing
    p = nextprime(2**119 + 3**30)
    q = nextprime(2**121 + 7**25)
    n = p * q
    c = pow(int.from_bytes(b"qwertyuiop", "big"), 3, n)
    row = attack_rsa_stereotyped(b"", _view(f"N = {n}\ne = 3\nc = {c}", crib="flag{"), {})
    assert row["ok"] is False
    assert "unverified through every unknown length" in row["detail"]
    assert "unknown byte(s)" in row["detail"]


def test_rsa_known_high_bits_skips_junk_leaks():
    ph = nextprime(2**256 + 2**100)
    pq = nextprime(2**258 + 2**99)
    n = ph * pq
    e = 65537
    m = int.from_bytes(b"flag{H}", "big")
    c = pow(m, e, n)
    leak = ph >> 96
    text = f"N = {n}\np_high = {leak}\npadding = 1\nsalt = {n + 7}"
    row = attack_rsa_known_high_bits(b"", _view(text, triples=[Triple(n=n, e=e, c=c)]), {})
    assert row["ok"] is True
    assert "flag{H}" in (row.get("flag") or "")


def test_rsa_known_high_bits_refuses_out_of_envelope_leaks():
    p = nextprime(2**64 + 10**5)
    q = nextprime(2**63 + 10**6)
    n = p * q
    # 12 bits from the middle of p, top bit forced (a prime just above 2**64
    # can have an all-zero low window): far below the top-half window
    leak = ((p >> 40) & 0xFFF) | (1 << 11)
    view = _view(f"N = {n}", triples=[Triple(n=n, e=65537, c=0)])
    # a 12-bit int is below classify's bare-int noise floor, so inject it the
    # way a labeled 'p_high = ...' line would land in view.ints
    view = dataclasses.replace(view, ints={"p_high": leak})
    row = attack_rsa_known_high_bits(b"", view, {})
    assert row["ok"] is False
    assert "envelope" in row["detail"]


def test_rsa_known_high_bits_rejects_a_corrupted_leak():
    ph = nextprime(2**256 + 2**100)
    pq = nextprime(2**258 + 2**99)
    n = ph * pq
    leak = ph >> 96
    bad = leak ^ 1
    row = attack_rsa_known_high_bits(b"", _view(f"N = {n}\np_high = {bad}", triples=[Triple(n=n, e=65537, c=0)]), {})
    assert row["ok"] is False
    assert "no candidate leak" in row["detail"]
    assert "no in-range root" in row["detail"] or "failed n % p" in row["detail"]


def test_rsa_known_high_bits_reports_a_factorization_without_plaintext():
    ph = nextprime(2**256 + 2**100)
    pq = nextprime(2**258 + 2**99)
    n = ph * pq
    c = pow(int.from_bytes(b"flag{H}", "big"), 2, n)
    leak = ph >> 96
    row = attack_rsa_known_high_bits(b"", _view(f"N = {n}\np_high = {leak}", triples=[Triple(n=n, e=2, c=c)]), {})
    assert row["ok"] is True
    assert "not invertible" in row["detail"]
    assert row["params"]["p"] * row["params"]["q"] == n


def test_rsa_known_high_bits_refuses_leaks_outside_the_shift_window():
    p = nextprime(2**64 + 10**5)
    q = nextprime(2**63 + 10**6)
    n = p * q
    leak = 2 ** (n.bit_length() // 2 + 2)  # wider than any p head, skipped whole
    row = attack_rsa_known_high_bits(b"", _view(f"N = {n}\np_high = {leak}", triples=[Triple(n=n, e=65537, c=0)]), {})
    assert row["ok"] is False
    assert "no leak fit the" in row["detail"]


def test_vigenere_beaufort_reads_uppercase_letters():
    pt = PROSE.upper() + " THE TIDE TURNED FLAG{BEAUFORT_UPPER}"
    ct = tc.polyalphabetic(pt, "arctic", "beaufort", "encrypt", True)["output"]
    row = attack_vigenere(b"", _view(ct), {})
    assert row["ok"] is True
    assert row["params"]["mode"] == "beaufort"
    assert row["params"]["key"] == "arctic"
    assert "flag{beaufort_upper}" in (row.get("flag") or "").lower()


def test_vigenere_refuses_beaufort_without_flag_or_crib():
    # the reciprocal-schedule fallback demands a flag shape or the caller
    # crib even when the solve itself lands on English - evidence, not just
    # a chi pass
    ct = tc.polyalphabetic(PROSE, "arctic", "beaufort", "encrypt", True)["output"]
    row = attack_vigenere(b"", _view(ct), {})
    assert row["ok"] is False
    assert "no keylength" in row["detail"]
    assert "top-bigram rate floor" in row["detail"]


def test_substitution_cycle_polish_rotates_past_a_three_letter_corruption():
    ct, perm = _keyed_ciphertext()
    true_key = ["?"] * 26
    for i, plain in enumerate(ALPHABET):
        true_key[ord(perm[i]) - 65] = plain
    true_key = "".join(true_key)
    sample = ct.lower()[:900]
    corrupt = list(true_key)
    for src, dst in (("e", "t"), ("t", "a"), ("a", "e")):
        corrupt[ord(src) - 97] = true_key[ord(dst) - 97]
    corrupt = "".join(corrupt)
    polished = _substitution_cycle_polish(sample, corrupt)
    # the rare-letter rotation escape: the polish must MOVE off the corrupted
    # key and strictly improve it (exact convergence back to the fixture key
    # is the full climb's job, not the cycle phase's)
    assert polished != corrupt
    assert _substitution_quality(sample, polished) > _substitution_quality(sample, corrupt)


def test_transposition_pair_statistics_guard_short_inputs():
    assert _top_bigram_rate("a") == 0.0
    assert _own_pair_share("a") == 0.0
    assert _run_trigram_rate("ab cd") == 0.0


def test_score_rsa_stereotyped_skips_without_a_small_exponent():
    n = nextprime(2**85 + 10**6) * nextprime(2**87 + 10**7)
    view = _view(f"N = {n}", triples=[Triple(n=n, e=65537, c=0)], crib="flag{")
    assert _score_rsa_stereotyped(view) is None


def test_rsa_known_high_bits_rejects_degenerate_leaks():
    n = nextprime(2**256 + 2**100) * nextprime(2**258 + 2**99)
    view = _view(f"N = {n}", triples=[Triple(n=n, e=65537, c=0)])
    # below-2 and above-n leaks ride in the classified ints without ever
    # forming a plausible prime head
    view = dataclasses.replace(view, ints={"pad": 1, "salt": n + 7})
    row = attack_rsa_known_high_bits(b"", view, {})
    assert row["ok"] is False
    assert "no leak fit the" in row["detail"]


def test_rsa_known_high_bits_reports_a_reconstructed_multiple():
    # shift the leak one window up so the reconstructed head is 2q, a
    # multiple of a true factor: the divisor-mode root scan accepts it (the
    # root is real mod q), and the attack must report the failed n % p.
    # p and q sit just under 2**256 so n crosses 2**511 and the derived
    # shift window reaches the truncation shift 16
    p = nextprime(2**256 - 2**200)
    q = nextprime(2**256 - 2**150)
    n = p * q
    leak = (2 * q) >> 16
    row = attack_rsa_known_high_bits(b"", _view(f"N = {n}\np_high = {leak}", triples=[Triple(n=n, e=65537, c=0)]), {})
    assert row["ok"] is False
    assert "candidate p failed n % p" in row["detail"]
