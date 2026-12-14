# ruff: noqa: S311

"""Classical attacks: caesar/vigenere/substitution/xor solvers and gates."""

from __future__ import annotations

import random

from _crypto_helpers import (
    _VIGENERE_PLAINTEXT,
    _make_vigenere,
    _make_xor_repeating,
    _vigenere_encrypt,
)

from triage_web.crypto.classify import (
    build_view,
)
from triage_web.crypto.registry import plan, run_plans
from triage_web.crypto.strategies import (
    _avg_normalized_hamming,
    _chi_squared_normalized,
    _column_ic,
    _english_score,
    _printable_ratio,
    _printable_ratio_fast,
    attack_caesar,
    attack_vigenere,
    attack_xor_repeating,
    attack_xor_single,
    binary_shaped,
)

# ---------------------------------------------------------------------------
# Classical: caesar + xor_single (builders, attacks, gates). Fixture rules
# (live-caught traps, mechanically enforced): every text fixture is
# NON-REPEATING prose of varied sentences: a repeated block makes strided
# columns non-English and chi-squared legitimately prefers wrong shifts,
# and every column statistic derives from the letters-only sequence.
# ---------------------------------------------------------------------------


_CAESAR_PLAINTEXT = (
    "The night clerk at the harbor hotel kept a second ledger under the register, recording "
    "which rooms rented for cash and never appeared on the printed list. A fisherman swore he "
    "saw a green flare arc over the breakwater last Tuesday, and the coast guard log recorded "
    "nothing at that hour. Behind the engine room, someone had wedged a tin box between two "
    "floor joists, and inside the box lay a folded chart with three bearings circled in "
    "pencil. The librarian remembered a tall visitor who asked for sailing almanacs from 1912 "
    "and paid with foreign coins. Every marker stone along the cliff path had been turned "
    "recently, their mossy faces rotated toward the sea as if following some private survey. "
    "Rain filled the gutters for three days, and when the sky finally cleared, the keeper of "
    "the chandlery discovered his inventory of signal lamps had been entered twice under two "
    "different names. flag{caesar_recovered_31}"
)


def _caesar_encrypt(text: str, shift: int) -> str:
    """Encrypt Caesar-style: letters shift forward, non-letters pass
    through (the pass-through convention attack_caesar decrypts under)."""
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)


def _make_caesar() -> tuple[str, int, str]:
    """The caesar fixture (generate params, encrypt, return
    the handout): a NON-REPEATING English prose paragraph at the measured
    chi-separation scale (~640 letters), encrypted under a deterministic
    seeded shift in 1..25. Returns (challenge_text, shift, plaintext)."""
    shift = random.Random(31021).randrange(1, 25)
    return _caesar_encrypt(_CAESAR_PLAINTEXT, shift), shift, _CAESAR_PLAINTEXT


_XOR_SINGLE_KEY = 0xE2
_XOR_SINGLE_PLAINTEXT = (
    "Intercepted maintenance note: the breaker panel key was changed after the drill. "
    "flag{xor_single_recovered_31} Meet at the usual bench by the north gate to hand over "
    "the spare chart roll."
)


def _make_xor_single() -> tuple[bytes, str, int]:
    """The xor_single fixture: printable plaintext XORed with a fixed
    non-zero byte key (binary-mixing, so the ciphertext is binary-shaped
    for the score gate). Returns (ciphertext_bytes, plaintext, key)."""
    raw = bytes(b ^ _XOR_SINGLE_KEY for b in _XOR_SINGLE_PLAINTEXT.encode("ascii"))
    return raw, _XOR_SINGLE_PLAINTEXT, _XOR_SINGLE_KEY


def test_attack_caesar_recovers_the_shift_and_the_full_plaintext() -> None:
    text, shift, plaintext = _make_caesar()
    view = build_view(text.encode("latin-1"), text)
    assert view.text_stats.letters >= 600  # the measured-separation scale
    row = attack_caesar(text.encode("latin-1"), view, {})
    assert row["strategy"] == "caesar"
    assert row["ok"] is True
    assert row["params"] == {"shift": shift}
    assert row["flag"] == plaintext  # byte-exact, punctuation included
    assert "flag{caesar_recovered_31}" in row["flag"]


def test_attack_caesar_identity_shift_zero_is_a_legitimate_answer() -> None:
    view = build_view(_CAESAR_PLAINTEXT.encode("latin-1"), _CAESAR_PLAINTEXT)
    row = attack_caesar(_CAESAR_PLAINTEXT.encode("latin-1"), view, {})
    assert row["ok"] is True
    assert row["params"] == {"shift": 0}
    assert row["flag"] == _CAESAR_PLAINTEXT
    assert "identity cipher" in row["detail"]


def test_attack_caesar_refuses_tiny_input_honestly() -> None:
    view = build_view(b"abc def", "abc def")
    row = attack_caesar(b"abc def", view, {})
    assert row["ok"] is False
    assert "too few letters" in row["detail"]


def test_non_shift_substitution_ranks_caesar_but_the_attack_refuses_honestly() -> None:
    # Scope boundary, documented by fixture: a monoalphabetic
    # NON-shift substitution preserves the English frequency multiset, so
    # its IC is English-like and it classifies caesar-shaped, but no
    # shift decrypts it, and the attack answers with the honest ok=false
    # refusal (never a crash, never a wrong key posing as success).
    cipher = _CAESAR_PLAINTEXT.translate(str.maketrans("abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm"))
    view = build_view(cipher.encode("latin-1"), cipher)
    plans = plan(view)
    assert any(p["name"] == "caesar" for p in plans)
    row = attack_caesar(cipher.encode("latin-1"), view, {})
    assert row["ok"] is False
    assert "no shift decrypts to English-scored text" in row["detail"]


def test_attack_xor_single_recovers_the_byte_key_and_plaintext() -> None:
    raw, plaintext, key = _make_xor_single()
    view = build_view(raw, raw.decode("latin-1"))
    row = attack_xor_single(raw, view, {})
    assert row["strategy"] == "xor_single"
    assert row["ok"] is True
    assert row["params"] == {"key": key, "key_hex": f"0x{key:02x}"}
    assert row["flag"] == plaintext


def test_attack_xor_single_refuses_tiny_input_honestly() -> None:
    view = build_view(b"\x01\x02\x03", "\x01\x02\x03")
    row = attack_xor_single(b"\x01\x02\x03", view, {})
    assert row["ok"] is False
    assert "too short" in row["detail"]


def test_attack_xor_single_refuses_binary_material_below_the_printable_floor() -> None:
    raw = random.Random(31022).randbytes(512)
    view = build_view(raw, raw.decode("latin-1"))
    row = attack_xor_single(raw, view, {})
    assert row["ok"] is False
    assert "printable text" in row["detail"]
    assert "floor" in row["detail"]


def test_plan_ranks_caesar_on_shifted_prose_and_stays_silent_on_uniform_letters() -> None:
    text, _shift, _plaintext = _make_caesar()
    plans = plan(build_view(text.encode("latin-1"), text))
    assert plans[0]["name"] == "caesar"
    assert plans[0]["score"] == 65
    assert "monoalphabetic shift profile" in plans[0]["why"]
    # Negative fixture: uniform letters sit far outside the English IC band:
    # the caesar GATE stays silent and only the cheap fallback pair plans.
    uniform = build_view(b"", "qwertyuiopasdfghjklzxcvbnm" * 30)
    assert [(p["name"], p["score"]) for p in plan(uniform)] == [
        ("xor_single", 30),
        ("caesar", 25),
    ]


def test_plan_ranks_xor_single_on_binary_bytes_and_stays_silent_on_printable_text() -> None:
    raw, _plaintext, _key = _make_xor_single()
    plans = plan(build_view(raw, raw.decode("latin-1")))
    assert any(p["name"] == "xor_single" and p["score"] == 60 for p in plans)
    # Negative fixture: a printable text handout never reads as binary.
    text, _shift, _pt = _make_caesar()
    assert all(p["name"] != "xor_single" for p in plan(build_view(text.encode(), text)))


def test_classical_stat_helpers_reject_empty_input_directly() -> None:
    # The helper-direct shape: the defensive
    # empty-input branches are unit-tested with crafted calls beyond what
    # the attack flow can produce: the attacks refuse below their
    # letter/byte floors BEFORE any statistic runs, and the Hamming ranker
    # caps its candidates at len//8, so these guards are reachable only
    # directly.
    assert _chi_squared_normalized("") == float("inf")
    assert _printable_ratio(b"") == 0.0
    assert _english_score(b"") == 0.0
    assert binary_shaped(b"") is False
    assert _printable_ratio_fast(b"") == 0.0
    assert _column_ic("a") == 0.0  # a single letter has no pair statistics
    assert _avg_normalized_hamming(b"abcd", 8) == float("inf")  # fewer than 2 blocks


def test_caesar_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    text, _shift, plaintext = _make_caesar()
    view = build_view(text.encode("latin-1"), text)
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, plaintext)  # literal flags.txt line
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "caesar")
    row_pat = next(r for r in results_pat if r["strategy"] == "caesar")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"


def test_xor_single_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    raw, plaintext, _key = _make_xor_single()
    view = build_view(raw, raw.decode("latin-1"))
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, plaintext)  # literal flags.txt line
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "xor_single")
    row_pat = next(r for r in results_pat if r["strategy"] == "xor_single")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"


# ---------------------------------------------------------------------------
# Classical: vigenere + xor_repeating: trap rules enforced: letters-only
# column statistics over mixed alpha/punctuation text, non-repeating
# fixture prose, multiples accepted then reduced to the primitive period.
# ---------------------------------------------------------------------------


def test_attack_vigenere_recovers_the_key_and_the_full_plaintext() -> None:
    text, key, plaintext = _make_vigenere()
    assert any(not ch.isalpha() for ch in plaintext)  # the mixed-alphabet trap rule
    view = build_view(text.encode("latin-1"), text)
    row = attack_vigenere(text.encode("latin-1"), view, {})
    assert row["strategy"] == "vigenere"
    assert row["ok"] is True
    assert row["params"] == {"key": key, "keylen": len(key)}
    assert row["flag"] == plaintext  # byte-exact including punctuation
    assert "Kasiski votes (cross-check only)" in row["detail"]


def test_attack_vigenere_refuses_tiny_input_honestly() -> None:
    view = build_view(b"abc def ghi", "abc def ghi")
    row = attack_vigenere(b"abc def ghi", view, {})
    assert row["ok"] is False
    assert "too few letters" in row["detail"]


def test_attack_vigenere_fails_honestly_when_no_keylength_solves() -> None:
    # Uniform letters: the IC table never clears the English-like column
    # floor, so the candidate list is empty and the honest failure row
    # names the floors and the Kasiski cross-check.
    text = "qwertyuiopasdfghjklzxcvbnm" * 4
    view = build_view(text.encode(), text)
    row = attack_vigenere(text.encode(), view, {})
    assert row["ok"] is False
    assert "no keylength" in row["detail"]
    assert "Kasiski votes" in row["detail"]


def test_attack_vigenere_caps_candidates_on_thin_samples() -> None:
    # A sample too thin for the long candidate keylengths stops the IC
    # table early (klen * 8 > letters). A thin 6-key ciphertext yields
    # flat column ICs under the floor, so the honest failure row answers.
    text = _vigenere_encrypt(_VIGENERE_PLAINTEXT[:60], "quartz")
    view = build_view(text.encode("latin-1"), text)
    letters = sum(1 for ch in text if ch.isalpha())
    assert 40 <= letters < 128  # klen 16*8 = 128 exceeds the sample
    row = attack_vigenere(text.encode("latin-1"), view, {})
    assert row["strategy"] == "vigenere"
    assert row["ok"] is False
    assert "no keylength" in row["detail"]


def test_attack_xor_repeating_recovers_plaintext_and_the_primitive_period() -> None:
    raw, plaintext, key = _make_xor_repeating(klen=7)
    view = build_view(raw, raw.decode("latin-1"))
    row = attack_xor_repeating(raw, view, {})
    assert row["strategy"] == "xor_repeating"
    assert row["ok"] is True
    assert row["params"]["key"] == key.decode("ascii")
    assert row["params"]["keylen"] == 7  # the primitive period, not 14/21/35
    assert row["flag"] == plaintext
    assert "primitive period 7" in row["detail"]


def test_attack_xor_repeating_refuses_tiny_input_honestly() -> None:
    view = build_view(b"\x01\x02\x03", "\x01\x02\x03")
    row = attack_xor_repeating(b"\x01\x02\x03", view, {})
    assert row["ok"] is False
    assert "too short" in row["detail"]


def test_attack_xor_repeating_exhausts_honestly_on_random_bytes() -> None:
    raw = random.Random(31055).randbytes(512)
    view = build_view(raw, raw.decode("latin-1"))
    row = attack_xor_repeating(raw, view, {})
    assert row["ok"] is False
    assert "no Hamming-ranked keysize" in row["detail"]


def test_plan_ranks_vigenere_on_polyalphabetic_text_and_not_on_english_prose() -> None:
    text, _key, _plaintext = _make_vigenere()
    plans = plan(build_view(text.encode("latin-1"), text))
    assert plans[0]["name"] == "vigenere"
    assert plans[0]["score"] == 70
    # Negative fixture: plain English prose sits far ABOVE the polyalphabetic
    # band: no vigenere row (caesar 65 leads instead).
    english_text, _shift, _pt = _make_caesar()
    english_plans = plan(build_view(english_text.encode("latin-1"), english_text))
    assert all(p["name"] != "vigenere" for p in english_plans)
    assert english_plans[0]["name"] == "caesar"


def test_plan_vigenere_gate_stays_silent_without_length_dependence() -> None:
    # In-band IC but no periodic structure: a seeded shuffle of a flat letter
    # multiset puts the whole-text IC in the polyalphabetic band while every
    # candidate keylength's column IC stays flat, the length-dependence arm
    # refuses. (A REPEATED block would be periodic and strided columns would
    # legitimately rank: the non-repeating fixture rule again.)
    chars = list("abcdefghijklmnopqrst" * 4 + "uvwxyz" * 10)
    random.Random(31057).shuffle(chars)
    text = "".join(chars)
    view = build_view(text.encode(), text)
    assert 0.038 <= view.text_stats.index_of_coincidence <= 0.054
    assert all(p["name"] != "vigenere" for p in plan(view))


def test_plan_ranks_xor_repeating_on_periodic_bytes_and_not_on_random_bytes() -> None:
    raw, _plaintext, _key = _make_xor_repeating(klen=7)
    plans = plan(build_view(raw, raw.decode("latin-1")))
    repeating = next(p for p in plans if p["name"] == "xor_repeating")
    assert repeating["score"] == 72
    assert "normalized-Hamming periodicity" in repeating["why"]
    # Negative fixture: random bytes are binary-shaped (xor_single ranks)
    # but carry no periodicity: no xor_repeating row.
    rand = random.Random(31056).randbytes(512)
    rand_plans = plan(build_view(rand, rand.decode("latin-1")))
    assert all(p["name"] != "xor_repeating" for p in rand_plans)
    assert any(p["name"] == "xor_single" for p in rand_plans)


def test_vigenere_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    text, _key, plaintext = _make_vigenere()
    view = build_view(text.encode("latin-1"), text)
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, plaintext)  # literal flags.txt line
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "vigenere")
    row_pat = next(r for r in results_pat if r["strategy"] == "vigenere")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"


def test_xor_repeating_oracle_grading_pair_flips_confidence_without_changing_rows() -> None:
    raw, plaintext, _key = _make_xor_repeating(klen=7)
    view = build_view(raw, raw.decode("latin-1"))
    plans_none, results_none = run_plans(view, None)
    plans_pat, results_pat = run_plans(view, plaintext)  # literal flags.txt line
    assert plans_none == plans_pat
    assert [(r["ok"], r["detail"], r["params"]) for r in results_none] == [
        (r["ok"], r["detail"], r["params"]) for r in results_pat
    ]
    row_none = next(r for r in results_none if r["strategy"] == "xor_repeating")
    row_pat = next(r for r in results_pat if r["strategy"] == "xor_repeating")
    assert row_none["confidence"] == "shape-only"
    assert row_pat["confidence"] == "verified"
