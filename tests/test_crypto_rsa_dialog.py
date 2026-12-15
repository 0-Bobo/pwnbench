from __future__ import annotations

import pytest

from triage_web.crypto import rsa_dialog
from triage_web.crypto.rsa_dialog import (
    MAX_DIGITS,
    MAX_HEX_DIGITS,
    _derive_p_q_from_tiny_n,
    _parse_int,
    compute,
    labelled_values,
    looks_like_prompt,
    merge_values,
    prompt_target,
)

P = 2**61 - 1
Q = 2**89 - 1
E = 65537
N = P * Q
PHI = (P - 1) * (Q - 1)
D = pow(E, -1, PHI)

BANNER = (
    "╔" + "═" * 40 + "╗\n"
    "║         Restless Sooper Army          ║\n"
    "╚" + "═" * 40 + "╝\n"
    "1337\n"
    f"p = {P}\n"
    f"q = {Q}\n"
    f"e = {E}\n"
    "[#] Invia il modulo pubblico (n):"
)


def test_labelled_values_reads_p_q_e_from_the_banner() -> None:
    assert labelled_values(BANNER) == {"p": P, "q": Q, "e": E}


def test_labelled_values_ignores_unlabelled_digits_box_drawing_and_the_prompt_line() -> None:
    values = labelled_values(BANNER)
    assert "n" not in values
    assert 1337 not in values.values()


def test_looks_like_prompt_detects_the_trailing_colon() -> None:
    assert looks_like_prompt(BANNER)
    assert not looks_like_prompt("Corretto!")
    assert not looks_like_prompt("")


def test_prompt_target_resolves_n_from_the_banners_last_line() -> None:
    assert prompt_target(BANNER) == "n"


def test_compute_n_multiplies_p_and_q() -> None:
    assert compute("n", {"p": P, "q": Q, "e": E}) == N


def test_compute_returns_none_for_an_unresolvable_target() -> None:
    assert compute("n", {"p": P}) is None
    assert compute("d", {"q": Q}) is None


# ---------------------------------------------------------------------------
# Task 2: full dialog: keyword table, derivations, continuation, hostile input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "target"),
    [
        ("[#] Invia il modulo pubblico (n):", "n"),
        ("Send the totient phi(n):", "phi"),
        ("Invia phi(n):", "phi"),
        ("Invia l'esponente privato (d):", "d"),
        ("Send the private exponent:", "d"),
        ("Invia il messaggio cifrato (c):", "c"),
        ("Send the ciphertext:", "c"),
        ("Invia il messaggio decifrato (m):", "m"),
        ("Send the plaintext:", "m"),
        ("Invia il fattore primo (p):", "p"),
        ("(q):", "q"),
    ],
)
def test_prompt_target_recognises_italian_and_english_prompts(line: str, target: str) -> None:
    assert prompt_target(line) == target


@pytest.mark.parametrize(
    "line",
    [
        "Decifra il testo cifrato (c) e invia il messaggio (m):",
        "Corretto!",
        "",
        "Hai 30 secondi",
    ],
)
def test_prompt_target_returns_none_for_ambiguous_or_non_prompt_lines(line: str) -> None:
    assert prompt_target(line) is None


def test_compute_derives_phi_and_d_from_p_q_e() -> None:
    values = {"p": P, "q": Q, "e": E}
    assert compute("phi", values) == PHI
    assert compute("d", values) == D


def test_compute_derives_q_from_n_and_p_and_p_from_n_and_q() -> None:
    assert compute("q", {"n": N, "p": P}) == Q
    assert compute("p", {"n": N, "q": Q}) == P


def test_compute_derives_p_and_q_from_n_and_phi_in_either_order() -> None:
    assert compute("p", {"n": N, "phi": PHI}) == P
    assert compute("q", {"n": N, "phi": PHI}) == Q
    assert compute("p", {"phi": PHI, "n": N}) == P


def test_compute_factors_a_tiny_n_with_no_other_input() -> None:
    p, q = 104723, 104729
    n = p * q
    assert compute("p", {"n": n}) == p
    assert compute("q", {"n": n}) == q


def test_compute_returns_none_for_a_large_n_with_no_other_input() -> None:
    assert compute("p", {"n": N}) is None


def test_compute_c_and_m_round_trip() -> None:
    m = 123456789
    c = pow(m, E, N)
    assert compute("c", {"p": P, "q": Q, "e": E, "m": m}) == c
    assert compute("m", {"p": P, "q": Q, "e": E, "c": c}) == m


def test_compute_returns_none_when_gcd_e_phi_is_not_1() -> None:
    assert compute("d", {"phi": 10, "e": 4}) is None


def test_compute_refuses_a_result_over_8192_bits() -> None:
    big_p = (1 << 4100) | 1
    big_q = (1 << 4100) | 3
    assert compute("n", {"p": big_p, "q": big_q}) is None


def test_labelled_values_drops_a_digit_run_over_max_digits() -> None:
    too_long = "9" * 2468
    assert labelled_values(f"n = {too_long}") == {}


def test_labelled_values_reads_hex() -> None:
    assert labelled_values("e = 0x10001") == {"e": 0x10001}


def test_labelled_values_ignores_oversize_lines_and_lines_past_512() -> None:
    oversize = "p = " + "1" * 100_000
    many_lines = "\n".join(f"junk {i}" for i in range(600)) + "\nq = 17"
    assert labelled_values(oversize) == {}
    assert labelled_values(many_lines) == {}


def test_labelled_values_parses_ansi_wrapped_lines() -> None:
    assert labelled_values("\x1b[32mp = 17\x1b[0m") == {"p": 17}


def test_labelled_values_ignores_unlabelled_numbers() -> None:
    assert labelled_values("1234567890") == {}


def test_merge_values_resets_stale_values_when_n_p_or_q_changes() -> None:
    old = {"p": P, "q": Q, "n": N, "e": E}
    new = {"n": N + 2}
    merged = merge_values(old, new)
    assert merged == {"n": N + 2}


def test_merge_values_clears_a_stored_p_that_does_not_divide_a_new_n() -> None:
    old = {"p": P, "e": E}
    new = {"n": N + 2}
    merged = merge_values(old, new)
    assert "p" not in merged
    assert merged["n"] == N + 2


def test_merge_values_keeps_p_q_e_when_a_new_c_or_m_arrives() -> None:
    old = {"p": P, "q": Q, "n": N, "e": E}
    merged = merge_values(old, {"c": 1234})
    assert merged == {"p": P, "q": Q, "n": N, "e": E, "c": 1234}


def test_merge_values_accumulates_without_conflict() -> None:
    assert merge_values({"p": P}, {"q": Q}) == {"p": P, "q": Q}


# ---------------------------------------------------------------------------
# Task 4 - wording observed on the live service, synthetic numbers
# ---------------------------------------------------------------------------

SENTENCE_BANNER = (
    "+--------------------------------------------+\n"
    "|     Benvenuto al RESTLESS SOOPER ARMY!     |\n"
    "|                                            |\n"
    "| Per essere reclutato nel leggendario RSA   |\n"
    "| devi conoscere bene il crittosistema RSA   |\n"
    "+--------------------------------------------+\n"
    "\n"
    f"Questo è un fattore primo (p): {P}\n"
    f"Questo è l'altro fattore primo (q): {Q}\n"
    f"Questo è l'esponente pubblico (e): {E}\n"
    "\n"
    "[#] Invia il modulo pubblico (n): "
)


def test_labelled_values_reads_a_value_embedded_in_a_sentence_ending_in_a_parenthesised_symbol() -> None:
    assert labelled_values(SENTENCE_BANNER) == {"p": P, "q": Q, "e": E}


def test_prompt_target_on_the_sentence_banner_is_n() -> None:
    assert prompt_target(SENTENCE_BANNER) == "n"


def test_compute_n_from_the_sentence_banner_values() -> None:
    assert compute("n", labelled_values(SENTENCE_BANNER)) == N


# ---------------------------------------------------------------------------
# Coverage-closing unit tests
# ---------------------------------------------------------------------------


def test_parse_int_rejects_a_hex_value_over_the_digit_cap() -> None:
    assert _parse_int("0x" + "f" * (MAX_HEX_DIGITS + 1)) is None


def test_parse_int_rejects_a_decimal_value_over_the_digit_cap() -> None:
    assert _parse_int("1" * (MAX_DIGITS + 1)) is None


def test_parse_int_rejects_a_value_within_the_digit_cap_but_over_the_bit_cap() -> None:
    assert _parse_int("9" * MAX_DIGITS) is None


def test_labelled_values_normalises_a_phi_n_label_line() -> None:
    assert labelled_values("phi(n): 999") == {"phi": 999}


def test_labelled_values_skips_a_line_whose_value_the_parser_rejects(monkeypatch) -> None:
    monkeypatch.setattr(rsa_dialog, "_parse_int", lambda _text: None)
    assert labelled_values("p: 123") == {}


def test_derive_p_q_from_tiny_n_leaves_p_q_unset_when_factor_int_cannot_fully_factor(monkeypatch) -> None:
    monkeypatch.setattr(rsa_dialog, "factor_int", lambda _n: ({}, 999))
    v = {"n": 100}
    _derive_p_q_from_tiny_n(v)
    assert "p" not in v


def test_compute_p_is_none_when_n_and_phi_give_a_negative_discriminant() -> None:
    assert compute("p", {"n": 100, "phi": 100}) is None


def test_compute_p_is_none_when_n_and_phi_give_a_non_square_discriminant() -> None:
    assert compute("p", {"n": 100, "phi": 1}) is None


def test_compute_returns_none_for_an_unhandled_target() -> None:
    assert compute("bogus", {}) is None


def test_compute_returns_none_when_the_modulus_is_zero() -> None:
    assert compute("c", {"m": 5, "e": 3, "n": 0}) is None
