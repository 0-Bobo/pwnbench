"""Classical profile classify(): IC, caps, per-profile expectations, source pins."""

from __future__ import annotations

import base64
import importlib
import importlib.util
import math
import re

import pytest
from _crypto_helpers import _PKG_DIR

from triage_web import crypto
from triage_web.crypto import classify
from triage_web.crypto.classify import (
    ChallengeView,
    _decode_b64_token,
    _decode_hex_token,
    _int_root_exact,
    _parse_int_token,
    build_view,
)

# ---------------------------------------------------------------------------
# HAS_SYMPY flag + caps: env-overridable consts, measured defaults
# ---------------------------------------------------------------------------


def test_has_sympy_is_true_in_this_venv() -> None:
    # sympy 1.14.0 is present via angr; the flag is a
    # plain bool either way: the HAS_SYMPY=False degradation tests live in
    # test_lattice.py and test_lattice_attacks.py.
    assert crypto.HAS_SYMPY is True


def test_sympy_probe_survives_find_spec_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(name: str) -> object:
        raise ImportError("blocked by the test")

    monkeypatch.setattr(importlib.util, "find_spec", _boom)
    assert crypto._sympy_available() is False


def test_cap_defaults_match_the_research_measured_numbers() -> None:
    # Every default is a measured number, not a guess, they are load-bearing budgets.
    assert crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES == 1048576
    assert crypto.TRIAGE_CRYPTO_FACTOR_MAX_BITS == 64
    assert crypto.TRIAGE_CRYPTO_FERMAT_MAX_ITERS == 1000000
    assert crypto.TRIAGE_CRYPTO_RHO_MAX_ITERS == 4194304
    assert crypto.TRIAGE_CRYPTO_LLL_MAX_DIM == 32
    assert crypto.TRIAGE_CRYPTO_MT_MAX_SEED == 1048576
    assert crypto.TRIAGE_CRYPTO_SMALL_E_WINDOW == 65536
    assert crypto.TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S == 10
    # The hard non-env parse cap.
    assert crypto.PARSE_INT_MAX_BITS == 8192


@pytest.mark.parametrize(
    ("env_var", "attr", "raw"),
    [
        ("TRIAGE_CRYPTO_MAX_INPUT_BYTES", "TRIAGE_CRYPTO_MAX_INPUT_BYTES", "4096"),
        ("TRIAGE_CRYPTO_FACTOR_MAX_BITS", "TRIAGE_CRYPTO_FACTOR_MAX_BITS", "48"),
        ("TRIAGE_CRYPTO_FERMAT_MAX_ITERS", "TRIAGE_CRYPTO_FERMAT_MAX_ITERS", "77"),
        ("TRIAGE_CRYPTO_RHO_MAX_ITERS", "TRIAGE_CRYPTO_RHO_MAX_ITERS", "1024"),
        ("TRIAGE_CRYPTO_LLL_MAX_DIM", "TRIAGE_CRYPTO_LLL_MAX_DIM", "16"),
        ("TRIAGE_CRYPTO_MT_MAX_SEED", "TRIAGE_CRYPTO_MT_MAX_SEED", "65536"),
        ("TRIAGE_CRYPTO_SMALL_E_WINDOW", "TRIAGE_CRYPTO_SMALL_E_WINDOW", "512"),
        ("TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S", "TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S", "3"),
    ],
)
def test_every_cap_const_reads_its_env_var(env_var: str, attr: str, raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # The pcap cap-test shape: env var set → module re-reads it at import.
    # The final reload (env deleted) restores the defaults for the rest of
    # the session so no other test observes the override.
    monkeypatch.setenv(env_var, raw)
    importlib.reload(crypto)
    try:
        assert getattr(crypto, attr) == int(raw)
    finally:
        monkeypatch.delenv(env_var, raising=False)
        importlib.reload(crypto)


# ---------------------------------------------------------------------------
# Classify: labeled ints, triples, family gates (the classify scan order)
# ---------------------------------------------------------------------------


def _make_rsa_small_e_text() -> tuple[str, int, int, int, int]:
    """The canonical CTF RSA small-e handout: n=/e=3/c= with m^3 > N (the
    wrap case: c is a residue, the exact root lives at c + i·N)."""
    p, q = 997, 1031
    n = p * q
    m = 12345678
    c = pow(m, 3, n)
    text = f"RSA small-e task\nn = {n}\ne = 3\nc = {c}\n"
    return text, n, 3, c, m


def test_canonical_rsa_handout_extracts_the_triple() -> None:
    text, n, e, c, _m = _make_rsa_small_e_text()
    view = build_view(b"", text)
    assert view.ints["n"] == n
    assert view.ints["e"] == e
    assert view.ints["c"] == c
    assert len(view.triples) == 1
    triple = view.triples[0]
    assert (triple.n, triple.e, triple.c) == (n, e, c)
    assert any(sig.startswith("small_e:") for sig in view.signals)
    assert view.families == ("rsa",)
    assert view.ignored == ()


def test_labeled_ints_accept_0x_hex_and_plain_colon_forms() -> None:
    text = "n: 0xdeadbeef\ne=65537\nc = 42"
    view = build_view(b"", text)
    assert view.ints["n"] == 0xDEADBEEF
    assert view.ints["e"] == 65537
    assert view.ints["c"] == 42


def test_duplicate_labels_keep_every_occurrence_for_pairing() -> None:
    n = 997 * 1031
    text = f"n = {n}\nn = {n + 1}\ne = 3\nc = 5"
    view = build_view(b"", text)
    assert view.ints["n"] == n + 1  # last value wins in the dict
    # The triple pairs c with the n occurrence nearest before it.
    assert view.triples[0].n == n + 1
    assert view.triples[0].e == 3


def test_two_triples_sharing_n_signal_common_modulus() -> None:
    n = 997 * 1031
    m = 424242
    e1, e2 = 7, 11
    assert math.gcd(e1, e2) == 1
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    text = f"common modulus\nn = {n}\ne1 = {e1}\nc1 = {c1}\ne2 = {e2}\nc2 = {c2}\n"
    view = build_view(b"", text)
    assert len(view.triples) == 2
    assert all(t.n == n for t in view.triples)
    assert any(sig.startswith("common_modulus:") for sig in view.signals)
    assert "rsa" in view.families


def test_three_broadcasts_with_distinct_n_signal_hastad() -> None:
    moduli = [1013 * 1019, 1033 * 1039, 1051 * 1063]
    m = 987654
    cs = [pow(m, 3, n) for n in moduli]
    text = (
        "hastad broadcast\ne = 3\n"
        + "\n".join(f"n{i + 1} = {n}\nc{i + 1} = {c}" for i, (n, c) in enumerate(zip(moduli, cs, strict=True)))
        + "\n"
    )
    view = build_view(b"", text)
    assert len(view.triples) == 3
    assert {t.n for t in view.triples} == set(moduli)
    assert any(sig.startswith("hastad_broadcast:") for sig in view.signals)
    assert "rsa" in view.families


def test_wiener_shaped_2048_bit_triple_computes_the_integer_bound() -> None:
    # The live-caught pitfall: float N**0.25 raises OverflowError at
    # 2048-bit: the bound must be math.isqrt(math.isqrt(N)) // 3.
    n = (1 << 2047) | 0x1FD3  # odd 2048-bit modulus (classification only)
    e = 1 << 500  # far under N^(1/4)/3 ≈ 2^511.4
    c = (1 << 1000) | 0xBEEF
    text = f"wiener task\nn = {n}\ne = {e}\nc = {c}\n"
    view = build_view(b"", text)  # must not raise
    assert len(view.triples) == 1
    assert any(sig.startswith("wiener:") for sig in view.signals)
    # The gate math itself, restated: the integer bound holds for this e.
    bound = math.isqrt(math.isqrt(n)) // 3
    assert view.triples[0].e < bound


def test_small_e_no_wrap_shape_when_c_is_a_perfect_power() -> None:
    m = 12345
    c = m**3  # m^3 < N: c IS the exact cube, the root solves directly
    n = 10**15
    text = f"no wrap\nn = {n}\ne = 3\nc = {c}\n"
    view = build_view(b"", text)
    assert any("no-wrap shape" in sig for sig in view.signals if sig.startswith("small_e:"))


def test_tiny_n_stays_below_the_wiener_gate() -> None:
    # n=97: isqrt(isqrt(97))//3 == 1, so e=3 does NOT pass the gate, the
    # negative arm of the wiener condition.
    text = "n = 97\ne = 3\nc = 1\n"
    view = build_view(b"", text)
    assert not any(sig.startswith("wiener:") for sig in view.signals)
    assert any("no-wrap shape" in sig for sig in view.signals if sig.startswith("small_e:"))


def test_c_without_a_preceding_n_builds_no_triple() -> None:
    view = build_view(b"", "orphan ciphertext\nc = 12345\ne = 3\n")
    assert view.triples == ()
    assert view.ints["c"] == 12345


def test_oversized_8193_bit_int_is_ignored_and_the_8192_bit_one_parses() -> None:
    ok_value = 2**8191  # exactly 8192 bits, parses
    too_big = 2**8192  # 8193 bits: ignored
    text = f"n = {ok_value}\nc = {too_big}\n"
    view = build_view(b"", text)
    assert view.ints["n"] == ok_value
    assert "c" not in view.ints
    assert any("8193-bit integer exceeds the 8192-bit parse cap" in entry for entry in view.ignored)


def test_10mb_class_digit_runs_are_refused_before_conversion() -> None:
    # The DoS guard: the conservative digit-length guard refuses
    # grossly oversized runs BEFORE int() so they never become bigints.
    dec = "n = " + "9" * 3000 + "\n"
    hexrun = "e = 0x" + "f" * 2100 + "\n"
    view = build_view(b"", dec + hexrun)
    assert "n" not in view.ints and "e" not in view.ints
    assert any("3000-digit run exceeds" in entry for entry in view.ignored)
    assert any("2100-hex-digit run exceeds" in entry for entry in view.ignored)


def test_malformed_label_lands_in_ignored_never_raises() -> None:
    view = build_view(b"", "n = garbage here\ne = ;\nc = (bad)\n")
    assert "n" not in view.ints
    assert any("unparseable value" in entry for entry in view.ignored)
    assert any("unparseable" in entry for entry in view.ignored)


def test_parse_int_token_direct_boundaries() -> None:
    ignored: list[str] = []
    assert _parse_int_token("n", "0xff", ignored) == 255
    assert _parse_int_token("n", "0XAB", ignored) == 171
    assert _parse_int_token("n", "123.", ignored) == 123  # trailing punctuation stripped
    assert _parse_int_token("n", "-5", ignored) is None
    assert _parse_int_token("n", "0xzz", ignored) is None  # unparseable hex
    assert len(ignored) == 2


def test_int_root_exact_rejects_negative_radicands_and_non_positive_index() -> None:
    with pytest.raises(ValueError):
        _int_root_exact(-1, 3)
    with pytest.raises(ValueError):
        _int_root_exact(8, 0)


# ---------------------------------------------------------------------------
# Classify: bare integers, PEM, encoded blobs, text stats, structure
# ---------------------------------------------------------------------------


def test_bare_int_fallback_largest_becomes_the_modulus() -> None:
    small = 0xABCDEF123456789A  # 64 bits
    large = (1 << 68) | 0x12345  # 69 bits, the largest
    text = f"unlabeled handout {small} and {hex(large)} tail"
    view = build_view(b"", text)
    assert view.bare_ints == (small, large)
    assert len(view.triples) == 1
    assert view.triples[0].n == large
    assert view.triples[0].c == small
    assert view.triples[0].e == 0  # the exponent is never guessed
    assert any(sig.startswith("bare large integers:") for sig in view.signals)
    # No rsa-family signal without an exponent (the letters here only make
    # the classical family fire).
    assert "rsa" not in view.families


def test_single_bare_int_stays_a_candidate_without_a_triple() -> None:
    value = 0xABCDEF123456789A
    view = build_view(b"", f"lone modulus {hex(value)}")
    assert view.bare_ints == (value,)
    assert view.triples == ()
    assert any(sig.startswith("bare large integers:") for sig in view.signals)


def test_labeled_triples_take_precedence_over_bare_fallback() -> None:
    text, n, _e, c, _m = _make_rsa_small_e_text()
    text = text + f"{0xABCDEF123456789A}\n"
    view = build_view(b"", text)
    assert len(view.triples) == 1  # the labeled triple, not the bare guess
    assert view.triples[0].n == n
    assert view.triples[0].c == c
    assert not any(sig.startswith("bare large integers:") for sig in view.signals)


def test_pem_block_is_surfaced_as_a_label_only_signal() -> None:
    text = "-----BEGIN PUBLIC KEY-----\nMIIBxyz\n-----END PUBLIC KEY-----\n"
    view = build_view(b"", text)
    assert view.pem_blocks == ("PUBLIC KEY",)
    assert any(sig.startswith("pem: PUBLIC KEY") for sig in view.signals)
    assert "pem" in view.families


def test_mismatched_pem_block_lands_in_ignored() -> None:
    view = build_view(b"", "-----BEGIN PRIVATE KEY-----\nno end marker here\n")
    assert view.pem_blocks == ()
    assert any("BEGIN PRIVATE KEY without a matching END" in entry for entry in view.ignored)


def test_base64_blob_decodes_and_its_flag_shape_is_seen() -> None:
    token = base64.b64encode(b"flag{b64_layer_recovered}").decode()
    view = build_view(b"", f"blob {token} end\n")
    assert any("base64: token decoded" in sig for sig in view.signals)
    assert view.flag_shaped is True


def test_hex_run_decodes_and_reclassifies() -> None:
    token = b"FLAG{hex_layer}".hex()  # 30-char even-length run
    view = build_view(b"", f"blob {token} end\n")
    assert any("hex: run decoded" in sig for sig in view.signals)
    assert view.flag_shaped is True


def test_junk_b64_and_hex_tokens_land_in_ignored_via_the_scan() -> None:
    odd_b64 = "abcdefghijklmnopq"  # 17 chars, % 4 != 0
    odd_hex = "a" * 21  # odd length
    view = build_view(b"", f"{odd_b64} {odd_hex}\n")
    assert any("base64:" in entry for entry in view.ignored)
    assert any("hex:" in entry for entry in view.ignored)


def test_decode_gates_reject_hostile_tokens_directly() -> None:
    # The pcap helper-direct shape: the strict
    # gates are unit-tested with crafted tokens beyond what the scan
    # regex can produce.
    assert _decode_b64_token("abcdefghijklmnopqr") is None  # 18 chars, % 4 != 0
    assert _decode_b64_token("AbCd1234") is None  # decodes under 8 bytes
    assert _decode_b64_token("AAAA*AAAA*AAAA*AAAAA") is None  # binascii.Error
    assert _decode_b64_token(base64.b64encode(b"flag{ok_blob}").decode()) == b"flag{ok_blob}"
    assert _decode_hex_token("a" * 21) is None  # odd length
    assert _decode_hex_token("deadbeef0011") is None  # 6 bytes < 8 floor
    assert _decode_hex_token("zz") is None  # fromhex ValueError
    assert _decode_hex_token("deadbeef00112233") == bytes.fromhex("deadbeef00112233")


def test_known_fixture_ic_is_exact_on_the_letters_only_sequence() -> None:
    view = build_view(b"", "abab")
    assert view.text_stats.letters == 4
    assert view.text_stats.index_of_coincidence == pytest.approx(1 / 3)
    assert view.text_stats.ic_deviation == pytest.approx(1 / 3 - classify.ENGLISH_IC)


def test_single_letter_text_has_zero_ic() -> None:
    view = build_view(b"", "a")
    assert view.text_stats.letters == 1
    assert view.text_stats.index_of_coincidence == 0.0


def test_empty_input_yields_an_honest_empty_view() -> None:
    view = build_view(b"", "")
    assert view.ints == {}
    assert view.triples == ()
    assert view.bare_ints == ()
    assert view.signals == ()
    assert view.families == ()
    assert view.text_stats.letters == 0
    assert view.text_stats.printable_ratio == 0.0
    assert view.flag_shaped is False


def test_english_like_prose_carries_the_classical_profile() -> None:
    # A deterministic English-frequency letter pool (L=117, IC ≈ 0.0581):
    # fires the classical text signal AND the near-English IC branch.
    pool = (
        "e" * 15
        + "t" * 11
        + "a" * 9
        + "o" * 9
        + "i" * 8
        + "n" * 8
        + "s" * 7
        + "h" * 7
        + "r" * 7
        + "d" * 5
        + "l" * 5
        + "c" * 4
        + "u" * 4
        + "m" * 3
        + "w" * 3
        + "f" * 2
        + "g" * 2
        + "y" * 2
        + "p" * 2
        + "b" * 2
        + "v"
        + "k"
    )
    view = build_view(b"", pool)
    assert view.text_stats.letters == 117
    assert abs(view.text_stats.ic_deviation) < 0.012
    assert any(sig.startswith("text:") for sig in view.signals)
    assert any("IC near English" in sig for sig in view.signals)
    assert "classical" in view.families


def test_uniform_letters_stay_far_from_the_english_profile() -> None:
    view = build_view(b"", "qwertyuiopasdfghjklzxcvbnm" * 3)
    assert not any("IC near English" in sig for sig in view.signals)
    assert any(sig.startswith("text:") for sig in view.signals)
    assert "classical" in view.families


def test_mt19937_structure_signal_fires_on_small_outputs_plus_hint_words() -> None:
    text = "n1 = 12345\nn2 = 67890\nhint: seed random mt19937 output\n"
    view = build_view(b"", text)
    assert view.structure.mt19937 is True
    assert view.structure.mt_outputs == (12345, 67890)
    assert any(sig.startswith("mt19937:") for sig in view.signals)
    assert "prng" in view.families


def test_knapsack_structure_signal_computes_the_density() -> None:
    text = "weights [2, 3, 5, 7, 11, 13, 17, 19]\nsum = 79\n"
    view = build_view(b"", text)
    assert view.structure.knapsack is True
    assert view.structure.weights == (2, 3, 5, 7, 11, 13, 17, 19)
    assert view.structure.target_sum == 79
    assert view.structure.knapsack_density == pytest.approx(8 / math.log2(19))
    assert any(sig.startswith("knapsack:") for sig in view.signals)
    assert "lattice" in view.families


def test_knapsack_density_is_honest_when_uncomputable() -> None:
    view = build_view(b"", "weights [1, 1, 1, 1, 1, 1, 1, 1]\nsum = 8\n")
    assert view.structure.knapsack is True
    assert view.structure.knapsack_density is None
    assert any("(density n/a)" in sig for sig in view.signals)


def test_hnp_structure_signal_counts_the_residue_pairs() -> None:
    text = "t1 = 5\na1 = 3\nt2 = 9\na2 = 7\n"
    view = build_view(b"", text)
    assert view.structure.hnp is True
    assert view.structure.hnp_pairs == 2
    assert any(sig.startswith("hnp:") for sig in view.signals)
    assert "lattice" in view.families


def test_hostile_text_classifies_without_running_anything() -> None:
    # A paste carrying payload-shaped text must classify (ranked
    # view out) and must not execute anything, the parse-never-execute
    # rule. The tokens below are inert data to build_view.
    text = (
        "().__class__   import os   __import__('os')   [1,2,3]\nn = (bad)\nflag{shaped_but_inert}\n" + "A" * 30 + "\n"
    )
    view = build_view(b"", text)
    assert isinstance(view, ChallengeView)  # never raised
    assert view.flag_shaped is True
    assert any("unparseable value" in entry for entry in view.ignored)


# ---------------------------------------------------------------------------
# Source pins: parse-never-execute + lazy heavy deps
# ---------------------------------------------------------------------------


_FORBIDDEN_CALL_RE = re.compile(r"\b(?:eval|exec|(?<!re\.)compile)\s*\(")
# Bare-token greps: the call-shaped regex above lets prose like "never
# executed" stay; these spellings are banned as substrings.
_FORBIDDEN_BARE_TOKENS = (
    "subprocess",
    "os.system",
    "popen",
    "__import__",
    "fpylll",
    "from scripts",
    "import scripts",
)


def test_parse_never_execute_and_lazy_dependency_source_pins() -> None:
    # Mechanical pin over every triage_web/crypto/*.py source (the
    # test_archives.py import-pin shape): challenge text is parsed as
    # data only: no dynamic-execution primitive, no process spawning,
    # no external tool, and heavy deps stay lazy (sympy inside strategy
    # functions only; the fast-path lattice library never appears).
    for py in sorted(_PKG_DIR.glob("*.py")):
        src = py.read_text(encoding="utf-8")
        assert not _FORBIDDEN_CALL_RE.search(src), f"{py.name}: dynamic-execution token present"
        for token in _FORBIDDEN_BARE_TOKENS:
            assert token not in src, f"{py.name}: forbidden token {token!r} present"
        assert not re.search(r"^(?:import sympy|from sympy)\b", src, re.M), (
            f"{py.name}: module-level sympy import (the 342 ms lazy-import rule)"
        )
        assert "fastapi" not in src.lower(), f"{py.name}: the package stays FastAPI-free"
