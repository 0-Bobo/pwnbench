"""Attack strategies for the Crypto tab: one function per attack.

stdlib-pure integer/text math. Heavy deps enter ONLY inside run functions,
lazily (sympy's cold import costs a measured 342 ms): the tracer's small-e
attack below is pure stdlib and survives HAS_SYMPY=False; the factorint/LLL
strategies import sympy inside their run functions under the HAS_SYMPY gate.
The shared result-row helper carries the Attempt-plus-params vocabulary
every strategy returns.

The classical attacks implement the measured mechanics exactly: Caesar
scores all 26 shifts by chi-squared against English letter frequencies on
the LETTERS-ONLY sequence, and the XOR brutes score weighted letter
frequency times the printable ratio. Two live-caught statistical traps are
structural here: every column statistic indexes the letters-only sequence
(encryption advances its letter counter only on alpha, so raw-character
slices misalign), and threshold constants are measured values, tunable only
with a failing-fixture justification.
"""

from __future__ import annotations

import itertools
import math
import random
import re
from collections import Counter

from triage_web.crypto import (
    TRIAGE_CRYPTO_FACTOR_MAX_BITS,
    TRIAGE_CRYPTO_FERMAT_MAX_ITERS,
    TRIAGE_CRYPTO_LLL_MAX_DIM,
    TRIAGE_CRYPTO_MT_MAX_SEED,
    TRIAGE_CRYPTO_RHO_MAX_ITERS,
    TRIAGE_CRYPTO_SMALL_E_WINDOW,
    TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S,
    shapes,
)
from triage_web.crypto.classify import _SMALL_E_VALUES, ChallengeView, Triple
from triage_web.crypto.textstats import TOP_BIGRAMS, TOP_TRIGRAMS
from triage_web.crypto.tools_classical import _rail_positions
from triage_web.crypto.wordlists import vocabulary

XOR_MIN_SPACE_RATIO = 0.08

__all__ = [
    "CAESAR_CHI_ACCEPT",
    "CAESAR_IC_BAND",
    "CLASSICAL_MIN_LETTERS",
    "KNAPSACK_DENSITY_BOUND",
    "RSA_STEREO_MAX_BRUTE_BYTES",
    "RSA_STEREO_MAX_MIDDLE_BYTES",
    "STAT_SAMPLE_LETTERS",
    "SUBSTITUTION_CLIMB_SAMPLE",
    "SUBSTITUTION_CLIMB_SWEEPS",
    "TRANSPOSITION_BIGRAM_CEIL",
    "TRANSPOSITION_MAX_KEYLEN",
    "TRANSPOSITION_MAX_RAILS",
    "TRIAGE_CRYPTO_FACTOR_MAX_BITS",
    "TRIAGE_CRYPTO_FERMAT_MAX_ITERS",
    "TRIAGE_CRYPTO_LLL_MAX_DIM",
    "TRIAGE_CRYPTO_MT_MAX_SEED",
    "TRIAGE_CRYPTO_RHO_MAX_ITERS",
    "TRIAGE_CRYPTO_SMALL_E_WINDOW",
    "TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S",
    "VIGENERE_CHI_ACCEPT",
    "VIGENERE_COLUMN_IC_FLOOR",
    "VIGENERE_IC_BAND_HI",
    "VIGENERE_IC_BAND_LO",
    "VIGENERE_MAX_KEYLEN",
    "VIGENERE_MIN_LETTERS",
    "WIENER_MAX_CANDIDATES",
    "XOR_MIN_BYTES",
    "XOR_PRINTABLE_FLOOR",
    "XOR_REPEATING_HAMMING_MAX",
    "XOR_REPEATING_MAX_KEYLEN",
    "XOR_REPEATING_MIN_BYTES",
    "XOR_SAMPLE_BYTES",
    "attack_caesar",
    "attack_common_modulus",
    "attack_hastad_broadcast",
    "attack_hnp_lll",
    "attack_knapsack_lll",
    "attack_mt19937_seed",
    "attack_rsa_batch_gcd",
    "attack_rsa_known_high_bits",
    "attack_rsa_small_e",
    "attack_rsa_stereotyped",
    "attack_substitution_auto",
    "attack_transposition_auto",
    "attack_vigenere",
    "attack_wiener",
    "attack_xor_repeating",
    "attack_xor_single",
    "binary_shaped",
    "byte_material",
    "integer_nthroot",
    "result_row",
]

# ---------------------------------------------------------------------------
# Classical statistics: the measured constants and scorers.
# ---------------------------------------------------------------------------

# English monogram frequencies (percent): the standard table every
# classical scorer below ranks against.
_ENGLISH_FREQ: dict[str, float] = {
    "a": 8.167,
    "b": 1.492,
    "c": 2.782,
    "d": 4.253,
    "e": 12.702,
    "f": 2.228,
    "g": 2.015,
    "h": 6.094,
    "i": 6.966,
    "j": 0.153,
    "k": 0.772,
    "l": 4.025,
    "m": 2.406,
    "n": 6.749,
    "o": 7.507,
    "p": 1.929,
    "q": 0.095,
    "r": 5.987,
    "s": 6.327,
    "t": 9.056,
    "u": 2.758,
    "v": 0.978,
    "w": 2.360,
    "x": 0.150,
    "y": 1.974,
    "z": 0.074,
}
# Common letters get a flat bonus in the XOR English score ("bonus for
# common letters": the true-key decryption must out-score equal-printable
# garbage, and etaoinshr carry most of English's mass).
_COMMON_LETTERS = frozenset("etaoinshr")

# Threshold constants, measured, module-level by design: algorithm-internal
# statistics, NOT env caps. Caesar/vigenere accept a decryption as English
# when its whole-text chi-squared, normalized per letter, drops under this
# (measured: ~0.06 for true English at the fixture scale, >> 1 for wrong
# shifts: a 40.5 vs 3354.8 separation).
CAESAR_CHI_ACCEPT = 0.6
# Caesar classification band: |IC - ENGLISH_IC| inside this is the "single
# shifted-letter profile" (shift-invariant, so Caesar ciphertext keeps it
# while polyalphabetic text: IC ~0.04: sits far outside).
CAESAR_IC_BAND = 0.012
# Letters-only floor below which no classical statistic is meaningful
# (mirrors classify.py's text-signal threshold).
CLASSICAL_MIN_LETTERS = 20
# Statistical sample caps: the attacks solve their keys on the first N
# letters/bytes and decrypt the full input with the recovered key, the
# 10 s strategy budget is met by construction on 1 MB-class pastes.
STAT_SAMPLE_LETTERS = 8000
XOR_SAMPLE_BYTES = 4096
# Lane C1 classical constants (shared by substitution_auto / transposition_auto
# and the caesar identity guard).

# Hill-climb budget: many short annealing walks (the explorer - basin
# diversity) with only the top walks polished (the finisher - each full
# sweep is 325 evaluations per round). 12 x 4000 walk steps cost about as
# much as 3 x 16000 but cover 12 basins instead of 3, and a 600-letter
# sample keeps the whole run inside the 10 s strategy budget.
SUBSTITUTION_CLIMB_SAMPLE = 600
SUBSTITUTION_ANNEAL_ITERS = 4000
SUBSTITUTION_ANNEAL_SEED = 0xC1FF
SUBSTITUTION_ANNEAL_STRIDE = 7919
SUBSTITUTION_ANNEAL_RESTARTS = 16
SUBSTITUTION_ANNEAL_POLISH_TOP = 2
SUBSTITUTION_CLIMB_SWEEPS = 6
# Full-text finisher: swap + 3-cycle sweeps evaluate the FULL handout (word
# evidence orders the last rare-letter cycles) but bounded, each cycle sweep
# is 15600 candidate evaluations. One sweep is the cap: it keeps evaluating
# against the updated key after an accepted rotation, so chained cycles
# resolve inside the same pass (measured on the 2026-keyed fixture).
SUBSTITUTION_FULL_SAMPLE = 2000
SUBSTITUTION_CYCLE_SWEEPS = 1
# Rank-matched initialization order (the substitution_guess setup): cipher
# letters sorted by count pair with English's frequency rank.
_SUB_ENGLISH_ORDER = "etaoinshrdlcumwfgypbvkjxqz"
_ALPHABET26 = "abcdefghijklmnopqrstuvwxyz"
_TOP_BIGRAM_SET = frozenset(b.lower() for b in TOP_BIGRAMS)
_TOP_TRIGRAM_SET = frozenset(t.lower() for t in TOP_TRIGRAMS)
# Structural acceptance floor: share of adjacent decrypted pairs that hit the
# top-bigram list. Measured on ~600-letter prose: correct decryptions land
# 0.44-0.48, wrong orders 0.36, ciphertexts 0.11-0.26 (floor 0.40 sits
# between them). Frequency chi is reported but NEVER gates: a permutation
# cipher's decrypt keeps the unigram profile (rank-matched gibberish scores
# chi ~0.02), so chi cannot separate an English key from a frequency-matched
# wrong one.
CLASSICAL_BIGRAM_FLOOR = 0.40
# Transposition gate ceiling: ciphertexts whose adjacent pairs already hit
# the top-bigram list at prose level are NOT transposed (measured: columnar
# and rail ciphertexts ~0.26, prose 0.45+, keyed-substitution ciphertexts
# ~0.11 - the ceiling sits above the transposed band, below prose).
TRANSPOSITION_BIGRAM_CEIL = 0.32
# Own-top-20 pair share: a relabeled (monoalphabetic) text keeps the pair
# distribution peaked - its own top pairs still carry ~0.32 of adjacency -
# while a rearranged text flattens it (~0.23 measured). Separates the
# substitution profile, whose top-bigram RATE collapses for the same
# reason a transposition's does, from the true layout signature.
TRANSPOSITION_PAIR_PROFILE_FLOOR = 0.28
TRANSPOSITION_SAMPLE_LETTERS = 1200
TRANSPOSITION_MAX_KEYLEN = 12
TRANSPOSITION_MAX_RAILS = 10
# The multiplication half of the affine family: declining atbash/affine
# shapes in the substitution gate costs 312 decryptions of the 600-letter
# climb sample (12 units x 26 shifts), single-digit milliseconds.
_AFFINE_MULTS = (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)
# rsa_stereotyped: unknown tails through 3 printable bytes brute-force,
# 4..8 unknown bytes go through Coppersmith (each length's Howgrave-Graham
# envelope is checked exactly before any LLL work).
RSA_STEREO_MAX_BRUTE_BYTES = 3
RSA_STEREO_MAX_MIDDLE_BYTES = 8
# rsa_known_high_bits: the leak window the beta = 1/2 envelope can reach on
# RSA-sized moduli - shifts smaller than 16 bits are brute territory and
# wider than 256 bits cannot happen for the top half of a prime. The shift
# guess (n_bits/2 - leak_bits) is exact only for a balanced modulus; the
# window covers p drifting one bit across the half mark.
_RSA_LEAK_MIN_SHIFT = 16
_RSA_LEAK_MAX_SHIFT = 256
# XOR acceptance floor: the winning key's decryption must be at least this
# printable, else the honest ok=false row names the floor.
XOR_PRINTABLE_FLOOR = 0.85
# Byte floor below which the XOR attacks refuse outright.
XOR_MIN_BYTES = 8
# Vigenère band: whole-text IC inside [LO, HI] is the polyalphabetic
# profile. Measured on fixtures: klen-5 whole-text IC ~0.049 (true-klen
# columns ~0.071, noise columns ~0.049); English prose ~0.0667 with the
# caesar gate opening above 0.0547: HI = 0.054 keeps the two bands
# disjoint (a tighter ~0.045 upper edge fit a longer fixture and was
# widened with a failing-fixture justification). Column selection treats a
# column IC >= FLOOR as English-like (klen 5 -> 0.0688-0.0713 vs ~0.049
# noise). Length-dependence = at least one candidate keylength's average
# column IC clears the floor: uniform letters never do.
VIGENERE_IC_BAND_LO = 0.038
VIGENERE_IC_BAND_HI = 0.054
VIGENERE_COLUMN_IC_FLOOR = 0.055
VIGENERE_CHI_ACCEPT = CAESAR_CHI_ACCEPT  # same measured whole-text acceptance
VIGENERE_MIN_LETTERS = 40
VIGENERE_MAX_KEYLEN = 16
# Repeating-XOR: normalized Hamming keysizes rank 2..MAX_KEYLEN (multiples
# of the true keylen rank high: acceptance is by decryption, then the key
# is reduced to its primitive period). HAMMING_MAX is the periodicity
# ceiling: the best candidate's bits/byte must be at or under it to rank.
XOR_REPEATING_MIN_BYTES = 64
XOR_REPEATING_MAX_KEYLEN = 40
XOR_REPEATING_HAMMING_MAX = 3.0


def _letters_only(text: str) -> str:
    """The LETTERS-ONLY lowercase sequence: the only valid index for every
    classical column statistic (encryption advances its letter counter only
    on alpha, so raw-character slices misalign and recover garbage keys).
    Same extraction convention as classify's IC."""
    return "".join(ch for ch in text.lower() if "a" <= ch <= "z")


def _chi_squared_normalized(letters: str) -> float:
    """Chi-squared against the English table, normalized per letter, a
    RANKING statistic only (statistical floats never gate correctness, they
    rank candidates). Measured separation on ~700 letters of prose: true
    decryption ~0.06, runner-up shift ~4.8 (40.5 vs 3354.8 raw)."""
    n = len(letters)
    if n == 0:
        return float("inf")
    counts: dict[str, int] = {}
    for ch in letters:
        counts[ch] = counts.get(ch, 0) + 1
    chi = 0.0
    for letter, freq in _ENGLISH_FREQ.items():
        expected = n * freq / 100.0
        observed = counts.get(letter, 0)
        chi += (observed - expected) ** 2 / expected
    return chi / n


def _shift_text(text: str, shift: int) -> str:
    """Decrypt Caesar-style: every ASCII letter shifts back by ``shift``
    (case preserved), every non-letter passes through unchanged, the same
    pass-through rule the encryption convention uses, so punctuation and
    the embedded flag shape survive decryption byte-exact."""
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") - shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") - shift) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)


def _printable_bytes(raw: bytes) -> int:
    """Count of printable-ASCII bytes (0x20-0x7E plus \\t \\n \\r, the
    whitespace a text handout legitimately carries)."""
    return sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))


def _printable_ratio(raw: bytes) -> float:
    if not raw:
        return 0.0
    return _printable_bytes(raw) / len(raw)


def _english_score(raw: bytes) -> float:
    """Weighted English-letter frequency plus a common-letter bonus, mean
    per byte: the measured XOR scorer. Multiplied by the decryption's printable
    ratio at the call site so a readable decryption wins over a
    high-frequency-but-unprintable one. Reads the precomputed per-byte
    score table (identical math, C-speed sum)."""
    if not raw:
        return 0.0
    return sum(map(_BYTE_SCORE.__getitem__, raw)) / len(raw)


def binary_shaped(raw: bytes) -> bool:
    """True when the sample is byte-level material rather than a printable
    text handout: at least 5% of the sampled bytes fall outside printable
    ASCII + the three whitespace controls. This is the xor_single /
    xor_repeating score-gate's shape test: a text handout (every byte
    printable or a newline) never reads as binary, while a XOR ciphertext
    with a binary-mixing key does."""
    sample = raw[:XOR_SAMPLE_BYTES]
    if not sample:
        return False
    return _printable_bytes(sample) / len(sample) <= 0.95


def byte_material(view: ChallengeView) -> bytes:
    return view.decoded or view.data


# Per-byte English score table (freq/100 + common-letter bonus; uppercase
# scores identically): _english_score sums over it at C speed.
_BYTE_SCORE: list[float] = [0.0] * 256
for _ch, _freq in _ENGLISH_FREQ.items():
    _BYTE_SCORE[ord(_ch)] = _freq / 100.0 + (0.05 if _ch in _COMMON_LETTERS else 0.0)
    _BYTE_SCORE[ord(_ch.upper())] = _freq / 100.0 + (0.05 if _ch in _COMMON_LETTERS else 0.0)

# 256 precomputed XOR translation tables, table[k][i] == i ^ k, so every
# candidate decryption inside the XOR brutes is one C-speed translate.
_XOR_TABLES: list[bytes] = [bytes(range(256)).translate(bytes(i ^ k for i in range(256))) for k in range(256)]
# Printable-map table: printable-ASCII bytes -> 1, everything else -> 0
# (a translate + count(1) replaces the per-byte Python loop).
_PRINT_MAP: bytes = bytes(1 if 32 <= i <= 126 or i in (9, 10, 13) else 0 for i in range(256))


def _printable_ratio_fast(raw: bytes) -> float:
    """The printable ratio via the translate table (identical value to
    _printable_ratio, no per-byte Python loop): the XOR brutes call this
    ~256 times per candidate pass."""
    if not raw:
        return 0.0
    return raw.translate(_PRINT_MAP).count(1) / len(raw)


def _column_ic(letters: str) -> float:
    """Index of coincidence of one column (letters-only)."""
    n = len(letters)
    if n < 2:
        return 0.0
    counts: dict[str, int] = {}
    for ch in letters:
        counts[ch] = counts.get(ch, 0) + 1
    coincidences = sum(f * (f - 1) for f in counts.values())
    return coincidences / (n * (n - 1))


def _avg_column_ic(letters: str, klen: int) -> float:
    """Average per-column IC for one candidate keylength, the Vigenère
    keylength statistic (measured: true klen 5 -> 0.0688 with its multiples
    tied, noise 0.0429)."""
    cols = [letters[i::klen] for i in range(klen)]
    return sum(_column_ic(col) for col in cols) / len(cols)


def _kasiski_votes(letters: str, max_span: int) -> dict[int, int]:
    """Kasiski ngram-distance factor voting: a CROSS-CHECK ONLY (it votes
    small factors: measured 2 beating the true 5 on the fixture), computed
    cheaply and recorded in detail, never decisive."""
    positions: dict[str, list[int]] = {}
    votes: dict[int, int] = {}
    for i in range(len(letters) - 2):
        gram = letters[i : i + 3]
        seen = positions.setdefault(gram, [])
        for prev in seen:
            dist = i - prev
            for factor in range(2, max_span + 1):
                if dist % factor == 0:
                    votes[factor] = votes.get(factor, 0) + 1
        seen.append(i)
    return votes


def _solve_column_shift(column: str) -> int:
    """Per-column chi-squared solve: argmin over 26 shifts of the
    normalized chi of the DECRYPTED column (decryption (c + shift) mod 26)."""
    best_shift, best_chi = 0, float("inf")
    for shift in range(26):
        dec = "".join(chr((ord(ch) - 97 + shift) % 26 + 97) for ch in column)
        chi = _chi_squared_normalized(dec)
        if chi < best_chi:
            best_shift, best_chi = shift, chi
    return best_shift


def _solve_vigenere_key(letters: str, klen: int) -> str:
    """Solve all klen columns; key char = (26 - kbest) % 26."""
    key: list[str] = []
    for j in range(klen):
        best_shift = _solve_column_shift(letters[j::klen])
        key.append(chr((26 - best_shift) % 26 + ord("a")))
    return "".join(key)


def _vigenere_decrypt(text: str, key: str) -> str:
    """Full-text Vigenère decryption: the letter counter j advances only on
    alpha (the encryption convention), non-letters pass through, so the
    recovered material (punctuation, embedded flag shape) comes back
    byte-exact while the key stream indexes LETTERS."""
    out: list[str] = []
    j = 0
    for ch in text:
        if "a" <= ch <= "z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr((ord(ch) - 97 - k) % 26 + 97))
            j += 1
        elif "A" <= ch <= "Z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr((ord(ch) - 65 - k) % 26 + 65))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


# Decryption schedules for the reciprocal polyalphabetic modes (per letter,
# cipher index c and key index k): beaufort decrypts p = k - c, its variant
# p = c + k: the inverses of tools_classical.polyalphabetic's encrypt
# formulas. The vigenere schedule needs no entry: it delegates verbatim to
# _solve_vigenere_key/_vigenere_decrypt.
_POLY_DECRYPT_SCHEDULE = {
    "beaufort": lambda c, k: k - c,
    "variant_beaufort": lambda c, k: c + k,
}


def _solve_poly_column_key(letters: str, klen: int, mode: str) -> str:
    """Per-column key solve under a polyalphabetic mode. The vigenere mode is
    the existing column solver verbatim (so its accepted keys are
    byte-identical to the pre-mode history); the reciprocal modes re-solve
    each column with the same argmin-chi over the mode's decrypt schedule,
    keeping column statistics comparable across modes."""
    if mode == "vigenere":
        return _solve_vigenere_key(letters, klen)
    schedule = _POLY_DECRYPT_SCHEDULE[mode]
    key: list[str] = []
    for j in range(klen):
        column = letters[j::klen]
        best_k, best_chi = 0, float("inf")
        for k in range(26):
            dec = "".join(chr(schedule(ord(ch) - 97, k) % 26 + 97) for ch in column)
            chi = _chi_squared_normalized(dec)
            if chi < best_chi:
                best_k, best_chi = k, chi
        key.append(chr(best_k + 97))
    return "".join(key)


def _poly_decrypt(text: str, key: str, mode: str) -> str:
    """Full-text decryption under a polyalphabetic mode. The vigenere mode is
    the existing byte-exact decrypt (the letter counter advances only on
    alpha); the reciprocal modes keep the same counter
    convention and swap only the letter schedule, so punctuation and the
    embedded flag shape come back byte-exact under every mode."""
    if mode == "vigenere":
        return _vigenere_decrypt(text, key)
    schedule = _POLY_DECRYPT_SCHEDULE[mode]
    out: list[str] = []
    j = 0
    for ch in text:
        if "a" <= ch <= "z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr(schedule(ord(ch) - 97, k) % 26 + 97))
            j += 1
        elif "A" <= ch <= "Z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr(schedule(ord(ch) - 65, k) % 26 + 65))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def _solve_column_key(column: bytes) -> int:
    """Per-column single-byte solve for the repeating-XOR attack: argmin
    over 256 keys of the chi-squared of the decrypted column's letters:
    the same English statistic the classical columns use, which stays
    reliable on the short columns a wide keysize produces (a multiple of
    the true keylen carries exactly one key byte per column, so its solve
    lands on the true byte and the primitive-period reduction strips the
    repeat)."""
    best_key, best_chi = 0, float("inf")
    for cand in range(256):
        dec = column.translate(_XOR_TABLES[cand])
        counts: dict[int, int] = {}
        total = 0
        for letter in _ENGLISH_FREQ:
            observed = dec.count(ord(letter))
            if observed:
                counts[letter] = observed
                total += observed
        if total < 2:
            continue
        chi = 0.0
        for letter, freq in _ENGLISH_FREQ.items():
            expected = total * freq / 100.0
            observed = counts.get(letter, 0)
            chi += (observed - expected) ** 2 / expected
        chi /= total
        if chi < best_chi:
            best_key, best_chi = cand, chi
    return best_key


def _normalized_hamming(a: bytes, b: bytes) -> float:
    """Hamming distance in bits per byte between two equal-length blocks."""
    diff = sum((x ^ y).bit_count() for x, y in zip(a, b, strict=True))
    return diff / len(a)


def _avg_normalized_hamming(raw: bytes, klen: int) -> float:
    """Normalized Hamming distance (bits_diff / klen) averaged over
    consecutive block pairs: the repeating-XOR keylength ranking statistic
    (measured: multiples of the true keylen rank on top)."""
    n_blocks = len(raw) // klen
    if n_blocks < 2:
        return float("inf")
    blocks = [raw[i * klen : (i + 1) * klen] for i in range(n_blocks)]
    total = sum(_normalized_hamming(blocks[i], blocks[i + 1]) for i in range(n_blocks - 1))
    return total / (n_blocks - 1)


def _primitive_period(key: bytes) -> int:
    """The key's primitive period: the smallest prefix length d (a divisor)
    whose repetition rebuilds the whole key: a recovered 35-char repeat of
    a 7-char key reports as 7 (the period-reduction rule). The full key
    length always matches its own repeat, so the loop always returns."""
    for d in range(1, len(key) + 1):
        if len(key) % d == 0 and key[:d] * (len(key) // d) == key:
            return d
    raise AssertionError("unreachable: the full key always equals its own repeat")


def attack_vigenere(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """vigenere (score 70): Kasiski/IC keylength + per-column chi-squared
    solve. Acceptance chain (measured): the SMALLEST keylength whose average
    column IC is English-like (>= the floor) and whose FULL per-column solve
    decrypts to English (whole-text normalized chi < the acceptance), the
    full-solve step rejects noise keylengths raw IC ranks first. Columns
    derive from LETTERS-ONLY. Kasiski voting is a recorded cross-check,
    never decisive (it votes small factors: measured 2 beating the true 5).
    Reciprocal schedules (beaufort, variant_beaufort) run as a second pass
    with a stricter acceptance: chi plus the top-bigram rate floor plus a
    flag shape or the caller crib: because a wrong keylength under a wrong
    schedule can still land a passing chi (measured 0.30 at half the true
    keylength). Loops are bounded: <= 15 candidate keylengths x 3 schedules
    x 26 shifts over the sampled letters."""
    text = view.data.decode("latin-1", errors="replace")
    letters = _letters_only(text)
    if len(letters) < VIGENERE_MIN_LETTERS:
        return result_row(
            "vigenere",
            False,
            f"too few letters ({len(letters)}) for polyalphabetic statistics; the floor is {VIGENERE_MIN_LETTERS}",
        )
    sample = letters[:STAT_SAMPLE_LETTERS]
    votes = _kasiski_votes(sample, VIGENERE_MAX_KEYLEN)
    vote_summary = (
        ", ".join(f"{fact}:{n}" for fact, n in sorted(votes.items(), key=lambda kv: -kv[1])[:3]) if votes else "none"
    )
    candidates = []
    for klen in range(2, VIGENERE_MAX_KEYLEN + 1):
        if klen * 8 > len(sample):
            break  # columns would be too thin for a meaningful column IC
        avg_ic = _avg_column_ic(sample, klen)
        if avg_ic >= VIGENERE_COLUMN_IC_FLOOR:
            candidates.append((klen, avg_ic))
    for klen, avg_ic in candidates:  # ascending: smallest English-like first
        key = _solve_poly_column_key(sample, klen, "vigenere")
        decrypted = _poly_decrypt(text, key, "vigenere")
        chi = _chi_squared_normalized(_letters_only(decrypted))
        if chi < VIGENERE_CHI_ACCEPT:
            return result_row(
                "vigenere",
                True,
                f"keylen {klen} solved: column IC {avg_ic:.3f}, whole-text "
                f"normalized chi {chi:.3f}; Kasiski votes (cross-check only): "
                f"{vote_summary}",
                flag=decrypted,
                params={"key": key, "keylen": klen},
            )
    for klen, avg_ic in candidates:  # fallback schedules, second pass
        for mode in ("beaufort", "variant_beaufort"):
            # beaufort/variant_beaufort are the reciprocal key schedules an
            # encryptor can reach through tools_classical.polyalphabetic:
            # the IC/Kasiski gates are key-schedule blind, so a beaufort
            # handout flows through the same candidate chain with only the
            # solve/decrypt schedules swapped. A reciprocal-schedule claim is
            # held to MORE evidence than chi alone (a wrong keylength under a
            # wrong schedule can still land a passing chi, measured 0.30 at
            # half the true keylength): the fallback also requires pair
            # structure at the rate floor plus a flag shape or the caller
            # crib before it accepts.
            key = _solve_poly_column_key(sample, klen, mode)
            decrypted = _poly_decrypt(text, key, mode)
            chi = _chi_squared_normalized(_letters_only(decrypted))
            if chi >= VIGENERE_CHI_ACCEPT:
                continue
            rate = _top_bigram_rate(_letters_only(decrypted))
            flag_found = shapes.extract_flag(decrypted) is not None
            crib_hit = bool(view.crib) and view.crib.lower() in decrypted.lower()
            if rate < CLASSICAL_BIGRAM_FLOOR or not (flag_found or crib_hit):
                continue
            return result_row(
                "vigenere",
                True,
                f"{mode} keylen {klen} solved: column IC {avg_ic:.3f}, whole-text "
                f"normalized chi {chi:.3f}, top-bigram rate {rate:.2f}; Kasiski votes "
                f"(cross-check only): {vote_summary}",
                flag=decrypted,
                params={"key": key, "keylen": klen, "mode": mode},
            )
    return result_row(
        "vigenere",
        False,
        f"no keylength in [2, {VIGENERE_MAX_KEYLEN}] produced an English-scored solve "
        f"(column-IC floor {VIGENERE_COLUMN_IC_FLOOR}, chi accept "
        f"{VIGENERE_CHI_ACCEPT}); the beaufort and variant_beaufort fallbacks also "
        f"stayed under their bar (chi gate plus top-bigram rate floor "
        f"{CLASSICAL_BIGRAM_FLOOR} plus a flag or crib); Kasiski votes (cross-check "
        f"only): {vote_summary}",
    )


def attack_xor_repeating(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """xor_repeating (score 72): normalized-Hamming keylength ranking +
    per-column single-byte solve, with the two REQUIRED decode behaviors:
    candidates are tried in rank order INCLUDING integer multiples of the
    true keylen (measured: 5x the true keylen 7 ranked on top), and
    the accepted key is REDUCED TO ITS PRIMITIVE PERIOD so the recovered
    params show the period, not the repeat. Acceptance is by decryption:
    the first keysize whose full decryption is printable + English-scored
    wins; keys are solved per column on the sampled bytes and the winner
    decrypts the full input. Every loop is bounded (<= 39 ranked keysizes,
    256 keys per column over the sample)."""
    raw = byte_material(view)
    if len(raw) < XOR_REPEATING_MIN_BYTES:
        return result_row(
            "xor_repeating",
            False,
            f"input too short ({len(raw)} bytes) for Hamming keylength ranking; "
            f"the floor is {XOR_REPEATING_MIN_BYTES} bytes",
        )
    sample = raw[:XOR_SAMPLE_BYTES]
    solve_pool = sample  # full sample: every klen's columns need real depth
    max_klen = min(XOR_REPEATING_MAX_KEYLEN, len(sample) // 8)
    ranked = sorted(range(2, max_klen + 1), key=lambda k: _avg_normalized_hamming(sample, k))
    rank_summary = ", ".join(str(k) for k in ranked[:5])
    for klen in ranked:
        key = bytearray()
        for col in range(klen):
            key.append(_solve_column_key(solve_pool[col::klen]))
        key_bytes = bytes(key)
        decrypted = bytes(b ^ key_bytes[i % klen] for i, b in enumerate(raw))
        ratio = _printable_ratio_fast(decrypted)
        chi = _chi_squared_normalized(_letters_only(decrypted.decode("latin-1", errors="replace")))
        if ratio >= XOR_PRINTABLE_FLOOR and chi < VIGENERE_CHI_ACCEPT:
            period = _primitive_period(key_bytes)
            return result_row(
                "xor_repeating",
                True,
                f"accepted keysize {klen} (top Hamming ranks: {rank_summary}); "
                f"printable ratio {ratio:.2f}, normalized chi {chi:.3f}; key reduced "
                f"to its primitive period {period}",
                flag=decrypted.decode("latin-1"),
                params={
                    "key": key_bytes[:period].decode("latin-1"),
                    "keylen": period,
                },
            )
    return result_row(
        "xor_repeating",
        False,
        f"no Hamming-ranked keysize in [2, {max_klen}] produced a printable "
        f"English-scored decryption (printable floor {XOR_PRINTABLE_FLOOR}, chi accept "
        f"{VIGENERE_CHI_ACCEPT})",
    )


def result_row(strategy: str, ok: bool, detail: str, flag: str | None = None, params: dict | None = None) -> dict:
    """The shared result-row vocabulary (the autopwn Attempt twin plus
    the recovered parameters): {strategy, ok, seconds, detail, flag,
    params}. run_plans fills seconds and confidence; strategies only ever
    decide ok/detail/flag/params."""
    return {
        "strategy": strategy,
        "ok": ok,
        "seconds": 0.0,
        "detail": detail,
        "flag": flag,
        "params": params if params is not None else {},
    }


def integer_nthroot(v: int, k: int) -> tuple[int, bool]:
    """Exact integer k-th root via hand Newton iteration (stdlib-only).
    Returns (root, exact): exact is True iff v == root**k.

    Semantics cross-checked against sympy.integer_nthroot on 200 random
    (value, index) pairs: identical roots and exact-flags; sympy's
    implementation is the fine reference, the hand loop documents the
    semantics in-repo so the tracer stays stdlib-pure and survives
    HAS_SYMPY=False. Float roots are never used
    (no float crosses a correctness path)."""
    if v < 0:
        raise ValueError("negative radicand")
    if k <= 0:
        raise ValueError("non-positive index")
    if v in (0, 1):
        return v, True
    root = 1 << ((v.bit_length() + k - 1) // k)
    while True:
        nxt = ((k - 1) * root + v // root ** (k - 1)) // k
        if nxt >= root:
            break
        root = nxt
    return root, root**k == v


def _m_to_flag(m: int) -> str:
    """Recovered integer -> bytes -> latin-1 string, losslessly (every
    byte maps to exactly one char; the server-wide lossless-decode rule).
    m == 0 round-trips through to_bytes(0) as b\"\"."""
    return m.to_bytes((m.bit_length() + 7) // 8, "big").decode("latin-1")


def attack_rsa_small_e(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """rsa_small_e (score 80): small exponent, no padding: exact e-th root.

    No-wrap case (m^e < N): c itself is the perfect e-th power and the
    exact integer root solves directly at i=0. Wrap case: retries the root
    over c + i*N for i up to the TRIAGE_CRYPTO_SMALL_E_WINDOW budget:
    recovery measured at i ≈ 1500 for a 2^11-class overshoot, so the
    default 2^16 window is a budget, not a guarantee; exhaustion fails
    HONESTLY (ok=false naming the exhausted window): padding absent plus
    a large overshoot is out of v1 scope. The first small-e triple in the
    classified view is attacked; params carry the recovered m and the
    wrap index i (0 for the no-wrap case)."""
    triple = next((t for t in view.triples if t.e in _SMALL_E_VALUES and t.c < t.n), None)
    if triple is None:
        return result_row("rsa_small_e", False, "no small-e (N, e, c) triple in the classified view")
    window = caps["small_e_window"]
    c, n, e = triple.c, triple.n, triple.e
    for i in range(window + 1):
        root, exact = integer_nthroot(c + i * n, e)
        if exact:
            detail = f"recovered m at i={i}" if i else "recovered m from the no-wrap exact root at i=0"
            return result_row(
                "rsa_small_e",
                True,
                detail,
                flag=_m_to_flag(root),
                params={"m": root, "i": i},
            )
    return result_row(
        "rsa_small_e",
        False,
        f"wrap window exhausted: no exact e-th root for i in [0, {window}] (the window is a budget, not a guarantee)",
        params={"i": window},
    )


def attack_caesar(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """caesar (score 65, fallback 25): all-26 shift brute scored by
    chi-squared against English letter frequencies (measured
    mechanics: 40.5 vs 3354.8 separation at the fixture scale).

    The statistics run on the LETTERS-ONLY sequence; the returned plaintext
    decrypts the FULL text (non-letters pass through) so the recovered
    material, including an embedded flag shape, comes back byte-exact.
    Shift 0 is a legitimate answer (the identity cipher) when its decryption
    also reads as prose pair-structure; an identity argmin whose decryption
    destroys adjacent pairs (top-bigram rate under CLASSICAL_BIGRAM_FLOOR)
    is a transposition profile, declined so the layout rows can claim it.
    Acceptance is honest: the argmin shift wins only if its whole-text
    normalized chi lands under CAESAR_CHI_ACCEPT, else the row
    is an ok=false refusal: a monoalphabetic NON-shift substitution
    classifies caesar-shaped (its IC is shift-invariant English) but no
    shift decrypts it to English-scored text, and that is exactly what the
    refusal documents. Loops are structurally fixed-size (26 shifts over
    the sampled letters): inside the budget by construction."""
    text = view.data.decode("latin-1", errors="replace")
    letters = _letters_only(text)
    if len(letters) < CLASSICAL_MIN_LETTERS:
        return result_row(
            "caesar",
            False,
            f"too few letters ({len(letters)}) for shift statistics; the classical floor is {CLASSICAL_MIN_LETTERS}",
        )
    sample = letters[:STAT_SAMPLE_LETTERS]
    best_shift, best_chi = 0, float("inf")
    for shift in range(26):
        chi = _chi_squared_normalized("".join(_shift_text(sample, shift)))
        if chi < best_chi:
            best_shift, best_chi = shift, chi
    if best_chi >= CAESAR_CHI_ACCEPT:
        return result_row(
            "caesar",
            False,
            f"no shift decrypts to English-scored text: best normalized chi "
            f"{best_chi:.2f} >= the {CAESAR_CHI_ACCEPT} acceptance "
            "(a shift cipher does not fit this text)",
            params={"shift": best_shift},
        )
    if best_shift == 0 and _top_bigram_rate(sample) < CLASSICAL_BIGRAM_FLOOR:
        # Transposition-reachability guard: transposed text keeps
        # the English unigram profile, so the identity shift wins the chi
        # argmin and the old chi-only acceptance claimed it (caesar outranks
        # the layout rows). Pair structure separates the classes honestly:
        # a true identity plaintext reads as prose (rate ~0.45+), transposed
        # text does not (rate ~0.26) - decline and hand the shape down.
        return result_row(
            "caesar",
            False,
            f"the identity shift wins the chi argmin ({best_chi:.2f}) but its decryption "
            f"destroys adjacent-pair structure (top-bigram rate {_top_bigram_rate(sample):.2f}, "
            f"below the {CLASSICAL_BIGRAM_FLOOR} floor): the text is not an identity-shift "
            "plaintext - a rearrangement profile the layout rows own",
            params={"shift": 0},
        )
    detail = (
        f"recovered shift {best_shift} with normalized chi {best_chi:.3f} over {len(letters)} letters"
        if best_shift
        else f"identity cipher (shift 0) with normalized chi {best_chi:.3f} over {len(letters)} letters"
    )
    return result_row(
        "caesar",
        True,
        detail,
        flag=_shift_text(text, best_shift),
        params={"shift": best_shift},
    )


def attack_xor_single(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """xor_single (score 60, fallback 30): the 256-way scored brute.

    Score per candidate key = weighted English-letter frequency + common-
    letter bonus, multiplied by the decryption's printable ratio (the
    proven formula: the true byte key won byte-exact); ties break toward
    the higher printable ratio, then toward the lower key, deterministically.
    Keys are ranked on the sampled bytes; the winning key decrypts the full
    input. The printable-ratio floor makes the honest refusal deterministic:
    binary material no single byte turns into text lands as ok=false naming
    the floor, never a silently-best garbage key."""
    raw = byte_material(view)
    if len(raw) < XOR_MIN_BYTES:
        return result_row(
            "xor_single",
            False,
            f"input too short ({len(raw)} bytes) for the 256-way byte brute; the floor is {XOR_MIN_BYTES} bytes",
        )
    sample = raw[:XOR_SAMPLE_BYTES]
    best_key, best_score, best_ratio = 0, -1.0, -1.0
    for key in range(256):
        dec = bytes(b ^ key for b in sample)
        ratio = _printable_ratio(dec)
        score = _english_score(dec) * ratio
        if score > best_score or (score == best_score and ratio > best_ratio):
            best_key, best_score, best_ratio = key, score, ratio
    if best_ratio < XOR_PRINTABLE_FLOOR:
        return result_row(
            "xor_single",
            False,
            f"no single-byte key yields printable text: best ratio "
            f"{best_ratio:.2f} is below the {XOR_PRINTABLE_FLOOR} floor",
            params={"key": best_key},
        )
    flag = bytes(b ^ best_key for b in raw).decode("latin-1")
    if shapes.extract_flag(flag) is None and flag.count(" ") < len(flag) * XOR_MIN_SPACE_RATIO:
        return result_row(
            "xor_single",
            False,
            "the best single-byte key gives neither a flag shape nor spaced words",
            params={"key": best_key},
        )
    return result_row(
        "xor_single",
        True,
        f"recovered single-byte key 0x{best_key:02x} with printable ratio {best_ratio:.2f} on the winning decryption",
        flag=flag,
        params={"key": best_key, "key_hex": f"0x{best_key:02x}"},
    )


# ---------------------------------------------------------------------------
# RSA family: exact integer arithmetic only (no float
# crosses a correctness path; egcd produces signed coefficients and the
# negative-exponent branch goes through Python 3.8+'s modular inverse).
# ---------------------------------------------------------------------------


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Iterative extended GCD: returns (g, x, y) with a*x + b*y == g.
    The coefficients carry signs: the common-modulus attack's negative
    exponent branch is load-bearing (measured fixture: s1 = -3, s2 = 2)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def _mod_pow_signed(base: int, exp: int, mod: int) -> int:
    """pow() with SIGNED exponents mod ``mod``: a negative exponent goes
    through pow(base, -1, mod) (Python 3.8+ modular inverse) before the
    positive pow: raises ValueError when the base is not invertible, which
    the attacks translate into an honest refusal."""
    if exp < 0:
        base = pow(base, -1, mod)
        exp = -exp
    return pow(base, exp, mod)


def attack_common_modulus(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """common_modulus (score 88): same N, two coprime exponents: extended
    GCD gives (s1, s2) and m = c1^s1 * c2^s2 mod N, with NEGATIVE exponents
    via pow(c, -1, N) (the sign branch is the correctness crux, the
    measured fixture recovered with s1 = -3, s2 = 2). The same-modulus /
    coprime pair comes from the classified view's triples; a non-coprime
    pair or a non-invertible ciphertext refuses honestly (defense in depth
    behind the score gate, which excludes both shapes at plan time)."""
    triples = view.triples
    same_n_pairs: list[tuple[Triple, Triple]] = []
    for i in range(len(triples)):
        for j in range(i + 1, len(triples)):
            a, b = triples[i], triples[j]
            if a.n == b.n:
                same_n_pairs.append((a, b))
    if not same_n_pairs:
        return result_row(
            "common_modulus",
            False,
            "no same-modulus pair with coprime exponents in the classified view",
        )
    found: tuple[Triple, Triple, int, int, int] | None = None
    for a, b in same_n_pairs:
        g, s1, s2 = _extended_gcd(a.e, b.e)
        if g == 1:
            found = (a, b, g, s1, s2)
            break
    if found is None:
        gcds = sorted({_extended_gcd(a.e, b.e)[0] for a, b in same_n_pairs})
        return result_row(
            "common_modulus",
            False,
            f"same-modulus pair(s) present but every exponent pair shares a factor "
            f"(gcd {gcds[0]}), so the common-modulus identity does not apply",
        )
    a, b, _g, s1, s2 = found
    n = a.n
    try:
        m = _mod_pow_signed(a.c, s1, n) * _mod_pow_signed(b.c, s2, n) % n
    except ValueError as exc:
        return result_row(
            "common_modulus",
            False,
            f"ciphertext not invertible mod N, so the signed-exponent branch refused: {exc}",
            params={"s1": s1, "s2": s2},
        )
    detail = f"egcd gave (s1, s2) = ({s1}, {s2}) over e1={a.e}, e2={b.e}; recovered m = c1^s1 * c2^s2 mod N"
    return result_row(
        "common_modulus",
        True,
        detail,
        flag=_m_to_flag(m),
        params={"m": m, "s1": s1, "s2": s2},
    )


def attack_hastad_broadcast(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """hastad_broadcast (score 85): >= e broadcasts of one message under
    the same small exponent and DISTINCT moduli, incremental CRT over the
    (Ni, ci) pairs folds one modulus at a time (so any broadcast count
    works), then ONE exact integer e-th root of the combined residue. The
    no-wrap precondition m^e < min(N_i) is verified POST-HOC from the
    recovered residue and refused honestly when violated, a broadcast with
    wrap belongs to rsa_small_e's budgeted retry window, not here.
    Pairwise-coprime moduli are verified before
    the CRT; a shared factor refuses honestly."""
    by_e: dict[int, list[Triple]] = {}
    for t in view.triples:
        if t.e in _SMALL_E_VALUES:
            by_e.setdefault(t.e, []).append(t)
    group: tuple[int, list[Triple]] | None = None
    for e_val in sorted(by_e):
        seen: dict[int, Triple] = {}
        for t in by_e[e_val]:
            seen.setdefault(t.n, t)
        distinct = list(seen.values())
        if len(distinct) >= e_val:
            group = (e_val, distinct[:e_val])
            break
    if group is None:
        return result_row(
            "hastad_broadcast",
            False,
            "no same-small-e broadcast group with >= e distinct moduli in the classified view",
        )
    e_val, broadcasts = group
    moduli = [t.n for t in broadcasts]
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            shared = math.gcd(moduli[i], moduli[j])
            if shared != 1:
                return result_row(
                    "hastad_broadcast",
                    False,
                    f"moduli {i + 1} and {j + 1} share the factor {shared}, but CRT requires pairwise-coprime moduli",
                )
    x, prod = 0, 1
    for t in broadcasts:
        diff = (t.c - x) * pow(prod, -1, t.n) % t.n
        x = x + prod * diff
        prod *= t.n
    root, exact = integer_nthroot(x, e_val)
    if not exact:
        return result_row(
            "hastad_broadcast",
            False,
            f"the combined CRT residue is not a perfect {e_val}-th power, so the no-wrap broadcast shape does not hold",
        )
    if root**e_val >= min(moduli):
        return result_row(
            "hastad_broadcast",
            False,
            "recovered m^e >= min(N_i). A broadcast with wrap belongs to "
            "rsa_small_e's budgeted retry window (the v1 Hastad scope is the "
            "no-wrap shape)",
            params={"m": root},
        )
    return result_row(
        "hastad_broadcast",
        True,
        f"CRT over {len(broadcasts)} pairwise-coprime moduli; exact {e_val}-th root of the combined residue recovered",
        flag=_m_to_flag(root),
        params={"m": root},
    )


def _wiener_precondition(n: int, e: int) -> bool:
    """The continued-fraction attack's definitional domain. The classic
    convergence bound d < (1/3)N^(1/4) is about the PRIVATE exponent and is
    not observable from a handout: in fact any (N, e) with e UNDER the
    integer bound provably cannot carry a small-d keypair: e*d = 1 + k*phi
    with k >= 1 forces e*d > phi > N^(1/2) > e*(N^(1/4)/3), contradiction.
    The RUN side answers by candidate verification, where exhaustion IS the
    honest refusal for a d beyond the bound (the negative
    control)."""
    return n > 3 and e >= 2


# The convergent walk of a rational terminates in O(log N) terms; the cap
# is the budget-first guarantee that the walk stops and reports (a test
# monkeypatches it to prove the stop), never a timing race.
WIENER_MAX_CANDIDATES = 4096


def attack_wiener(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """wiener (score 82): continued-fraction convergents of e/N: for each
    candidate (k, d) verify (e*d - 1) % k == 0, derive phi = (e*d - 1) // k,
    then factor N through the p+q quadratic with the discriminant
    perfect-square-checked via math.isqrt (the INTEGER bound; float
    N**0.25 raises OverflowError at 2048-bit: the live-caught pitfall the
    2048-bit fixture is the permanent tripwire for). Every candidate is
    VERIFIED BEFORE ACCEPTANCE (the product check p*q == N with both
    factors > 1): a wrong d can never be returned; exhaustion is the
    honest ok=false row for a d beyond the bound. All arithmetic is exact
    integer math; the convergent walk of a rational terminates by
    construction and is additionally capped at WIENER_MAX_CANDIDATES."""
    triple = next((t for t in view.triples if _wiener_precondition(t.n, t.e)), None)
    if triple is None:
        return result_row(
            "wiener",
            False,
            "no (N, e) triple in the Wiener domain (the shared gate: N > 3, "
            "e >= 2), so the continued-fraction attack is undefined there",
        )
    n, e = triple.n, triple.e
    num, den = e, n
    p2, p1 = 0, 1  # convergent numerators p_{-2}, p_{-1}
    q2, q1 = 1, 0  # convergent denominators q_{-2}, q_{-1}
    examined = 0
    while den:
        a = num // den
        p, q = a * p1 + p2, a * q1 + q2
        p2, p1 = p1, p
        q2, q1 = q1, q
        num, den = den, num - a * den
        if p == 0:
            continue  # the k = 0 convergent
        examined += 1
        if examined > WIENER_MAX_CANDIDATES:
            return result_row(
                "wiener",
                False,
                f"candidate cap {WIENER_MAX_CANDIDATES} exhausted after "
                f"{examined} convergents. The walk stopped and reports "
                "(budget-first bound, never a timing race)",
            )
        if (e * q - 1) % p != 0:
            continue
        phi = (e * q - 1) // p
        s = n - phi + 1  # p + q = N - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = math.isqrt(disc)
        if r * r != disc:
            continue  # the discriminant must be a perfect square (exact check)
        # (s and r are always the same parity here, disc = s^2 - 4n takes s's
        # parity, so a perfect-square disc forces r == s (mod 2), the roots
        # below are exact integers without a separate parity gate.)
        pp, qq = (s + r) // 2, (s - r) // 2
        if pp > 1 and qq > 1 and pp * qq == n:
            m = pow(triple.c, q, n) if triple.c else None
            return result_row(
                "wiener",
                True,
                f"convergent {examined} verified: (e*d - 1) % k == 0 and the "
                f"p+q quadratic factored N (d below the integer bound "
                f"isqrt(isqrt(N))//3, with no float arithmetic anywhere)",
                flag=_m_to_flag(m) if m is not None else None,
                params={"d": q, "p": pp, "q": qq},
            )
    return result_row(
        "wiener",
        False,
        f"the convergent walk finished ({examined} candidates) with NO "
        "verified (k, d): d is not below the Wiener bound "
        "d < (1/3)*isqrt(isqrt(N)) (the integer bound, because float N**0.25 would "
        "overflow at 2048-bit), so the convergence precondition cannot hold",
    )


# ---------------------------------------------------------------------------
# Factoring toys: the Fermat -> Pollard-rho -> sympy.factorint
# ladder, the "quantum-flavored Shor-simulable" surface. Every
# rung is budget-checked BEFORE it burns iterations and names itself in
# params.method; exhaustion is an honest row, never a hang.
# ---------------------------------------------------------------------------


def _factor_candidates(view: ChallengeView) -> list[int]:
    """The modulus candidates the factor ladder may target, in view order:
    RSA-triple moduli first, then labeled n/n1/… integers (a handout that
    only says ``n = …`` builds no triple but still names its modulus), then
    bare large integers: order-stable and deduplicated so the score gate
    and the attack agree on the same first candidate."""
    seen: set[int] = set()
    out: list[int] = []
    for t in view.triples:
        if t.n not in seen:
            seen.add(t.n)
            out.append(t.n)
    for label, value in view.ints.items():
        if (label == "n" or label.startswith("n")) and value not in seen:
            seen.add(value)
            out.append(value)
    for value in view.bare_ints:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _fermat_near_square(n: int, max_iters: int) -> tuple[int, int, int] | tuple[None, int, int]:
    """Rung 1: Fermat near-square: a from ceil(sqrt(N)), test a*a - N for
    a perfect square b*b (math.isqrt exact check). Measured 1 iteration for
    gaps <= 2^24 up to 256-bit N; the walk never needs to pass
    (N+1)/2: any factor pair with both factors > 1 has a = (p+q)/2 <=
    n/4 + 1: so prime N exits after ~N/4 steps instead of burning the
    full budget. Returns (factor or None, iterations, pp) where factor is
    the smaller of (a-b, a+b)."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    iterations = 0
    while iterations < max_iters:
        b2 = a * a - n
        b = math.isqrt(b2)
        iterations += 1
        if b * b == b2:
            pp, qq = a - b, a + b
            if 1 < pp and pp * qq == n:
                return pp, iterations, qq
        a += 1
        if a > (n + 1) // 2:
            break
    return None, iterations, 0


def _pollard_rho_brent(n: int, max_iters: int) -> tuple[int | None, int]:
    """Rung 2: Pollard rho, Brent's cycle-detection variant with the
    FIXED (x0, c) = (2, 1) schedule (deterministic, never re-seeded).
    Measured 7-25 ms worst-of-5 at 64-bit balanced semiprimes with the
    2^22 budget. Returns (nontrivial factor | None, iterations spent):
    a prime N only ever yields the trivial gcd, which reports as None
    (degenerate cycle), and every loop is bounded by max_iters:
    exhaustion reports, never hangs."""
    c = 1
    y, x, r, q, g = 2, 2, 1, 1, 1
    iters = 0
    ys = y
    while g == 1:
        x = y
        for _ in range(r):
            if iters >= max_iters:
                return None, iters
            y = (y * y + c) % n
            iters += 1
        k = 0
        while k < r and g == 1:
            ys = y
            if iters >= max_iters:
                return None, iters
            y = (y * y + c) % n
            q = q * abs(x - y) % n
            iters += 1
            g = math.gcd(q, n)
            k += 1
        r *= 2
    if g == n:
        g = 1  # degenerate cycle: backtrack one step at a time, same budget
        while g == 1:
            if iters >= max_iters:
                return None, iters
            ys = (ys * ys + c) % n
            iters += 1
            g = math.gcd(abs(x - ys), n)
    if g == n or g == 1:
        return None, iters
    return g, iters


def attack_factor_small(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """factor_small (score 75/70): the factoring ladder for small moduli:
    (1) Fermat near-square, (2) Pollard rho Brent variant, (3)
    sympy.factorint lazy-imported under HAS_SYMPY: first hit wins and
    names its method in params ({'p', 'q', 'method', 'iterations'};
    factorint, which exposes no iteration count, reports 0). The entry
    gates refuse honestly and DISTINCTLY (N <= 3, even N, and the
    TRIAGE_CRYPTO_FACTOR_MAX_BITS budget at run side: the score side
    already refuses out-of-budget moduli at plan time), p*q == N is
    asserted before any success, and ladder exhaustion is the honest
    ok=false row naming the budgets that fired."""
    candidates = _factor_candidates(view)
    if not candidates:
        return result_row(
            "factor_small",
            False,
            "no modulus candidate in the classified view, so there is nothing to factor",
        )
    n = candidates[0]
    if n <= 3:
        return result_row(
            "factor_small",
            False,
            f"N = {n} fails the entry gate (N must be > 3 and odd)",
        )
    if n % 2 == 0:
        return result_row(
            "factor_small",
            False,
            f"N = {n} is even, so there is no odd semiprime shape for the ladder",
        )
    max_bits = caps["factor_max_bits"]
    if n.bit_length() > max_bits:
        return result_row(
            "factor_small",
            False,
            f"N is {n.bit_length()}-bit, beyond the {max_bits}-bit budget "
            "(TRIAGE_CRYPTO_FACTOR_MAX_BITS; measured budgets: rho 7-25 ms and "
            "factorint 108 ms at 64-bit). Raising the cap is an operator env "
            "decision, not an algorithmic limit",
        )
    # Rung 1: Fermat near-square.
    factor, fermat_iters, other = _fermat_near_square(n, caps["fermat_max_iters"])
    if factor is not None:
        return result_row(
            "factor_small",
            True,
            f"Fermat near-square factored N in {fermat_iters} iterations "
            "(close-prime pair, the measured 1-iteration class)",
            params={"p": factor, "q": other, "method": "fermat", "iterations": fermat_iters},
        )
    # Rung 2: Pollard rho (Brent variant, fixed schedule).
    factor, rho_iters = _pollard_rho_brent(n, caps["rho_max_iters"])
    if factor is not None:
        other = n // factor
        lo, hi = min(factor, other), max(factor, other)
        # The rho contract returns a nontrivial divisor of n (trivial gcds
        # report as None): asserted, not branched: there is no honest
        # fall-through state to cover.
        assert 1 < lo and lo * hi == n
        return result_row(
            "factor_small",
            True,
            f"Pollard rho (Brent, fixed (x0, c) = (2, 1) schedule) factored N in {rho_iters} iterations",
            params={"p": lo, "q": hi, "method": "rho", "iterations": rho_iters},
        )
    # Rung 3: sympy.factorint, lazy-imported under HAS_SYMPY (342 ms cold).
    from triage_web import crypto as _pkg

    if _pkg.HAS_SYMPY:
        import sympy

        decomposition = sympy.factorint(n)
        primes: list[int] = []
        for base, exponent in decomposition.items():
            primes.extend([int(base)] * int(exponent))
        if len(primes) == 2:
            lo, hi = min(primes), max(primes)
            if lo > 1 and lo * hi == n:
                return result_row(
                    "factor_small",
                    True,
                    "sympy.factorint factored N (the hand rungs missed within "
                    "their budgets); factorint exposes no iteration count, so "
                    "iterations reports 0",
                    params={"p": lo, "q": hi, "method": "factorint", "iterations": 0},
                )
        return result_row(
            "factor_small",
            False,
            f"factorint resolved {decomposition}, which is not a two-prime semiprime "
            "shape (a prime N has no nontrivial factorization)",
        )
    return result_row(
        "factor_small",
        False,
        f"ladder exhausted honestly: Fermat spent {fermat_iters} iterations "
        f"and Pollard rho spent {rho_iters} iterations without a factor and "
        "factorint is unavailable (HAS_SYMPY False; the hand rungs are the "
        "degradation path)",
    )


KNAPSACK_DENSITY_BOUND = 0.9408
_HNP_INT_RE = r"(0[xX][0-9a-fA-F]{1,2048}|\d{1,2500})\b"


def _decode_knapsack(reduced: list[list[int]], weights: tuple[int, ...], target: int) -> list[int] | None:
    n = len(weights)
    for row in reduced:
        if row[-1] != 0 or any(abs(x) != 1 for x in row[:n]):
            continue
        for sign in (1, -1):
            subset = [i for i in range(n) if sign * row[i] == 1]
            if sum(weights[i] for i in subset) == target:
                return subset
    return None


def attack_knapsack_lll(data: bytes, view: ChallengeView, caps: dict) -> dict:
    from triage_web.crypto.lattice import LatticeRefused, lll_reduce

    weights, target = view.structure.weights, view.structure.target_sum
    if not weights or target is None:
        return result_row("knapsack_lll", False, "no weights list with a target sum in the view")
    n = len(weights)
    if n + 1 > caps["lll_max_dim"]:
        return result_row(
            "knapsack_lll",
            False,
            f"{n} weights need a {n + 1}-dimension lattice, beyond the "
            f"{caps['lll_max_dim']}-dimension cap (TRIAGE_CRYPTO_LLL_MAX_DIM)",
        )
    max_w = max(weights)
    density = n / math.log2(max_w) if max_w > 1 else None
    if density is None or density >= KNAPSACK_DENSITY_BOUND:
        shown = "undefined" if density is None else f"{density:.4f}"
        return result_row(
            "knapsack_lll",
            False,
            f"density {shown} is not below the CJLOSS bound {KNAPSACK_DENSITY_BOUND}, so "
            "the lattice attack does not apply",
        )
    big_n = n + 1
    basis = [[2 if j == i else 0 for j in range(n)] + [2 * big_n * weights[i]] for i in range(n)]
    basis.append([1] * n + [2 * big_n * target])
    for delta_num, delta_den in ((3, 4), (99, 100)):
        try:
            reduced = lll_reduce(basis, delta_num, delta_den)
        except LatticeRefused as exc:
            return result_row("knapsack_lll", False, f"lattice refused: {exc}")
        subset = _decode_knapsack(reduced, weights, target)
        if subset is not None:
            return result_row(
                "knapsack_lll",
                True,
                f"CJLOSS lattice (dim {n + 1}, density {density:.4f}) reduced at "
                f"delta {delta_num}/{delta_den}; the subset sums to the target",
                params={"subset": subset, "delta": f"{delta_num}/{delta_den}", "density": density},
            )
    return result_row(
        "knapsack_lll",
        False,
        f"delta ladder (3/4 then 99/100) exhausted without a subset summing to {target} at density {density:.4f}",
    )


def _hnp_scalar(text: str, name: str) -> int | None:
    m = re.search(rf"(?i)\b{name}\s*[=:]\s*{_HNP_INT_RE}", text)
    if m is None:
        return None
    value = int(m.group(1), 0) if m.group(1)[:2].lower() == "0x" else int(m.group(1))
    return value if value.bit_length() <= 8192 else None


def attack_hnp_lll(data: bytes, view: ChallengeView, caps: dict) -> dict:
    from triage_web.crypto.lattice import LatticeRefused, lll_reduce

    text = data.decode("utf-8", errors="replace")
    modulus = _hnp_scalar(text, "p")
    k_high = _hnp_scalar(text, "k_high")
    s = view.ints.get("s")
    pairs = [
        (view.ints[lab], view.ints["a" + lab[1:]])
        for lab in sorted(view.ints)
        if lab.startswith("t") and lab[1:].isdigit() and "a" + lab[1:] in view.ints
    ]
    missing = [name for name, value in (("p", modulus), ("k_high", k_high), ("s", s)) if value is None]
    if missing or len(pairs) < 2:
        return result_row(
            "hnp_lll",
            False,
            "hidden-number handout needs p, k_high, s and at least two (t, a) pairs; "
            f"missing: {', '.join(missing) if missing else 'pairs'}",
        )
    assert modulus is not None and k_high is not None and s is not None
    if not 0 < s < modulus.bit_length():
        return result_row("hnp_lll", False, f"s = {s} is outside 0 < s < bits(p)")
    m = len(pairs)
    if m + 2 > caps["lll_max_dim"]:
        return result_row(
            "hnp_lll",
            False,
            f"{m} pairs need a {m + 2}-dimension lattice, beyond the "
            f"{caps['lll_max_dim']}-dimension cap (TRIAGE_CRYPTO_LLL_MAX_DIM)",
        )
    k_scale = 1 << s
    basis = [[modulus if j == i else 0 for j in range(m + 2)] for i in range(m)]
    basis.append([t for t, _ in pairs] + [k_scale, 0])
    basis.append([(a * k_scale - t * k_high * k_scale) % modulus for t, a in pairs] + [0, 1])
    try:
        reduced = lll_reduce(basis)
    except LatticeRefused as exc:
        return result_row("hnp_lll", False, f"lattice refused: {exc}")
    for row in reduced:
        if abs(row[-1]) != 1:
            continue
        x = (row[m] if row[-1] == -1 else -row[m]) // k_scale
        k = k_high * k_scale + x
        if 0 <= x < k_scale and all((t * k % modulus) >> s == a for t, a in pairs):
            return result_row(
                "hnp_lll",
                True,
                f"embedding lattice (dim {m + 2}) recovered the {s}-bit unknown; "
                "every observation regenerates from the secret",
                params={"x": x, "k": k},
            )
    return result_row(
        "hnp_lll",
        False,
        f"the reduced basis held no short vector regenerating all {m} observations",
    )


def attack_mt19937_seed(data: bytes, view: ChallengeView, caps: dict) -> dict:
    outputs = list(view.structure.mt_outputs)
    byte_stream = bool(outputs) and all(v < 256 for v in outputs)
    needed = 4 if byte_stream else 3
    if len(outputs) < needed:
        return result_row(
            "mt19937_seed",
            False,
            f"{len(outputs)} observed outputs, but the confirm-on-{needed} contract needs "
            f"at least {needed} to rule out chance matches",
        )
    limit = caps["mt_max_seed"]
    rng = random.Random()

    def draw() -> int:
        return rng.randrange(256) if byte_stream else rng.getrandbits(32)

    first = outputs[0]
    for seed in range(limit + 1):
        rng.seed(seed)
        if draw() != first:
            continue
        if all(draw() == want for want in outputs[1:]):
            return result_row(
                "mt19937_seed",
                True,
                f"seed {seed} reproduces all {len(outputs)} observed outputs "
                f"({'randrange(256) byte stream' if byte_stream else 'getrandbits(32)'})",
                params={"seed": seed, "variant": "byte" if byte_stream else "word"},
            )
    return result_row(
        "mt19937_seed",
        False,
        f"seeds 0..{limit} exhausted (TRIAGE_CRYPTO_MT_MAX_SEED) with no seed "
        f"confirming on all {len(outputs)} outputs. Raising the cap is an operator "
        "env decision coupled to the strategy budget",
    )


# ---------------------------------------------------------------------------
# Auto-classical + RSA-hybrid strategies: keyed-substitution and
# transposition hill-climbs over the honest detector signatures, and the RSA
# shapes the tracer family leaves open: shared-factor moduli, stereotyped
# small-e plaintexts, and factoring with leaked high bits.
# ---------------------------------------------------------------------------


def _affine_best_chi(sample: str, *, skip_identity: bool = False) -> float:
    """Best (minimum) normalized chi over all 312 affine decryptions of the
    sample - the shared decline gate for the keyed climbs: when ANY
    multiply-then-shift explains the text, the shape belongs to the shift
    family's profile, not a keyed substitution or a transposition.
    skip_identity excludes the (a=1, b=0) identity and the bare shifts
    (a=1, b<>0 rides the shift sweep): the transposition gate needs it,
    because transposed text scores English chi at the identity while no
    nontrivial affine explains it."""
    best = float("inf")
    for a in _AFFINE_MULTS:
        a_inv = pow(a, -1, 26)
        shifts = range(1, 26) if skip_identity else range(26)
        for b in shifts:
            dec = "".join(chr(a_inv * (ord(ch) - 97 - b) % 26 + 97) for ch in sample)
            chi = _chi_squared_normalized(dec)
            if chi < best:
                best = chi
    return best


_VOCAB_CACHE: frozenset[str] | None = None


def _substitution_score_key(sample: str, key: str) -> float:
    """The climb objective: top-ngram coverage of the decryption under `key`
    (key[i] = plaintext letter for cipher letter chr(97 + i)), bigrams and
    trigrams weighted 1:3, plus 2x the count of length>=3 fragments that
    land in the packaged wordlist vocabulary. `sample` keeps its spaces (a
    substitution is letter-wise, so they are honest word boundaries); the
    n-gram counts run per letter-run so no pair or trigram is scored across
    a space, and the word evidence reads the same runs. Trigram coverage is
    what breaks the plateau the bigram-only objective parks on
    (adjacent-letter swaps trade one bigram hit for another); the word
    evidence is what separates the true key from near-keys that keep the
    letter-frequency profile right while permuting rare letters - a rare
    letter's n-gram evidence is thin, but a whole-word dictionary hit is
    not. All counts are frozenset lookups over a str.translate decryption,
    so a 325-swap sweep on the 600-letter sample stays fast."""
    dec = sample.translate(str.maketrans(_ALPHABET26, key))
    big = tri = words = 0
    for run in re.findall(r"[a-z]+", dec):
        big += sum(1 for i in range(len(run) - 1) if run[i : i + 2] in _TOP_BIGRAM_SET)
        tri += sum(1 for i in range(len(run) - 2) if run[i : i + 3] in _TOP_TRIGRAM_SET)
        if len(run) >= 3 and run in _vocab():
            words += 1
    return big + 3 * tri + 2 * words


def _substitution_rank_key(sample: str) -> str:
    """Frequency-rank starting key: cipher letters ranked by count are mapped
    onto English letters ranked by ETAOIN order, so the walk begins near the
    frequency-only optimum and spends its budget on structure."""
    counts = Counter(sample)
    cipher_rank = sorted(_ALPHABET26, key=lambda c: (-counts.get(c, 0), c))
    rank_map = dict(zip(cipher_rank, _SUB_ENGLISH_ORDER, strict=True))
    return "".join(rank_map[c] for c in _ALPHABET26)


def _substitution_apply(sample: str, key: str) -> str:
    """Decrypt under `key` (key[cipher letter] = plain letter) via a
    translation table; both letter cases map (the plain case is preserved),
    and every non-letter passes through untouched."""
    return sample.translate(str.maketrans(_ALPHABET26 + _ALPHABET26.upper(), key + key.upper()))


def _vocab() -> frozenset[str]:
    """The packaged wordlist vocabulary, loaded once on first use (kept off
    the module-import path so importing strategies stays cheap)."""
    global _VOCAB_CACHE
    if _VOCAB_CACHE is None:
        _VOCAB_CACHE = vocabulary()
    return _VOCAB_CACHE


def _substitution_quality(sample: str, key: str) -> float:
    """The polish and restart-ranking objective: top-bigram rate (over the
    letters-only stream - the same statistic the attack accepts on) plus a
    0.3-weighted wordlist-coverage bonus plus a 0.2-weighted per-run
    trigram rate. The anneal's raw n-gram score and this composite disagree
    near the optimum (measured: a key with more trigram hits but a lower
    rate out-scored the true key and lost the flag letters), and pure rate
    overfits the other way (a drifted key bought 5 extra top-bigram pairs
    by breaking real words - measured 0.4720 vs the true key's 0.4627 -
    which scrambles flag letters). The word weight is 0.3, not 0.15:
    measured on a 2026-keyed fixture the true key's +3 dictionary words
    (+0.0033 after weighting) were canceled exactly by a 0.0034 bigram-rate
    loss, leaving the objectives tied between the true key and a key that
    decrypted the flag wrong. Chi-squared is deliberately NOT a term: at
    near-key quality it prefers swapping zero-count rare letters (measured:
    the polish traded a correct letter for a better chi and scrambled a
    flag letter)."""
    plain = _substitution_apply(sample, key)
    words = re.findall(r"[a-z]+", plain)
    cov = 0.0
    if words:
        hits = sum(1 for w in words if len(w) >= 3 and w in _vocab())
        cov = hits / len(words)
    return _top_bigram_rate(_letters_only(plain)) + 0.3 * cov + 0.2 * _run_trigram_rate(plain)


def _substitution_cycle_polish(text: str, key: str) -> str:
    """3-cycle rotations over ALL 26 letters - the escape move single swaps
    cannot make. When a basin parks with the common letters right and the
    rest cyclically permuted, every pairwise swap trades one misplacement
    for another (measured: a basin held 6 letters wrong across cycles
    (h t y) and (i l o) while every full-swap sweep reported no
    improvement; the (h t y) rotation alone was worth +0.108 quality). The
    window is all 26 letters, not a frequency-cut: the decisive rotation on
    a 2026-keyed fixture ran through cipher-h (plaintext t, the most
    frequent letter of all), so no frequency window reaches it. Each
    unordered triple is evaluated in both rotation directions only - the
    naive ordered sweep would re-evaluate every mapping three times - so a
    sweep is C(26,3) x 2 = 5200 candidates. This phase runs on the FULL
    text, not the climb sample: measured on the same fixture the sample
    objective ranked the half-fixed key above the true key by 0.0001 while
    the full text ranked the true key higher by 0.0046 (99 vs 94 dictionary
    words), so only full-text evidence orders the last rare-letter cycle
    correctly."""
    best = _substitution_quality(text, key)
    for _ in range(SUBSTITUTION_CYCLE_SWEEPS):
        improved = False
        for ai in range(24):
            a = _ALPHABET26[ai]
            for bi in range(ai + 1, 25):
                b = _ALPHABET26[bi]
                for ci in range(bi + 1, 26):
                    c = _ALPHABET26[ci]
                    for x, y, z in ((a, b, c), (a, c, b)):
                        cand = list(key)
                        cand[ord(x) - 97] = key[ord(y) - 97]
                        cand[ord(y) - 97] = key[ord(z) - 97]
                        cand[ord(z) - 97] = key[ord(x) - 97]
                        quality = _substitution_quality(text, "".join(cand))
                        if quality > best:
                            best = quality
                            key = "".join(cand)
                            improved = True
        if not improved:
            break
    return key


def _substitution_swap_polish(text: str, key: str, sweeps: int) -> str:
    """Greedy full-sweep finish on the quality objective: try every letter
    pair swap, keep strict improvements, repeat until a sweep changes
    nothing (bounded by `sweeps`)."""
    key = list(key)
    best = _substitution_quality(text, "".join(key))
    for _ in range(sweeps):
        improved = False
        for i in range(25):
            for j in range(i + 1, 26):
                key[i], key[j] = key[j], key[i]
                score = _substitution_quality(text, "".join(key))
                if score > best:
                    best = score
                    improved = True
                else:
                    key[i], key[j] = key[j], key[i]
        if not improved:
            break
    return "".join(key)


def _substitution_polish(sample: str, key: str) -> str:
    """Sample-budget finisher for each annealing walk: swap sweeps only -
    the 3-cycle escape phase is reserved for the full-text polish (it is an
    order of magnitude more evaluations and runs once, not per walk)."""
    return _substitution_swap_polish(sample, key, SUBSTITUTION_CLIMB_SWEEPS)


def _substitution_full_polish(full: str, key: str) -> str:
    """Full-text finisher for the winning candidate: swap sweeps, then the
    all-letter 3-cycle phase - both evaluated on full-text quality, where
    the dictionary-word evidence is complete."""
    key = _substitution_swap_polish(full, key, SUBSTITUTION_CLIMB_SWEEPS)
    return _substitution_cycle_polish(full, key)


def _substitution_anneal(sample: str, seed: int, start: str) -> str:
    """One annealing walk from `start` on the raw n-gram score (bigram +
    3-weighted trigram counts - the global explorer): temperature falls
    linearly from 3.0 toward the 0.05 floor, a worse swap is kept whenever
    its deficit is under temp * 3 (the plateau-escape window), and the
    best-scoring key seen is carried out."""
    rnd = random.Random(seed)
    key = list(start)
    best_key = key[:]
    best = _substitution_score_key(sample, "".join(key))
    current = best
    for step in range(SUBSTITUTION_ANNEAL_ITERS):
        temp = max(0.05, 3.0 * (1 - step / SUBSTITUTION_ANNEAL_ITERS))
        i = rnd.randrange(26)
        j = rnd.randrange(26)
        key[i], key[j] = key[j], key[i]
        score = _substitution_score_key(sample, "".join(key))
        if score >= current or current - score < temp * 3:
            current = score
            if score > best:
                best = score
                best_key = key[:]
        else:
            key[i], key[j] = key[j], key[i]
    return "".join(best_key)


def _substitution_climb(sample: str, full: str) -> str:
    """Keyed-substitution annealer: best-of-many-restarts. Each restart runs
    a short simulated-annealing walk (the global explorer - wrong-letter
    cycles need a temporarily worse key to untangle, which greedy swaps
    cannot cross, measured: every greedy-only basin parked 6+ letters off
    while one hot walk reached a 2-wrong key). Walks are scored and polished
    on the bounded sample; the top walks by sample quality then earn the
    full-text finisher (swap sweeps + the all-letter 3-cycle phase), whose
    dictionary-word evidence is complete where the 600-letter sample's is
    not. Deterministic by construction - every RNG is seeded from module
    constants, so the same ciphertext always yields the same key. Restart 0
    starts from the frequency-rank key; the rest start from seeded shuffles
    (list-shuffle, not sample(), which draws differently), because
    all-rank-matched starts share one basin (measured: a prose sample parked
    at a near-key - common letters right, rare letters permuted - until
    shuffled basins joined the vote). Both texts are lowercased on entry:
    a substitution moves letters, not case, and every objective here
    (n-gram sets, wordlist, quality terms) runs on lowercase, so an
    uppercase handout would score every key zero and blind the search
    (measured: a 16-restart climb on an uppercase fixture returned a
    24-wrong key with every walk score 0)."""
    sample = sample.lower()
    full = full.lower()
    walks: list[tuple[float, str]] = []
    for r in range(SUBSTITUTION_ANNEAL_RESTARTS):
        seed = SUBSTITUTION_ANNEAL_SEED + r * SUBSTITUTION_ANNEAL_STRIDE
        if r == 0:
            start = _substitution_rank_key(sample)
        else:
            rnd = random.Random(seed)
            shuffled = list(_ALPHABET26)
            rnd.shuffle(shuffled)
            start = "".join(shuffled)
        key = _substitution_anneal(sample, seed, start)
        walks.append((_substitution_score_key(sample, key), key))
    walks.sort(key=lambda w: w[0], reverse=True)
    candidates = [_substitution_polish(sample, key) for _, key in walks[:SUBSTITUTION_ANNEAL_POLISH_TOP]]
    full = full[:SUBSTITUTION_FULL_SAMPLE]
    candidates.sort(key=lambda k: _substitution_quality(full, k), reverse=True)
    return _substitution_full_polish(full, candidates[0])


def _top_bigram_rate(sample: str) -> float:
    """Fraction of adjacent-letter pairs that hit the top-bigram list - the
    transposition detector's pair statistic (unigram profile intact, pair
    structure destroyed)."""
    if len(sample) < 2:
        return 0.0
    hits = sum(1 for i in range(len(sample) - 1) if sample[i : i + 2] in _TOP_BIGRAM_SET)
    return hits / (len(sample) - 1)


def _own_pair_share(sample: str, k: int = 20) -> float:
    """Share of adjacent pairs covered by the sample's OWN k most frequent
    pairs - how peaked the pair distribution is, independent of any fixed
    English list. A monoalphabetic relabeling moves this metric with the
    plaintext (~0.32: the same pairs dominate, new names); a rearrangement
    flattens it (~0.23), because no layout keeps its own pairs concentrated
    once the grid scatters the prose. Measured on the harbor fixture
    family."""
    pairs = [sample[i : i + 2] for i in range(len(sample) - 1)]
    if len(pairs) < 2:
        return 0.0
    counts = sorted(Counter(pairs).values(), reverse=True)[:k]
    return sum(counts) / len(pairs)


def _run_trigram_rate(text: str) -> float:
    """Trigram hit rate counted per letter-run - no 3-letter window spans a
    space, so joining words cannot manufacture spurious trigram hits the way
    the concatenated stream does (measured: a wrong key gains enough
    cross-boundary windows to tie the true key's concatenated rate while
    losing the within-word count 4 to 0). The denominator is the number of
    within-run windows, so the rate stays comparable across texts."""
    windows = hits = 0
    for run in re.findall(r"[a-z]+", text):
        windows += max(0, len(run) - 2)
        hits += sum(1 for i in range(len(run) - 2) if run[i : i + 3] in _TOP_TRIGRAM_SET)
    if windows == 0:
        return 0.0
    return hits / windows


def _shift_decline_chi(sample: str, *, skip_identity: bool = False) -> float:
    """Whole-sample chi under the BEST of the 26 shifts - the decline gate
    that keeps the keyed climbs off Caesar-explainable text (Caesar's own
    strategy owns that shape; a climb would only re-derive it at rank 64).
    skip_identity drops shift 0 from the sweep for the transposition gate:
    transposed text scores English unigram chi AT the identity (transposition
    preserves unigrams) while no NONZERO shift explains it - including the
    identity would decline the transposition profile itself."""
    shifts = range(1, 26) if skip_identity else range(26)
    best_chi = float("inf")
    for shift in shifts:
        dec = "".join(chr((ord(ch) - 97 - shift) % 26 + 97) for ch in sample)
        chi = _chi_squared_normalized(dec)
        if chi < best_chi:
            best_chi = chi
    return best_chi


def _score_substitution_auto(view: ChallengeView) -> tuple[int, str] | None:
    stats = view.text_stats
    if stats.letters < CLASSICAL_MIN_LETTERS or binary_shaped(view.data):
        return None
    if abs(stats.ic_deviation) >= CAESAR_IC_BAND:
        return None  # not a single-alphabet profile; the polyalphabetic rows own it
    sample = _letters_only(view.data.decode("latin-1", errors="replace"))[:SUBSTITUTION_CLIMB_SAMPLE]
    if len(sample) < CLASSICAL_MIN_LETTERS:
        return None
    if _shift_decline_chi(sample) < CAESAR_CHI_ACCEPT:
        return None  # a plain shift explains the text; caesar (score 65) takes it
    if _affine_best_chi(sample) < CAESAR_CHI_ACCEPT:
        return None  # atbash/affine explain the text; no keyed climb needed
    return 64, (
        "monoalphabetic keyed-substitution profile: unigram IC is English-like "
        "but every shift and affine decryption stays non-English - hill-climb "
        "the full 26! key space"
    )


def attack_substitution_auto(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """substitution_auto (score 64): monoalphabetic KEYED substitution via a
    deterministic annealer (frequency-rank start, seeded swap walk, greedy
    polish). The gate declines every shape the cheaper rows own - shifts and
    affines by direct decryption chi, polyalphabetic text by the IC band -
    so the climb only runs where a keyed alphabet is the remaining
    explanation. Acceptance is structural and honest by construction: the
    winning key's full decryption must reach the top-bigram acceptance floor
    (a wrong key keeps the unigram profile - rank-matched gibberish scores
    low frequency chi - but collapses pair structure, which is the only
    statistic a permutation cipher can move) AND land the flag shape or the
    view's crib. The refusal row reports the measured rate against the
    floor."""
    text = view.data.decode("latin-1", errors="replace")
    letters = _letters_only(text)
    if len(letters) < CLASSICAL_MIN_LETTERS:
        return result_row(
            "substitution_auto",
            False,
            f"too few letters ({len(letters)}) for substitution statistics; the floor is {CLASSICAL_MIN_LETTERS}",
        )
    # The climb runs on the ciphertext WITH its spaces (a substitution is
    # letter-wise, so they are honest word boundaries for the word-evidence
    # term); the cap counts letters, not characters.
    seen = 0
    cut = len(text)
    for pos, ch in enumerate(text):
        if ch.isascii() and ch.isalpha():
            seen += 1
            if seen >= SUBSTITUTION_CLIMB_SAMPLE:
                cut = pos + 1
                break
    key = _substitution_climb(text[:cut], text)
    decrypted = _substitution_apply(text, key)
    rate = _top_bigram_rate(_letters_only(decrypted))
    chi = _chi_squared_normalized(_letters_only(decrypted))
    flag_hit = shapes.extract_flag(decrypted) is not None
    crib_hit = bool(view.crib) and view.crib.lower() in decrypted.lower()
    if rate >= CLASSICAL_BIGRAM_FLOOR and (flag_hit or crib_hit):
        evidence = "flag shape" if flag_hit else f"crib '{view.crib}'"
        return result_row(
            "substitution_auto",
            True,
            f"annealer key recovered: top-bigram rate {rate:.2f} (floor {CLASSICAL_BIGRAM_FLOOR}), "
            f"normalized chi {chi:.3f}, {evidence} present",
            flag=decrypted,
            params={"key": key},
        )
    return result_row(
        "substitution_auto",
        False,
        f"the annealer's best decryption reaches top-bigram rate {rate:.2f}, below the "
        f"{CLASSICAL_BIGRAM_FLOOR} acceptance floor (crib present: {bool(view.crib)}) - "
        "no English key emerged, so the text is probably not a keyed substitution",
        params={"key": key},
    )


def _columnar_layout(ct: str, klen: int, order: list[int]) -> str:
    """Inverse of the shipped columnar layout (tools_classical._columnar):
    the ciphertext hands out column order[0], then order[1], ... where
    column j of the grid is plaintext[j::klen] (length q+1 for the first r
    columns, r = len % klen, else q). Reassemble row-major."""
    n = len(ct)
    q, r = divmod(n, klen)
    cols: dict[int, str] = {}
    pos = 0
    for j in order:
        length = q + (1 if j < r else 0)
        cols[j] = ct[pos : pos + length]
        pos += length
    rows = q + (1 if r else 0)
    out: list[str] = []
    for row in range(rows):
        for j in range(klen):
            col = cols[j]
            if row < len(col):
                out.append(col[row])
    return "".join(out)


def _columnar_order_score(ct: str, klen: int, order: list[int]) -> float:
    """The climb objective for one candidate order: top-bigram rate of the
    reassembled letters (structural - order changes which pairs become
    adjacent, and the unigram profile cannot move)."""
    return _top_bigram_rate(_columnar_layout(ct, klen, order))


def _columnar_solve(ct: str, klen: int, sample_len: int) -> tuple[list[int], float]:
    """Best column order for a key length: exhaustive over all orderings
    when klen! stays small (2..7 - at most 5040 rate evals, sub-second),
    seeded-annealing swaps beyond that (8..12). Both paths minimize nothing
    and maximize the same rate, so their outputs rank against each other."""
    if math.factorial(klen) <= 5040:
        best_order: list[int] | None = None
        best = -1.0
        for order in itertools.permutations(range(klen)):
            score = _columnar_order_score(ct[:sample_len], klen, list(order))
            if score > best:
                best, best_order = score, list(order)
        return best_order, best
    rnd = random.Random(SUBSTITUTION_ANNEAL_SEED + klen)
    order = list(range(klen))
    best_order = order[:]
    best = _columnar_order_score(ct[:sample_len], klen, order)
    current = best
    for step in range(3000):
        temp = max(0.01, 0.15 * (1 - step / 3000))
        i = rnd.randrange(klen)
        j = rnd.randrange(klen)
        order[i], order[j] = order[j], order[i]
        score = _columnar_order_score(ct[:sample_len], klen, order)
        if score >= current or current - score < temp * 0.5:
            current = score
            if score > best:
                best = score
                best_order = order[:]
        else:
            order[i], order[j] = order[j], order[i]
    return best_order, best


def _columnar_key_for(order: list[int]) -> str:
    """A keyword whose _col_order equals `order` (rank letters), so the
    winner can be re-encrypted/checked through the shared primitive."""
    pos = {col: rank for rank, col in enumerate(order)}
    return "".join(chr(65 + pos[j]) for j in range(len(order)))


def _rail_decrypt(ct: str, rails: int) -> str:
    """Inverse rail-fence via the shared zigzag order: order[k] is the rail
    position of ciphertext character k, so out[order[k]] = ct[k]."""
    order = _rail_positions(len(ct), rails, 0)
    out = [""] * len(ct)
    for k, target in enumerate(order):
        out[target] = ct[k]
    return "".join(out)


def _score_transposition_auto(view: ChallengeView) -> tuple[int, str] | None:
    stats = view.text_stats
    if stats.letters < CLASSICAL_MIN_LETTERS or binary_shaped(view.data):
        return None
    if abs(stats.ic_deviation) >= CAESAR_IC_BAND:
        return None  # unigram profile must be English-like (transposition preserves it)
    sample = _letters_only(view.data.decode("latin-1", errors="replace"))[:TRANSPOSITION_SAMPLE_LETTERS]
    if len(sample) < CLASSICAL_MIN_LETTERS:
        return None
    if _top_bigram_rate(sample) >= TRANSPOSITION_BIGRAM_CEIL:
        return None  # adjacent pairs still English: a transposition is ruled OUT
    if _own_pair_share(sample) >= TRANSPOSITION_PAIR_PROFILE_FLOOR:
        return None  # the pair profile is still peaked (only relabeled): a
        # monoalphabetic substitution destroyed the fixed-list rate just like
        # a layout would, but its own pairs stay concentrated - declined so
        # the keyed-climb row owns the handout
    if _shift_decline_chi(sample, skip_identity=True) < CAESAR_CHI_ACCEPT:
        return None  # a nonzero shift explains it better than any rearrangement would
    if _affine_best_chi(sample, skip_identity=True) < CAESAR_CHI_ACCEPT:
        return None  # nontrivial affine shapes also keep the IC and destroy pairs
    return 63, (
        "transposition profile: unigram frequencies English, adjacent-pair "
        "structure destroyed (bigram rate under the ceiling) - columnar "
        "orders + rail-fence rails, ranked by decryption bigram rate"
    )


def attack_transposition_auto(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """transposition_auto (score 63): columnar (key lengths 2-12) and
    rail-fence (rails 2-10), reusing the shipped layout semantics
    (tools_classical._columnar grid, _rail_positions zigzag). Candidates
    rank by the decrypted sample's top-bigram rate - the structural
    statistic: a wrong order keeps the unigram profile (so chi cannot rank
    here either) while the right order restores pair adjacency (measured:
    ciphertext ~0.26, wrong order ~0.36, correct ~0.48). The winner's
    sample order IS the full-body key (same grid), so the body decrypts
    with it directly; acceptance needs the rate floor plus flag/crib
    evidence. Key-length recovery rides on the rate: the true width
    out-scores every wrong width, and the params carry it for the
    fixture's assertion."""
    text = view.data.decode("latin-1", errors="replace")
    letters = _letters_only(text)
    if len(letters) < CLASSICAL_MIN_LETTERS:
        return result_row(
            "transposition_auto",
            False,
            f"too few letters ({len(letters)}) for transposition statistics; the floor is {CLASSICAL_MIN_LETTERS}",
        )
    sample = letters[:TRANSPOSITION_SAMPLE_LETTERS]
    best: tuple[float, str, int, list[int] | None] | None = None
    for klen in range(2, TRANSPOSITION_MAX_KEYLEN + 1):
        if klen * 8 > len(sample):
            break  # columns too thin for order statistics to mean anything
        order, rate = _columnar_solve(sample, klen, len(sample))
        if best is None or rate > best[0]:
            best = (rate, "columnar", klen, order)
    # The rail stream keeps its spaces (they occupy zigzag positions), so its
    # candidates solve on a raw-text prefix - the zigzag is position-wise
    # (rail (k mod (2r-2))), prefix-stable by construction - and the rate is
    # read from the decrypted letters only, so both branches rank on the same
    # statistic.
    rail_text = text[: TRANSPOSITION_SAMPLE_LETTERS * 2]
    for rails in range(2, TRANSPOSITION_MAX_RAILS + 1):
        if rails * 8 > len(rail_text):
            break
        dec = _rail_decrypt(rail_text, rails)
        rate = _top_bigram_rate(_letters_only(dec))
        if best is None or rate > best[0]:
            best = (rate, "rail_fence", rails, None)
    if best is None:  # pragma: no cover - unreachable: the 20-letter floor above
        # guarantees two columns fit (a column needs 8 letters, two need 16)
        return result_row(
            "transposition_auto",
            False,
            f"no candidate layout fits {len(sample)} letters (columns need 8 letters each)",
        )
    rate, cipher, width, order = best
    if rate < CLASSICAL_BIGRAM_FLOOR:
        return result_row(
            "transposition_auto",
            False,
            f"best layout ({cipher} width {width}) decrypts to top-bigram rate {rate:.2f}, "
            f"below the {CLASSICAL_BIGRAM_FLOOR} acceptance floor - the pair destruction "
            "probably comes from something other than a layout permutation",
        )
    if cipher == "columnar":
        # The columnar ct is a letters-only stream (the shipped primitive
        # strips non-letters and pads), so the body decrypts exactly with
        # the sample-solved order.
        decrypted = _columnar_layout(re.sub(r"\s+", "", text), width, order)
        params: dict = {
            "cipher": "columnar",
            "keylen": width,
            "key": _columnar_key_for(order),
        }
    else:
        # Rail-fence keeps spaces in the stream and the zigzag order is
        # length-independent for a fixed rail count, so the FULL text
        # decrypts with the sample-solved rails (flag shapes come back
        # byte-exact).
        decrypted = _rail_decrypt(text, width)
        params = {"cipher": "rail_fence", "rails": width}
    full_rate = _top_bigram_rate(_letters_only(decrypted))
    flag_hit = shapes.extract_flag(decrypted) is not None
    crib_hit = bool(view.crib) and view.crib.lower() in decrypted.lower()
    if full_rate >= CLASSICAL_BIGRAM_FLOOR and (flag_hit or crib_hit):
        evidence = "flag shape" if flag_hit else f"crib '{view.crib}'"
        return result_row(
            "transposition_auto",
            True,
            f"{cipher} layout recovered: sample rate {rate:.2f}, full-text rate "
            f"{full_rate:.2f} (floor {CLASSICAL_BIGRAM_FLOOR}), {evidence} present",
            flag=decrypted,
            params=params,
        )
    return result_row(
        "transposition_auto",
        False,
        f"the {cipher} decryption restores pair structure but carries no flag shape or "
        f"crib ('{view.crib or 'none'}') - an English-looking false positive is not accepted",
    )


def _score_rsa_batch_gcd(view: ChallengeView) -> tuple[int, str] | None:
    if len({t.n for t in view.triples}) < 2:
        return None
    return 76, (
        "multiple RSA moduli in one handout - pairwise gcd exposes a shared "
        "prime from weak key generation, then each modulus decrypts against "
        "its own cofactor"
    )


def _score_rsa_stereotyped(view: ChallengeView) -> tuple[int, str] | None:
    if not view.crib:
        return None
    triple = next((t for t in view.triples if t.e in _SMALL_E_VALUES), None)
    if triple is None:
        return None
    return 84, (
        f"small exponent e={triple.e} with known prefix '{view.crib}' - the "
        "stereotyped-message shape: unknown tail brute-forced, then Coppersmith "
        "as the unknown grows"
    )


def _score_rsa_known_high_bits(view: ChallengeView) -> tuple[int, str] | None:
    if not view.triples:
        return None
    n = view.triples[0].n
    used = {t.n for t in view.triples} | {t.e for t in view.triples} | {t.c for t in view.triples}
    half = n.bit_length() // 2
    for v in list(view.ints.values()) + list(view.bare_ints):
        if v in used or v < 2 or v >= n:
            continue
        shift = half - v.bit_length()
        if _RSA_LEAK_MIN_SHIFT <= shift <= _RSA_LEAK_MAX_SHIFT:
            return 83, (
                f"unconsumed {v.bit_length()}-bit integer beside the RSA triple - the "
                f"partial-prime shape (top half of p): Coppersmith's factoring with "
                "high bits recovers the low half exactly"
            )
    return None


def attack_rsa_batch_gcd(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """rsa_batch_gcd (score 76): pairwise GCD across every DISTINCT modulus
    in the classified view. Handouts generated on one weak RNG reuse primes,
    and a single gcd exposes the shared factor - the classic batch-GCD
    event. Honest scope: pairwise, no product tree (handouts carry a
    handful of moduli, not a key dump); a nontrivial gcd must be a proper
    divisor of BOTH moduli, and each affected modulus then decrypts against
    its own cofactor. Moduli whose gcd turns out unusable (e not invertible
    mod phi) are reported in the refusal, not silently dropped."""
    seen: dict[int, Triple] = {}
    for t in view.triples:
        seen.setdefault(t.n, t)
    moduli = list(seen.values())
    if len(moduli) < 2:
        return result_row(
            "rsa_batch_gcd",
            False,
            f"only {len(moduli)} distinct modulus in the classified view - batch gcd needs at least two",
        )
    hit: tuple[Triple, Triple, int] | None = None
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            g = math.gcd(moduli[i].n, moduli[j].n)
            if 1 < g < min(moduli[i].n, moduli[j].n):
                hit = (moduli[i], moduli[j], g)
                break
        if hit is not None:
            break
    if hit is None:
        return result_row(
            "rsa_batch_gcd",
            False,
            f"no pairwise gcd over {len(moduli)} moduli exposed a shared prime - the keys are independent",
        )
    t1, t2, shared = hit
    recovered: list[tuple[Triple, int | None, str | None]] = []
    for t in (t1, t2):
        p, q = shared, t.n // shared
        phi = (p - 1) * (q - 1)
        if math.gcd(t.e, phi) != 1:
            recovered.append((t, None, f"e={t.e} not invertible mod phi"))
            continue
        d = pow(t.e, -1, phi)
        recovered.append((t, pow(t.c, d, t.n), None))
    details = []
    for t, m, err in recovered:
        label = f"n={t.n}" if len(str(t.n)) < 20 else f"n=...{str(t.n)[-8:]}"
        details.append(f"{label}: {'plaintext recovered' if m is not None else err}")
    good = [(t, m) for t, m, err in recovered if m is not None]
    if not good:
        return result_row(
            "rsa_batch_gcd",
            False,
            f"shared prime {shared} found ({len(good)}/{len(recovered)} usable), but no "
            "modulus decrypts: " + "; ".join(err for _, _, err in recovered if err),
            params={"shared": shared},
        )
    t, m = good[0]
    return result_row(
        "rsa_batch_gcd",
        True,
        f"shared factor {shared} between {len(moduli)} moduli; {len(good)} plaintext(s) "
        "recovered: " + "; ".join(details),
        flag=_m_to_flag(m),
        params={"shared": shared, "m": m, "n": t.n, "e": t.e},
    )


def attack_rsa_stereotyped(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """rsa_stereotyped (score 84): small public exponent + known plaintext
    prefix (the view's crib) - the stereotyped-message shape. Unknown tails
    through 3 printable bytes brute-force against the m^e == c identity;
    4..8 unknown bytes go through Coppersmith's small-root method (the
    shared lattice core, beta = 1) on the monic binomial (A + x)^e - c,
    growing the unknown one byte at a time - each length's Howgrave-Graham
    envelope is checked exactly before any LLL work, so an over-long
    unknown refuses honestly instead of burning the budget. Prefix-only by
    design: the crib anchors the head, everything after it is unknown."""
    from triage_web.crypto.lattice import LatticeRefused, coppersmith_small_root

    prefix = view.crib
    if not prefix:
        return result_row(
            "rsa_stereotyped",
            False,
            "no crib in the classified view - the stereotyped shape needs a known prefix",
        )
    triple = next((t for t in view.triples if t.e in _SMALL_E_VALUES), None)
    if triple is None:
        return result_row(
            "rsa_stereotyped",
            False,
            "no small-exponent triple in the classified view - the stereotyped shape needs e in "
            f"{sorted(_SMALL_E_VALUES)}",
        )
    try:
        pbytes = prefix.encode("ascii")
    except UnicodeEncodeError:
        return result_row(
            "rsa_stereotyped",
            False,
            f"crib '{prefix}' is not ASCII - RSA plaintexts are byte strings",
        )
    e_val, n, c = triple.e, triple.n, triple.c
    max_bytes = min(RSA_STEREO_MAX_MIDDLE_BYTES, n.bit_length() // 8 - len(pbytes))
    if max_bytes < 1:
        return result_row(
            "rsa_stereotyped",
            False,
            f"the {len(pbytes)}-byte prefix leaves no room for an unknown under the {n.bit_length()}-bit modulus",
        )
    for L in range(1, min(RSA_STEREO_MAX_BRUTE_BYTES, max_bytes) + 1):
        base = int.from_bytes(pbytes + b"\x00" * L, "big")
        for combo in itertools.product(range(0x20, 0x7F), repeat=L):
            cand = base + int.from_bytes(bytes(combo), "big")
            if pow(cand, e_val, n) == c:
                return result_row(
                    "rsa_stereotyped",
                    True,
                    f"prefix '{prefix}' + {L} brute-forced printable byte(s) verified (m^e == c mod N)",
                    flag=_m_to_flag(cand),
                    params={"e": e_val, "unknown_bytes": L, "mode": "brute"},
                )
    attempts: list[str] = []
    for L in range(RSA_STEREO_MAX_BRUTE_BYTES + 1, max_bytes + 1):
        base = int.from_bytes(pbytes + b"\x00" * L, "big")
        coeffs = [math.comb(e_val, k) * base ** (e_val - k) % n for k in range(1, e_val)]
        coeffs = [(base**e_val - c) % n, *coeffs, 1]
        try:
            x0 = coppersmith_small_root(coeffs, n, 1 << (8 * L))
        except LatticeRefused as exc:
            attempts.append(f"{L} unknown byte(s): {exc}")
            continue
        if x0 is None:
            attempts.append(f"{L} unknown byte(s): reduction found no in-range root")
            continue
        cand = base + x0
        if pow(cand, e_val, n) == c:
            return result_row(
                "rsa_stereotyped",
                True,
                f"prefix '{prefix}' + {L}-byte Coppersmith root verified (m^e == c mod N); "
                "the small-e envelope held so no brute force was needed",
                flag=_m_to_flag(cand),
                params={"e": e_val, "unknown_bytes": L, "mode": "coppersmith"},
            )
        attempts.append(  # pragma: no cover - unreachable: beta = 1 makes _hg_root_scan re-verify
            # f(x0) == 0 mod n before returning, and f IS (base + x)^e - c here
            f"{L} unknown byte(s): candidate root failed the m^e check"
        )
    tail = "; ".join(attempts) if attempts else f"no length in (4..{max_bytes}) fit the modulus"
    return result_row(
        "rsa_stereotyped",
        False,
        f"prefix '{prefix}' unverified through every unknown length "
        f"(1..{RSA_STEREO_MAX_BRUTE_BYTES} brute, 4..{max_bytes} Coppersmith): {tail}",
    )


def attack_rsa_known_high_bits(data: bytes, view: ChallengeView, caps: dict) -> dict:
    """rsa_known_high_bits (score 83): a partial prime leak - the top half
    of p handed in as a bare or unconsumed labeled integer (classify's label
    set has no p_high label, so the leak rides in view.bare_ints or as an
    unused entry of view.ints). For each candidate leak, every plausible
    shift s (the leak's own width, then one wider - a top-bit-truncated
    prime drops the true shift by one) rebuilds p = leak * 2^s + x and hands
    the monic binomial x + leak * 2^s to Coppersmith's
    factoring-with-high-bits (beta = 1/2) over the shared lattice core: the
    root recovers the low bits exactly, and p is verified by n % p == 0
    before any decryption. Shifts past the beta = 1/2 envelope refuse before
    any LLL work, so the attack stays inside the strategy budget."""
    from triage_web.crypto.lattice import LatticeRefused, coppersmith_small_root

    triple = view.triples[0]
    n = triple.n
    used = {t.n for t in view.triples} | {t.e for t in view.triples} | {t.c for t in view.triples}
    leaks = [v for v in view.ints.values() if v not in used]
    leaks += [v for v in view.bare_ints if v not in used]
    if not leaks:
        return result_row(
            "rsa_known_high_bits",
            False,
            "no unconsumed integer in the classified view - the partial-prime shape "
            "needs the top half of p as a standalone value",
        )
    half = n.bit_length() // 2
    attempts: list[str] = []
    for leak in leaks:
        if leak < 2 or leak >= n:
            continue
        s0 = half - leak.bit_length()
        # nextprime carry: p can cross the 2^half mark, putting its true bit
        # length at half + 1 - so the derived shift is off by one exactly
        # then. The window covers the derived shift and its neighbors.
        for shift in (s0 + 1, s0, s0 - 1, s0 - 2):
            if not _RSA_LEAK_MIN_SHIFT <= shift <= _RSA_LEAK_MAX_SHIFT:
                continue
            head = leak << shift
            if head >= n:  # pragma: no cover - unreachable: the shift window caps
                # the head under 2^(half+1), and n >= 2^(2*half-1) dwarfs it
                continue
            try:
                x0 = coppersmith_small_root([head % n, 1], n, 1 << shift, beta_num=1, beta_den=2)
            except LatticeRefused as exc:
                attempts.append(f"leak ...{str(leak)[-6:]} at shift {shift}: {exc}")
                continue
            if x0 is None:
                attempts.append(f"leak ...{str(leak)[-6:]} at shift {shift}: no in-range root")
                continue
            p = head + x0
            if p <= 1 or n % p != 0:
                attempts.append(f"leak ...{str(leak)[-6:]} at shift {shift}: candidate p failed n % p")
                continue
            q = n // p
            phi = (p - 1) * (q - 1)
            if math.gcd(triple.e, phi) != 1:
                return result_row(
                    "rsa_known_high_bits",
                    True,
                    f"prime factorization recovered from the partial leak at shift {shift} "
                    f"(n % p == 0), but e={triple.e} is not invertible mod phi - no plaintext",
                    params={"p": p, "q": q, "shift": shift, "leak_bits": leak.bit_length()},
                )
            d = pow(triple.e, -1, phi)
            m = pow(triple.c, d, n)
            return result_row(
                "rsa_known_high_bits",
                True,
                f"prime p recovered from the partial leak at shift {shift}: Coppersmith "
                f"root verified by n % p == 0; decrypted against the {p.bit_length()}-bit "
                "cofactor pair",
                flag=_m_to_flag(m),
                params={"p": p, "q": q, "shift": shift, "leak_bits": leak.bit_length()},
            )
    tail = "; ".join(attempts) if attempts else f"no leak fit the {half}-bit shift window"
    return result_row(
        "rsa_known_high_bits",
        False,
        f"no candidate leak reconstructed the prime: {tail}",
    )
