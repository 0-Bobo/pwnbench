"""The crypto strategy registry: plan() ranking + run_plans orchestration
+ the ported flag oracle.

Mirrors the autopwn registry mechanics closely enough that the frontend's
existing plans-panel render consumes crypto plans unchanged: {name, score,
why} plain dicts, sorted score-desc, deduped (registry.py:522-540), and the
unknown-strategy honest Attempt (registry.py:543-547) kept as the defensive
branch for any future score row that lands before its strategy. Every
ranking row carries a run: the classical, RSA-family and lattice/PRNG rows
are all landed; no deferred rows. Grading annotates, never gates:
flag_matches may only relabel a row's confidence (verified vs shape-only):
the plan list and result-row set are IDENTICAL with and without a pattern.

This module imports neither the oracle's script directory (the
dependency-direction prohibition: the parity test imports both
implementations) nor the web framework (the thin-seam rule, server.py
owns every route).
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable
from dataclasses import dataclass

from triage_web import crypto
from triage_web.crypto.classify import _SMALL_E_VALUES, ChallengeView, _int_root_exact, _wiener_candidate
from triage_web.crypto.solvers import (
    attack_bacon,
    attack_hash_charmap,
    attack_progressive_caesar,
    attack_rsa_per_char,
    attack_vigenere_crib,
    attack_xor_known_prefix,
    score_bacon,
    score_hash_charmap,
    score_progressive_caesar,
    score_rsa_per_char,
    score_vigenere_crib,
    score_xor_known_prefix,
)
from triage_web.crypto.strategies import (
    CAESAR_IC_BAND,
    CLASSICAL_MIN_LETTERS,
    KNAPSACK_DENSITY_BOUND,
    STAT_SAMPLE_LETTERS,
    VIGENERE_COLUMN_IC_FLOOR,
    VIGENERE_IC_BAND_HI,
    VIGENERE_IC_BAND_LO,
    VIGENERE_MAX_KEYLEN,
    VIGENERE_MIN_LETTERS,
    XOR_MIN_BYTES,
    XOR_REPEATING_HAMMING_MAX,
    XOR_REPEATING_MAX_KEYLEN,
    XOR_REPEATING_MIN_BYTES,
    XOR_SAMPLE_BYTES,
    _avg_column_ic,
    _avg_normalized_hamming,
    _factor_candidates,
    _fermat_near_square,
    _letters_only,
    _score_rsa_batch_gcd,
    _score_rsa_known_high_bits,
    _score_rsa_stereotyped,
    _score_substitution_auto,
    _score_transposition_auto,
    attack_caesar,
    attack_common_modulus,
    attack_factor_small,
    attack_hastad_broadcast,
    attack_hnp_lll,
    attack_knapsack_lll,
    attack_mt19937_seed,
    attack_rsa_batch_gcd,
    attack_rsa_known_high_bits,
    attack_rsa_small_e,
    attack_rsa_stereotyped,
    attack_substitution_auto,
    attack_transposition_auto,
    attack_vigenere,
    attack_wiener,
    attack_xor_repeating,
    attack_xor_single,
    binary_shaped,
    byte_material,
    result_row,
)

__all__ = [
    "STRATEGIES",
    "Strategy",
    "flag_matches",
    "json_safe",
    "plan",
    "run_plans",
    "run_strategy",
]

ScoreFn = Callable[[ChallengeView], "tuple[int, str] | None"]
RunFn = Callable[[bytes, ChallengeView, dict], dict]


@dataclass(frozen=True)
class Strategy:
    """The autopwn Strategy twin (registry.py:117-133 minus remote_capable:
    nothing in the Crypto tab runs remotely)."""

    name: str
    score: ScoreFn
    run: RunFn


# Score functions: RSA-family gates in pure integer arithmetic (the Wiener
# bound is math.isqrt(math.isqrt(N)) // 3; float N**0.25 raises OverflowError
# at 2048-bit).


def _score_rsa_small_e(view: ChallengeView) -> tuple[int, str] | None:
    for t in view.triples:
        if t.e in _SMALL_E_VALUES and t.c < t.n:
            _root, exact = _int_root_exact(t.c, t.e)
            shape = "no-wrap: c is a perfect e-th power" if exact else "wrap shape: retry budgeted"
            return 80, f"small exponent e={t.e}, no padding: take the exact e-th root ({shape})"
    return None


def _score_common_modulus(view: ChallengeView) -> tuple[int, str] | None:
    triples = view.triples
    for i in range(len(triples)):
        for j in range(i + 1, len(triples)):
            a, b = triples[i], triples[j]
            if a.n == b.n and math.gcd(a.e, b.e) == 1:
                return 88, "same modulus, two coprime exponents: extended GCD recovers m"
    return None


def _score_hastad_broadcast(view: ChallengeView) -> tuple[int, str] | None:
    by_e: dict[int, set[int]] = {}
    for t in view.triples:
        if t.e in _SMALL_E_VALUES:
            ns = by_e.setdefault(t.e, set())
            ns.add(t.n)
    for e_val, distinct_ns in by_e.items():
        if len(distinct_ns) >= e_val:
            return 85, f"same message under e={e_val} coprime moduli: solve with CRT + exact root"
    return None


def _score_wiener(view: ChallengeView) -> tuple[int, str] | None:
    """wiener's gate (score 82): the shared domain predicate plus the
    committed integer-bound ranking heuristic e < isqrt(isqrt(N)) // 3
    (float N**0.25 raises OverflowError at 2048-bit: the live-caught
    pitfall)."""
    for t in view.triples:
        if t.e in _SMALL_E_VALUES and t.c < t.n and _int_root_exact(t.c, t.e)[1]:
            continue
        if _wiener_candidate(t.n, t.e):
            return 82, "e/N continued-fraction convergents recover a small d"
    return None


def _score_factor_small(view: ChallengeView) -> tuple[int, str] | None:
    """factor_small's gates (75 Fermat-viable / 70 generic semiprime-shaped):
    the FIRST modulus candidate, the same candidate the attack targets,
    via the shared _factor_candidates order, so score and run cannot drift,
    inside the 64-bit budget and odd. The 75 row probes the Fermat-viable
    shape with a 16-step near-square probe (measured: 1 iteration for
    close-prime pairs); the 70 row is the generic semiprime shape. Both
    why-strings name the 64-bit cap so the budget is visible at plan time;
    out-of-budget moduli refuse at score (no row) AND at run (an honest
    ok=false naming the cap): annotation never suppression."""
    candidates = _factor_candidates(view)
    if not candidates:
        return None
    n = candidates[0]
    if n <= 3 or n % 2 == 0 or n.bit_length() > crypto.TRIAGE_CRYPTO_FACTOR_MAX_BITS:
        return None
    found, _iters, _other = _fermat_near_square(n, 16)
    if found is not None:
        return 75, (
            "close-prime modulus: Fermat lands within a handful of near-square "
            "steps (64-bit budget: TRIAGE_CRYPTO_FACTOR_MAX_BITS); "
            "Fermat -> Pollard rho -> factorint ladder"
        )
    return 70, (
        "semiprime-shaped modulus within the 64-bit budget "
        "(TRIAGE_CRYPTO_FACTOR_MAX_BITS): Fermat near-square, then Pollard "
        "rho, seconds; factorint as the HAS_SYMPY front door"
    )


def _score_caesar(view: ChallengeView) -> tuple[int, str] | None:
    """Caesar's gate (score 65): printable letter text with a single
    shifted-letter profile: enough letters and an English-like IC
    (shift-invariant, so a Caesar ciphertext keeps it; polyalphabetic text
    sits below the band, far outside). The printable-text condition keeps
    binary ciphertext's accidental letter subsets from firing the gate.
    Plain English prose legitimately ranks here: shift 0 is the identity
    cipher and the attack answers it honestly."""
    stats = view.text_stats
    if (
        stats.letters >= CLASSICAL_MIN_LETTERS
        and abs(stats.ic_deviation) < CAESAR_IC_BAND
        and not binary_shaped(view.data)
    ):
        return 65, "monoalphabetic shift profile: all-26 chi-squared brute"
    return None


def _score_xor_single(view: ChallengeView) -> tuple[int, str] | None:
    """xor_single's gate (score 60): byte-level material: binary-shaped,
    long enough for the 256-way brute. A printable text handout never reads
    as binary, so this stays silent on prose; the no-signal fallback pair
    below still plans both cheap brutes explicitly."""
    raw = byte_material(view)
    if len(raw) >= XOR_MIN_BYTES and binary_shaped(raw):
        return 60, "single-byte key: 256-way scored brute"
    return None


def _score_vigenere(view: ChallengeView) -> tuple[int, str] | None:
    """vigenere's gate (score 70): printable letter text whose whole-text
    IC sits in the polyalphabetic band (~0.038-0.054: English prose sits
    at ~0.0667, above the band) AND showing length-dependence: at least one
    candidate keylength's average column IC clears the English-like floor
    (uniform letters in the band never show it, their columns stay flat).
    The IC here is the letters-only statistic classify already computed;
    the column scan samples the letters-only sequence
    under the same statistical cap the attack uses."""
    stats = view.text_stats
    if stats.letters < VIGENERE_MIN_LETTERS or binary_shaped(view.data):
        return None
    if not (VIGENERE_IC_BAND_LO <= stats.index_of_coincidence <= VIGENERE_IC_BAND_HI):
        return None
    letters = _letters_only(view.data.decode("latin-1", errors="replace"))
    sample = letters[:STAT_SAMPLE_LETTERS]
    best = max(_avg_column_ic(sample, k) for k in range(2, min(VIGENERE_MAX_KEYLEN, len(sample) // 8) + 1))
    if best >= VIGENERE_COLUMN_IC_FLOOR:
        return 70, "IC deviation with length-dependence: Kasiski/IC + per-column chi-squared"
    return None


def _score_xor_repeating(view: ChallengeView) -> tuple[int, str] | None:
    """xor_repeating's gate (score 72): binary-shaped bytes with a
    normalized-Hamming periodicity signal: the best candidate keylength's
    averaged bits/byte at or under the measured ceiling (random bytes sit
    ~3.9; repeating-key ciphertext of English ~2.5)."""
    raw = byte_material(view)
    if len(raw) < XOR_REPEATING_MIN_BYTES or not binary_shaped(raw):
        return None
    sample = raw[:XOR_SAMPLE_BYTES]
    max_klen = min(XOR_REPEATING_MAX_KEYLEN, len(sample) // 8)
    best = min(_avg_normalized_hamming(sample, k) for k in range(2, max_klen + 1))
    if best <= XOR_REPEATING_HAMMING_MAX:
        return 72, f"normalized-Hamming periodicity (best {best:.2f} bits/byte): solve column by column"
    return None


# The registered strategies: the tracer, the classical four, the RSA
# family, and the lattice/PRNG rows (no deferred rows: every ranking row
# carries a run).
def _score_knapsack_lll(view: ChallengeView) -> tuple[int, str] | None:
    st = view.structure
    if st.knapsack and st.knapsack_density is not None and st.knapsack_density < KNAPSACK_DENSITY_BOUND:
        return 78, (f"low-density subset-sum (d={st.knapsack_density:.4f}) - CJLOSS lattice + LLL")
    return None


def _score_hnp_lll(view: ChallengeView) -> tuple[int, str] | None:
    if view.structure.hnp:
        return 76, (f"MSB-leak hidden-number ({view.structure.hnp_pairs} (t, a) pairs) - embedding lattice + LLL")
    return None


def _score_mt19937_seed(view: ChallengeView) -> tuple[int, str] | None:
    st = view.structure
    if st.mt19937 and len(st.mt_outputs) >= 2:
        return 62, (
            f"{len(st.mt_outputs)} small outputs with seed-hint words - "
            "small-seed MT19937 brute, confirmed on the following outputs"
        )
    return None


STRATEGIES: list[Strategy] = [
    Strategy("bacon", score_bacon, attack_bacon),
    Strategy("hash_charmap", score_hash_charmap, attack_hash_charmap),
    Strategy("vigenere_crib", score_vigenere_crib, attack_vigenere_crib),
    Strategy("progressive_caesar", score_progressive_caesar, attack_progressive_caesar),
    Strategy("rsa_per_char", score_rsa_per_char, attack_rsa_per_char),
    Strategy("xor_known_prefix", score_xor_known_prefix, attack_xor_known_prefix),
    Strategy("rsa_small_e", _score_rsa_small_e, attack_rsa_small_e),
    Strategy("common_modulus", _score_common_modulus, attack_common_modulus),
    Strategy("hastad_broadcast", _score_hastad_broadcast, attack_hastad_broadcast),
    Strategy("wiener", _score_wiener, attack_wiener),
    Strategy("factor_small", _score_factor_small, attack_factor_small),
    Strategy("caesar", _score_caesar, attack_caesar),
    Strategy("vigenere", _score_vigenere, attack_vigenere),
    Strategy("xor_repeating", _score_xor_repeating, attack_xor_repeating),
    Strategy("xor_single", _score_xor_single, attack_xor_single),
    Strategy("knapsack_lll", _score_knapsack_lll, attack_knapsack_lll),
    Strategy("hnp_lll", _score_hnp_lll, attack_hnp_lll),
    Strategy("mt19937_seed", _score_mt19937_seed, attack_mt19937_seed),
    Strategy("substitution_auto", _score_substitution_auto, attack_substitution_auto),
    Strategy("transposition_auto", _score_transposition_auto, attack_transposition_auto),
    Strategy("rsa_batch_gcd", _score_rsa_batch_gcd, attack_rsa_batch_gcd),
    Strategy("rsa_stereotyped", _score_rsa_stereotyped, attack_rsa_stereotyped),
    Strategy("rsa_known_high_bits", _score_rsa_known_high_bits, attack_rsa_known_high_bits),
]

_BY_NAME: dict[str, Strategy] = {s.name: s for s in STRATEGIES}


def plan(view: ChallengeView) -> list[dict]:
    """Rank the strategy table against the classified view: {name, score, why}
    plain dicts, sorted score-desc, deduped (the registry.py:522-540
    shape). No signal at all falls back to the cheap pair (the
    registry.py:528-532 precedent) with why-strings saying so: a plan is
    always non-empty."""
    plans: list[dict] = []
    for strat in STRATEGIES:
        scored = strat.score(view)
        if scored is not None:
            plans.append({"name": strat.name, "score": scored[0], "why": scored[1]})
    if not plans:
        plans = [
            {
                "name": "xor_single",
                "score": 30,
                "why": "no recognized structure; try the 256-way single-byte brute (fallback pair)",
            },
            {
                "name": "caesar",
                "score": 25,
                "why": "no recognized structure; try the all-26 shift brute (fallback pair)",
            },
        ]
    plans.sort(key=lambda p: p["score"], reverse=True)
    seen: set[str] = set()
    uniq: list[dict] = []
    for p in plans:
        if p["name"] not in seen:
            seen.add(p["name"])
            uniq.append(p)
    return uniq


def _strategy_caps() -> dict[str, int]:
    """The budget surface handed to every run callable, read from the
    package consts at call time so tests can monkeypatch them (the pcap
    cap-test pattern). Budgets are pre-computed iteration/window/seed
    caps, never wall-clock threads."""
    return {
        "max_input_bytes": crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES,
        "factor_max_bits": crypto.TRIAGE_CRYPTO_FACTOR_MAX_BITS,
        "fermat_max_iters": crypto.TRIAGE_CRYPTO_FERMAT_MAX_ITERS,
        "rho_max_iters": crypto.TRIAGE_CRYPTO_RHO_MAX_ITERS,
        "lll_max_dim": crypto.TRIAGE_CRYPTO_LLL_MAX_DIM,
        "mt_max_seed": crypto.TRIAGE_CRYPTO_MT_MAX_SEED,
        "small_e_window": crypto.TRIAGE_CRYPTO_SMALL_E_WINDOW,
        "strategy_timeout_s": crypto.TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S,
    }


def _run_isolated(strat: Strategy, view: ChallengeView, caps: dict) -> dict:
    try:
        return strat.run(view.data, view, caps)
    except Exception as exc:
        return result_row(strat.name, False, f"{strat.name} failed: {type(exc).__name__}")


def run_plans(view: ChallengeView, flag_pattern: str | None) -> tuple[list[dict], list[dict]]:
    """Execute the ranked plan: registered strategies run through their run
    callables; a plan name without a registered run (defensive: every ranking
    row carries a run, but a future score row landing before
    its strategy must still produce the honest ok=false not-registered row,
    the registry.py:543-547 unknown-strategy branch): never a KeyError and
    never a silent skip. Grading annotates, never gates: with a flag_pattern
    supplied, a row's recovered flag that passes flag_matches relabels
    confidence to 'verified', else 'shape-only': the plan list and
    result-row set are IDENTICAL with and without a pattern. Returns
    (plans, results)."""
    plans = plan(view)
    caps = _strategy_caps()
    results: list[dict] = []
    for row in plans:
        strat = _BY_NAME.get(row["name"])
        if strat is None:
            results.append(
                result_row(
                    row["name"],
                    False,
                    f"not registered: {row['name']!r}. This strategy is not available yet",
                )
            )
            continue
        started = time.perf_counter()
        result = _run_isolated(strat, view, caps)
        result["seconds"] = time.perf_counter() - started
        results.append(result)
    for result in results:
        if flag_pattern is not None and result["flag"] is not None and flag_matches(result["flag"], flag_pattern):
            result["confidence"] = "verified"
        else:
            result["confidence"] = "shape-only"
    return plans, results


JS_SAFE_INT = 2**53


def json_safe(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value) if abs(value) >= JS_SAFE_INT else value
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


def run_strategy(name: str, view: ChallengeView, flag_pattern: str | None) -> dict:
    strat = _BY_NAME[name]
    scored = strat.score(view)
    started = time.perf_counter()
    result = _run_isolated(strat, view, _strategy_caps())
    result["seconds"] = time.perf_counter() - started
    result["score"] = scored[0] if scored is not None else 0
    verified = flag_pattern is not None and result["flag"] is not None and flag_matches(result["flag"], flag_pattern)
    result["confidence"] = "verified" if verified else "shape-only"
    return result


def flag_matches(candidate: str, flags_text: str) -> bool:
    """The flag oracle, ported verbatim (source of truth: the oracle at
    scripts/flag_oracle.py:8-19: identical semantics: candidate.strip();
    per flags_text line (skip empties): ^...$-wrapped lines via
    re.fullmatch, else exact equality after strip; any line match wins).
    This is the committed pcap.py:1110-1140 port repeated exactly,
    INCLUDING the re.error -> False guard (pcap.py:1127-1135): a malformed
    anchored line grades False instead of raising, the route-level
    never-raise contract for hostile flag_pattern bytes. The
    parity test in tests/test_crypto.py imports BOTH implementations and
    asserts identical outputs over the candidate/flags matrix (which
    covers the oracle's valid-line domain, where behavior is identical).
    triage_web runtime code never imports scripts/ (the
    dependency-direction prohibition). flags_text is flags.txt CONTENT
    (literal lines + ^anchored$ regex lines), never a free-form regex
    evaluated against attacker bytes."""
    cand = candidate.strip()
    for line in flags_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("^") and line.endswith("$"):
            matched = False
            try:
                matched = re.fullmatch(line, cand) is not None
            except re.error:
                matched = False
            if matched:
                return True
        elif cand == line:
            return True
    return False
