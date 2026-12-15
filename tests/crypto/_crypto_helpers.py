"""RSA/classical target builders shared across crypto test modules."""

from __future__ import annotations

import math
import random
from pathlib import Path

from triage_web.crypto import classify
from triage_web.crypto.classify import (
    ChallengeView,
    StructureSignals,
    TextStats,
)

_PKG_DIR = Path(classify.__file__).resolve().parent
# ---------------------------------------------------------------------------
# Inline fixture builders (generate params, encrypt, return
# the handout + expectations; Miller-Rabin keeps the suite sympy-free)
# ---------------------------------------------------------------------------


_MRLR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
# Deterministic fixture-prime walk (no PRNG: a seeded random module here
# would trip S311's crypto-PRNG lint and randomness buys nothing for a
# fixture): each call advances a counter that offsets the candidate base,
# so successive calls return distinct primes and retries regenerate.
_PRIME_OFFSET = 0


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in _MRLR_BASES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _MRLR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    global _PRIME_OFFSET
    _PRIME_OFFSET += 1
    candidate = ((1 << (bits - 1)) + 0xC0FFEE * _PRIME_OFFSET * 2) | 1
    while not _is_probable_prime(candidate):
        candidate += 2
    return candidate


def _make_rsa_small_e(wrap: bool) -> tuple[str, dict]:
    """Build an inline RSA small-e challenge (the tracer fixture):
    generate p/q with coprimality retries (gcd(e, phi) != 1 by construction
    chance: the live-caught fixture trap), encrypt a flag{} plaintext,
    return (handout_text, {m, p, q, n, e, c, i_expected}). The WRAP fixture
    keeps m^3 // N in the 2^11-class recovery zone (measured i ≈ 1500,
    far inside the 2^16 window: pitfall 7); the NO-WRAP fixture makes
    m^3 < N so the exact root solves at i=0."""
    e = 3
    plaintext = b"flag{wrap_case_recovered_31}" if wrap else b"flag{no_wrap_recovered_31}"
    m = int.from_bytes(plaintext, "big")
    m3 = m**3
    m3_bits = m3.bit_length()
    while True:
        if wrap:
            # n sized so m^3 // n lands in the 2^11 quotient class.
            n_bits = m3_bits - 11
        else:
            n_bits = m3_bits + 2
        half_hi = n_bits - n_bits // 2
        p = _generate_prime(half_hi)
        q = _generate_prime(n_bits - half_hi + 1)
        n = p * q
        if n.bit_length() != n_bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:  # the coprimality retry (pitfall 4)
            continue
        if wrap:
            i_expected = m3 // n
            if not (1 << 10) <= i_expected <= (1 << 12):
                continue
        else:
            i_expected = 0
            if m3 >= n:
                continue
        break
    c = pow(m, e, n)
    text = f"RSA small-e handout\nn = {n}\ne = {e}\nc = {c}\n"
    return text, {
        "m": m,
        "p": p,
        "q": q,
        "n": n,
        "e": e,
        "c": c,
        "i_expected": i_expected,
        "plaintext": plaintext.decode(),
    }


# ---------------------------------------------------------------------------
# RSA family: common_modulus + hastad_broadcast (builders,
# attacks, score-row registration, oracle pairs)
# ---------------------------------------------------------------------------


def _make_rsa_common_modulus() -> tuple[str, dict]:
    """The common-modulus fixture: one plaintext encrypted
    under e1 = 7 and e2 = 11 of the same modulus, primes generated with the
    COPRIMALITY RETRY: gcd(e_i, phi) != 1 by construction chance is the
    live-caught generator pitfall, so the builder retries until
    BOTH exponents are usable."""
    e1, e2 = 7, 11
    plaintext = b"flag{common_modulus_recovered_31}"
    m = int.from_bytes(plaintext, "big")
    while True:
        p = _generate_prime(140)
        q = _generate_prime(140)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(e1, phi) != 1 or math.gcd(e2, phi) != 1:
            continue  # the coprimality retry (both exponents)
        if m >= n:
            continue
        break
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    text = f"common modulus handout\nn = {n}\ne1 = {e1}\nc1 = {c1}\ne2 = {e2}\nc2 = {c2}\n"
    return text, {
        "m": m,
        "n": n,
        "e1": e1,
        "e2": e2,
        "c1": c1,
        "c2": c2,
        "plaintext": plaintext.decode(),
    }


def _crafted_view(triples: tuple) -> ChallengeView:
    """A minimal ChallengeView for direct attack calls (the handout regex
    cannot produce every hostile shape, so the refusals' coverage uses
    crafted triples)."""
    return ChallengeView(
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


# ---------------------------------------------------------------------------
# wiener: the integer-bound CF attack at 512/1024/2048-bit
# (the 2048-bit fixture is the float-OverflowError tripwire), the shared
# predicate, and the d ~ N/2 negative control
# ---------------------------------------------------------------------------


def _wiener_prime(bits: int, counter: list[int]) -> int:
    """A bits-bit prime with the top TWO bits forced (candidate >= 1.5 *
    2^(bits-1)), so two of them multiply to an EXACTLY 2*bits-bit modulus
    without a rejection loop: the shared _generate_prime walk starts just
    above 2^(bits-1) and its products stay one bit short, which would make
    the exact-size retry astronomically long (caught live: the first
    committed run hung on this). The counter advances THROUGH each found
    prime so the next call starts strictly beyond it (the naive version
    handed back the SAME prime twice: n = p^2, where e*d = 1 mod (p-1)^2
    is not the square's lambda and RSA decryption breaks; caught live)."""
    candidate = (1 << (bits - 1)) + (1 << (bits - 2)) + counter[0] * 2 + 1
    while not _is_probable_prime(candidate):
        candidate += 2
        counter[0] += 1
    counter[0] += 1  # the next prime starts strictly beyond this one
    return candidate


def _make_fermat_target(bits: int = 64, gap: int = 1 << 16) -> tuple[str, dict]:
    """Close-prime semiprime: two primes within `gap`: the measured
    1-iteration Fermat class (gap <= 2^24 at larger sizes; at 64-bit a
    2^16 gap lands in the single-digit iteration class)."""
    p = _wiener_prime(bits // 2, [0])
    q = p + gap  # even gap keeps q odd (p is odd), the walk steps by 2
    while not _is_probable_prime(q):
        q += 2
    assert q - p <= 1 << 17  # the walk stays in the measured class
    n = p * q
    return f"factor me\nn = {n}\n", {"n": n, "p": p, "q": q}


# ---------------------------------------------------------------------------
# The server routes: POST /api/crypto/analyze + GET result
# ---------------------------------------------------------------------------


_TINY_HANDOUT = "n = 4703\ne = 3\nc = 512\n"  # wiener-gate-silent small-e handout


_VIGENERE_PLAINTEXT = (
    "Museum conservators spent the winter cataloguing a crate of brass instruments that had "
    "arrived from a closed lighthouse depot, each item wrapped in waxed paper and tagged in "
    "fading ink. One barometer still held a readable scale, and a hand-drawn diagram in the "
    "packing list showed how its glass tube had been sealed with a candle flame. A volunteer "
    "noticed that several tags carried the same initials, cut neatly into the paper with a "
    "knife, always near the lower left corner. The registrar searched the donation records "
    "twice before finding a single entry that matched the initials and the year, describing "
    "a retirement gift from a harbor pilot whose name appeared nowhere else in the files. "
    "flag{vigenere_recovered_31}"
)


def _vigenere_encrypt(text: str, key: str) -> str:
    """Encrypt Vigenere-style: the key stream indexes LETTERS only (the j
    counter advances on alpha), non-letters pass through."""
    out: list[str] = []
    j = 0
    for ch in text:
        if "a" <= ch <= "z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
            j += 1
        elif "A" <= ch <= "Z":
            k = ord(key[j % len(key)]) - 97
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def _make_vigenere(klen: int = 5) -> tuple[str, str, str]:
    """The vigenere fixture: non-repeating prose (mixed alpha with
    punctuation/whitespace, so a raw-char slicing implementation
    deterministically fails: the letters-only trap rule has teeth)
    encrypted under a seeded lowercase key of the requested length."""
    rng = random.Random(31052)  # noqa: S311 - deterministic fixture seed
    key = "".join(rng.choice("abcdefghijkmnopqrstuvwxyz") for _ in range(klen))
    return _vigenere_encrypt(_VIGENERE_PLAINTEXT, key), key, _VIGENERE_PLAINTEXT


_XOR_REPEATING_KEY = b"t31xkqr"
_XOR_REPEATING_PLAINTEXT = (
    "Dispatch from the relay station: the secondary antenna rotated two degrees off its "
    "nominal bearing during the storm, and the calibration sheet from last month no longer "
    "matches the marked scale. flag{xor_repeating_recovered_31} Recalibrate before the next "
    "scheduled window and file the correction with the duty officer, then archive the "
    "superseded sheet in the cabinet upstairs before the audit. The supply clerk counted "
    "eleven crates of coaxial connectors instead of the fourteen the manifest claimed, and "
    "nobody could explain the discrepancy until the night shift found three crates wedged "
    "behind the cable spools where the forklift had pushed them. Meanwhile the weather "
    "station reported gusts above sixty knots at the ridge, which means the guy wires on the "
    "backup mast should be inspected before anyone climbs it. The duty roster for next week "
    "still shows the old rotation, so ask personnel to reprint it with the swapped shifts, "
    "and initial the change in the log. A contractor visited the generator shed on Thursday, "
    "replaced the fuel filter, and left a handwritten note about corrosion on the battery "
    "terminals that the next inspection should verify before winter arrives. Keep the spare "
    "key fob inside the lockbox rather than the drawer, because the drawer sticks when the "
    "humidity rises and the fob has gone missing twice this quarter already. Finally, remind "
    "everyone that the dining hall closes early on holidays and the vending machines only "
    "take coins after midnight, which the new arrivals never seem to believe until they try."
)


def _make_xor_repeating(klen: int = 7) -> tuple[bytes, str, bytes]:
    """The xor_repeating fixture: printable plaintext XORed with a
    repeating printable key of the requested length. Returns
    (ciphertext_bytes, plaintext, key_bytes)."""
    key = _XOR_REPEATING_KEY[:klen]
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(_XOR_REPEATING_PLAINTEXT.encode("ascii")))
    return raw, _XOR_REPEATING_PLAINTEXT, key
