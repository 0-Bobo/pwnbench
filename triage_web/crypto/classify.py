"""Input triage for the Crypto tab (CRYPTO-01): challenge text -> ChallengeView.

build_view walks a fixed scan order over one piece of challenge
material and never raises on hostile input, a classifier gap costs ranking
fidelity, never an exception. Every integer enters via regex extraction +
int() under PARSE_INT_MAX_BITS (a 10 MB-class digit run is refused by a
conservative digit-length guard BEFORE any conversion; a 10 MB paste never
becomes a bigint). Malformed labels, mismatched PEM, base64 junk, empty
input, and oversized integers all produce honest entries in the view's
``ignored`` tuple.

This module is stdlib-only (re/math/base64/binascii: the IC math is plain
integer counts) and imports nothing heavy: sympy stays lazy inside strategy
functions (sympy's 342 ms cold-import cost). Challenge text is parsed as
DATA only: no token in this package ever runs it as code (pinned by a
source-grep test).
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import dataclass

from triage_web.crypto import PARSE_INT_MAX_BITS, shapes

# Reference index of coincidence for English monograms (≈ 0.0667); the
# deviation from it ranks classical candidates and is statistical-only:
# it never gates correctness.
ENGLISH_IC = 0.0667

# Labeled integers: case-insensitive n/e/c/t/a/s with optional digit
# suffixes (c1/c2/e1/e2/…, the plan's label shapes plus the numbered
# family they imply), decimal or 0x hex, in ``label = value`` or
# ``label: value`` form. The value token stops at whitespace/comma/semicolon;
# anything unparsable lands in ``ignored``.
_LABEL_INT_RE = re.compile(
    r"(?i)\b(output|out|ciphertext|cipher|encrypted|enc|ct|n|e|c|t|a|s)(\d*)\s*[=:]\s*([^\s,;]+)"
)
MAX_LIST_INTS = 10_000
_INT_LIST_RE = re.compile(
    r"(?i)\b(?:output|out|ciphertext|cipher|encrypted|enc|ct|c)\s*[=:]\s*\[([\d\s,]{1,2000000})\]"
)
_CIPHER_LABELS = frozenset({"ciphertext", "cipher", "encrypted", "enc", "ct"})

# Bare integers (no label): decimal runs of 20+ digits (~66 bits) or 0x hex
# runs of 16+ digits (exactly 64 bits) standing alone.
_BARE_INT_RE = re.compile(r"\b(0[xX][0-9a-fA-F]{16,}|\d{20,})\b")

# PEM blocks are surfaced as label-only signal rows, v1 does NOT DER-parse;
# labeled n=/e=/c= extraction covers the CTF RSA handout shape.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Za-z0-9 ]+)-----")

# The pcap dialect (pcap.py:1061-1066), as str patterns: flag-shape presence,
# base64 candidate tokens, and long hex runs decode-and-reclassify as bytes.
_FLAG_SHAPE_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,19}\{[^{}\n]{1,200}\}")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{20,}")

# Weights-list shape for the knapsack signal: 8+ comma-separated small ints.
_WEIGHTS_RE = re.compile(r"\d{1,100}(?:\s*,\s*\d{1,100}){7,}")
# The knapsack target-sum labels.
_TARGET_RE = re.compile(r"(?i)\b(?:sum|target|total)\s*[=:]\s*(\d{1,110})")

# Seed-hint words for the MT19937 structure signal.
_SEED_HINT_WORDS = ("random", "seed", "mt19937", "output")

# Conservative digit-length guards: ANY decimal run this long is provably
# over PARSE_INT_MAX_BITS bits (bits >= (len-1)·log2(10)), and any hex run
# this long is provably over it (bits >= (len-1)·4), refused before int()
# so a 10 MB digit run never becomes a bigint.
_DEC_DIGIT_GUARD = PARSE_INT_MAX_BITS * 10 // 33 + 2
_HEX_DIGIT_GUARD = PARSE_INT_MAX_BITS // 4 + 2

_SMALL_E_VALUES = frozenset({3, 5, 7, 11, 13, 17})


def _wiener_candidate(n: int, e: int) -> bool:
    if n <= 3 or e < 2:
        return False
    if e < math.isqrt(math.isqrt(n)) // 3:
        return True
    return e < n and 4 * e.bit_length() >= 3 * n.bit_length()


MAX_LABELED_INTS = 4096
MAX_TRIPLES = 64
MAX_PEM_BLOCKS = 64
MAX_NOTES = 200


@dataclass(frozen=True)
class TextStats:
    """Printable/letter ratios and the letters-only index of coincidence.

    The IC is computed on the LETTERS-ONLY sequence
    (raw-character slices misalign against letter-indexed ciphers). The
    deviation from ENGLISH_IC ranks classical candidates: statistical
    float, never a correctness gate.
    """

    printable_ratio: float
    letter_ratio: float
    index_of_coincidence: float
    ic_deviation: float
    letters: int


@dataclass(frozen=True)
class StructureSignals:
    """Handout-structure signals."""

    mt19937: bool = False
    mt_outputs: tuple[int, ...] = ()
    knapsack: bool = False
    knapsack_density: float | None = None
    weights: tuple[int, ...] = ()
    target_sum: int | None = None
    hnp: bool = False
    hnp_pairs: int = 0


@dataclass(frozen=True)
class Triple:
    """One (N, e, c) RSA-shaped triple resolved from the labeled ints.

    ``e == 0`` marks the bare-integer fallback (N/c guessed by position,
    no labeled exponent: the small-e/wiener gates never fire on it)."""

    n: int
    e: int
    c: int


@dataclass(frozen=True)
class ChallengeView:
    """The crypto analog of autopwn's StaticView (registry.py:28-72): a
    frozen dataclass of everything the ranking table scores on,
    built once per analyze by build_view."""

    data: bytes
    ints: dict[str, int]
    triples: tuple[Triple, ...]
    bare_ints: tuple[int, ...]
    pem_blocks: tuple[str, ...]
    signals: tuple[str, ...]
    families: tuple[str, ...]
    text_stats: TextStats
    flag_shaped: bool
    structure: StructureSignals
    ignored: tuple[str, ...]
    int_list: tuple[int, ...] = ()
    decoded: bytes = b""
    flag_prefix: str = ""
    crib: str = ""


def _int_root_exact(v: int, k: int) -> tuple[int, bool]:
    """Exact integer k-th root via hand Newton iteration (stdlib-only).
    Returns (root, exact). Same semantics as strategies.integer_nthroot,
    kept local so classify stays dependency-light (the strategy module
    carries the sympy-cross-checked version with the full docstring)."""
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


def _parse_int_token(label: str, token: str, ignored: list[str]) -> int | None:
    """Parse one extracted integer token under the parse cap. Decimal and
    0x hex; oversized runs are recorded in ``ignored``: grossly oversized
    runs (past the conservative digit guards) are refused before int() so
    they never become bigints, boundary-size runs parse into a bounded int
    and are dropped by the exact bit-length check. Returns None when the
    token is not a usable integer (the reason lands in ``ignored``)."""
    tok = token.strip().rstrip(".,:;)]}'\"")
    if tok.startswith(("0x", "0X")):
        digits = tok[2:]
        if not digits or any(c not in "0123456789abcdefABCDEF" for c in digits):
            ignored.append(f"{label}: unparseable hex value {token!r}")
            return None
        if len(digits) > _HEX_DIGIT_GUARD:
            ignored.append(
                f"{label}: {len(digits)}-hex-digit run exceeds the "
                f"{PARSE_INT_MAX_BITS}-bit parse cap, so it was ignored, not converted"
            )
            return None
        value = int(digits, 16)
    elif tok.isascii() and tok.isdigit():
        if len(tok) > _DEC_DIGIT_GUARD:
            ignored.append(
                f"{label}: {len(tok)}-digit run exceeds the "
                f"{PARSE_INT_MAX_BITS}-bit parse cap, so it was ignored, not converted"
            )
            return None
        value = int(tok)
    else:
        ignored.append(f"{label}: unparseable value {token!r}")
        return None
    if value.bit_length() > PARSE_INT_MAX_BITS:
        ignored.append(
            f"{label}: {value.bit_length()}-bit integer exceeds the "
            f"{PARSE_INT_MAX_BITS}-bit parse cap, so it was ignored, not converted"
        )
        return None
    return value


def _cap_notes(items: tuple[str, ...]) -> tuple[str, ...]:
    if len(items) <= MAX_NOTES:
        return items
    return (*items[:MAX_NOTES], f"{len(items) - MAX_NOTES} more entries not shown")


def _blank(masked: list[str], start: int, end: int) -> None:
    """Blank one matched region in the masked char list so the bare-int,
    base64, and hex scans never re-match a label payload or a hex-run
    already consumed by an earlier scan."""
    masked[start:end] = " " * (end - start)


def _scan_labeled_ints(text: str, ignored: list[str]) -> tuple[dict[str, int], list[tuple[str, int, int]], str]:
    """Scan item 1: labeled integers. Returns (ints dict, ordered
    occurrences as (label, value, start-offset), masked text with every
    labeled region blanked). Duplicate labels keep the last value in the
    dict; every occurrence stays in the ordered list for triple pairing."""
    ints: dict[str, int] = {}
    occurrences: list[tuple[str, int, int]] = []
    masked = list(text)
    count = 0
    for m in _LABEL_INT_RE.finditer(text):
        count += 1
        if count > MAX_LABELED_INTS:
            ignored.append(f"labelled integers: over the {MAX_LABELED_INTS}-match cap, rest of the scan skipped")
            break
        family = m.group(1).lower()
        label = ("c" if family in _CIPHER_LABELS else family) + m.group(2)
        value = _parse_int_token(label, m.group(3), ignored)
        _blank(masked, m.start(), m.end())
        if value is None:
            continue
        ints[label] = value
        occurrences.append((label, value, m.start()))
    return ints, occurrences, "".join(masked)


def _scan_bare_ints(masked: str, ignored: list[str]) -> tuple[int, ...]:
    """Scan item 2: bare integers >= 64 bits unattached to any label:
    candidate modulus/ciphertext material by position heuristics (the
    largest becomes the N candidate in _resolve_bare_fallback)."""
    bare: list[int] = []
    for m in _BARE_INT_RE.finditer(masked):
        value = _parse_int_token("bare", m.group(1), ignored)
        if value is not None and value.bit_length() >= 64:
            bare.append(value)
    return tuple(bare)


def _build_triples(occurrences: list[tuple[str, int, int]], ignored: list[str]) -> tuple[Triple, ...]:
    """Scan item 3: group the labeled ints into (N, e, c) triples. Each
    c-labeled int pairs with the suffix-matched (or latest preceding) n
    and e; a c without a preceding N or e is skipped (it stays a labeled
    int in the view: a handout missing its modulus is not an ``ignored``
    event, it is just unpairable)."""
    triples: list[Triple] = []
    latest: dict[str, int] = {}
    exact: dict[str, int] = {}
    for label, value, _start in occurrences:
        fam = label[0] if label[:1] in ("n", "e") else None
        if fam is not None and re.fullmatch(rf"{fam}\d*", label):
            latest[fam] = value
            exact[label] = value
            continue
        if not label.startswith("c"):
            continue
        suffix = label[1:]
        n_val = exact.get(f"n{suffix}") if suffix else None
        if n_val is None:
            n_val = latest.get("n")
        e_val = exact.get(f"e{suffix}") if suffix else None
        if e_val is None:
            e_val = latest.get("e")
        if n_val is None or e_val is None:
            continue
        if len(triples) >= MAX_TRIPLES:
            ignored.append(
                f"triples: more than {MAX_TRIPLES} (N, e, c) triples were paired, so the rest were not paired"
            )
            break
        triples.append(Triple(n=n_val, e=e_val, c=value))
    return tuple(triples)


def _resolve_bare_fallback(
    triples: tuple[Triple, ...], bare: tuple[int, ...], signals: list[str]
) -> tuple[Triple, ...]:
    """Position heuristics for unlabeled material: when no labeled triple
    resolved and bare >= 64-bit integers exist, the largest becomes the N
    candidate and the next-largest the c candidate
    ('largest = N, others = c…'). The exponent is never guessed: a bare
    Triple carries e=0 so the small-e/wiener gates stay silent."""
    if triples or not bare:
        return triples
    ordered = sorted(bare, reverse=True)
    c_cand = ordered[1] if len(ordered) > 1 else None
    signals.append("bare large integers: largest treated as modulus candidate, remainder as ciphertext")
    if c_cand is None:
        return triples
    return (Triple(n=ordered[0], e=0, c=c_cand),)


def _tuple_signals(triples: tuple[Triple, ...], signals: list[str]) -> None:
    """Scan item 3's family gates, computed in pure integer arithmetic:
    common-modulus (shared N, coprime e), Hastad (>= e broadcasts with
    distinct N over the same small e), small-e (small exponent with
    no-wrap/wrap shape), and the Wiener gate e < isqrt(isqrt(N)) // 3
    (float N**0.25 overflows at 2048-bit: live-caught pitfall, never
    used here)."""
    # common-modulus: any pair of triples sharing N with gcd(e1, e2) == 1.
    for i in range(len(triples)):
        for j in range(i + 1, len(triples)):
            a, b = triples[i], triples[j]
            if a.n == b.n and math.gcd(a.e, b.e) == 1:
                signals.append(
                    "common_modulus: two triples share a modulus with coprime exponents; extended GCD recovers m"
                )
                break
        else:
            continue
        break
    # hastad: same small e across >= e distinct moduli.
    by_e: dict[int, list[Triple]] = {}
    for t in triples:
        if t.e in _SMALL_E_VALUES:
            by_e.setdefault(t.e, []).append(t)
    for e_val, group in by_e.items():
        distinct_ns = len({t.n for t in group})
        if distinct_ns >= e_val:
            signals.append(
                f"hastad_broadcast: {distinct_ns} broadcasts of one message under "
                f"e={e_val} distinct moduli; solve with CRT + exact root"
            )
    # small-e + wrap shape per small-e triple, then the Wiener gate per
    # exponent-carrying triple (e=0 bare-fallback triples stay silent).
    for t in triples:
        if t.e in _SMALL_E_VALUES and t.c < t.n:
            _root, exact = _int_root_exact(t.c, t.e)
            shape = "no-wrap shape (c is a perfect e-th power)" if exact else "wrap shape"
            signals.append(f"small_e: e={t.e} with {shape}; take the exact e-th root (retry budgeted)")
        if _wiener_candidate(t.n, t.e):
            if t.e < math.isqrt(math.isqrt(t.n)) // 3:
                signals.append(f"wiener: e={t.e} < N^(1/4)/3, a small-d candidate (continued fractions)")
            else:
                signals.append(
                    "wiener: e is N^(3/4)-sized or larger, consistent with a small "
                    "private exponent (continued fractions)"
                )


def _scan_pem(text: str, pem_blocks: list[str], signals: list[str], ignored: list[str]) -> None:
    """Scan item 4: PEM BEGIN/END blocks as label-only signal rows;
    BEGIN without its matching END (mismatched or truncated blocks) is an
    ignored entry, never an error."""
    count = 0
    for m in _PEM_BEGIN_RE.finditer(text):
        count += 1
        if count > MAX_PEM_BLOCKS:
            ignored.append(f"pem: more than {MAX_PEM_BLOCKS} BEGIN blocks found, so the rest were not scanned")
            break
        label = m.group(1)
        if text.find(f"-----END {label}-----", m.end()) != -1:
            pem_blocks.append(label)
            signals.append(f"pem: {label} block present (label-only in v1, not DER-parsed)")
        else:
            ignored.append(f"pem: BEGIN {label} without a matching END, so it was ignored")


def _decode_b64_token(token: str) -> bytes | None:
    """Scan item 5's strict base64 gate, in pcap._decode_b64_token's
    research-proven order: len % 4 == 0 FIRST, then
    base64.b64decode(token, validate=True) inside try/except binascii.Error
    (validate=True raises binascii.Error for non-alphabet bytes), then the
    minimum decoded length of 8: junk like ``AbCd1234`` (6 noise bytes)
    filters out. Returns the decoded bytes or None."""
    if len(token) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(token, validate=True)
    except binascii.Error:
        return None
    if len(decoded) < 8:
        return None
    return decoded


def _decode_hex_token(token: str) -> bytes | None:
    """Scan item 5's strict hex gate: even length enforced, bytes.fromhex
    inside try/except ValueError, then the >= 8-byte decoded floor (pcap's
    additional >= 90% printable check is a flag-scan concern and is NOT
    carried: classification only reclassifies the blob). Returns the
    decoded bytes or None."""
    if len(token) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(token)
    except ValueError:
        return None
    if len(decoded) < 8:
        return None
    return decoded


def _whole_blob(text: str) -> bytes:
    stripped = text.strip()
    if not stripped or stripped.isdigit() or stripped.isalpha():
        return b""
    if re.fullmatch(r"[0-9a-fA-F]+", stripped):
        return _decode_hex_token(stripped) or b""
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", stripped):
        return _decode_b64_token(stripped) or b""
    return b""


def _scan_encoded(masked: str, signals: list[str], ignored: list[str], flag_shaped: bool) -> bool:
    """Scan item 5: long hex runs and base64 tokens decode-and-reclassify
    as bytes (the pcap _B64_TOKEN_RE/_HEX_TOKEN_RE dialect through the
    strict _decode_*_token gates). Hex runs are scanned FIRST and blanked
    so their all-hex-alphabet bytes are never re-matched as base64. Decode
    failures are ignored entries, never raised. Returns the updated
    flag_shaped flag (decoded blobs are searched for the flag shape too)."""
    masked_chars = list(masked)
    for m in _HEX_RUN_RE.finditer(masked):
        token = m.group(0)
        _blank(masked_chars, m.start(), m.end())
        decoded = _decode_hex_token(token)
        if decoded is None:
            ignored.append(f"hex: run {token[:12]}… failed the strict decode gate and was discarded as junk")
            continue
        signals.append(f"hex: run decoded ({len(decoded)} bytes)")
        if _FLAG_SHAPE_RE.search(decoded.decode("latin-1", errors="replace")):
            flag_shaped = True
    for m in _B64_TOKEN_RE.finditer("".join(masked_chars)):
        token = m.group(0)
        _blank(masked_chars, m.start(), m.end())
        decoded = _decode_b64_token(token)
        if decoded is None:
            ignored.append(f"base64: token {token[:12]}… failed the strict decode gate and was discarded as junk")
            continue
        signals.append(f"base64: token decoded ({len(decoded)} bytes)")
        if _FLAG_SHAPE_RE.search(decoded.decode("latin-1", errors="replace")):
            flag_shaped = True
    return flag_shaped


def _compute_text_stats(text: str) -> TextStats:
    """Scan item 6: printable ratio, letter ratio, and the index of
    coincidence computed on the LETTERS-ONLY sequence
    (encryption indexes letters, so raw-character statistics misalign)."""
    total = len(text)
    if total == 0:
        return TextStats(
            printable_ratio=0.0,
            letter_ratio=0.0,
            index_of_coincidence=0.0,
            ic_deviation=0.0,
            letters=0,
        )
    printable = sum(1 for c in text if c.isprintable())
    letters = [c.lower() for c in text if c.isalpha() and c.isascii()]
    n_letters = len(letters)
    if n_letters >= 2:
        counts: dict[str, int] = {}
        for c in letters:
            counts[c] = counts.get(c, 0) + 1
        coincidences = sum(f * (f - 1) for f in counts.values())
        ic = coincidences / (n_letters * (n_letters - 1))
    else:
        ic = 0.0
    return TextStats(
        printable_ratio=printable / total,
        letter_ratio=n_letters / total,
        index_of_coincidence=ic,
        ic_deviation=ic - ENGLISH_IC,
        letters=n_letters,
    )


def _scan_structure(text: str, ints: dict[str, int], bare: tuple[int, ...], signals: list[str]) -> StructureSignals:
    """Scan item 8: handout-structure signals: MT19937 small outputs plus
    seed-hint words, a weights-list + sum knapsack shape with computable
    density, and (t, a) MSB-leak residue pairs for the hidden-number
    lattice."""
    lower = text.lower()
    structure = StructureSignals()

    small_outputs = [v for v in list(ints.values()) + list(bare) if 0 <= v < 2**32]
    if len(small_outputs) >= 2 and any(w in lower for w in _SEED_HINT_WORDS):
        structure = StructureSignals(mt19937=True, mt_outputs=tuple(small_outputs))
        signals.append(f"mt19937: {len(small_outputs)} small outputs with seed-hint words; try a small-seed brute")

    weights: tuple[int, ...] = ()
    wmatch = _WEIGHTS_RE.search(text)
    if wmatch:
        weights = tuple(int(part) for part in wmatch.group(0).split(","))
    tmatch = _TARGET_RE.search(text)
    target = int(tmatch.group(1)) if tmatch else None
    if weights and target is not None:
        max_w = max(weights)
        density = len(weights) / math.log2(max_w) if max_w > 1 else None
        structure = StructureSignals(
            mt19937=structure.mt19937,
            mt_outputs=structure.mt_outputs,
            knapsack=True,
            knapsack_density=density,
            weights=weights,
            target_sum=target,
            hnp=structure.hnp,
            hnp_pairs=structure.hnp_pairs,
        )
        density_txt = f"{density:.4f}" if density is not None else "n/a"
        signals.append(
            f"knapsack: {len(weights)} weights + sum={target} (density {density_txt}): low-density subset-sum"
        )

    t_labels = {lab for lab in ints if re.fullmatch(r"t\d*", lab)}
    pair_count = sum(1 for lab in t_labels if "a" + lab[1:] in ints)
    if pair_count >= 2:
        structure = StructureSignals(
            mt19937=structure.mt19937,
            mt_outputs=structure.mt_outputs,
            knapsack=structure.knapsack,
            knapsack_density=structure.knapsack_density,
            weights=structure.weights,
            target_sum=structure.target_sum,
            hnp=True,
            hnp_pairs=pair_count,
        )
        signals.append(f"hnp: {pair_count} (t, a) residue pairs for a hidden-number lattice")
    return structure


def _scan_shapes(text: str, signals: list[str]) -> list[str]:
    families: list[str] = []
    compact = shapes.bacon_compact(text)
    if compact is not None:
        signals.append(f"bacon: {len(compact)} A/B symbols in groups of five - Bacon cipher candidate")
        families.append("bacon")
    hashed = shapes.hash_lines(text)
    if hashed is not None:
        lines, width = hashed
        signals.append(f"hash_list: {len(lines)} hex digests of {width} characters - per-character hash list candidate")
        families.append("hashlist")
    crib = shapes.crib_shape(text)
    if crib is not None and not shapes.is_plain_crib(crib[0]):
        signals.append(f"crib_shape: '{crib[0]}{{...}}' - flag-shaped ciphertext, known-plaintext crib candidate")
        families.append("crib")
    return families


def _extract_int_list(text: str) -> tuple[str, tuple[int, ...]]:
    match = _INT_LIST_RE.search(text)
    if not match:
        return text, ()
    tokens = [token.strip() for token in match.group(1).split(",") if token.strip()]
    if len(tokens) < 2 or len(tokens) > MAX_LIST_INTS:
        return text, ()
    if any(not token.isdigit() or len(token) > _DEC_DIGIT_GUARD for token in tokens):
        return text, ()
    return text[: match.start()] + text[match.end() :], tuple(int(token) for token in tokens)


def build_view(data: bytes, text: str) -> ChallengeView:
    """Classify one challenge in a fixed scan order: labeled integers,
    bare integers, tuple grouping + family gates, PEM labels, hex/base64
    decode-and-reclassify, text stats, flag-shape presence, structure
    signals. NEVER raises on hostile input: every junk shape lands in
    ``ignored`` and the view always comes back."""
    ignored: list[str] = []
    signals: list[str] = []

    text, listed = _extract_int_list(text)
    if listed:
        signals.append(f"list: {len(listed)} integers in a ciphertext list")
    ints, occurrences, masked = _scan_labeled_ints(text, ignored)
    bare = _scan_bare_ints(masked, ignored)
    triples = _build_triples(occurrences, ignored)
    triples = _resolve_bare_fallback(triples, bare, signals)
    _tuple_signals(triples, signals)

    pem_blocks: list[str] = []
    _scan_pem(text, pem_blocks, signals, ignored)

    flag_shaped = bool(_FLAG_SHAPE_RE.search(text))
    flag_shaped = _scan_encoded(masked, signals, ignored, flag_shaped)
    decoded = _whole_blob(text)

    text_stats = _compute_text_stats(text)
    if text_stats.letters >= 20:
        signals.append(
            f"text: {text_stats.letters} letters, IC {text_stats.index_of_coincidence:.4f}"
            f" (deviation {text_stats.ic_deviation:+.4f}), a classical-cipher candidate profile"
        )
        if abs(text_stats.ic_deviation) < 0.012:
            signals.append("text: IC near English, which fits a monoalphabetic classical cipher")

    structure = _scan_structure(text, ints, bare, signals)
    shape_families = _scan_shapes(text, signals)

    families: list[str] = []
    rsa_heads = ("common_modulus", "hastad_broadcast", "small_e", "wiener")
    if any(s.split(":", 1)[0] in rsa_heads for s in signals):
        families.append("rsa")
    if pem_blocks:
        families.append("pem")
    if text_stats.letters >= 20:
        families.append("classical")
    if structure.knapsack or structure.hnp:
        families.append("lattice")
    if structure.mt19937:
        families.append("prng")

    families.extend(shape_families)

    return ChallengeView(
        data=data,
        ints=ints,
        triples=triples,
        bare_ints=bare,
        pem_blocks=tuple(pem_blocks),
        # Order-stable dedup: identical per-triple rows (three broadcasts
        # with the same wrap verdict) collapse to one signal row.
        signals=_cap_notes(tuple(dict.fromkeys(signals))),
        families=tuple(families),
        text_stats=text_stats,
        flag_shaped=flag_shaped,
        structure=structure,
        ignored=_cap_notes(tuple(ignored)),
        int_list=listed,
        decoded=decoded,
    )
