from __future__ import annotations

import math
from collections import Counter
from itertools import pairwise

ENGLISH_FREQ = (
    8.167,
    1.492,
    2.782,
    4.253,
    12.702,
    2.228,
    2.015,
    6.094,
    6.966,
    0.153,
    0.772,
    4.025,
    2.406,
    6.749,
    7.507,
    1.929,
    0.095,
    5.987,
    6.327,
    9.056,
    2.758,
    0.978,
    2.360,
    0.150,
    1.974,
    0.074,
)

TOP_BIGRAMS = (
    "TH HE IN ER AN RE ON AT EN ND TI ES OR TE OF ED IS IT AL AR ST TO NT NG SE HA AS OU IO LE VE CO ME DE HI RI RO IC "
    "NE EA RA CE LI CH LL BE MA SI OM UR"
).split()
TOP_TRIGRAMS = (
    "THE AND ING ENT ION HER FOR THA NTH INT ERE TIO TER EST ERS ATI HAT ATE ALL ETH HES VER HIS OFT ITH FTH STH OTH "
    "RES ONT"
).split()


def letters_only(text: str) -> str:
    return "".join(c for c in text.upper() if "A" <= c <= "Z")


def chi_squared(letters: str) -> float:
    n = len(letters)
    if not n:
        return 0.0
    counts = Counter(letters)
    total = 0.0
    for i, freq in enumerate(ENGLISH_FREQ):
        expected = n * freq / 100
        total += (counts.get(chr(65 + i), 0) - expected) ** 2 / expected
    return total


def index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in Counter(letters).values()) / (n * (n - 1))


def byte_ic(column: bytes) -> float:
    n = len(column)
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in Counter(column).values()) / (n * (n - 1))


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def hamming(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b, strict=True))


def plaintext_score(data: bytes) -> float:
    n = len(data)
    if not n:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / n
    letters = letters_only(data.decode("latin-1"))
    chi = chi_squared(letters) / len(letters) if letters else 50.0
    return printable * 100 - chi * 5 + data.count(32) / n * 20


def normalized_hamming(data: bytes, keylen: int, sample: int = 512) -> float:
    blocks = max(8, sample // keylen)
    chunks = [data[i * keylen : (i + 1) * keylen] for i in range(blocks) if (i + 1) * keylen <= len(data)]
    pairs = list(pairwise(chunks))
    if not pairs:
        return float("inf")
    return sum(hamming(a, b) for a, b in pairs) / len(pairs) / keylen
