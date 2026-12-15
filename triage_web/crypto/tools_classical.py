from __future__ import annotations

import math
import re
from collections import Counter

from triage_web.crypto.textstats import (
    byte_ic,
    chi_squared,
    index_of_coincidence,
    letters_only,
    normalized_hamming,
    plaintext_score,
)
from triage_web.crypto.toolkit import (
    ToolError,
    b_out,
    bool_p,
    bytes_p,
    choice_p,
    int_p,
    intlist_p,
    text_p,
    tool,
)

A25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
A27 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ+"
A36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
MODE = ["encrypt", "decrypt"]


def _map_letters(text: str, fn, keep: bool) -> str:
    out = []
    i = 0
    for c in text:
        if c.isascii() and c.isalpha():
            base = 65 if c.isupper() else 97
            out.append(chr(base + fn(i, ord(c) - base) % 26))
            i += 1
        elif keep:
            out.append(c)
    return "".join(out)


def _key_letters(key: str) -> list[int]:
    k = [ord(c) - 65 for c in letters_only(key)]
    if not k:
        raise ToolError("key must contain at least one letter")
    return k


def _square(key: str, alphabet: str) -> str:
    seen: list[str] = []
    for c in key.upper() + alphabet:
        if c == "J" and "J" not in alphabet:
            c = "I"
        if c in alphabet and c not in seen:
            seen.append(c)
    return "".join(seen)


def _clean(text: str, alphabet: str) -> str:
    out = []
    for c in text.upper():
        if c == "J" and "J" not in alphabet:
            c = "I"
        if c in alphabet:
            out.append(c)
    return "".join(out)


@tool(
    "caesar",
    "classical",
    "Caesar / ROT-n",
    "Shift letters by n positions (ROT13 is shift 13).",
    [
        text_p("text", "Text"),
        int_p("shift", "Shift", 13, -1000000, 1000000),
        choice_p("mode", "Mode", MODE),
        bool_p("keep", "Keep case and non-letters", True),
    ],
)
def caesar(text: str, shift: int, mode: str, keep: bool) -> dict:
    s = shift if mode == "encrypt" else -shift
    return {"output": _map_letters(text, lambda _i, p: p + s, keep)}


@tool(
    "rot47",
    "classical",
    "ROT47",
    "Rotate printable ASCII (33-126) by 47.",
    [text_p("text", "Text")],
)
def rot47(text: str) -> dict:
    return {"output": "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text)}


@tool(
    "caesar_bruteforce",
    "classical",
    "Caesar brute force",
    "Try all 26 shifts and rank them by English likelihood.",
    [text_p("text", "Ciphertext")],
)
def caesar_bruteforce(text: str) -> dict:
    rows = []
    for shift in range(26):
        plain = _map_letters(text, lambda _i, p, s=shift: p - s, True)
        letters = letters_only(plain)
        chi = chi_squared(letters) / len(letters) if letters else 0.0
        rows.append({"shift": shift, "text": plain, "chi2": round(chi, 3)})
    rows.sort(key=lambda r: r["chi2"])
    return {"output": rows[0]["text"], "best_shift": rows[0]["shift"], "candidates": rows}


@tool(
    "atbash",
    "classical",
    "Atbash",
    "Reverse the alphabet (A<->Z).",
    [text_p("text", "Text"), bool_p("keep", "Keep case and non-letters", True)],
)
def atbash(text: str, keep: bool) -> dict:
    return {"output": _map_letters(text, lambda _i, p: 25 - p, keep)}


@tool(
    "affine",
    "classical",
    "Affine cipher",
    "E(x) = a*x + b mod 26; a must be coprime with 26.",
    [
        text_p("text", "Text"),
        int_p("a", "a", 5, 1, 25),
        int_p("b", "b", 8, 0, 25),
        choice_p("mode", "Mode", MODE),
        bool_p("keep", "Keep case and non-letters", True),
    ],
)
def affine(text: str, a: int, b: int, mode: str, keep: bool) -> dict:
    if math.gcd(a, 26) != 1:
        raise ToolError("a must be coprime with 26")
    if mode == "encrypt":
        return {"output": _map_letters(text, lambda _i, p: a * p + b, keep)}
    inv = pow(a, -1, 26)
    return {"output": _map_letters(text, lambda _i, p: inv * (p - b), keep)}


CIPHERS = ["vigenere", "beaufort", "variant_beaufort", "autokey", "gronsfeld", "porta", "running_key", "trithemius"]


def _porta(p: int, k: int) -> int:
    half = k // 2
    if p < 13:
        return 13 + (p + half) % 13
    return (p - 13 - half) % 13


@tool(
    "polyalphabetic",
    "classical",
    "Vigenere family",
    "Vigenere, Beaufort, variant Beaufort, Autokey, Gronsfeld (digit key), Porta, running key, Trithemius.",
    [
        text_p("text", "Text"),
        text_p("key", "Key", "", False, False, "Letters (digits for Gronsfeld); ignored for Trithemius"),
        choice_p("cipher", "Cipher", CIPHERS),
        choice_p("mode", "Mode", MODE),
        bool_p("keep", "Keep case and non-letters", True),
    ],
)
def polyalphabetic(text: str, key: str, cipher: str, mode: str, keep: bool) -> dict:
    dec = mode == "decrypt"
    if cipher == "trithemius":
        return {"output": _map_letters(text, lambda i, p: p - i if dec else p + i, keep)}
    if cipher == "gronsfeld":
        digits = [int(c) for c in key if c.isdigit()]
        if not digits:
            raise ToolError("Gronsfeld key must contain digits")
        return {
            "output": _map_letters(
                text, lambda i, p: p - digits[i % len(digits)] if dec else p + digits[i % len(digits)], keep
            )
        }
    k = _key_letters(key)
    count = len(letters_only(text))
    if cipher == "running_key" and len(k) < count:
        raise ToolError("running key must be at least as long as the message")
    if cipher == "autokey":
        return {"output": _autokey(text, list(k), dec, keep)}
    if cipher == "beaufort":
        return {"output": _map_letters(text, lambda i, p: k[i % len(k)] - p, keep)}
    if cipher == "porta":
        return {"output": _map_letters(text, lambda i, p: _porta(p, k[i % len(k)]), keep)}
    sign = -1 if (dec != (cipher == "variant_beaufort")) else 1
    return {"output": _map_letters(text, lambda i, p: p + sign * k[i % len(k)], keep)}


def _autokey(text: str, stream: list[int], dec: bool, keep: bool) -> str:
    out = []
    i = 0
    for c in text:
        if c.isascii() and c.isalpha():
            base = 65 if c.isupper() else 97
            p = ord(c) - base
            if dec:
                v = (p - stream[i]) % 26
                stream.append(v)
            else:
                v = (p + stream[i]) % 26
                stream.append(p)
            out.append(chr(base + v))
            i += 1
        elif keep:
            out.append(c)
    return "".join(out)


@tool(
    "vigenere_solve",
    "classical",
    "Vigenere solver",
    "Recover the key length (index of coincidence) and key (chi-squared per column).",
    [
        text_p("text", "Ciphertext"),
        int_p("max_key_length", "Max key length", 20, 1, 60),
        int_p("key_length", "Known key length (0 = auto)", 0, 0, 60),
    ],
)
def vigenere_solve(text: str, max_key_length: int, key_length: int) -> dict:
    letters = letters_only(text)
    if len(letters) < 20:
        raise ToolError("need at least 20 letters")
    scores = []
    for k in range(1, min(max_key_length, len(letters) // 2) + 1):
        cols = [letters[i::k] for i in range(k)]
        scores.append((k, sum(index_of_coincidence(c) for c in cols) / k))
    if key_length:
        klen = key_length
    else:
        english = [k for k, s in scores if s >= 0.06]
        klen = min(english) if english else max(scores, key=lambda t: t[1])[0]
    key = ""
    for i in range(klen):
        col = letters[i::klen]
        shift = min(
            range(26), key=lambda s, col=col: chi_squared("".join(chr(65 + (ord(c) - 65 - s) % 26) for c in col))
        )
        key += chr(65 + shift)
    plain = _map_letters(text, lambda i, p: p - (ord(key[i % klen]) - 65), True)
    return {
        "output": plain,
        "key": key,
        "key_length": klen,
        "ic_by_length": [{"length": k, "ic": round(s, 5)} for k, s in scores],
    }


@tool(
    "substitution",
    "classical",
    "Monoalphabetic substitution",
    "Substitute with a 26-letter cipher alphabet (plaintext A..Z maps to the key).",
    [
        text_p("text", "Text"),
        text_p("key", "Cipher alphabet (26 letters)", "QWERTYUIOPASDFGHJKLZXCVBNM", True, False),
        choice_p("mode", "Mode", MODE),
        bool_p("keep", "Keep case and non-letters", True),
    ],
)
def substitution(text: str, key: str, mode: str, keep: bool) -> dict:
    k = key.strip().upper()
    if len(k) != 26 or sorted(k) != list("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
        raise ToolError("key must be a permutation of the 26 letters")
    table = [ord(c) - 65 for c in k]
    if mode == "decrypt":
        inverse = [0] * 26
        for i, v in enumerate(table):
            inverse[v] = i
        table = inverse
    return {"output": _map_letters(text, lambda _i, p: table[p], keep)}


@tool(
    "substitution_guess",
    "classical",
    "Substitution first guess",
    "Map ciphertext letters to English by frequency rank; a starting point to refine with the substitution tool, best on 200+ letters.",
    [text_p("text", "Ciphertext")],
)
def substitution_guess(text: str) -> dict:
    letters = letters_only(text)
    if len(letters) < 40:
        raise ToolError("need at least 40 letters")
    counts = Counter(letters)
    cipher_rank = sorted("ABCDEFGHIJKLMNOPQRSTUVWXYZ", key=lambda c: (-counts.get(c, 0), c))
    mapping = dict(zip(cipher_rank, "ETAOINSHRDLCUMWFGYPBVKJXQZ", strict=True))
    plain = _map_letters(text, lambda _i, p: ord(mapping[chr(65 + p)]) - 65, True)
    key = "".join(next(c for c in mapping if mapping[c] == chr(65 + i)) for i in range(26))
    return {"output": plain, "key": key, "mapping": {c: mapping[c] for c in sorted(mapping)}}


@tool(
    "playfair",
    "classical",
    "Playfair",
    "5x5 keyed square (I=J); doubled letters split with X, odd length padded with X.",
    [text_p("text", "Text"), text_p("key", "Key", "PLAYFAIR EXAMPLE", True, False), choice_p("mode", "Mode", MODE)],
)
def playfair(text: str, key: str, mode: str) -> dict:
    sq = _square(key, A25)
    letters = _clean(text, A25)
    if mode == "encrypt":
        pairs = []
        i = 0
        while i < len(letters):
            a = letters[i]
            b = letters[i + 1] if i + 1 < len(letters) else "X"
            if a == b:
                b = "X" if a != "X" else "Q"
                i += 1
            else:
                i += 2
            pairs.append((a, b))
        step = 1
    else:
        if len(letters) % 2:
            raise ToolError("ciphertext must have an even number of letters")
        pairs = [(letters[i], letters[i + 1]) for i in range(0, len(letters), 2)]
        step = -1
    out = []
    for a, b in pairs:
        ra, ca = divmod(sq.index(a), 5)
        rb, cb = divmod(sq.index(b), 5)
        if ra == rb:
            out.append(sq[ra * 5 + (ca + step) % 5] + sq[rb * 5 + (cb + step) % 5])
        elif ca == cb:
            out.append(sq[((ra + step) % 5) * 5 + ca] + sq[((rb + step) % 5) * 5 + cb])
        else:
            out.append(sq[ra * 5 + cb] + sq[rb * 5 + ca])
    return {"output": "".join(out), "square": sq}


def _two_square(text: str, mode: str, p1: str, p2: str, c1: str, c2: str) -> str:
    letters = _clean(text, A25)
    if len(letters) % 2:
        if mode == "decrypt":
            raise ToolError("ciphertext must have an even number of letters")
        letters += "X"
    out = []
    for i in range(0, len(letters), 2):
        a, b = letters[i], letters[i + 1]
        if mode == "encrypt":
            r1, k1 = divmod(p1.index(a), 5)
            r2, k2 = divmod(p2.index(b), 5)
            out.append(c1[r1 * 5 + k2] + c2[r2 * 5 + k1])
        else:
            r1, k2 = divmod(c1.index(a), 5)
            r2, k1 = divmod(c2.index(b), 5)
            out.append(p1[r1 * 5 + k1] + p2[r2 * 5 + k2])
    return "".join(out)


@tool(
    "four_square",
    "classical",
    "Four-square",
    "Two plain squares and two keyed squares (I=J).",
    [
        text_p("text", "Text"),
        text_p("key1", "Keyword (top-right square)", "EXAMPLE", True, False),
        text_p("key2", "Keyword (bottom-left square)", "KEYWORD", True, False),
        choice_p("mode", "Mode", MODE),
    ],
)
def four_square(text: str, key1: str, key2: str, mode: str) -> dict:
    plain = _square("", A25)
    return {"output": _two_square(text, mode, plain, plain, _square(key1, A25), _square(key2, A25))}


@tool(
    "two_square",
    "classical",
    "Two-square (horizontal)",
    "Two keyed squares side by side (I=J).",
    [
        text_p("text", "Text"),
        text_p("key1", "Keyword (left square)", "EXAMPLE", True, False),
        text_p("key2", "Keyword (right square)", "KEYWORD", True, False),
        choice_p("mode", "Mode", MODE),
    ],
)
def two_square(text: str, key1: str, key2: str, mode: str) -> dict:
    left, right = _square(key1, A25), _square(key2, A25)
    return {"output": _two_square(text, mode, left, right, right, left)}


@tool(
    "bifid",
    "classical",
    "Bifid",
    "Delastelle bifid on a keyed 5x5 square (I=J) with an optional period.",
    [
        text_p("text", "Text"),
        text_p("key", "Square key", "", False, False),
        int_p("period", "Period (0 = whole message)", 0, 0, 1000),
        choice_p("mode", "Mode", MODE),
    ],
)
def bifid(text: str, key: str, period: int, mode: str) -> dict:
    sq = _square(key, A25)
    letters = _clean(text, A25)
    size = period or len(letters) or 1
    out = []
    for i in range(0, len(letters), size):
        block = letters[i : i + size]
        n = len(block)
        coords = [divmod(sq.index(c), 5) for c in block]
        if mode == "encrypt":
            seq = [r for r, _ in coords] + [c for _, c in coords]
        else:
            flat = [v for rc in coords for v in rc]
            seq = None
            rows, cols = flat[:n], flat[n:]
            out.append("".join(sq[r * 5 + c] for r, c in zip(rows, cols, strict=True)))
        if seq is not None:
            out.append("".join(sq[seq[2 * j] * 5 + seq[2 * j + 1]] for j in range(n)))
    return {"output": "".join(out), "square": sq}


@tool(
    "trifid",
    "classical",
    "Trifid",
    "Delastelle trifid on a keyed 27-symbol cube (A-Z and +).",
    [
        text_p("text", "Text"),
        text_p("key", "Cube key", "", False, False),
        int_p("period", "Period (0 = whole message)", 5, 0, 1000),
        choice_p("mode", "Mode", MODE),
    ],
)
def trifid(text: str, key: str, period: int, mode: str) -> dict:
    cube = _square("".join(c for c in key.upper() if c in A27), A27)
    letters = "".join(c for c in text.upper() if c in A27)
    size = period or len(letters) or 1
    out = []
    for i in range(0, len(letters), size):
        block = letters[i : i + size]
        n = len(block)
        coords = [(idx // 9, idx // 3 % 3, idx % 3) for idx in (cube.index(c) for c in block)]
        if mode == "encrypt":
            seq = [t[0] for t in coords] + [t[1] for t in coords] + [t[2] for t in coords]
            trip = [(seq[3 * j], seq[3 * j + 1], seq[3 * j + 2]) for j in range(n)]
        else:
            flat = [v for t in coords for v in t]
            trip = list(zip(flat[:n], flat[n : 2 * n], flat[2 * n :], strict=True))
        out.append("".join(cube[a * 9 + b * 3 + c] for a, b, c in trip))
    return {"output": "".join(out), "cube": cube}


def _poly_square(key: str, size: int) -> str:
    return _square(key, A25) if size == 5 else _square_alnum(key)


def _square_alnum(key: str) -> str:
    seen: list[str] = []
    for c in key.upper() + A36:
        if c in A36 and c not in seen:
            seen.append(c)
    return "".join(seen)


@tool(
    "polybius",
    "classical",
    "Polybius square",
    "Letters to row/column digit pairs (5x5 with I=J, or 6x6 with digits).",
    [
        text_p("text", "Text"),
        text_p("key", "Square key", "", False, False),
        choice_p("size", "Square size", ["5", "6"]),
        choice_p("mode", "Mode", MODE),
    ],
)
def polybius(text: str, key: str, size: str, mode: str) -> dict:
    n = int(size)
    sq = _poly_square(key, n)
    if mode == "encrypt":
        pairs = []
        for c in text.upper():
            c = "I" if (c == "J" and n == 5) else c
            if c in sq:
                r, col = divmod(sq.index(c), n)
                pairs.append(f"{r + 1}{col + 1}")
        return {"output": " ".join(pairs), "square": sq}
    digits = re.sub(r"[^1-6]", "", text)
    if len(digits) % 2:
        raise ToolError("odd number of coordinate digits")
    out = []
    for i in range(0, len(digits), 2):
        r, col = int(digits[i]) - 1, int(digits[i + 1]) - 1
        if r >= n or col >= n:
            raise ToolError(f"coordinate {digits[i : i + 2]} is outside the {n}x{n} square")
        out.append(sq[r * n + col])
    return {"output": "".join(out), "square": sq}


@tool(
    "nihilist",
    "classical",
    "Nihilist",
    "Polybius coordinates added to a repeating numeric key.",
    [
        text_p("text", "Text (or numbers when decrypting)"),
        text_p("square_key", "Square key", "", False, False),
        text_p("key", "Key", "", True, False),
        choice_p("mode", "Mode", MODE),
    ],
)
def nihilist(text: str, square_key: str, key: str, mode: str) -> dict:
    sq = _square(square_key, A25)
    kn = [(sq.index(c) // 5 + 1) * 10 + sq.index(c) % 5 + 1 for c in _clean(key, A25)]
    if not kn:
        raise ToolError("key must contain letters")
    if mode == "encrypt":
        nums = [(sq.index(c) // 5 + 1) * 10 + sq.index(c) % 5 + 1 for c in _clean(text, A25)]
        return {"output": " ".join(str(v + kn[i % len(kn)]) for i, v in enumerate(nums))}
    out = []
    for i, tok in enumerate(re.findall(r"\d+", text)):
        v = int(tok) - kn[i % len(kn)]
        r, c = divmod(v, 10)
        if not (1 <= r <= 5 and 1 <= c <= 5):
            raise ToolError("number does not decode to a square coordinate")
        out.append(sq[(r - 1) * 5 + c - 1])
    return {"output": "".join(out)}


def _col_order(key: str) -> list[int]:
    return sorted(range(len(key)), key=lambda i: (key[i], i))


def _columnar(text: str, key: str, dec: bool) -> str:
    n = len(key)
    order = _col_order(key)
    if not dec:
        return "".join(text[i::n] for i in order)
    q, r = divmod(len(text), n)
    cols: dict[int, str] = {}
    pos = 0
    for j in order:
        length = q + (1 if j < r else 0)
        cols[j] = text[pos : pos + length]
        pos += length
    return "".join(cols[j][row] for row in range(q + (1 if r else 0)) for j in range(n) if row < len(cols[j]))


def _trans_key(key: str) -> str:
    k = "".join(c for c in key.upper() if c.isalnum())
    if not k:
        raise ToolError("transposition key must be alphanumeric")
    return k


@tool(
    "columnar",
    "classical",
    "Columnar transposition",
    "Keyword columnar transposition; optional pad character for regular rectangles.",
    [
        text_p("text", "Text"),
        text_p("key", "Keyword", "", True, False),
        choice_p("mode", "Mode", MODE),
        text_p("pad", "Pad character (encrypt, optional)", "", False, False),
    ],
)
def columnar(text: str, key: str, mode: str, pad: str) -> dict:
    k = _trans_key(key)
    body = re.sub(r"\s+", "", text)
    if mode == "encrypt" and pad and len(body) % len(k):
        body += pad[0] * (-len(body) % len(k))
    return {"output": _columnar(body, k, mode == "decrypt")}


@tool(
    "double_transposition",
    "classical",
    "Double transposition",
    "Two successive columnar transpositions.",
    [
        text_p("text", "Text"),
        text_p("key1", "First keyword", "", True, False),
        text_p("key2", "Second keyword", "", True, False),
        choice_p("mode", "Mode", MODE),
    ],
)
def double_transposition(text: str, key1: str, key2: str, mode: str) -> dict:
    k1, k2 = _trans_key(key1), _trans_key(key2)
    body = re.sub(r"\s+", "", text)
    if mode == "encrypt":
        return {"output": _columnar(_columnar(body, k1, False), k2, False)}
    return {"output": _columnar(_columnar(body, k2, True), k1, True)}


def _rail_positions(n: int, rails: int, offset: int) -> list[int]:
    cycle = 2 * (rails - 1)
    rail = []
    for i in range(n):
        p = (i + offset) % cycle
        rail.append(p if p < rails else cycle - p)
    return sorted(range(n), key=lambda i: (rail[i], i))


@tool(
    "rail_fence",
    "classical",
    "Rail fence",
    "Zig-zag transposition over n rails with an optional start offset.",
    [
        text_p("text", "Text"),
        int_p("rails", "Rails", 3, 2, 200),
        int_p("offset", "Offset", 0, 0, 10000),
        choice_p("mode", "Mode", MODE),
    ],
)
def rail_fence(text: str, rails: int, offset: int, mode: str) -> dict:
    order = _rail_positions(len(text), rails, offset)
    if mode == "encrypt":
        return {"output": "".join(text[i] for i in order)}
    out = [""] * len(text)
    for c, i in zip(text, order, strict=True):
        out[i] = c
    return {"output": "".join(out)}


@tool(
    "scytale",
    "classical",
    "Scytale",
    "Transposition around a rod with a given number of turns (rows).",
    [
        text_p("text", "Text"),
        int_p("diameter", "Diameter (letters per turn)", 3, 2, 1000),
        choice_p("mode", "Mode", MODE),
    ],
)
def scytale(text: str, diameter: int, mode: str) -> dict:
    n = len(text)
    order = [i for r in range(diameter) for i in range(r, n, diameter)]
    if mode == "encrypt":
        return {"output": "".join(text[i] for i in order)}
    out = [""] * n
    for c, i in zip(text, order, strict=True):
        out[i] = c
    return {"output": "".join(out)}


def _det(m: list[list[int]]) -> int:
    if len(m) == 1:
        return m[0][0]
    return sum((-1) ** j * m[0][j] * _det([row[:j] + row[j + 1 :] for row in m[1:]]) for j in range(len(m)))


def _mat_inverse_mod(m: list[list[int]], mod: int) -> list[list[int]]:
    n = len(m)
    det = _det(m) % mod
    if math.gcd(det, mod) != 1:
        raise ToolError("key matrix is not invertible mod 26")
    inv_det = pow(det, -1, mod)
    adj = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [row[:j] + row[j + 1 :] for k, row in enumerate(m) if k != i]
            adj[j][i] = (-1) ** (i + j) * _det(minor)
    return [[inv_det * v % mod for v in row] for row in adj]


@tool(
    "hill",
    "classical",
    "Hill cipher",
    "Matrix cipher mod 26; the key is n*n integers (n = 2..4) in row-major order.",
    [
        text_p("text", "Text"),
        intlist_p("key", "Key matrix (row-major integers)", "6 24 1 13 16 10 20 17 15"),
        choice_p("mode", "Mode", MODE),
    ],
)
def hill(text: str, key: list[int], mode: str) -> dict:
    n = math.isqrt(len(key))
    if n * n != len(key) or not 2 <= n <= 4:
        raise ToolError("key must hold 4, 9 or 16 integers")
    m = [[key[r * n + c] % 26 for c in range(n)] for r in range(n)]
    if mode == "decrypt":
        m = _mat_inverse_mod(m, 26)
    elif math.gcd(_det(m) % 26, 26) != 1:
        raise ToolError("key matrix is not invertible mod 26")
    letters = letters_only(text)
    if mode == "encrypt":
        letters += "X" * (-len(letters) % n)
    elif len(letters) % n:
        raise ToolError(f"ciphertext length must be a multiple of {n}")
    out = []
    for i in range(0, len(letters), n):
        vec = [ord(c) - 65 for c in letters[i : i + n]]
        out.extend(chr(65 + sum(m[r][c] * vec[c] for c in range(n)) % 26) for r in range(n))
    return {"output": "".join(out)}


ROTORS = {
    "I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
    "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
    "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"),
    "VI": ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
    "VII": ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"),
    "VIII": ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
}
REFLECTORS = {
    "A": "EJMZALYXVBWFCRQUONTSPIKHGD",
    "B": "YRUHQSLDPXNGOKMIEBFZCWVJAT",
    "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL",
}


@tool(
    "enigma",
    "classical",
    "Enigma (M3)",
    "Wehrmacht Enigma I / M3: rotors I-VIII, reflectors A-C, ring settings, start positions, plugboard. Self-reciprocal.",
    [
        text_p("text", "Text"),
        text_p("rotors", "Rotors (left to right)", "I II III", True, False),
        choice_p("reflector", "Reflector", list(REFLECTORS), "B"),
        text_p("positions", "Start positions", "AAA", True, False),
        text_p("rings", "Ring settings", "AAA", True, False),
        text_p("plugboard", "Plugboard pairs", "", False, False),
    ],
)
def enigma(text: str, rotors: str, reflector: str, positions: str, rings: str, plugboard: str) -> dict:
    names = rotors.upper().split()
    if len(names) != 3 or len(set(names)) != 3 or any(n not in ROTORS for n in names):
        raise ToolError("choose three distinct rotors from I-VIII")
    pos = [ord(c) - 65 for c in letters_only(positions)]
    ring = [ord(c) - 65 for c in letters_only(rings)]
    if len(pos) != 3 or len(ring) != 3:
        raise ToolError("positions and rings need three letters each")
    plug = list(range(26))
    seen: set[str] = set()
    for pair in plugboard.upper().split():
        if len(pair) != 2 or not pair.isalpha() or pair[0] == pair[1] or seen & set(pair):
            raise ToolError(f"bad plugboard pair {pair[:10]!r}")
        seen |= set(pair)
        a, b = ord(pair[0]) - 65, ord(pair[1]) - 65
        plug[a], plug[b] = b, a
    wires = [[ord(c) - 65 for c in ROTORS[n][0]] for n in names]
    inverse = []
    for w in wires:
        inv = [0] * 26
        for i, v in enumerate(w):
            inv[v] = i
        inverse.append(inv)
    notches = [{ord(c) - 65 for c in ROTORS[n][1]} for n in names]
    refl = [ord(c) - 65 for c in REFLECTORS[reflector]]
    out = []
    for ch in letters_only(text):
        if pos[1] in notches[1]:
            pos[0] = (pos[0] + 1) % 26
            pos[1] = (pos[1] + 1) % 26
        elif pos[2] in notches[2]:
            pos[1] = (pos[1] + 1) % 26
        pos[2] = (pos[2] + 1) % 26
        c = plug[ord(ch) - 65]
        for i in (2, 1, 0):
            shift = pos[i] - ring[i]
            c = (wires[i][(c + shift) % 26] - shift) % 26
        c = refl[c]
        for i in (0, 1, 2):
            shift = pos[i] - ring[i]
            c = (inverse[i][(c + shift) % 26] - shift) % 26
        out.append(chr(65 + plug[c]))
    return {"output": "".join(out), "final_positions": "".join(chr(65 + p) for p in pos)}


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


@tool(
    "xor",
    "classical",
    "XOR (repeating key)",
    "XOR data with a single- or multi-byte repeating key.",
    [bytes_p("data", "Data"), bytes_p("key", "Key", "hex")],
)
def xor(data: bytes, key: bytes) -> dict:
    if not key:
        raise ToolError("key must not be empty")
    return b_out(_xor(data, key))


def _best_byte(column: bytes) -> tuple[int, float]:
    best = max(range(256), key=lambda k: plaintext_score(bytes(b ^ k for b in column)))
    return best, plaintext_score(bytes(b ^ best for b in column))


@tool(
    "xor_single_bruteforce",
    "classical",
    "XOR single-byte brute force",
    "Try all 256 single-byte keys and rank by English likelihood.",
    [bytes_p("data", "Ciphertext", "hex"), int_p("top", "Results", 5, 1, 256)],
)
def xor_single_bruteforce(data: bytes, top: int) -> dict:
    if not data:
        raise ToolError("data must not be empty")
    scored = sorted(
        ((plaintext_score(bytes(b ^ k for b in data)), k) for k in range(256)),
        reverse=True,
    )[:top]
    rows = [
        {"key": k, "key_hex": f"{k:02x}", "score": round(s, 3), **b_out(bytes(b ^ k for b in data))} for s, k in scored
    ]
    return {"output": rows[0]["output"], "key_hex": rows[0]["key_hex"], "candidates": rows}


def _rank_keylens(data: bytes, max_len: int) -> list[tuple[int, float, float]]:
    rows = []
    for k in range(1, min(max_len, len(data) // 4) + 1):
        ic = sum(byte_ic(data[i::k]) for i in range(k)) / k
        rows.append((k, ic, normalized_hamming(data, k) if k > 1 else float("nan")))
    return sorted(rows, key=lambda t: (-t[1], t[0]))


@tool(
    "xor_keylen",
    "classical",
    "XOR key length",
    "Rank repeating-key lengths by the byte index of coincidence of each key column (with the normalised Hamming distance for reference).",
    [bytes_p("data", "Ciphertext", "hex"), int_p("max_length", "Max key length", 40, 1, 128)],
)
def xor_keylen(data: bytes, max_length: int) -> dict:
    ranked = _rank_keylens(data, max_length)
    if not ranked:
        raise ToolError("data is too short (need at least 4 bytes per key position)")
    best = ranked[0][1]
    likely = min(k for k, ic, _ in ranked if ic >= 0.85 * best)
    return {
        "output": str(likely),
        "likely_length": likely,
        "candidates": [
            {"length": k, "ic": round(ic, 5), "distance": None if h != h else round(h, 4)} for k, ic, h in ranked[:10]
        ],
    }


@tool(
    "xor_repeating_crack",
    "classical",
    "XOR repeating-key cracker",
    "Estimate the key length (or use the given one), then recover each key byte by English scoring.",
    [
        bytes_p("data", "Ciphertext", "hex"),
        int_p("key_length", "Key length (0 = auto)", 0, 0, 128),
        int_p("max_length", "Max auto length", 40, 1, 128),
    ],
)
def xor_repeating_crack(data: bytes, key_length: int, max_length: int) -> dict:
    if not data:
        raise ToolError("data must not be empty")
    klen = key_length or xor_keylen(data, max_length)["likely_length"]
    if klen > len(data):
        raise ToolError("key length exceeds the data length")
    key = bytes(_best_byte(data[i::klen])[0] for i in range(klen))
    return {**b_out(_xor(data, key)), "key_length": klen, "key_hex": key.hex(), "key_text": key.decode("latin-1")}
