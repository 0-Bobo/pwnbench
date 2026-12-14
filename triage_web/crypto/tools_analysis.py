from __future__ import annotations

import re
from collections import Counter
from itertools import pairwise

from triage_web.crypto.textstats import (
    chi_squared,
    hamming,
    index_of_coincidence,
    letters_only,
    shannon_entropy,
)
from triage_web.crypto.toolkit import (
    ToolError,
    bool_p,
    bytes_p,
    int_p,
    text_p,
    tool,
)

IC_ENGLISH = 0.0667
IC_RANDOM = 1 / 26


@tool(
    "frequency",
    "analysis",
    "Frequency analysis",
    "Count letters (n=1), bigrams (n=2) or trigrams (n=3) with percentages.",
    [
        text_p("text", "Text"),
        int_p("n", "N-gram size", 1, 1, 3),
        bool_p("letters", "Letters only (A-Z, case folded)", True),
        int_p("top", "Rows", 26, 1, 200),
    ],
)
def frequency(text: str, n: int, letters: bool, top: int) -> dict:
    body = letters_only(text) if letters else text
    grams = [body[i : i + n] for i in range(len(body) - n + 1)]
    total = len(grams)
    rows = [
        {"gram": g, "count": c, "percent": round(100 * c / total, 3)}
        for g, c in sorted(Counter(grams).items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    ]
    return {
        "output": "\n".join(f"{r['gram']!r}: {r['count']} ({r['percent']}%)" for r in rows),
        "total": total,
        "rows": rows,
    }


@tool(
    "index_of_coincidence",
    "analysis",
    "Index of coincidence",
    "IC of the letters, the mean IC over a given period, chi-squared against English and a Friedman key-length estimate.",
    [text_p("text", "Text"), int_p("period", "Period (columns)", 1, 1, 200)],
)
def index_of_coincidence_tool(text: str, period: int) -> dict:
    letters = letters_only(text)
    n = len(letters)
    if n < 2:
        raise ToolError("need at least two letters")
    ic = index_of_coincidence(letters)
    cols = [letters[i::period] for i in range(period)]
    mean = sum(index_of_coincidence(c) for c in cols) / period
    denominator = (0.065 - ic) + n * (ic - 0.0385)
    friedman = 0.0265 * n / denominator if denominator > 0 else None
    verdict = "English-like (monoalphabetic or transposition)" if mean > 0.06 else "flat (polyalphabetic or random)"
    return {
        "output": f"IC={ic:.5f} period-{period} mean IC={mean:.5f}",
        "ic": round(ic, 6),
        "period_mean_ic": round(mean, 6),
        "normalized": round(ic * 26, 4),
        "chi_squared_english": round(chi_squared(letters), 3),
        "friedman_key_length": round(friedman, 2) if friedman is not None else None,
        "letters": n,
        "verdict": verdict,
    }


@tool(
    "kasiski",
    "analysis",
    "Kasiski examination",
    "Find repeated n-grams, take the distances between repeats and vote for key lengths by common factors.",
    [
        text_p("text", "Ciphertext"),
        int_p("ngram", "Repeat length", 3, 2, 8),
        int_p("max_factor", "Max key length", 20, 2, 100),
    ],
)
def kasiski(text: str, ngram: int, max_factor: int) -> dict:
    letters = letters_only(text)
    positions: dict[str, list[int]] = {}
    for i in range(len(letters) - ngram + 1):
        positions.setdefault(letters[i : i + ngram], []).append(i)
    votes: Counter[int] = Counter()
    repeats = []
    for gram, pos in positions.items():
        if len(pos) < 2:
            continue
        distances = [b - a for a, b in pairwise(pos)]
        repeats.append({"gram": gram, "positions": pos[:10], "distances": distances[:10]})
        for d in distances:
            for f in range(2, min(max_factor, d) + 1):
                if d % f == 0:
                    votes[f] += 1
    ranked = [{"length": k, "votes": v} for k, v in sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
    repeats.sort(key=lambda r: -len(r["positions"]))
    best = ranked[0]["length"] if ranked else None
    return {
        "output": f"most likely key length: {best}" if best else "no repeated sequences found",
        "key_lengths": ranked,
        "repeats": repeats[:25],
    }


@tool(
    "entropy",
    "analysis",
    "Entropy and randomness",
    "Shannon entropy per byte, printable ratio and a coarse verdict (compressed/encrypted vs text).",
    [bytes_p("data", "Data", "text")],
)
def entropy(data: bytes) -> dict:
    if not data:
        raise ToolError("data must not be empty")
    h = shannon_entropy(data)
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)
    if h > 7.5 and len(data) >= 64:
        verdict = "looks random, compressed or encrypted"
    elif printable > 0.95:
        verdict = "looks like text"
    else:
        verdict = "structured binary"
    return {
        "output": f"{h:.4f} bits/byte ({verdict})",
        "entropy": round(h, 5),
        "max": 8,
        "printable_ratio": round(printable, 4),
        "unique_bytes": len(set(data)),
        "length": len(data),
        "verdict": verdict,
    }


@tool(
    "hamming_distance",
    "analysis",
    "Hamming distance",
    "Number of differing bits between two equal-length byte strings.",
    [bytes_p("a", "First", "text"), bytes_p("b", "Second", "text")],
)
def hamming_distance(a: bytes, b: bytes) -> dict:
    if len(a) != len(b):
        raise ToolError("inputs must have the same length")
    d = hamming(a, b)
    return {"output": str(d), "bits": d, "normalized": round(d / (8 * len(a)), 5) if a else 0.0}


_HASH_LENS = {32: "MD5/NTLM/MD4", 40: "SHA-1/RIPEMD-160", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


def _candidates(text: str) -> list[dict]:
    stripped = text.strip()
    compact = re.sub(r"\s+", "", stripped)
    out: list[tuple[str, float, str]] = []

    def add(name: str, score: float, why: str) -> None:
        out.append((name, score, why))

    if not compact:
        return []
    letters = letters_only(compact)
    ic = index_of_coincidence(letters) if len(letters) > 1 else 0.0
    if set(compact) <= {"0", "1"}:
        add("Binary", 0.9, "only 0 and 1" + (", multiple of 8 bits" if len(compact) % 8 == 0 else ""))
        if len(compact) % 5 == 0:
            add("Bacon (0/1 form)", 0.3, "length is a multiple of 5")
    if set(compact) <= set("0123456789abcdefABCDEF") and len(compact) % 2 == 0 and len(compact) >= 4:
        add("Hexadecimal", 0.8, "only hex digits, even length")
        if len(compact) in _HASH_LENS:
            add("Hash digest", 0.7, f"length {len(compact)} matches {_HASH_LENS[len(compact)]}")
    if set(stripped) <= set(".-/ \n") and re.search(r"[.-]", stripped):
        add("Morse code", 0.95, "only dots, dashes and separators")
    if set(compact.upper()) <= {"A", "B"} and len(compact) % 5 == 0:
        add("Bacon cipher", 0.9, "only A/B in groups of five")
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) % 4 == 0 and len(compact) >= 8:
        add(
            "Base64",
            0.7 if compact.endswith("=") or not compact.isalpha() else 0.3,
            "base64 alphabet, length multiple of 4",
        )
    if re.fullmatch(r"[A-Z2-7]+=*", compact) and len(compact) % 8 == 0:
        add("Base32", 0.6, "base32 alphabet, length multiple of 8")
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{20,}", compact) and not compact.isalpha():
        add("Base58", 0.4, "base58 alphabet")
    if re.fullmatch(r"[1-5]{2}( [1-5]{2})*|[1-5]{4,}", stripped) and len(re.sub(r"\D", "", stripped)) % 2 == 0:
        add("Polybius square / tap code digits", 0.8, "pairs of digits 1-5")
    nums = re.findall(r"\d+", stripped)
    if nums and re.fullmatch(r"[\d\s,;.\-/]+", stripped) and all(1 <= int(x) <= 26 for x in nums):
        add("A1Z26", 0.7, "numbers between 1 and 26")
    if letters and len(letters) == len(compact) and len(compact) >= 20:
        if set(letters) <= set("ADFGX"):
            add("ADFGX cipher", 0.9, "only the letters A D F G X")
        if set(letters) <= set("ADFGVX"):
            add("ADFGVX cipher", 0.85, "only the letters A D F G V X")
        if ic > 0.06:
            add("Monoalphabetic substitution (Caesar, Atbash, Affine, keyed)", 0.8, f"IC {ic:.4f} is English-like")
            add(
                "Transposition (rail fence, columnar, scytale)",
                0.6,
                f"IC {ic:.4f} matches plain English letter frequencies",
            )
        elif ic > 0.045:
            add(
                "Polyalphabetic with a short key (Vigenere, Beaufort, Porta)",
                0.7,
                f"IC {ic:.4f} is between English and random",
            )
        else:
            add("Polyalphabetic with a long key / autokey / running key", 0.6, f"IC {ic:.4f} is close to random")
            add("Digraph or fractionating cipher (Playfair, Bifid, Hill, Trifid)", 0.5, "flat IC")
        if (
            len(letters) % 2 == 0
            and "J" not in letters
            and not any(letters[i] == letters[i + 1] for i in range(0, len(letters), 2))
        ):
            add("Playfair", 0.55, "even length, no J, no doubled digraphs")
    if re.fullmatch(r"[\x20-\x7e]+", stripped) and re.search(r"\w", stripped) and not letters == compact:
        pct = len(re.findall(r"%[0-9A-Fa-f]{2}", stripped))
        if pct:
            add("URL encoding", 0.9, f"{pct} percent escapes")
        if re.search(r"&#?\w+;", stripped):
            add("HTML entities", 0.9, "contains entity references")
        if re.search(r"\\u[0-9a-fA-F]{4}|U\+[0-9A-Fa-f]{4}", stripped):
            add("Unicode escapes", 0.9, "contains \\uXXXX / U+XXXX sequences")
    if not out:
        add("Unknown / custom", 0.1, "no signature matched")
    ranked = sorted(out, key=lambda t: -t[1])
    return [{"name": n, "score": round(s, 2), "why": w} for n, s, w in ranked]


@tool(
    "cipher_identify",
    "analysis",
    "Cipher / encoding identifier",
    "Rank likely encodings and ciphers from the alphabet, length and index of coincidence.",
    [text_p("text", "Unknown text")],
)
def cipher_identify(text: str) -> dict:
    rows = _candidates(text)
    if not rows:
        raise ToolError("input is empty")
    letters = letters_only(text)
    stats = {
        "length": len(text),
        "letters": len(letters),
        "ic": round(index_of_coincidence(letters), 5) if len(letters) > 1 else None,
        "entropy": round(shannon_entropy(text.encode("utf-8", "replace")), 4),
        "unique_chars": len(set(text)),
        "chi_squared_english": round(chi_squared(letters), 3) if letters else None,
    }
    return {
        "output": "\n".join(f"{r['name']} ({r['score']}): {r['why']}" for r in rows),
        "candidates": rows,
        "stats": stats,
    }
