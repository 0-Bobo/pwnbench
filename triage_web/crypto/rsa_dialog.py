from __future__ import annotations

import math
import re

from triage_web.crypto import PARSE_INT_MAX_BITS, TRIAGE_CRYPTO_FACTOR_MAX_BITS
from triage_web.crypto.tools_math import factor_int

MAX_INT_BITS = PARSE_INT_MAX_BITS
MAX_DIGITS = len(str(1 << MAX_INT_BITS))
MAX_HEX_DIGITS = MAX_INT_BITS // 4
MAX_LINES = 512
MAX_LINE_CHARS = 1024

_SYMBOLS = ("phi\\(n\\)", "phi", "p", "q", "n", "e", "d", "c", "m")

_LABEL_RE = re.compile(r"^\s*\(?(?P<sym>" + "|".join(_SYMBOLS) + r")\)?\s*[:=]\s*(?P<val>0[xX][0-9a-fA-F]+|[0-9]+)\s*$")
_EMBEDDED_LABEL_RE = re.compile(
    r"\((?P<sym>" + "|".join(_SYMBOLS) + r")\)\s*[:=]\s*(?P<val>0[xX][0-9a-fA-F]+|[0-9]+)\s*$"
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PHI_N_RE = re.compile(r"phi\(n\)", re.IGNORECASE)
_PROMPT_END_RE = re.compile(r"[:?>]\s*$")
_PAREN_SYM_RE = re.compile(r"\((p|q|n|e|d|c|m|phi)\)", re.IGNORECASE)

_KEYWORD_RE: dict[str, re.Pattern] = {
    "n": re.compile(r"\bmodul\w*\b", re.IGNORECASE),
    "phi": re.compile(r"\b(?:phi|toziente|totient|eulero|euler)\b", re.IGNORECASE),
    "d": re.compile(r"esponente\s+privat\w*|chiave\s+privat\w*|private\s+exponent|private\s+key", re.IGNORECASE),
    "e": re.compile(r"esponente\s+pubblic\w*|public\s+exponent", re.IGNORECASE),
    "c": re.compile(r"\b(?:cifr\w*|cript\w*|critt\w*|encrypt\w*|ciphertext|cipher)\b", re.IGNORECASE),
    "m": re.compile(
        r"\b(?:decifr\w*|decript\w*|decritt\w*|decrypt\w*|plaintext)\b|in\s+chiaro|messaggio\s+originale",
        re.IGNORECASE,
    ),
}


def _parse_int(text: str) -> int | None:
    if text[:2].lower() == "0x":
        if len(text) - 2 > MAX_HEX_DIGITS:
            return None
        value = int(text, 16)
    else:
        if len(text) > MAX_DIGITS:
            return None
        value = int(text, 10)
    if value.bit_length() > MAX_INT_BITS:
        return None
    return value


def labelled_values(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines()[:MAX_LINES]:
        if len(line) > MAX_LINE_CHARS:
            continue
        line = _ANSI_RE.sub("", line)
        match = _LABEL_RE.match(line) or _EMBEDDED_LABEL_RE.search(line)
        if not match:
            continue
        sym = match.group("sym").lower()
        if sym == "phi(n)":
            sym = "phi"
        value = _parse_int(match.group("val"))
        if value is None:
            continue
        values[sym] = value
    return values


def _non_empty_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip()]


def looks_like_prompt(text: str) -> bool:
    lines = _non_empty_lines(text)
    if not lines:
        return False
    return bool(_PROMPT_END_RE.search(lines[-1].rstrip()))


def prompt_target(text: str) -> str | None:
    if not looks_like_prompt(text):
        return None
    last = _non_empty_lines(text)[-1]
    normalized = _PHI_N_RE.sub("phi", last)
    candidates = {m.group(1).lower() for m in _PAREN_SYM_RE.finditer(normalized)}
    for sym, pattern in _KEYWORD_RE.items():
        if pattern.search(normalized):
            candidates.add(sym)
    if len(candidates) == 1:
        return candidates.pop()
    return None


def merge_values(old: dict, new: dict) -> dict:
    conflict = any(key in old and old[key] != new[key] for key in ("n", "p", "q") if key in new)
    merged = dict(new) if conflict else {**old, **new}
    if "p" in merged and "n" in merged and merged["p"] != 0 and merged["n"] % merged["p"] != 0:
        merged.pop("p", None)
    return merged


def _bounded(value: int) -> int | None:
    if value.bit_length() > MAX_INT_BITS:
        return None
    return value


def _derive_p_q_from_n_phi(v: dict) -> None:
    s = v["n"] - v["phi"] + 1
    disc = s * s - 4 * v["n"]
    if disc < 0:
        return
    root = math.isqrt(disc)
    if root * root != disc:
        return
    p_cand, q_cand = (s - root) // 2, (s + root) // 2
    if p_cand > 1 and q_cand > 1 and p_cand * q_cand == v["n"]:
        v["p"], v["q"] = sorted((p_cand, q_cand))


def _derive_p_q_from_tiny_n(v: dict) -> None:
    if v["n"].bit_length() > TRIAGE_CRYPTO_FACTOR_MAX_BITS:
        return
    factors, leftover = factor_int(v["n"])
    if leftover != 1:
        return
    primes = sorted(prime for prime, exponent in factors.items() for _ in range(exponent))
    if len(primes) == 2:
        v["p"], v["q"] = primes[0], primes[1]


def _derive(values: dict) -> dict:
    v = dict(values)
    for _ in range(4):
        before = dict(v)
        if "n" not in v and "p" in v and "q" in v:
            v["n"] = v["p"] * v["q"]
        if "q" not in v and "n" in v and "p" in v and v["p"] != 0 and v["n"] % v["p"] == 0:
            v["q"] = v["n"] // v["p"]
        if "p" not in v and "n" in v and "q" in v and v["q"] != 0 and v["n"] % v["q"] == 0:
            v["p"] = v["n"] // v["q"]
        if "phi" not in v and "p" in v and "q" in v:
            v["phi"] = (v["p"] - 1) * (v["q"] - 1)
        if "p" not in v and "q" not in v and "n" in v and "phi" in v:
            _derive_p_q_from_n_phi(v)
        if "p" not in v and "q" not in v and "n" in v:
            _derive_p_q_from_tiny_n(v)
        if "d" not in v and "phi" in v and "e" in v:
            try:
                v["d"] = pow(v["e"], -1, v["phi"])
            except ValueError:
                pass
        if v == before:
            break
    return v


def _compute(target: str, v: dict) -> int | None:
    if target in ("p", "q", "n", "phi", "d", "e"):
        return _bounded(v[target]) if target in v else None
    if target == "c" and "m" in v and "e" in v and "n" in v:
        return _bounded(pow(v["m"], v["e"], v["n"]))
    if target == "m" and "c" in v and "d" in v and "n" in v:
        return _bounded(pow(v["c"], v["d"], v["n"]))
    return None


def compute(target: str, values: dict) -> int | None:
    try:
        return _compute(target, _derive(values))
    except (ArithmeticError, TypeError, ValueError):
        return None
