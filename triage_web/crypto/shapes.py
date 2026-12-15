from __future__ import annotations

import re

HASH_LENGTHS = (32, 40, 56, 64, 96, 128)
HASH_MIN_LINES = 4
CRIB_PREFIXES = ("flag", "ctf", "htb", "pwn", "thm", "picoctf", "cyberchallenge", "utctf", "flg")

_BACON_RE = re.compile(r"[ABab\s,;-]+")
_CRIB_SHAPE_RE = re.compile(r"^\s*([A-Za-z]{2,16})\{([^{}\n]{1,200})\}\s*$")
_FLAG_PATTERNS = (
    re.compile(r"[A-Za-z][A-Za-z0-9_]{1,19}\{[^{}\n]{1,200}\}"),
    re.compile(r"[A-Za-z][A-Za-z0-9_]{1,19}\[[^\[\]\n]{1,200}\]"),
    re.compile(r"[A-Za-z][A-Za-z0-9_]{1,19}\([^()\n]{1,200}\)"),
)


def bacon_compact(text: str) -> str | None:
    if not _BACON_RE.fullmatch(text):
        return None
    compact = "".join(c for c in text.upper() if c in "AB")
    if len(compact) < 10 or len(compact) % 5:
        return None
    return compact


def hash_lines(text: str) -> tuple[list[str], int] | None:
    tokens = text.split()
    if len(tokens) < HASH_MIN_LINES:
        return None
    cleaned = [t.strip(",;\"'[]") for t in tokens]
    width = len(cleaned[0])
    if width not in HASH_LENGTHS:
        return None
    if any(len(t) != width or not re.fullmatch(r"[0-9a-fA-F]+", t) for t in cleaned):
        return None
    return [t.lower() for t in cleaned], width


def crib_shape(text: str) -> tuple[str, str] | None:
    m = _CRIB_SHAPE_RE.match(text)
    if not m:
        return None
    return m.group(1), m.group(2)


def crib_candidates(prefix: str) -> list[str]:
    return [c for c in CRIB_PREFIXES if len(c) == len(prefix)]


def is_plain_crib(prefix: str) -> bool:
    return prefix.lower() in CRIB_PREFIXES


def extract_flag(text: str) -> str | None:
    for pattern in _FLAG_PATTERNS:
        m = pattern.search(text)
        if m:
            return m.group(0)
    return None
