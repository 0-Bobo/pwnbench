"""Global active flag format.

One CTF flag format (e.g. ``SMDCC{...}``) configured once in the header UI
and shared everywhere: the pcap upload default, the autopwn flag oracle,
and the generated solver scripts. Backed by two small files next to the
project root (``.triage/flag_format`` for the active text, and
``.triage/flag_format_history`` for a recent-formats list, JSON, capped at
8, most recent first, deduplicated). Both are best-effort: a missing or
corrupt file means "no custom format", never an error.

compile() accepts the pcap shorthand grammar (``PREFIX``, ``PREFIX{...}``,
``PREFIX[...]``, ``PREFIX(...)`` - duplicated from pcap.py rather than
imported: this module must stay a stdlib-only leaf, and pcap.py has to keep
working byte-for-byte unchanged; a parity test pins the two grammars
together) plus two extensions:

- raw regex passthrough: an input carrying regex metacharacters beyond the
  bracket shorthand (``\\``, ``(``, ``)``, ``[``, ``]``, ``+``, ``*``, ``?``)
  is compiled as a regex.
- sample derivation: a full sample flag like ``SMDCC{wh4t3v3r}`` derives the
  ``PREFIX{...}`` shape.

Precedence (documented, tested): shorthand first, then the sample form,
then raw regex. The sample form is tried before the regex passthrough so a
sample body containing regex metacharacters (``SMDCC{a+b}``) still yields
the PREFIX{...} shape rather than a surprising regex.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

_HISTORY_LIMIT = 8

# Duplicated from pcap.py (kept in sync by tests/test_flagfmt.py parity case):
# PREFIX plus an optional bracket shorthand whose body is "..." or empty.
_SHORTHAND_RE = re.compile(r"([A-Za-z0-9_\-]{1,40})(\{(?:\.\.\.)?\}|\[(?:\.\.\.)?\]|\((?:\.\.\.)?\))?")

# A full sample flag: PREFIX{body} with a non-empty, brace-free body.
_SAMPLE_RE = re.compile(r"([A-Za-z0-9_\-]{1,40})\{[^{}\n]{1,200}\}")

# Metacharacters that signal raw-regex input beyond the bracket shorthand.
_REGEX_HINT_RE = re.compile(r"[\\()\[\]+*?]")

_BRACKETS = {"{": "}", "[": "]", "(": ")"}

# Mirrors autopwn/_ACCEPT_PATTERN (the no-custom-format oracle default). Kept
# as a plain string so the active format can be tried FIRST while the stock
# shape stays available as a fallback (tests pin the parity).
_DEFAULT_ACCEPT = r"[A-Za-z0-9_]{2,32}\{[!#-z|~]{1,64}\}"
# body excludes " and braces: the permissive [!-~] accept matched JSON debris
# like flag{p1v0t}"} (a `}` inside the body) whenever a custom format was active

_FORMAT_FILE = "flag_format"
_HISTORY_FILE = "flag_format_history"


def _dir():
    return Path(os.environ.get("TRIAGE_FLAG_FORMAT_DIR") or (Path(__file__).resolve().parent.parent / ".triage"))


def compile(text: str | None) -> re.Pattern[bytes] | None:
    """Compile a flag format into a bytes regex, or None for empty input.

    Raises ValueError on input that is neither shorthand, a sample flag,
    nor a valid regex.
    """
    text = (text or "").strip()
    if not text:
        return None
    m = _SHORTHAND_RE.fullmatch(text)
    if m:
        return re.compile(_shorthand_pattern(m.group(1), m.group(2)).encode("utf-8"))
    m = _SAMPLE_RE.fullmatch(text)
    if m:
        return re.compile(_shorthand_pattern(m.group(1), "{...}").encode("utf-8"))
    if _REGEX_HINT_RE.search(text):
        try:
            return re.compile(text.encode("utf-8"))
        except re.error as exc:
            raise ValueError(f"flag format is not a valid regex: {exc}") from exc
    raise ValueError(
        "flag format must look like PREFIX, PREFIX{...}, PREFIX[...], "
        "PREFIX(...), a full sample flag like PREFIX{abc123}, or a regex"
    )


def _shorthand_pattern(prefix: str, shorthand: str | None) -> str:
    opening, closing = "{", "}"
    if shorthand:
        opening = shorthand[0]
        closing = _BRACKETS[shorthand[0]]
    return f"{re.escape(prefix)}{re.escape(opening)}[^{re.escape(closing)}\\n]{{1,200}}{re.escape(closing)}"


def regex_text(text: str | None) -> str:
    """The compiled flag format as a regex string ("" when none)."""
    pattern = compile(text)
    return pattern.pattern.decode("utf-8") if pattern else ""


def prefix(text: str | None) -> str:
    """The leading keyword of a format ("SMDCC" from "SMDCC{...}")."""
    m = re.match(r"[A-Za-z0-9_\-]{1,40}", (text or "").strip())
    return m.group(0) if m else ""


def prefix_bytes(text: str | None) -> bytes | None:
    """The literal prefix keyword as bytes ("SMDCC" or "SMDCC{"), or None
    when the format is a raw regex without a reliable literal prefix."""
    text = (text or "").strip()
    if not text:
        return None
    m = _SHORTHAND_RE.fullmatch(text)
    if m:
        return (m.group(1) + (m.group(2)[:1] if m.group(2) else "")).encode("utf-8")
    m = _SAMPLE_RE.fullmatch(text)
    if m:
        return (m.group(1) + "{").encode("utf-8")
    if _REGEX_HINT_RE.search(text):
        return None
    return text.encode("utf-8")


def pcap_shorthand(text: str | None) -> str:
    """Translate a format into the pcap shorthand grammar ("" when there is
    no faithful shorthand). pcap.compile_flag_format only speaks shorthand,
    and pcap.py must stay unchanged, so a sample derives PREFIX{...} and a
    raw regex falls back to PREFIX{...} when a leading keyword exists (the
    crib still upgrades; the exact body shape cannot cross that seam)."""
    text = (text or "").strip()
    if not text:
        return ""
    if _SHORTHAND_RE.fullmatch(text):
        return text
    pfx = prefix(text)
    return f"{pfx}{{...}}" if pfx else ""


def oracle_pattern() -> str:
    """Regex text for the autopwn flag oracle: the active format tried
    first, then the stock accept shape as fallback. "" keeps the stock
    behavior byte-for-byte."""
    text = load()
    if not text:
        return ""
    try:
        custom = regex_text(text)
    except ValueError:
        return ""  # hand-edited store: fall back to the stock oracle
    return f"(?:{custom})|(?:{_DEFAULT_ACCEPT})"


def _angr_prefix_scan() -> str:
    """Snippet baked into a generated script's keyword scan: a bytes-literal
    prefix hit tried before the stock keywords ("" when no literal prefix)."""
    pfx = prefix_bytes(load())
    return f"{pfx!r} in s.posix.dumps(1) or " if pfx else ""


def solver_constants() -> str:
    """Header lines embedding the active format into generated solver
    scripts ("" when no format is active)."""
    text = load()
    if not text:
        return ""
    pfx = prefix_bytes(text)
    try:
        pattern = regex_text(text)
    except ValueError:
        return ""
    lines = [f"FLAG_FORMAT = {text!r}", f"FLAG_FORMAT_RE = {pattern!r}"]
    if pfx:
        lines.append(f"FLAG_PREFIX = {pfx!r}")
    return "\n".join(lines) + "\n\n"


def load() -> str:
    """The active flag format text ("" when none is stored)."""
    try:
        return (_dir() / _FORMAT_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def active() -> str:
    """The active flag format text ("" when none). Same as load()."""
    return load()


def save(text: str) -> None:
    """Persist the active flag format text (empty string clears it)."""
    _dir().mkdir(parents=True, exist_ok=True)
    (_dir() / _FORMAT_FILE).write_text(text, encoding="utf-8")


def history() -> list[str]:
    """Recent formats, most recent first, deduplicated, capped."""
    try:
        items = json.loads((_dir() / _HISTORY_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, str)][:_HISTORY_LIMIT]


def set_active(text: str | None) -> str:
    """Validate, persist, and record a format; returns the new active text
    (empty string clears the active format, history is retained)."""
    text = (text or "").strip()
    compile(text)  # ValueError on invalid input
    save(text)
    if text:
        items = [item for item in history() if item != text]
        items.insert(0, text)
        _dir().mkdir(parents=True, exist_ok=True)
        (_dir() / _HISTORY_FILE).write_text(json.dumps(items[:_HISTORY_LIMIT]), encoding="utf-8")
    return text
