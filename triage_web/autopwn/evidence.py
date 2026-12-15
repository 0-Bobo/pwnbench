"""Dynamic evidence: the ``"triage-evidence/1"`` row schema.

Evidence rows are *order-bearing* observations captured by the dynamic engines,
unicorn (in-process, stub/bp-gated) and gdb (best-effort): describing what the
program actually did: which comparisons fired, which buffers held flag-shaped
plaintext, which syscalls ran. Unlike trace snapshots (``triage-trace/1``) they
must never be coalesced or sampled: each row is a fact, so the only volume
control is the producer-side gating (stub/breakpoint calls, not per-inspection)
plus the ``MAX_ROWS`` cap below.

The module mirrors ``trace_snapshots.py`` discipline: never-raise
``normalize()`` that returns ``None`` for anything malformed, lowercase
``0x…`` hex addresses, fixed key sets, env-overridable cap at import, and 100%
line coverage under the fail_under=100 coverage gate.
"""

from __future__ import annotations

import os

from triage_web.autopwn.trace_snapshots import FLAG_PATTERN, _hex, _ts

SCHEMA_VERSION = "triage-evidence/1"
KINDS = (
    "branch_taken",
    "cmp_value",
    "decrypted_buffer",
    "syscall",
    "stdout_write",
    "flag_candidate",
)

# Hard cap on rows per capture. Defaults are research-derived: stub/bp-gated
# producers emit at most a handful of rows per run; 512 leaves headroom for
# loops that call strcmp per position while keeping rows light. Env-overridable
# at import (mirrors trace_snapshots' os.environ.get-at-import pattern).
MAX_ROWS = int(os.environ.get("TRIAGE_EVIDENCE_MAX_ROWS", "512"))

# Producer-side caps: buffer contents carried in ``value`` are truncated so a
# pathological strcmp argument cannot balloon a row.
MAX_VALUE_CHARS = 256
MAX_NOTE_CHARS = 256

# Score-boost routing: which registry strategies an evidence kind
# argues for. ``decrypted_buffer``/``syscall`` are matched structurally by the
# plan() helper; this table is the declarative home of the mapping.
KIND_TARGETS: dict[str, tuple[str, ...]] = {
    "cmp_value": ("argv_checker", "gdb_answers"),
    "decrypted_buffer": ("smc", "emulate"),
    "stdout_write": ("format_string", "fmt_write"),
    "syscall": ("ret2libc", "menu_ret2libc"),
}


def _value_dict(raw: object) -> dict | None:
    """Normalize a dict ``value``: scalar fields kept, strings truncated, garbage dropped."""
    if not isinstance(raw, dict):
        return None
    out: dict = {}
    for key, item in raw.items():
        if not isinstance(key, str):
            continue
        if isinstance(item, bool) or not isinstance(item, (int, float, str)):
            continue
        if isinstance(item, str):
            item = item[:MAX_VALUE_CHARS]
        out[key] = item
    return out


def _value_field(value: object) -> int | str | dict | None:
    """Normalize ``value``: int, str (truncated), or dict of scalars; anything else rejects the row."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value[:MAX_VALUE_CHARS]
    return _value_dict(value)


def _size_field(value: object) -> int | None:
    """Optional non-negative byte count: None when absent, dropped when garbage."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def normalize(raw: object, *, seq: int) -> dict | None:
    """Normalize one raw evidence row into the ``"triage-evidence/1"`` contract.

    Returns None for non-dict input, an unknown ``kind``, a missing/unparseable
    ``addr`` (required: every evidence row is anchored to an address), or a
    missing/unsupported ``value``. Unknown fields are dropped; ``note`` gets an
    empty default, ``size`` stays None when absent or garbage. Never raises on
    any input shape: None is the only failure mode.
    """
    if not isinstance(raw, dict):
        return None
    kind = raw.get("kind")
    if kind not in KINDS:
        return None
    value = _value_field(raw.get("value"))
    if value is None:
        return None
    out: dict = {
        "schema": SCHEMA_VERSION,
        "seq": seq,
        "kind": kind,
        "addr": None,
        "value": value,
        "size": _size_field(raw.get("size")),
        "note": "",
        "ts": _ts(raw.get("ts")),
    }
    try:
        out["addr"] = _hex(raw.get("addr"))
        note = raw.get("note")
        if isinstance(note, str):
            out["note"] = note[:MAX_NOTE_CHARS]
    except ValueError:
        return None
    return out


def flag_shaped(value: object) -> bool:
    """True when a row's ``value`` (str, or dict field) carries flag-shaped plaintext."""
    candidates: list[object] = []
    if isinstance(value, str):
        candidates.append(value)
    elif isinstance(value, dict):
        candidates.extend(value.values())
    return any(isinstance(item, str) and FLAG_PATTERN.search(item) is not None for item in candidates)


# ---------------------------------------------------------------------------
# finishing-pass candidate extraction
# ---------------------------------------------------------------------------

# Bound on derived-input target runs the solve loop's finishing pass may spend
# verifying cmp_value-recovered expected strings against the real target.
INPUT_CANDIDATE_CAP = 8

_FLAG_VALUE_KINDS = ("decrypted_buffer", "flag_candidate")


def flag_candidates(rows: object) -> tuple[str, ...]:
    """Deduped flag-shaped string values carried by evidence rows, in row order.

    ``decrypted_buffer``/``flag_candidate`` rows contribute their string value;
    ``cmp_value`` rows contribute flag-shaped ``a``/``b`` sides (a checker whose
    expected string IS the flag finishes directly). Never raises: non-dict rows
    and non-string values are skipped, mirroring normalize()'s tolerance.
    """
    out: list[str] = []
    seen: set[str] = set()
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        kind, value = row.get("kind"), row.get("value")
        if kind in _FLAG_VALUE_KINDS:
            sides = (value,) if isinstance(value, str) else ()
        elif kind == "cmp_value" and isinstance(value, dict):
            sides = (value.get("a"), value.get("b"))
        else:
            continue
        for side in sides:
            if isinstance(side, str) and side and side not in seen and flag_shaped(side):
                seen.add(side)
                out.append(side)
    return tuple(out)


def input_candidates(rows: object) -> tuple[str, ...]:
    """Deduped printable expected-string sides from ``cmp_value`` rows.

    With empty stdin the emulation compares our nothing-input against the real
    expected answer, so the non-empty printable side is the derived input.
    Trivial fill padding (single repeated character) is excluded; flag-shaped
    sides sort first (an expected string that IS the flag finishes directly);
    capped at ``INPUT_CANDIDATE_CAP``.
    """
    out: list[str] = []
    seen: set[str] = set()
    for row in rows or ():
        if not isinstance(row, dict) or row.get("kind") != "cmp_value":
            continue
        value = row.get("value")
        if not isinstance(value, dict):
            continue
        for side in (value.get("a"), value.get("b")):
            if (
                isinstance(side, str)
                and 2 <= len(side) <= MAX_VALUE_CHARS
                and side not in seen
                and all(0x20 <= ord(ch) <= 0x7E for ch in side)
                and len(set(side)) > 1
            ):
                seen.add(side)
                out.append(side)
    out.sort(key=lambda s: not flag_shaped(s))
    return tuple(out[:INPUT_CANDIDATE_CAP])


class EvidenceCollector:
    """Bounded, order-preserving row sink shared by every capture path.

    ``add()`` never raises: malformed rows return None silently, rows past the
    cap are counted in ``dropped`` and rejected. ``seq`` is the sink index, so a
    row's position in ``rows`` is its observation order.
    """

    def __init__(self, max_rows: int | None = None) -> None:
        self.max_rows = MAX_ROWS if max_rows is None else max(0, max_rows)
        self.rows: list[dict] = []
        self.dropped = 0

    @property
    def capped(self) -> bool:
        return len(self.rows) >= self.max_rows

    def add(self, raw: object) -> dict | None:
        if self.capped:
            self.dropped += 1
            return None
        row = normalize(raw, seq=len(self.rows))
        if row is None:
            return None
        self.rows.append(row)
        return row

    def as_tuple(self) -> tuple[dict, ...]:
        return tuple(self.rows)


def collect(
    path: str,
    *,
    flag_pattern: str | None = None,
    max_insns: int = 200_000,
) -> tuple[dict, ...]:
    """Run the unicorn evidence pass and return its rows (never raises).

    Empty when unicorn is unavailable, the target degrades (PE / non-x86,
    ``emulate_for_flag`` refuses those before any emulator exists), or the
    emulation fails: evidence absence must change nothing downstream.
    """
    # Local import: keeps unicorn import cost off unrelated paths and lets tests
    # monkeypatch strat_emulate directly.
    from triage_web.autopwn import strat_emulate

    if not strat_emulate.HAS_UNICORN:
        return ()
    try:
        result = strat_emulate.emulate_for_flag(
            path,
            max_insns=max_insns,
            flag_pattern=flag_pattern,
        )
    except Exception:
        return ()
    evidence = getattr(result, "evidence", None)
    return tuple(evidence) if evidence else ()
