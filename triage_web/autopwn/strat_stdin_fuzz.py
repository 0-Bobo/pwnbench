from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

from triage_web.autopwn.runner import extract_flags, run_script
from triage_web.autopwn.trace_snapshots import FLAG_PATTERN

_PER_RUN_TIMEOUT = 5.0


@dataclasses.dataclass
class StdinFuzzResult:
    ok: bool
    flag: str | None = None
    recipe: str = ""
    reason: str = ""
    tried: int = 0
    # framing mode used ("u16-be" etc.), None for legacy byte-level fuzz.
    frame: str | None = None


def _recipes() -> list[str]:
    core = [f"{i}\n" for i in range(0, 11)]
    wraps = ["65533\n", "65535\n", "65534\n", "65532\n", "32768\n"]
    cheap = [f"{c}-1\n" for c in core[1:]]
    mid = [f"{c}-1000000\n" for c in core[1:]]
    recipes = list(core) + wraps
    recipes += [r + "n\n" for r in wraps]
    recipes += cheap
    recipes += cheap
    recipes += [r + "n\n" for r in cheap]
    recipes += mid
    recipes += [r + "n\n" for r in mid]
    for c in core[1:]:
        recipes.extend(c + q for q in ("0\n", "1000000000\n", "2\n"))
    return recipes


# --- framing-aware mutation ---------------------------------------------------
# SMD-style pwn's read stdin through a length-prefix framing layer: byte-level
# mutation of the payload corrupts the frame and the parser rejects every
# mutant, so fuzzing finds nothing. When a framing signal exists,
# framed_recipes() mutates only the payload region and recomputes the length
# field per mutant, plus a minority tail of boundary-length mutants (0, 1,
# len-1, len+1, width max) since the point is over/underflow. Delimiter framing
# (\n-terminated lengths) is implicit in the legacy recipes and deliberately
# not modeled. With no framing signal the recipe list stays byte-identical to
# the legacy behaviour (zero drift).

_FRAME_PREFIXES: dict[str, tuple[int, str]] = {
    "u8": (1, "little"),
    "u16-le": (2, "little"),
    "u16-be": (2, "big"),
    "u32-le": (4, "little"),
    "u32-be": (4, "big"),
}

# Cheap static framing signal: byte-order helper names point at a
# network-byte-order length prefix of the matching width. Heuristic by design;
# a spurious hit only appends framed mutants after the full legacy list, so a
# false positive cannot lose coverage and a miss keeps behaviour byte-identical.
_BYTE_ORDER_HINTS: tuple[tuple[bytes, str], ...] = (
    (b"ntohs", "u16-be"),
    (b"htons", "u16-be"),
    (b"ntohl", "u32-be"),
    (b"htonl", "u32-be"),
    (b"bswap_16", "u16-be"),
    (b"bswap_32", "u32-be"),
)

_FRAME_PROBE_CAP = 2 * 1024 * 1024  # bounded image read, mirrors registry._has_scanf_int_fmt
_MAX_FRAMED_RECIPES = 64  # appended after the legacy list; the driver deadline caps runtime
_BOUNDARY_PROBE = b"A" * 64  # payload pinned while the length field swings
_BOUNDARY_LENGTHS = (0, 1, 63, 65)  # around the 64-byte probe; width max appended per frame


def detect_framing(path: str) -> str | None:
    """Return the detected length-prefix frame kind, or None with no signal.

    An explicit frame= hint on solve_stdin_fuzz (protocol knowledge from the
    plan) overrides this. Deliberately cheap: no disassembly, just a bounded
    scan for byte-order helper names in the image.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read(_FRAME_PROBE_CAP)
    except OSError:
        return None
    for needle, frame in _BYTE_ORDER_HINTS:
        if needle in data:
            return frame
    return None


def _pack_len(frame: str, n: int) -> bytes:
    width, order = _FRAME_PREFIXES[frame]
    return (n & ((1 << (8 * width)) - 1)).to_bytes(width, order)


def _frame(frame: str, payload: bytes, *, length: int | None = None) -> bytes:
    return _pack_len(frame, len(payload) if length is None else length) + payload


def _payload_mutants(seed: bytes) -> list[bytes]:
    """Deterministic single-byte substitutions spread over the payload region."""
    if not seed:
        return []
    spots = list(range(0, len(seed), max(1, len(seed) // 3)))[:3]
    mutants: list[bytes] = []
    for pos in spots:
        for val in (0x00, 0xFF):
            mutant = bytearray(seed)
            mutant[pos] = val
            mutants.append(bytes(mutant))
    return mutants


def _framed_seeds() -> list[bytes]:
    """Payload material: sizes around a classic 64-byte window plus legacy recipe bytes."""
    canonical = [b"A" * n for n in (8, 63, 64, 65)]
    derived = [r.encode()[:24] for r in _recipes()[:4]]
    return canonical + derived


def framed_recipes(frame: str) -> list[bytes]:
    """Length-prefixed stdin recipes for a detected frame kind.

    Well-formed mutants mutate only the payload and recompute the length field;
    the tail swings the length field itself over boundary values with the
    payload pinned (the off-by-one window this mode exists for). Deduped and
    capped.
    """
    if frame not in _FRAME_PREFIXES:
        raise ValueError(f"unknown frame kind: {frame!r}")
    recipes: list[bytes] = []
    seen: set[bytes] = set()

    def add(recipe: bytes) -> None:
        if recipe not in seen:
            seen.add(recipe)
            recipes.append(recipe)

    for seed in _framed_seeds():
        for payload in (seed, *_payload_mutants(seed)):
            add(_frame(frame, payload))
    width = _FRAME_PREFIXES[frame][0]
    top = (1 << (8 * width)) - 1
    for n in (*_BOUNDARY_LENGTHS, top - 1, top):
        add(_frame(frame, _BOUNDARY_PROBE, length=n))
    return recipes[:_MAX_FRAMED_RECIPES]


_SCRIPT = r"""
import base64, re, subprocess, sys, time
BIN = %(bin)r
PAT = %(pattern)r
RECIPES = %(recipes)r
ARGS = %(args)r
DEADLINE = time.monotonic() + %(budget).1f
pat = re.compile(PAT)
last = b""
tried = 0
for enc in RECIPES:
    if time.monotonic() > DEADLINE:
        break
    data = base64.b64decode(enc)
    tried += 1
    try:
        p = subprocess.run(["./" + BIN] + list(ARGS), input=data, capture_output=True,
                           timeout=%(per_run).1f, cwd=%(cwd)r)
    except subprocess.TimeoutExpired:
        continue
    except OSError as exc:
        print("FUZZ-ERR " + str(exc))
        break
    out = p.stdout + p.stderr
    m = pat.search(out.decode("latin-1"))
    if m:
        print("FUZZ-FLAG " + m.group(0))
        print("FUZZ-RECIPE " + base64.b64encode(data).decode())
        sys.exit(0)
    last = out[:400]
print("FUZZ-TRIED " + str(tried))
print("FUZZ-LAST " + base64.b64encode(last).decode())
"""


def solve_stdin_fuzz(
    path: str,
    *,
    flag_pattern: str | None = None,
    timeout: float = 120.0,
    args: tuple[str, ...] = (),
    stdin: str = "",
    frame: str | None = None,
) -> StdinFuzzResult:
    pattern = flag_pattern or FLAG_PATTERN.pattern
    recipes = [stdin] if stdin else []
    recipes += _recipes()
    # an operator-pinned stdin runs exactly that input (no framing).
    # Otherwise an explicit frame hint (plan knowledge) wins over the cheap
    # static signal; with no signal at all the list stays byte-identical.
    mode = None if stdin else (frame or detect_framing(path))
    framed = framed_recipes(mode) if mode else []
    enc = [base64.b64encode(r.encode()).decode() for r in recipes]
    enc += [base64.b64encode(b).decode() for b in framed]
    total = len(enc)
    exe_path = str(Path(path).resolve())
    base = exe_path.rsplit("/", 1)[-1]
    script = _SCRIPT % {
        "bin": base,
        "pattern": pattern,
        "recipes": enc,
        "args": tuple(args),
        "budget": max(10.0, timeout - 10.0),
        "per_run": _PER_RUN_TIMEOUT,
        "cwd": exe_path.rsplit("/", 1)[0] or ".",
    }
    proc = run_script(script, timeout=timeout)
    out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    flags = extract_flags(out, flag_pattern)
    if flags:
        recipe = ""
        for ln in out.splitlines():
            if ln.startswith("FUZZ-RECIPE "):
                recipe = base64.b64decode(ln.split(" ", 1)[1]).decode("latin-1")
        note = f" (framed: {mode} length prefix)" if mode else ""
        return StdinFuzzResult(
            True, flag=flags[0], recipe=recipe, reason="stdin sequence fuzz hit" + note, tried=total, frame=mode
        )
    tried = 0
    last = ""
    for ln in out.splitlines():
        if ln.startswith("FUZZ-TRIED "):
            tried = int(ln.split()[1])
        if ln.startswith("FUZZ-LAST "):
            last = base64.b64decode(ln.split(" ", 1)[1]).decode("latin-1", "replace")
    reason = f"no flag in {tried} stdin sequence run(s)" if tried else f"fuzz driver did not run: {out[:160]!r}"
    if last:
        reason += f" (last stdout={last[:120]!r})"
    if mode:
        reason += f" (framed: {mode} length prefix)"
    return StdinFuzzResult(False, reason=reason, tried=tried, frame=mode)
