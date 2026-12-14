from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from triage_web.crypto import registry, shapes, textstats, toolkit, tools_encoding, wordlists

AUTO_MAX_DEPTH = int(os.environ.get("TRIAGE_CRYPTO_AUTO_MAX_DEPTH", "6"))
AUTO_BEAM = int(os.environ.get("TRIAGE_CRYPTO_AUTO_BEAM", "8"))
AUTO_MAX_NODES = int(os.environ.get("TRIAGE_CRYPTO_AUTO_MAX_NODES", "300"))
AUTO_TIMEOUT_S = float(os.environ.get("TRIAGE_CRYPTO_AUTO_TIMEOUT_S", "15"))
AUTO_MAX_BYTES = int(os.environ.get("TRIAGE_CRYPTO_AUTO_MAX_BYTES", "65536"))

HEAVY_BYTES = 4096
WIDE_BYTES = 8192
SCORE_SAMPLE = 4096
OUT_CHARS = 4096
MAX_CHAINS = 5
MAX_PATTERN_CHARS = 4096
MATCH_CHARS = 512
MATCH_LINES = 64
MAX_NOTES = 20

PRINTABLE_FLOOR = 0.95
FLAGSHAPE_MAX_CHARS = 512
READABLE_SPACE_RATIO = 0.05
READABLE_COVERAGE_LOW = 0.5
READABLE_COVERAGE_HIGH = 0.85
READABLE_MIN_WORDS = 3
READABLE_MIN_LETTERS = 6
READABLE_MIN_PLAINTEXT_SCORE = 85
FLAGSHAPE_MIN_SPAN_RATIO = 0.5
DECODE_KEEP_PRINTABLE = 0.85
DECODE_KEEP_BINARY_MIN_LEN = 16
TRANSFORM_SOLVE_SKIP_SCORE = 60
CHAIN_MIN_SCORE = 60
SOLVED_SCORE = 85

_FLAGSHAPE_BODY_RE = re.compile(r"[\w\-!?.@:,]+")


class AutoChainError(ValueError):
    pass


class AutoChainBusy(RuntimeError):
    pass


_RUN = threading.Lock()


@dataclass(frozen=True)
class Step:
    id: str
    tool: str
    params: tuple[tuple[str, object], ...]
    field: str
    binary: bool
    gate: Callable[[str], bool]
    kind: str
    label: str
    max_len: int
    binary_ok: bool
    found: tuple[str, ...]


@dataclass(frozen=True)
class _Node:
    data: bytes
    text: str
    score: int
    label: str
    flag: str | None
    gate_set: frozenset[str]
    recipe: tuple[dict, ...]
    depth: int


def _alphabet_gate(pattern: str, *, min_len: int = 0, multiple: int = 1, strip: str = r"\s+") -> Callable[[str], bool]:
    body_re = re.compile(pattern)
    strip_re = re.compile(strip)

    def gate(text: str) -> bool:
        compact = strip_re.sub("", text)
        if len(compact) < min_len:
            return False
        if multiple > 1 and len(compact) % multiple:
            return False
        return bool(body_re.fullmatch(compact))

    return gate


def _contains_gate(pattern: str) -> Callable[[str], bool]:
    body_re = re.compile(pattern)

    def gate(text: str) -> bool:
        return bool(body_re.search(text))

    return gate


def _all_gate(*gates: Callable[[str], bool]) -> Callable[[str], bool]:
    def gate(text: str) -> bool:
        return all(g(text) for g in gates)

    return gate


def _length_gate(min_len: int) -> Callable[[str], bool]:
    def gate(text: str) -> bool:
        return len(text) >= min_len

    return gate


def _min_letters_gate(min_letters: int) -> Callable[[str], bool]:
    def gate(text: str) -> bool:
        return sum(1 for ch in text if ch.isascii() and ch.isalpha()) >= min_letters

    return gate


def _printable_text_ratio(text: str) -> float:
    if not text:
        return 0.0
    hits = sum(1 for ch in text if ch in ("\t", "\n", "\r") or (32 <= ord(ch) < 127))
    return hits / len(text)


def _classical_gate(text: str) -> bool:
    return _min_letters_gate(8)(text) and _printable_text_ratio(text) >= PRINTABLE_FLOOR


_B10_TOKEN_RE = re.compile(r"\d{1,3}")


def _b10_gate(text: str) -> bool:
    tokens = text.split()
    if len(tokens) < 3:
        return False
    for tok in tokens:
        if not _B10_TOKEN_RE.fullmatch(tok) or int(tok) > 255:
            return False
    return True


def _a1z26_gate(text: str) -> bool:
    if not re.fullmatch(r"[\d\s,;.\-/]+", text):
        return False
    numbers = re.findall(r"\d+", text)
    if len(numbers) < 3:
        return False
    return all(1 <= int(n) <= 26 for n in numbers)


def _nato_gate(text: str) -> bool:
    tokens = text.split()
    if len(tokens) < 3:
        return False
    return all(tok == "/" or tok.upper() in tools_encoding.NATO_REV for tok in tokens)


_MULTITAP_TOKEN_RE = re.compile(r"[2-9]{1,4}|0")


def _multitap_gate(text: str) -> bool:
    tokens = text.split()
    if len(tokens) < 3:
        return False
    for tok in tokens:
        if not _MULTITAP_TOKEN_RE.fullmatch(tok):
            return False
        if tok != "0" and len(set(tok)) != 1:
            return False
    return True


def _baudot_gate(text: str) -> bool:
    tokens = text.split()
    if len(tokens) < 3:
        return False
    return all(re.fullmatch(r"[01]{5}", tok) for tok in tokens)


def _tap_gate(text: str) -> bool:
    if re.fullmatch(r"[1-5\s]+", text):
        digits = re.sub(r"\s+", "", text)
        return len(digits) >= 4 and len(digits) % 2 == 0
    return bool(re.fullmatch(r"[.|/ ]+", text))


def _morse_gate(text: str) -> bool:
    if not re.fullmatch(r"[.\-/|\s]+", text):
        return False
    return "." in text or "-" in text


def _braille_gate(text: str) -> bool:
    if not text:
        return False
    hits = sum(1 for ch in text if 0x2800 <= ord(ch) <= 0x28FF)
    return hits / len(text) >= 0.7


def _decode_step(step_id, scheme, label, *, gate, max_len=None, binary_ok=False):
    return Step(
        step_id,
        "base_decode",
        (("scheme", scheme),),
        "data",
        False,
        gate,
        "decode",
        label,
        AUTO_MAX_BYTES if max_len is None else max_len,
        binary_ok,
        (),
    )


def _text_decode_step(step_id, tool, params, label, *, gate):
    return Step(step_id, tool, params, "text", False, gate, "decode", label, AUTO_MAX_BYTES, False, ())


def _transform_step(step_id, tool, params, label):
    return Step(step_id, tool, params, "text", False, _classical_gate, "transform", label, AUTO_MAX_BYTES, False, ())


def _solve_step(step_id, tool, params, label, *, field, binary, gate, found):
    return Step(step_id, tool, params, field, binary, gate, "solve", label, HEAVY_BYTES, False, found)


STEPS: tuple[Step, ...] = (
    _decode_step(
        "b64",
        "base64",
        "Base64 decode",
        gate=_alphabet_gate(r"[A-Za-z0-9+/]+={0,2}", min_len=8, multiple=4),
        binary_ok=True,
    ),
    _decode_step(
        "b64u",
        "base64url",
        "Base64url decode",
        gate=_all_gate(_alphabet_gate(r"[A-Za-z0-9_-]+={0,2}", min_len=8), _contains_gate(r"[_-]")),
        binary_ok=True,
    ),
    _decode_step(
        "b32", "base32", "Base32 decode", gate=_alphabet_gate(r"[A-Z2-7]+=*", min_len=8, multiple=8), binary_ok=True
    ),
    _decode_step(
        "hex",
        "base16",
        "Hex decode",
        gate=_alphabet_gate(r"[0-9a-fA-F]+", min_len=4, multiple=2, strip=r"(?i)0x|[\s:,-]"),
        binary_ok=True,
    ),
    _decode_step("b2", "base2", "Binary decode", gate=_alphabet_gate(r"[01]+", min_len=8, multiple=8), binary_ok=True),
    _decode_step("b10", "base10", "Decimal bytes decode", gate=_b10_gate, binary_ok=True),
    _decode_step(
        "b85",
        "base85",
        "Base85 decode",
        gate=_alphabet_gate(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_{|}~]+", min_len=10, strip=""),
    ),
    _decode_step(
        "b58",
        "base58",
        "Base58 decode",
        gate=_alphabet_gate(r"[1-9A-HJ-NP-Za-km-z]+", min_len=16, strip=""),
        max_len=WIDE_BYTES,
    ),
    _decode_step(
        "b62", "base62", "Base62 decode", gate=_alphabet_gate(r"[0-9A-Za-z]+", min_len=16, strip=""), max_len=WIDE_BYTES
    ),
    _decode_step("b45", "base45", "Base45 decode", gate=_alphabet_gate(r"[0-9A-Z $%*+\-./:]+", min_len=6, strip="")),
    _text_decode_step("url", "url_codec", (("mode", "decode"),), "URL decode", gate=_contains_gate(r"%[0-9A-Fa-f]{2}")),
    _text_decode_step(
        "html",
        "html_entities",
        (("mode", "decode"),),
        "HTML entities decode",
        gate=_contains_gate(r"&#\d{1,7};|&#x[0-9A-Fa-f]{1,6};|&[A-Za-z]{2,10};"),
    ),
    _text_decode_step(
        "uni",
        "unicode_escape",
        (("mode", "decode"),),
        "Unicode escapes decode",
        gate=_contains_gate(r"\\u[0-9A-Fa-f]{4}|U\+[0-9A-Fa-f]{4,6}|\\x[0-9A-Fa-f]{2}"),
    ),
    _text_decode_step("morse", "morse", (("mode", "decode"),), "Morse decode", gate=_morse_gate),
    _text_decode_step("braille", "braille", (("mode", "decode"),), "Braille decode", gate=_braille_gate),
    _text_decode_step(
        "bacon26",
        "bacon",
        (("mode", "decode"), ("variant", "26")),
        "Bacon decode (26 letters)",
        gate=_alphabet_gate(r"[ABab01]+", min_len=10, multiple=5),
    ),
    _text_decode_step(
        "bacon24",
        "bacon",
        (("mode", "decode"), ("variant", "24")),
        "Bacon decode (24 letters)",
        gate=_alphabet_gate(r"[ABab01]+", min_len=10, multiple=5),
    ),
    _text_decode_step("tap", "tap_code", (("mode", "decode"),), "Tap code decode", gate=_tap_gate),
    _text_decode_step("a1z26", "a1z26", (("mode", "decode"),), "A1Z26 decode", gate=_a1z26_gate),
    _text_decode_step("nato", "nato", (("mode", "decode"),), "NATO decode", gate=_nato_gate),
    _text_decode_step("multitap", "multitap", (("mode", "decode"),), "Phone keypad decode", gate=_multitap_gate),
    _text_decode_step("baudot", "baudot", (("mode", "decode"),), "Baudot decode", gate=_baudot_gate),
    _transform_step("rot13", "caesar", (("shift", 13), ("mode", "decrypt")), "ROT13"),
    _transform_step("rot47", "rot47", (), "ROT47"),
    _transform_step("atbash", "atbash", (), "Atbash"),
    _transform_step("reverse", "text_transform", (("op", "reverse"),), "Reverse"),
    _solve_step(
        "caesar",
        "caesar_bruteforce",
        (),
        "Caesar brute force",
        field="text",
        binary=False,
        gate=_classical_gate,
        found=("best_shift",),
    ),
    _solve_step(
        "xor1",
        "xor_single_bruteforce",
        (("top", 1),),
        "Single-byte XOR brute force",
        field="data",
        binary=True,
        gate=_length_gate(4),
        found=("key_hex",),
    ),
    *(
        _solve_step(
            f"xor_k{klen}",
            "xor_repeating_crack",
            (("key_length", klen),),
            f"Repeating-key XOR (key length {klen})",
            field="data",
            binary=True,
            gate=_length_gate(32),
            found=("key_hex", "key_length"),
        )
        for klen in range(2, 7)
    ),
    _solve_step(
        "vig",
        "vigenere_solve",
        (),
        "Vigenere solver",
        field="text",
        binary=False,
        gate=_min_letters_gate(40),
        found=("key", "key_length"),
    ),
)


def _decode_full(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    hits = sum(1 for b in data if b in (9, 10, 13) or 32 <= b < 127)
    return hits / len(data)


def _evaluate(data: bytes, flag_pattern: str | None) -> tuple[int, str, str | None]:
    sample = data[:SCORE_SAMPLE]
    if not sample:
        return 0, "none", None
    ratio = _printable_ratio(sample)
    if ratio < PRINTABLE_FLOOR:
        return 0, "none", None
    text = _decode_full(sample)
    stripped = text.strip()
    extracted = shapes.extract_flag(text)
    flagshaped = (
        extracted is not None
        and extracted.endswith("}")
        and len(stripped) > 0
        and len(extracted) >= FLAGSHAPE_MIN_SPAN_RATIO * len(stripped)
    )
    if flag_pattern:
        candidates = [stripped[:MATCH_CHARS]]
        if extracted:
            candidates.append(extracted[:MATCH_CHARS])
        candidates.extend(line.strip()[:MATCH_CHARS] for line in text.splitlines()[:MATCH_LINES])
        for candidate in candidates:
            if candidate and registry.flag_matches(candidate, flag_pattern):
                return 100, "verified", candidate
    if flagshaped:
        prefix = extracted.split("{", 1)[0].lower()
        if prefix in shapes.CRIB_PREFIXES:
            return 95, "flag-shaped", extracted
        body = extracted[len(prefix) + 1 : -1]
        if len(stripped) <= FLAGSHAPE_MAX_CHARS and _FLAGSHAPE_BODY_RE.fullmatch(body):
            return 85, "flag-shaped", extracted
    space_ratio = text.count(" ") / len(text) if text else 0.0
    coverage_floor = READABLE_COVERAGE_HIGH if space_ratio < READABLE_SPACE_RATIO else READABLE_COVERAGE_LOW
    coverage, words = wordlists.coverage(text)
    distinct_letters = len(set(textstats.letters_only(text)))
    if (
        coverage >= coverage_floor
        and words >= READABLE_MIN_WORDS
        and distinct_letters >= READABLE_MIN_LETTERS
        and textstats.plaintext_score(sample) >= READABLE_MIN_PLAINTEXT_SCORE
    ):
        return int(40 + 40 * coverage), "readable", None
    return int(10 * ratio), "none", None


def score(data: bytes, flag_pattern: str | None) -> tuple[int, str]:
    result_score, label, _flag = _evaluate(data, flag_pattern)
    return result_score, label


def _gate_set(text: str) -> frozenset[str]:
    return frozenset(step.id for step in STEPS if step.kind == "decode" and step.gate(text))


def _make_node(data: bytes, recipe: tuple[dict, ...], depth: int, flag_pattern: str | None) -> _Node:
    text = _decode_full(data)
    result_score, label, flag = _evaluate(data, flag_pattern)
    return _Node(data, text, result_score, label, flag, _gate_set(text), recipe, depth)


def _recipe_entry(step: Step, found: dict) -> dict:
    return {
        "id": step.id,
        "tool": step.tool,
        "params": dict(step.params),
        "input": step.field,
        "input_fmt": "hex" if step.binary else None,
        "label": step.label,
        "found": found,
    }


def _run_step(step: Step, node: _Node) -> tuple[bytes, dict] | None:
    raw = dict(step.params)
    if step.binary:
        raw[step.field] = node.data.hex()
        raw[step.field + "_fmt"] = "hex"
    else:
        raw[step.field] = node.text
    try:
        result = toolkit.run(step.tool, raw)
    except (toolkit.ToolError, ValueError):
        return None
    payload = result["result"]
    if "hex" in payload:
        output = bytes.fromhex(payload["hex"])
    else:
        output = payload["output"].encode("utf-8")
    found = {key: payload[key] for key in step.found if key in payload}
    return output, found


def _keep(step: Step, parent: _Node, child: _Node) -> bool:
    if step.kind == "decode":
        return _printable_ratio(child.data) >= DECODE_KEEP_PRINTABLE or (
            step.binary_ok and len(child.data) >= DECODE_KEEP_BINARY_MIN_LEN
        )
    if step.kind == "transform":
        return child.score >= TRANSFORM_SOLVE_SKIP_SCORE or bool(child.gate_set - parent.gate_set)
    return child.score >= TRANSFORM_SOLVE_SKIP_SCORE


def _digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _add_note(notes: list[str], text: str) -> None:
    if len(notes) < MAX_NOTES:
        notes.append(text)


def _chain_obj(node: _Node) -> dict:
    return {
        "confidence": node.label,
        "score": node.score,
        "flag": node.flag,
        "output": node.text[:OUT_CHARS],
        "truncated": len(node.text) > OUT_CHARS,
        "recipe": list(node.recipe),
    }


def _finish(
    pool: list[_Node],
    deepest: _Node,
    stopped: str,
    nodes_run: int,
    depth_reached: int,
    seconds: float,
    notes: list[str],
) -> dict:
    chains = sorted(
        (node for node in pool if node.score >= CHAIN_MIN_SCORE), key=lambda node: (-node.score, len(node.recipe))
    )
    chains = chains[:MAX_CHAINS]
    partial = None
    if not chains:
        partial = {
            "output": deepest.text[:OUT_CHARS],
            "truncated": len(deepest.text) > OUT_CHARS,
            "recipe": list(deepest.recipe),
        }
    return {
        "solved": bool(chains),
        "stopped": stopped,
        "stats": {
            "nodes": nodes_run,
            "depth": depth_reached,
            "seconds": seconds,
            "limits": {
                "max_depth": AUTO_MAX_DEPTH,
                "beam": AUTO_BEAM,
                "max_nodes": AUTO_MAX_NODES,
                "timeout_s": AUTO_TIMEOUT_S,
                "max_bytes": AUTO_MAX_BYTES,
            },
        },
        "chains": [_chain_obj(node) for node in chains],
        "partial": partial,
        "notes": notes,
    }


def _search(data: bytes, flag_pattern: str | None, clock: Callable[[], float]) -> dict:
    started = clock()
    deadline = started + AUTO_TIMEOUT_S
    notes: list[str] = []
    warned: set[str] = set()
    root = _make_node(data, (), 0, flag_pattern)
    seen = {_digest(root.data)}
    pool = [root]
    deepest = root
    nodes_run = 0
    depth_reached = 0
    if root.score >= SOLVED_SCORE:
        return _finish(pool, deepest, "solved", nodes_run, depth_reached, clock() - started, notes)
    frontier = [root]
    stopped = "exhausted"
    for depth in range(1, AUTO_MAX_DEPTH + 1):
        depth_reached = depth
        children: list[tuple[_Node, int]] = []
        hit_limit = None
        for parent in frontier:
            for index, step in enumerate(STEPS):
                if len(parent.data) > step.max_len:
                    if step.id not in warned:
                        warned.add(step.id)
                        _add_note(notes, f"{step.id} skipped: input over {step.max_len} bytes")
                    continue
                if step.kind in ("transform", "solve") and parent.score >= TRANSFORM_SOLVE_SKIP_SCORE:
                    continue
                if step.kind == "decode" and step.id not in parent.gate_set:
                    continue
                if step.kind in ("transform", "solve") and not step.gate(parent.text):
                    continue
                if nodes_run >= AUTO_MAX_NODES:
                    hit_limit = "nodes"
                    break
                if clock() >= deadline:
                    hit_limit = "timeout"
                    break
                nodes_run += 1
                ran = _run_step(step, parent)
                if ran is None:
                    continue
                output, found = ran
                if not output or len(output) > AUTO_MAX_BYTES:
                    continue
                digest = _digest(output)
                if digest in seen:
                    continue
                child = _make_node(output, (*parent.recipe, _recipe_entry(step, found)), depth, flag_pattern)
                if not _keep(step, parent, child):
                    continue
                seen.add(digest)
                children.append((child, index))
            if hit_limit:
                break
        if children:
            children.sort(key=lambda item: (-item[0].score, len(item[0].recipe), item[1]))
            selected = [child for child, _index in children[:AUTO_BEAM]]
            pool.extend(selected)
            for node in selected:
                if node.depth > deepest.depth:
                    deepest = node
            frontier = selected
        else:
            frontier = []
        if hit_limit:
            stopped = hit_limit
            break
        if not frontier:
            stopped = "exhausted"
            break
        if any(node.score >= SOLVED_SCORE for node in frontier):
            stopped = "solved"
            break
        if depth == AUTO_MAX_DEPTH:
            stopped = "depth"
    seconds = clock() - started
    return _finish(pool, deepest, stopped, nodes_run, depth_reached, seconds, notes)


def solve(data: bytes, flag_pattern: str | None = None, *, clock: Callable[[], float] = time.monotonic) -> dict:
    if not data:
        raise AutoChainError("input must not be empty")
    if len(data) > AUTO_MAX_BYTES:
        raise AutoChainError(f"input exceeds the {AUTO_MAX_BYTES}-byte cap")
    if flag_pattern is not None and len(flag_pattern) > MAX_PATTERN_CHARS:
        raise AutoChainError(f"flag_pattern exceeds the {MAX_PATTERN_CHARS}-character cap")
    if not _RUN.acquire(blocking=False):
        raise AutoChainBusy("another auto-solve is already running")
    try:
        return _search(data, flag_pattern, clock)
    finally:
        _RUN.release()
