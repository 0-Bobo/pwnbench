from __future__ import annotations

import ast
import dataclasses
import re

from triage_web import crypto
from triage_web.crypto.classify import ChallengeView, build_view

MAX_NODES = 50000
MAX_CONSTANTS = 200
VALUE_PREVIEW = 160
ALPHABET_LENGTHS = (26, 32, 36, 52, 58, 62, 64)
LABEL_NAME_RE = re.compile(r"(?i)^(output|out|ciphertext|cipher|encrypted|enc|ct|n|e|c|t|a|s)\d*$")

CALL_SHAPES = {
    "pow": ("rsa_modexp", "three-argument pow(base, exponent, modulus) - modular exponentiation (RSA-shaped)"),
    "ord": ("char_arithmetic", "ord()/chr() character arithmetic - classical cipher shape"),
    "chr": ("char_arithmetic", "ord()/chr() character arithmetic - classical cipher shape"),
}
ATTR_SHAPES = {
    ("AES", "new"): ("aes", "AES.new - block cipher"),
    ("DES", "new"): ("des", "DES.new - block cipher"),
    ("DES3", "new"): ("des", "3DES.new - block cipher"),
    ("Blowfish", "new"): ("blowfish", "Blowfish.new - block cipher"),
    ("ARC4", "new"): ("rc4", "ARC4.new - stream cipher"),
    ("ChaCha20", "new"): ("chacha20", "ChaCha20.new - stream cipher"),
    ("random", "seed"): ("prng", "random.seed - seeded PRNG keystream"),
    ("random", "Random"): ("prng", "random.Random - seeded PRNG"),
    ("random", "getrandbits"): ("prng", "random.getrandbits - Mersenne Twister output"),
    ("random", "randint"): ("prng", "random.randint - Mersenne Twister output"),
    ("random", "randrange"): ("prng", "random.randrange - Mersenne Twister output"),
    ("base64", "b64encode"): ("encoding", "base64 encoding of the output"),
    ("base64", "b32encode"): ("encoding", "base32 encoding of the output"),
    ("binascii", "hexlify"): ("encoding", "hex encoding of the output"),
}


@dataclasses.dataclass
class SourceReport:
    constants: list[dict]
    shapes: list[dict]
    labels: str
    ignored: list[str]
    parsed: bool
    ciphertext_hint: str

    def as_dict(self) -> dict:
        return {
            "parsed": self.parsed,
            "constants": self.constants,
            "shapes": self.shapes,
            "labels": self.labels,
            "ignored": self.ignored,
        }


def _const_value(node: ast.AST):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError, OverflowError):
        pass
    if isinstance(node, ast.Call) and len(node.args) in (1, 2) and not node.keywords:
        try:
            args = [ast.literal_eval(a) for a in node.args]
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError, OverflowError):
            return None
        func = node.func
        if isinstance(func, ast.Name) and func.id == "int" and isinstance(args[0], str):
            base = args[1] if len(args) == 2 and isinstance(args[1], int) else 10
            try:
                return int(args[0], base)
            except ValueError:
                return None
        if isinstance(func, ast.Attribute) and func.attr == "fromhex" and isinstance(args[0], str) and len(args) == 1:
            try:
                return bytes.fromhex(args[0])
            except ValueError:
                return None
    return None


def _int_text(v: int) -> str:
    if abs(v).bit_length() <= crypto.PARSE_INT_MAX_BITS:
        return str(v)
    return f"<{abs(v).bit_length()}-bit integer>"


def _describe(value) -> tuple[str, str] | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return "int", _int_text(value)
    if isinstance(value, bytes):
        return "bytes", value.hex()
    if isinstance(value, str):
        return "str", value.encode("utf-8", "replace").decode("utf-8")
    if (
        isinstance(value, (list, tuple))
        and value
        and all(isinstance(v, int) and not isinstance(v, bool) for v in value)
    ):
        return "int_list", ", ".join(_int_text(v) for v in value[:64])
    return None


def _name_of(target: ast.AST) -> str | None:
    return target.id if isinstance(target, ast.Name) else None


def _is_rotation(node: ast.BinOp) -> bool:
    if not isinstance(node.op, ast.Add):
        return False
    left, right = node.left, node.right
    return (
        isinstance(left, ast.Subscript)
        and isinstance(right, ast.Subscript)
        and isinstance(left.slice, ast.Slice)
        and isinstance(right.slice, ast.Slice)
        and isinstance(left.value, ast.Name)
        and isinstance(right.value, ast.Name)
        and left.value.id == right.value.id
    )


def _shape_of(node: ast.AST) -> tuple[str, str] | None:
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id in CALL_SHAPES:
            if func.id == "pow" and len(node.args) != 3:
                return None
            return CALL_SHAPES[func.id]
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "hashlib":
                return "hash", f"hashlib.{func.attr} - hash function applied to the data"
            return ATTR_SHAPES.get((func.value.id, func.attr))
        return None
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.BitXor):
            return "xor", "bitwise XOR - XOR / stream-cipher shape"
        if isinstance(node.op, ast.Mod) and isinstance(node.right, ast.Constant) and node.right.value == 26:
            return "mod26", "arithmetic modulo 26 - alphabet shift / Vigenere / affine shape"
        if _is_rotation(node):
            return "rotating_key", "slice rotation key[a:] + key[:a] - rotating alphabet (progressive shift) shape"
    return None


def _is_alphabet(value: str) -> bool:
    return len(value) in ALPHABET_LENGTHS and len(set(value)) == len(value) and value.isprintable()


def parse_source(text: str) -> SourceReport:
    ignored: list[str] = []
    constants: list[dict] = []
    shapes: list[dict] = []
    seen_shapes: set[tuple[str, int]] = set()
    labels: list[str] = []
    hint = ""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        ignored.append(f"source is not parseable Python ({type(exc).__name__}) - falling back to plain-text scanning")
        return SourceReport([], [], "", ignored, False, "")
    for count, node in enumerate(ast.walk(tree)):
        if count > MAX_NODES:
            ignored.append(f"source has more than {MAX_NODES} syntax nodes - the rest was not scanned")
            break
        shape = _shape_of(node)
        if shape is not None:
            key = (shape[0], getattr(node, "lineno", 0))
            if key not in seen_shapes:
                seen_shapes.add(key)
                shapes.append({"kind": shape[0], "detail": shape[1], "line": getattr(node, "lineno", 0)})
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or len(constants) >= MAX_CONSTANTS:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value_node = node.value
        if value_node is None:
            continue
        value = _const_value(value_node)
        described = _describe(value)
        if described is None:
            continue
        kind, shown = described
        for target in targets:
            name = _name_of(target)
            if name is None:
                continue
            if kind == "int" and abs(value).bit_length() > crypto.PARSE_INT_MAX_BITS:
                ignored.append(f"{name}: integer exceeds the {crypto.PARSE_INT_MAX_BITS}-bit parse cap")
                continue
            entry = {
                "name": name,
                "type": kind,
                "value": shown if len(shown) <= VALUE_PREVIEW else shown[:VALUE_PREVIEW] + "...",
                "length": len(shown),
                "line": getattr(node, "lineno", 0),
            }
            if kind == "str" and _is_alphabet(value):
                entry["role"] = "alphabet"
            if kind == "int":
                entry["bits"] = abs(value).bit_length()
            constants.append(entry)
            if kind == "int" and LABEL_NAME_RE.match(name):
                labels.append(f"{name} = {value}")
            if kind in ("str", "bytes") and CIPHER_NAME_RE.fullmatch(name):
                hint = shown
    return SourceReport(constants, shapes, "\n".join(labels), ignored, True, hint)


BARE_INT_OUTPUT_RE = re.compile(r"\s*(0[xX][0-9a-fA-F]+|\d+)\s*")
CIPHER_LABEL_LINE_RE = re.compile(r"(?im)^\s*(?:c|ct|cipher|ciphertext|enc)\d*\s*[=:]")
CIPHER_NAME_RE = re.compile(r"(?i)(ct|cipher|ciphertext|enc|encrypted|out|output|flag_?enc|encrypted_?flag)")


def build_combined_view(
    output_data: bytes, output_text: str, source_text: str | None
) -> tuple[ChallengeView, dict | None]:
    if source_text is None:
        return build_view(output_data, output_text), None
    report = parse_source(source_text)
    scan_text = report.labels if report.parsed else source_text
    data, text = output_data, output_text
    if not data and report.ciphertext_hint:
        data = report.ciphertext_hint.encode("utf-8")
        text = report.ciphertext_hint
    labeled = f"{scan_text}\n{text}"
    if BARE_INT_OUTPUT_RE.fullmatch(text) and not CIPHER_LABEL_LINE_RE.search(scan_text):
        labeled = f"{scan_text}\nc = {text.strip()}"
    base = build_view(data, text)
    extra = build_view(b"", labeled)
    shape_signals = (f"source: {s['kind']} - {s['detail']}" for s in report.shapes)
    structured = extra.structure.knapsack or extra.structure.hnp or extra.structure.mt19937
    view = dataclasses.replace(
        base,
        ints={**extra.ints, **base.ints},
        triples=extra.triples or base.triples,
        bare_ints=extra.bare_ints or base.bare_ints,
        signals=tuple(dict.fromkeys((*extra.signals, *base.signals, *shape_signals))),
        families=tuple(dict.fromkeys((*base.families, *extra.families))),
        structure=extra.structure if structured else base.structure,
        int_list=base.int_list or extra.int_list,
        ignored=tuple(dict.fromkeys((*base.ignored, *extra.ignored, *report.ignored))),
    )
    return view, report.as_dict()
