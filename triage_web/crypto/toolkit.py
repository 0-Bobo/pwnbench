from __future__ import annotations

import base64
import binascii
import importlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

TRIAGE_CRYPTO_TOOL_MAX_INPUT = int(os.environ.get("TRIAGE_CRYPTO_TOOL_MAX_INPUT", str(256 * 1024)))
TRIAGE_CRYPTO_TOOL_MAX_BITS = int(os.environ.get("TRIAGE_CRYPTO_TOOL_MAX_BITS", "8192"))
TRIAGE_CRYPTO_TOOL_MAX_LIST = int(os.environ.get("TRIAGE_CRYPTO_TOOL_MAX_LIST", "4096"))
TRIAGE_CRYPTO_TOOL_MAX_BODY = int(os.environ.get("TRIAGE_CRYPTO_TOOL_MAX_BODY", str(2 * 1024 * 1024)))

KINDS = ("text", "int", "bigint", "choice", "bool", "bytes", "intlist", "bigintlist")
BYTES_FORMATS = ("text", "hex", "base64", "binary")

CATEGORY_TITLES = {
    "encoding": "Encoders / decoders",
    "classical": "Classical ciphers",
    "hash": "Hashes and checksums",
    "symmetric": "Modern symmetric ciphers",
    "asymmetric": "Asymmetric and number theory",
    "analysis": "Analysis",
}

_MODULES = (
    "tools_encoding",
    "tools_classical",
    "tools_hashes",
    "tools_symmetric",
    "tools_math",
    "tools_analysis",
)

_ID_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SPLIT_RE = re.compile(r"[\s,;]+")


class ToolError(ValueError):
    pass


class UnknownToolError(KeyError):
    pass


@dataclass(frozen=True)
class Param:
    name: str
    kind: str
    label: str
    default: Any = None
    required: bool = False
    choices: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None
    help: str = ""
    multiline: bool = False
    fmt: str = "text"

    def schema(self) -> dict:
        out: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "label": self.label,
            "required": self.required,
            "default": self.default,
            "help": self.help,
        }
        if self.kind == "choice":
            out["choices"] = list(self.choices)
        if self.kind in ("int",):
            out["min"] = self.minimum
            out["max"] = self.maximum
        if self.kind == "bytes":
            out["formats"] = list(BYTES_FORMATS)
            out["default_format"] = self.fmt
        if self.kind in ("text", "bytes", "intlist", "bigintlist"):
            out["multiline"] = self.multiline
        return out


@dataclass(frozen=True)
class Tool:
    id: str
    category: str
    title: str
    description: str
    params: tuple[Param, ...]
    fn: Callable[..., dict]

    def schema(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "params": [p.schema() for p in self.params],
        }


TOOLS: dict[str, Tool] = {}


def tool(tool_id: str, category: str, title: str, description: str, params: list[Param]):
    def deco(fn: Callable[..., dict]) -> Callable[..., dict]:
        assert _ID_RE.match(tool_id), tool_id
        assert category in CATEGORY_TITLES, category
        assert tool_id not in TOOLS, tool_id
        names = [p.name for p in params]
        assert len(names) == len(set(names)), tool_id
        for p in params:
            assert p.kind in KINDS, (tool_id, p.name)
            assert p.kind != "choice" or p.choices, (tool_id, p.name)
        TOOLS[tool_id] = Tool(tool_id, category, title, description, tuple(params), fn)
        return fn

    return deco


def text_p(name, label, default="", required=True, multiline=True, help=""):
    return Param(name, "text", label, default, required, multiline=multiline, help=help)


def bytes_p(name, label, fmt="text", required=True, default="", help=""):
    return Param(name, "bytes", label, default, required, fmt=fmt, multiline=True, help=help)


def int_p(name, label, default=None, minimum=None, maximum=None, required=False, help=""):
    return Param(name, "int", label, default, required, minimum=minimum, maximum=maximum, help=help)


def big_p(name, label, default=None, required=True, help=""):
    return Param(name, "bigint", label, default, required, help=help)


def choice_p(name, label, choices, default=None, help=""):
    return Param(
        name, "choice", label, default if default is not None else choices[0], False, choices=tuple(choices), help=help
    )


def bool_p(name, label, default=False, help=""):
    return Param(name, "bool", label, default, False, help=help)


def intlist_p(name, label, default="", required=True, help=""):
    return Param(name, "intlist", label, default, required, help=help)


def biglist_p(name, label, default="", required=True, help=""):
    return Param(name, "bigintlist", label, default, required, multiline=True, help=help)


def _check_text(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise ToolError(f"{name}: expected a string")
    if len(value) > TRIAGE_CRYPTO_TOOL_MAX_INPUT:
        raise ToolError(f"{name}: input exceeds the {TRIAGE_CRYPTO_TOOL_MAX_INPUT}-character cap")
    return value


def parse_bigint(name: str, value: Any) -> int:
    if isinstance(value, bool):
        raise ToolError(f"{name}: expected an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        s = value.strip().replace("_", "")
        if len(s) > TRIAGE_CRYPTO_TOOL_MAX_BITS:
            raise ToolError(f"{name}: integer literal too long")
        try:
            number = int(s, 0) if s.lower().lstrip("+-").startswith(("0x", "0b", "0o")) else int(s, 10)
        except ValueError:
            raise ToolError(f"{name}: not an integer: {value[:40]!r}") from None
    else:
        raise ToolError(f"{name}: expected an integer")
    if number.bit_length() > TRIAGE_CRYPTO_TOOL_MAX_BITS:
        raise ToolError(f"{name}: integer exceeds {TRIAGE_CRYPTO_TOOL_MAX_BITS} bits")
    return number


def decode_bytes(name: str, value: Any, fmt: str) -> bytes:
    text = _check_text(name, value)
    try:
        if fmt == "text":
            return text.encode("utf-8")
        if fmt == "hex":
            cleaned = re.sub(r"(?i)0x|[\s:,-]", "", text)
            return bytes.fromhex(cleaned)
        if fmt == "base64":
            cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
            return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
        cleaned = re.sub(r"[\s_]", "", text)
        if not cleaned or len(cleaned) % 8 or set(cleaned) - {"0", "1"}:
            raise ValueError("bad binary")
        return int(cleaned, 2).to_bytes(len(cleaned) // 8, "big")
    except (ValueError, binascii.Error):
        raise ToolError(f"{name}: not valid {fmt} data") from None


def _parse_list(name: str, value: Any) -> list[int]:
    if isinstance(value, list):
        items = value
    else:
        text = _check_text(name, value)
        items = [t for t in _SPLIT_RE.split(text.strip()) if t]
    if len(items) > TRIAGE_CRYPTO_TOOL_MAX_LIST:
        raise ToolError(f"{name}: more than {TRIAGE_CRYPTO_TOOL_MAX_LIST} items")
    return [parse_bigint(name, i) for i in items]


def _coerce(p: Param, raw: dict) -> Any:
    value = raw.get(p.name)
    present = value is not None and (value != "" or (p.required and p.kind in ("text", "bytes")))
    if not present:
        if p.required and p.default in (None, ""):
            raise ToolError(f"{p.name}: required")
        if p.kind == "bytes":
            return decode_bytes(p.name, p.default, "text")
        if p.kind in ("intlist", "bigintlist"):
            return _parse_list(p.name, p.default) if p.default else []
        if p.kind in ("int", "bigint") and p.default is not None:
            return parse_bigint(p.name, p.default)
        return p.default
    if p.kind == "text":
        return _check_text(p.name, value)
    if p.kind == "bytes":
        fmt = raw.get(p.name + "_fmt") or p.fmt
        if fmt not in BYTES_FORMATS:
            raise ToolError(f"{p.name}_fmt: must be one of {', '.join(BYTES_FORMATS)}")
        return decode_bytes(p.name, value, fmt)
    if p.kind == "bigint":
        return parse_bigint(p.name, value)
    if p.kind == "int":
        number = parse_bigint(p.name, value)
        if (p.minimum is not None and number < p.minimum) or (p.maximum is not None and number > p.maximum):
            raise ToolError(f"{p.name}: must be between {p.minimum} and {p.maximum}")
        return number
    if p.kind == "choice":
        if value not in p.choices:
            raise ToolError(f"{p.name}: must be one of {', '.join(p.choices)}")
        return value
    if p.kind == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false", "1", "0"):
            return value.lower() in ("true", "1")
        raise ToolError(f"{p.name}: expected a boolean")
    return _parse_list(p.name, value)


def validate(t: Tool, raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise ToolError("parameters must be a JSON object")
    known = {p.name for p in t.params} | {p.name + "_fmt" for p in t.params if p.kind == "bytes"}
    extra = sorted(set(raw) - known)
    if extra:
        raise ToolError(f"unknown parameter(s): {', '.join(extra)}")
    return {p.name: _coerce(p, raw) for p in t.params}


def load() -> None:
    for m in _MODULES:
        importlib.import_module(f"triage_web.crypto.{m}")


def get_tool(tool_id: str) -> Tool:
    load()
    try:
        return TOOLS[tool_id]
    except KeyError:
        raise UnknownToolError(tool_id) from None


def backends() -> dict[str, bool]:
    from triage_web.crypto import tools_hashes

    return {"bcrypt": tools_hashes.HAS_BCRYPT}


def catalog() -> dict:
    load()
    cats = []
    for cid, title in CATEGORY_TITLES.items():
        members = [t.schema() for t in TOOLS.values() if t.category == cid]
        cats.append({"id": cid, "title": title, "tools": members})
    return {
        "categories": cats,
        "count": len(TOOLS),
        "limits": {
            "max_input_chars": TRIAGE_CRYPTO_TOOL_MAX_INPUT,
            "max_integer_bits": TRIAGE_CRYPTO_TOOL_MAX_BITS,
            "max_list_items": TRIAGE_CRYPTO_TOOL_MAX_LIST,
        },
        "backends": backends(),
    }


def parse_body(body: bytes) -> dict:
    try:
        value = json.loads(body or b"{}")
    except (ValueError, RecursionError):
        raise ToolError("request body is not valid JSON") from None
    if not isinstance(value, dict):
        raise ToolError("parameters must be a JSON object")
    try:
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (UnicodeEncodeError, RecursionError):
        raise ToolError("request body contains unpaired surrogate characters") from None
    return value


def run(tool_id: str, raw: Any) -> dict:
    t = get_tool(tool_id)
    kwargs = validate(t, raw)
    try:
        result = t.fn(**kwargs)
    except ToolError:
        raise
    except (ValueError, ArithmeticError) as exc:
        raise ToolError(f"{t.id}: computation failed: {exc}") from None
    return {"status": "ok", "tool": t.id, "category": t.category, "result": result}


def b_out(data: bytes) -> dict:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    return {"output": text, "hex": data.hex(), "base64": base64.b64encode(data).decode("ascii"), "length": len(data)}
