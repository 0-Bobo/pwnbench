"""Run one solver callable inside a throwaway child interpreter.

The solver libraries behind three autopwn strategies (angr with its embedded
Z3, the standalone z3) abort the whole interpreter from native code — the
Google-CTF sweep lost the server to Z3 "UNEXPECTED CODE WAS REACHED"
assertion violations surfacing as access violations in libc. The strategies
keep their orchestration in the server process and ship only the solver call
here (registry.solver_call), so a native crash kills this child and nothing
else. The result dataclass crosses back as JSON: bytes as base64, dataclasses
tagged with their class ref so the parent rebuilds the exact type.
"""

from __future__ import annotations

import base64
import dataclasses
import importlib
import json
import sys

_B64 = "__b64__"
_CLS = "__cls__"


def _encode(value):
    if isinstance(value, (bytes, bytearray)):
        return {_B64: base64.b64encode(bytes(value)).decode("ascii")}
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        cls = type(value)
        body = {f.name: _encode(getattr(value, f.name)) for f in dataclasses.fields(cls)}
        body[_CLS] = f"{cls.__module__}:{cls.__qualname__}"
        return body
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    return value


def _decode(value):
    if isinstance(value, dict):
        if _B64 in value:
            return base64.b64decode(value[_B64])
        cls_ref = value.get(_CLS)
        if cls_ref is not None:
            module_name, _, cls_name = cls_ref.rpartition(":")
            cls = getattr(importlib.import_module(module_name), cls_name)
            fields = {f.name: _decode(value[f.name]) for f in dataclasses.fields(cls) if f.name in value}
            return cls(**fields)
        return {key: _decode(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


def run_solver_payload(payload: dict) -> None:
    """Execute one solver call from a JSON payload; print the result as JSON."""
    module_name, _, func_name = payload["ref"].rpartition(":")
    func = getattr(importlib.import_module(module_name), func_name)
    kwargs = {key: _decode(item) for key, item in payload["kwargs"].items()}
    print(json.dumps(_encode(func(**kwargs))))


if __name__ == "__main__":  # pragma: no cover
    run_solver_payload(json.load(sys.stdin))
