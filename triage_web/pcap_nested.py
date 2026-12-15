from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import re
import tarfile
import zipfile

from triage_web import pcap, pcap_files

MAX_DEPTH = int(os.environ.get("TRIAGE_NESTED_MAX_DEPTH", "6"))
MAX_TOTAL_BYTES = int(os.environ.get("TRIAGE_NESTED_MAX_BYTES", str(32 * 1024 * 1024)))
MAX_MEMBERS = int(os.environ.get("TRIAGE_NESTED_MAX_MEMBERS", "64"))


def _unzip_members(data: bytes) -> list[tuple[str, bytes]]:
    out = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist()[:MAX_MEMBERS]:
                if info.is_dir() or info.flag_bits & 0x1:
                    continue
                out.append((info.filename, zf.read(info)))
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        return []
    return out


def _tar_members(data: bytes) -> list[tuple[str, bytes]]:
    out = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            for info in tf.getmembers()[:MAX_MEMBERS]:
                if not info.isfile():
                    continue
                handle = tf.extractfile(info)
                if handle is not None:
                    out.append((info.name, handle.read()))
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return []
    return out


def _single(data: bytes, decompress) -> list[tuple[str, bytes]]:
    try:
        blob = decompress(data)
    except (OSError, EOFError, lzma.LZMAError, ValueError):
        return []
    return [("", blob)]


_DECOMPRESSORS = {
    "gz": lambda d: _single(d, gzip.decompress),
    "bz2": lambda d: _single(d, bz2.decompress),
    "xz": lambda d: _single(d, lzma.decompress),
    "zip": _unzip_members,
    "tar": _tar_members,
}


def _inner_kind(blob: bytes) -> str | None:
    for magic, offset, kind, _check, _validated in pcap_files._SIGNATURES:
        if blob[offset : offset + len(magic)] == magic and kind in _DECOMPRESSORS:
            return kind
    return None


def _walk(kind: str, data: bytes, path: str, budget: list[int], seen: list[int]) -> list[tuple[str, bytes, str]]:
    rows = []
    if seen[0] >= MAX_DEPTH or budget[0] <= 0:
        return rows
    seen[0] += 1
    opener = _DECOMPRESSORS.get(kind)
    if opener is None:
        return rows
    for name, blob in opener(data):
        if budget[0] <= 0:
            break
        member = f"{path}/{name}" if path or name else path or name
        rows.append((member, blob, kind))
        budget[0] -= len(blob)
        inner = _inner_kind(blob)
        if inner is not None:
            rows.extend(_walk(inner, blob, member, budget, seen))
    return rows


def scan_nested(capture: pcap.Capture, body: dict, flag_pattern: str | None) -> list[dict]:
    custom = pcap._CUSTOM_FLAG_SHAPE.get()
    oracle = None
    if flag_pattern:
        try:
            oracle = re.compile(flag_pattern)
        except re.error:
            oracle = None
    found = []
    budget = [MAX_TOTAL_BYTES]
    depth = [0]
    for row in body["files"]:
        if row.get("kind") not in _DECOMPRESSORS:
            continue
        _name, data = pcap_files.get_file(capture, row["id"])
        depth[0] = 0
        location = {"stream": row.get("stream"), "packet": row.get("packet"), "file": row["id"]}
        for member, blob, _kind in _walk(row["kind"], data, row.get("name") or "", budget, depth):
            for hit in pcap.scan_plaintext(blob, location):
                value = hit["value"]
                verified = (custom is not None and custom.fullmatch(value.encode("latin-1"))) or (
                    oracle is not None and oracle.fullmatch(value.strip()) is not None
                )
                found.append(
                    {
                        "strategy": "nested",
                        "value": value,
                        "location": {**location, "member": member},
                        "confidence": "verified" if verified else "shape-only",
                        "detail": "found inside a nested archive member, check the dissect view",
                    }
                )
    return found
