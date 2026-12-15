from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from triage_web import tmpstore

TIMEOUT_SECONDS = float(os.environ.get("TRIAGE_TSHARK_TIMEOUT", "60"))
MAX_OUTPUT_BYTES = int(os.environ.get("TRIAGE_TSHARK_MAX_OUTPUT", str(8 * 1024 * 1024)))
MAX_CONVERTED_BYTES = int(os.environ.get("TRIAGE_TSHARK_MAX_CONVERTED", str(256 * 1024 * 1024)))
MAX_FILTER_CHARS = 512
_HIERARCHY_RE = re.compile(r"^( *)(\S+)\s+frames:(\d+) bytes:(\d+)")
_PACKET_FIELDS = (
    ("no", "frame.number"),
    ("time", "frame.time_relative"),
    ("src", "_ws.col.Source"),
    ("dst", "_ws.col.Destination"),
    ("protocol", "_ws.col.Protocol"),
    ("length", "frame.len"),
    ("info", "_ws.col.Info"),
)


class TsharkError(Exception):
    pass


def find_tool(name: str) -> str | None:
    return os.environ.get(f"TRIAGE_{name.upper()}") or shutil.which(name)


def _require(name: str) -> str:
    tool = find_tool(name)
    if tool is None:
        raise TsharkError(f"{name} is not installed on this host (install the tshark package to enable it)")
    return tool


def _run(args: list[str]) -> tuple[str, bool]:
    with (
        tempfile.TemporaryFile(dir=tmpstore.staging_dir()) as out,
        tempfile.TemporaryFile(dir=tmpstore.staging_dir()) as err,
    ):
        try:
            done = subprocess.run(
                args, stdout=out, stderr=err, stdin=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise TsharkError(f"{Path(args[0]).name} timed out after {TIMEOUT_SECONDS:.0f}s") from exc
        except OSError as exc:
            raise TsharkError(f"could not run {Path(args[0]).name}: {exc}") from exc
        if done.returncode != 0:
            err.seek(0)
            message = err.read(500).decode("utf-8", "replace").strip()
            raise TsharkError(message or f"{Path(args[0]).name} exited with {done.returncode}")
        out.seek(0)
        output = out.read(MAX_OUTPUT_BYTES)
        truncated = bool(out.read(1))
        if truncated:
            output = output[: output.rfind(b"\n") + 1]
        return output.decode("utf-8", "replace"), truncated


def _staged(data: bytes, suffix: str) -> str:
    with tmpstore.new_tempfile(suffix=suffix) as handle:
        handle.write(data)
    return handle.name


def _dissect(data: bytes, keylog: str, extra: list[str]) -> tuple[str, bool]:
    tool = _require("tshark")
    capture_path = _staged(data, ".pcapng")
    keylog_path = _staged(keylog.encode("utf-8", "ignore"), ".keys") if keylog.strip() else None
    try:
        options = ["-o", f"tls.keylog_file:{keylog_path}"] if keylog_path else []
        return _run([tool, "-n", "-r", capture_path, *options, *extra])
    finally:
        tmpstore.discard(capture_path)
        tmpstore.discard(keylog_path)


def hierarchy(data: bytes, keylog: str = "") -> list[dict]:
    rows = []
    for line in _dissect(data, keylog, ["-q", "-z", "io,phs"])[0].splitlines():
        match = _HIERARCHY_RE.match(line)
        if match:
            indent, protocol, frames, size = match.groups()
            rows.append({"protocol": protocol, "depth": len(indent) // 2, "frames": int(frames), "bytes": int(size)})
    return rows


def packets(data: bytes, keylog: str = "", display_filter: str = "", offset: int = 0, limit: int = 200) -> dict:
    if len(display_filter) > MAX_FILTER_CHARS:
        raise TsharkError(f"filter is longer than {MAX_FILTER_CHARS} characters")
    extra = ["-T", "fields", "-E", "separator=/t"]
    for _, field in _PACKET_FIELDS:
        extra += ["-e", field]
    if display_filter.strip():
        extra += ["-Y", display_filter]
    output, truncated = _dissect(data, keylog, extra)
    lines = output.splitlines()
    names = [name for name, _ in _PACKET_FIELDS]
    rows = [dict(zip(names, line.split("\t", len(names) - 1), strict=False)) for line in lines[offset : offset + limit]]
    return {"matched": len(lines), "offset": offset, "packets": rows, "truncated": truncated}


def packet_detail(data: bytes, number: int, keylog: str = "") -> str:
    return _dissect(data, keylog, ["-V", "-Y", f"frame.number == {int(number)}"])[0]


def convert(data: bytes) -> bytes:
    tool = _require("editcap")
    source = _staged(data, ".input")
    target = _staged(b"", ".pcapng")
    try:
        _run([tool, "-F", "pcapng", source, target])
        if os.path.getsize(target) > MAX_CONVERTED_BYTES:
            raise TsharkError("converted capture exceeds the size limit")
        return Path(target).read_bytes()
    finally:
        tmpstore.discard(source)
        tmpstore.discard(target)
