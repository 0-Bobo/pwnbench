from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from triage_web import pcap, pcap_files, pcap_images, pcap_tshark, tmpstore

MAX_FILES = int(os.environ.get("TRIAGE_STEGO_MAX_FILES", "12"))
TIMEOUT_SECONDS = float(os.environ.get("TRIAGE_STEGO_TIMEOUT", "20"))
BUDGET_SECONDS = float(os.environ.get("TRIAGE_STEGO_BUDGET", "60"))
MAX_OUTPUT = 64 * 1024
MAX_REPORT_CHARS = 4000
MAX_PASSWORD_CHARS = 256
_CONTROL_RE = re.compile(r"[^\x09\x0a\x20-\x7e\u00a0-\ufffd]")
_EXIFTOOL_NOISE = (
    "ExifTool Version Number",
    "File Name",
    "Directory",
    "File Modification",
    "File Access",
    "File Inode",
    "File Permissions",
)
_COMMANDS: dict[str, tuple[frozenset[str], list[str]]] = {
    "exiftool": (frozenset({"png", "jpg", "gif", "bmp", "webp", "wav"}), []),
    "zsteg": (frozenset({"png", "bmp"}), []),
    "pngcheck": (frozenset({"png"}), ["-v"]),
    "zbarimg": (frozenset({"png", "jpg", "gif", "bmp"}), ["--quiet", "--raw"]),
}
_STEGHIDE_KINDS = frozenset({"jpg", "bmp", "wav"})
_END_FINDERS = {"png": pcap_files._png_end, "jpg": pcap_files._jpeg_end, "gif": pcap_files._gif_end}


class StegoError(Exception):
    pass


def find_tool(name: str) -> str | None:
    return pcap_tshark.find_tool(name)


def media_kind(data: bytes) -> str | None:
    if len(data) > pcap_images.MAX_IMAGE_BYTES:
        return None
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return "wav"
    info = pcap_images.image_info(data)
    if info is None:
        return None
    subtype = info[0].split("/")[1]
    return "jpg" if subtype == "jpeg" else subtype


def _run(args: list[str], timeout: float, cwd: str) -> tuple[int, str]:
    name = Path(args[0]).name
    with tempfile.TemporaryFile(dir=tmpstore.staging_dir()) as out:
        try:
            done = subprocess.run(
                args,
                stdout=out,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
                cwd=cwd,
            )
        except subprocess.TimeoutExpired as exc:
            raise StegoError(f"{name} timed out") from exc
        except OSError as exc:
            raise StegoError(f"could not run {name}: {exc.strerror}") from exc
        out.seek(0)
        text = out.read(MAX_OUTPUT).decode("utf-8", "replace")
    return done.returncode, _CONTROL_RE.sub("", text.replace("\r", "\n"))


def _tidy(tool: str, output: str) -> str:
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    if tool == "exiftool":
        lines = [line for line in lines if not line.startswith(_EXIFTOOL_NOISE)]
    return "\n".join(lines)


def _appended(data: bytes, kind: str) -> bytes:
    finder = _END_FINDERS.get(kind)
    end = finder(data, 0) if finder else None
    return data[end:] if end else b""


def _steghide(tool: str, path: str, password: str, folder: str) -> tuple[str, bytes | None]:
    target = os.path.join(folder, "extracted.bin")
    args = [tool, "extract", "-sf", path, "-p", password, "-xf", target, "-f", "-q"]
    code, output = _run(args, TIMEOUT_SECONDS, folder)
    if code != 0 or not os.path.isfile(target):
        return _tidy("steghide", output) or "nothing extracted", None
    if os.path.getsize(target) > pcap_files.MAX_DOWNLOAD_BYTES:
        return "extracted data exceeds the size limit", None
    hidden = Path(target).read_bytes()
    return f"extracted {len(hidden)} bytes, listed in Files with source steghide", hidden


def _check(data: bytes, kind: str, password: str, deadline: float) -> tuple[list[dict], bytes | None, set[str]]:
    checks: list[dict] = []
    missing: set[str] = set()
    hidden = None
    tail = _appended(data, kind)
    if tail.strip(b"\x00\r\n "):
        preview = _CONTROL_RE.sub(".", tail[:MAX_REPORT_CHARS].decode("latin-1"))
        checks.append({"tool": "appended data", "output": f"{len(tail)} bytes after the image end\n{preview}"})
    wanted = [name for name, (kinds, _) in _COMMANDS.items() if kind in kinds]
    if kind in _STEGHIDE_KINDS:
        wanted.append("steghide")
    with tempfile.TemporaryDirectory(dir=tmpstore.staging_dir()) as folder:
        path = os.path.join(folder, f"input.{kind}")
        Path(path).write_bytes(data)
        for name in wanted:
            tool = find_tool(name)
            if tool is None:
                missing.add(name)
                continue
            if time.monotonic() >= deadline:
                break
            try:
                if name == "steghide":
                    output, hidden = _steghide(tool, path, password, folder)
                else:
                    output = _tidy(name, _run([tool, *_COMMANDS[name][1], path], TIMEOUT_SECONDS, folder)[1])
            except StegoError as exc:
                output = str(exc)
            if output:
                checks.append({"tool": name, "output": output.replace(folder + os.sep, "")[:MAX_REPORT_CHARS]})
    return checks, hidden, missing


def _findings(text: str, source: str, location: dict, flag_pattern: str | None) -> list[dict]:
    raw = text.encode("utf-8", "replace")
    custom = pcap._CUSTOM_FLAG_SHAPE.get()
    rows = []
    for found in pcap.scan_plaintext(raw, location) + pcap.scan_base64(raw, location):
        encoded = found["value"].encode("latin-1")
        value = encoded.decode("utf-8", "replace")
        verified = (custom is not None and custom.fullmatch(encoded)) or (
            flag_pattern is not None and pcap.flag_matches(value, flag_pattern)
        )
        rows.append(
            {
                "strategy": "stego",
                "value": value,
                "location": location,
                "confidence": "verified" if verified else "shape-only",
                "detail": f"found by {source}",
            }
        )
    return rows


def check_file(
    capture: pcap.Capture, file_id: int, password: str, flag_pattern: str | None, deadline: float
) -> tuple[list[dict], set[str]]:
    row, data = pcap_files.get_file(capture, file_id)
    kind = media_kind(data)
    if kind is None:
        return [], set()
    checks, hidden, missing = _check(data, kind, password, deadline)
    row["stego"] = {"checks": checks}
    location = {"stream": row["stream"], "packet": row["packet"], "file": row["id"]}
    found: list[dict] = []
    with pcap.flag_shape(pcap.compile_flag_format(capture.stats.get("_flag_format"))):
        for check in checks:
            found.extend(_findings(check["output"], check["tool"], location, flag_pattern))
        if hidden is not None:
            extract = pcap_files.add_extract(
                capture, hidden, f"steghide_from_{row['id']}", "steghide", row, f"extracted from file {row['id']}"
            )
            extract["preview"] = pcap_images.image_info(hidden) is not None
            where = {**location, "file": extract["id"]}
            found.extend(_findings(hidden.decode("latin-1"), "steghide", where, flag_pattern))
    return found, missing


def annotate(capture: pcap.Capture, body: dict, flag_pattern: str | None) -> None:
    targets: dict[str, int] = {}
    for row in body["files"]:
        if media_kind(pcap_files.get_file(capture, row["id"])[1]) is not None:
            targets.setdefault(row["sha256"], row["id"])
    deadline = time.monotonic() + BUDGET_SECONDS
    found: list[dict] = []
    missing: set[str] = set()
    checked = 0
    for file_id in list(targets.values())[:MAX_FILES]:
        if time.monotonic() >= deadline:
            break
        rows, absent = check_file(capture, file_id, "", flag_pattern, deadline)
        found.extend(rows)
        missing |= absent
        checked += 1
    body["files"] = [entry["row"] for entry in capture.stats.get("_files") or []]
    pcap_images.merge_findings(body, found)
    note = f"checked {checked} of {len(targets)} media files" if checked < len(targets) else None
    body["stego"] = {"checked": checked, "missing": sorted(missing), "note": note}
