from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile
import time

from triage_web import pcap, pcap_files, pcap_tshark, tmpstore

MAX_IMAGE_BYTES = int(os.environ.get("TRIAGE_IMAGE_MAX_BYTES", str(16 * 1024 * 1024)))
MAX_IMAGE_PIXELS = int(os.environ.get("TRIAGE_IMAGE_MAX_PIXELS", str(40_000_000)))
MAX_OCR_IMAGES = int(os.environ.get("TRIAGE_OCR_MAX_IMAGES", "12"))
OCR_TIMEOUT_SECONDS = float(os.environ.get("TRIAGE_OCR_TIMEOUT", "20"))
OCR_BUDGET_SECONDS = float(os.environ.get("TRIAGE_OCR_BUDGET", "45"))
MAX_OCR_OUTPUT = 64 * 1024
MAX_OCR_TEXT_CHARS = 2000
MIN_OCR_WIDTH = 24
MIN_OCR_HEIGHT = 12
_EXTENSIONS = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/bmp": ".bmp",
    "image/webp": ".webp",
}
_JPEG_FRAME_MARKERS = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}
_MISREAD_RE = re.compile(r"(?<![A-Za-z])(?:f?l)?ag[{(\[|il1!<](?=[^\s]*[0-9_])[^\s]{4,200}", re.IGNORECASE)
_MISREAD_PREFIX_RE = re.compile(r"(?i)^a(?:g[i1l|!<]|f(?:l)?[{(\[|il1!<])")


class OcrError(Exception):
    pass


def _jpeg_size(data: bytes) -> tuple[int, int] | None:
    pos = 2
    for _ in range(1000):
        if pos + 9 > len(data) or data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker in _JPEG_FRAME_MARKERS:
            height, width = struct.unpack_from(">HH", data, pos + 5)
            return width, height
        length = struct.unpack_from(">H", data, pos + 2)[0]
        if marker == 0xDA or length < 2:
            return None
        pos += 2 + length
    return None


def _webp_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 30:
        return None
    chunk = data[12:16]
    if chunk == b"VP8X":
        return int.from_bytes(data[24:27], "little") + 1, int.from_bytes(data[27:30], "little") + 1
    if chunk == b"VP8L" and data[20] == 0x2F:
        bits = int.from_bytes(data[21:25], "little")
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if chunk == b"VP8 " and data[23:26] == b"\x9d\x01\x2a":
        width, height = struct.unpack_from("<HH", data, 26)
        return width & 0x3FFF, height & 0x3FFF
    return None


def _bmp_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 26:
        return None
    if struct.unpack_from("<I", data, 14)[0] == 12:
        return struct.unpack_from("<HH", data, 18)
    width, height = struct.unpack_from("<ii", data, 18)
    return width, abs(height)


def image_info(data: bytes) -> tuple[str, int, int] | None:
    mime, size = None, None
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR" and len(data) >= 24:
        mime, size = "image/png", struct.unpack_from(">II", data, 16)
    elif data.startswith(b"\xff\xd8\xff"):
        mime, size = "image/jpeg", _jpeg_size(data)
    elif data.startswith((b"GIF87a", b"GIF89a")) and len(data) >= 10:
        mime, size = "image/gif", struct.unpack_from("<HH", data, 6)
    elif data.startswith(b"BM"):
        mime, size = "image/bmp", _bmp_size(data)
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        mime, size = "image/webp", _webp_size(data)
    if size is None:
        return None
    width, height = size
    if width <= 0 or height <= 0 or width * height > MAX_IMAGE_PIXELS:
        return None
    return mime, width, height


def find_ocr() -> str | None:
    return pcap_tshark.find_tool("tesseract")


def _run_ocr(tool: str, path: str, timeout: float) -> str:
    with tempfile.TemporaryFile(dir=tmpstore.staging_dir()) as out:
        try:
            done = subprocess.run(
                [tool, path, "stdout", "--psm", "11"],
                stdout=out,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
                env={**os.environ, "OMP_THREAD_LIMIT": "1"},
            )
        except subprocess.TimeoutExpired as exc:
            raise OcrError("tesseract timed out") from exc
        except OSError as exc:
            raise OcrError(f"could not run tesseract: {exc}") from exc
        if done.returncode != 0:
            raise OcrError(f"tesseract exited with {done.returncode}")
        out.seek(0)
        return out.read(MAX_OCR_OUTPUT).decode("utf-8", "replace")


def _read_text(tool: str, data: bytes, mime: str, timeout: float) -> str:
    with tmpstore.new_tempfile(suffix=_EXTENSIONS[mime]) as handle:
        handle.write(data)
    try:
        output = _run_ocr(tool, handle.name, timeout)
    finally:
        tmpstore.discard(handle.name)
    return "\n".join(line.strip() for line in output.splitlines() if line.strip())


def repair_misread(value: str) -> str | None:
    if value.startswith("flag{") and not value.endswith("}"):
        return value + "}"
    body = _MISREAD_PREFIX_RE.sub("", value, count=1)
    if body == value or not body:
        return None
    if not re.match(r"^[^\s]*[0-9_]", body):
        return None
    repaired = "flag{" + body.rstrip("}")
    if not repaired.endswith("}"):
        repaired += "}"
    return repaired


def _findings(text: str, row: dict, flag_pattern: str | None) -> list[dict]:
    location = {"stream": row["stream"], "packet": row["packet"], "file": row["id"]}
    custom = pcap._CUSTOM_FLAG_SHAPE.get()
    rows = []
    for found in pcap.scan_plaintext(text.encode("utf-8", "replace"), location):
        raw = found["value"].encode("latin-1")
        value = raw.decode("utf-8", "replace")
        verified = (custom is not None and custom.fullmatch(raw)) or (
            flag_pattern is not None and pcap.flag_matches(value, flag_pattern)
        )
        rows.append(
            {
                "strategy": "ocr",
                "value": value,
                "location": location,
                "confidence": "verified" if verified else "shape-only",
                "detail": "read from an image, check it against the preview",
            }
        )
    if rows:
        return rows
    misreads = [
        {
            "strategy": "ocr",
            "value": match.group(0),
            "location": location,
            "confidence": "shape-only",
            "detail": "looks like a misread flag, check the preview",
        }
        for match in _MISREAD_RE.finditer(text)
    ]
    repaired = []
    known = {r["value"] for r in misreads}
    for miss in misreads:
        fixed = repair_misread(miss["value"])
        if fixed and fixed not in known:
            known.add(fixed)
            repaired.append(
                {**miss, "value": fixed, "detail": "repaired misread: OCR lost the flag{ opener, check the preview"}
            )
    return misreads + repaired


def merge_findings(body: dict, found: list[dict]) -> None:
    known = {row["value"] for row in body["findings"]}
    fresh = []
    for row in found:
        if row["value"] not in known:
            known.add(row["value"])
            fresh.append(row)
    verified = [row for row in body["findings"] + fresh if row.get("confidence") == "verified"]
    others = [row for row in fresh + body["findings"] if row.get("confidence") != "verified"]
    body["findings"] = verified + others


def annotate(capture: pcap.Capture, body: dict, flag_pattern: str | None) -> None:
    images: dict[str, tuple[bytes, str, list[dict], bool]] = {}
    for row in body["files"]:
        data = pcap_files.get_file(capture, row["id"])[1]
        info = image_info(data) if len(data) <= MAX_IMAGE_BYTES else None
        row["preview"] = info is not None
        if info is None:
            continue
        readable = info[1] >= MIN_OCR_WIDTH and info[2] >= MIN_OCR_HEIGHT
        images.setdefault(row["sha256"], (data, info[0], [], readable))[2].append(row)
    tool = find_ocr()
    found: list[dict] = []
    scanned = 0
    failure = None
    deadline = time.monotonic() + OCR_BUDGET_SECONDS
    readable_images = [entry for entry in images.values() if entry[3]]
    if tool is not None:
        with pcap.flag_shape(pcap.compile_flag_format(capture.stats.get("_flag_format"))):
            for data, mime, rows, _ in readable_images[:MAX_OCR_IMAGES]:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    text = _read_text(tool, data, mime, min(OCR_TIMEOUT_SECONDS, remaining))
                except OcrError as exc:
                    failure = str(exc)
                    continue
                scanned += 1
                for row in rows:
                    row["ocr_text"] = text[:MAX_OCR_TEXT_CHARS]
                found.extend(_findings(text, rows[0], flag_pattern))
    note = None
    if images and tool is None:
        note = "tesseract is not installed on this host, so text drawn on images is not searched"
    elif scanned < len(readable_images):
        note = f"read {scanned} of {len(readable_images)} images"
        if failure:
            note += f" ({failure})"
    merge_findings(body, found)
    body["ocr"] = {"available": tool is not None, "images": len(images), "scanned": scanned, "note": note}
