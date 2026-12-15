from __future__ import annotations

import base64
import binascii
import bisect
import bz2
import hashlib
import lzma
import os
import re
import struct
import zlib
from collections.abc import Callable

from triage_web import pcap, pcap_tls

MAX_FILES = int(os.environ.get("TRIAGE_PCAP_MAX_FILES", "5000"))
MAX_DECODED_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_DECODED_BYTES", str(32 * 1024 * 1024)))
MAX_DOWNLOAD_BYTES = pcap.MAX_CARVE_BYTES
MAX_HITS_PER_KIND = 200
MAX_HTTP_MESSAGES = 256
MAX_MULTIPART_PARTS = 64
MAX_COPIES = 3
_BOUNDARY_RE = re.compile(r"boundary=\"?([^\";,\s]{1,200})", re.IGNORECASE)
MAX_HEADER_BYTES = 64 * 1024
MAX_NAME_CHARS = 100
SCAN_WINDOW = 16 * 1024 * 1024
CHECK_INFLATE_BYTES = 1024 * 1024

KIND_EXTENSIONS = {
    "png": ".png",
    "jpg": ".jpg",
    "gif": ".gif",
    "bmp": ".bmp",
    "webp": ".webp",
    "wav": ".wav",
    "avi": ".avi",
    "pdf": ".pdf",
    "zip": ".zip",
    "gz": ".gz",
    "bz2": ".bz2",
    "xz": ".xz",
    "7z": ".7z",
    "rar": ".rar",
    "tar": ".tar",
    "sqlite": ".sqlite",
    "elf": ".elf",
    "pe": ".exe",
    "ole": ".ole",
    "mp3": ".mp3",
    "mp4": ".mp4",
    "ogg": ".ogg",
    "flac": ".flac",
    "class": ".class",
    "pcap": ".pcap",
    "pcapng": ".pcapng",
    "pem": ".pem",
    "x509": ".cer",
    "text": ".txt",
    "json": ".json",
    "html": ".html",
    "xml": ".xml",
    "ocsp": ".der",
}
_CONTENT_TYPE_KINDS = {
    "application/json": "json",
    "application/xml": "xml",
    "application/ocsp-request": "ocsp",
    "application/ocsp-response": "ocsp",
    "text/html": "html",
    "text/xml": "xml",
}
_SOURCE_RANK = {"http_body": 0, "mail": 0, "ftp": 0, "carve": 1, "scan": 2, "tls_cert": 3}
_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_FILENAME_RE = re.compile(r"filename\*?=(?:\"([^\"]*)\"|([^;]+))", re.IGNORECASE)
_PEM_BEGIN_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----")


def clean_name(raw: str) -> str:
    base = raw.replace("\\", "/").rsplit("/", 1)[-1]
    return re.sub(r"_+", "_", re.sub(r"[^A-Za-z0-9._-]", "_", base)).lstrip("._").rstrip(".")[:200]


def safe_download_name(row: dict) -> str:
    extension = KIND_EXTENSIONS.get(row.get("kind") or "", ".bin")
    default = f"triage_file_{row.get('id', 0)}{extension}"
    clean = clean_name(row.get("name") or "")
    if not clean:
        return default
    stem, dot, ext = clean.rpartition(".")
    if not dot or not stem or not ext or len(ext) > 12:
        stem, ext = clean, extension.lstrip(".")
    if stem.upper() in _RESERVED_NAMES:
        stem = "_" + stem
    stem = stem[: MAX_NAME_CHARS - len(ext) - 1]
    return f"{stem}.{ext}"


def _http_head(data: bytes, pos: int) -> dict | None:
    end = data.find(b"\r\n\r\n", pos, pos + MAX_HEADER_BYTES)
    if end == -1:
        return None
    lines = data[pos:end].decode("latin-1").split("\r\n")
    request = pcap._REQUEST_LINE_RE.match(lines[0])
    response = pcap._STATUS_LINE_RE.match(lines[0])
    if request is None and response is None:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip():
            headers.setdefault(name.strip().lower(), value.strip())
    return {
        "direction": "request" if request else "response",
        "path": request.group(2) if request else None,
        "status": int(response.group(2)) if response else None,
        "headers": headers,
        "body_start": end + 4,
    }


def _dechunk(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    out = bytearray()
    cursor = pos
    while True:
        line_end = data.find(b"\r\n", cursor, cursor + 32)
        if line_end == -1:
            return bytes(out), len(data) - pos, True
        try:
            size = int(data[cursor:line_end].split(b";")[0].strip() or b"x", 16)
        except ValueError:
            return bytes(out), line_end - pos, True
        cursor = line_end + 2
        if size == 0:
            if data[cursor : cursor + 2] == b"\r\n":
                return bytes(out), cursor + 2 - pos, False
            trailer = data.find(b"\r\n\r\n", cursor)
            return bytes(out), (trailer + 4 - pos) if trailer != -1 else len(data) - pos, trailer == -1
        if len(out) + size > MAX_DECODED_BYTES:
            return bytes(out), len(data) - pos, True
        chunk = data[cursor : cursor + size]
        out += chunk
        cursor += size
        if len(chunk) < size:
            return bytes(out), len(data) - pos, True
        cursor += 2


def iter_http_messages(data: bytes) -> list[dict]:
    messages: list[dict] = []
    pos = 0
    while pos < len(data) and len(messages) < MAX_HTTP_MESSAGES:
        head = _http_head(data, pos)
        if head is None:
            break
        headers = head["headers"]
        start = head["body_start"]
        truncated = False
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body, consumed, truncated = _dechunk(data, start)
        elif headers.get("content-length", "").isdigit():
            declared = int(headers["content-length"])
            body = data[start : start + declared]
            consumed = len(body)
            truncated = len(body) < declared
        elif head["direction"] == "response" and head["status"] not in (204, 304) and (head["status"] or 0) >= 200:
            body = data[start:]
            consumed = len(body)
        else:
            body, consumed = b"", 0
        messages.append({**head, "body": body, "truncated": truncated})
        pos = start + consumed
    return messages


def _inflate(body: bytes, wbits: int) -> tuple[bytes, bool, bool]:
    inflater = zlib.decompressobj(wbits)
    out = inflater.decompress(body, MAX_DECODED_BYTES + 1)
    capped = len(out) > MAX_DECODED_BYTES
    return out[:MAX_DECODED_BYTES], capped, inflater.eof


def decode_content(body: bytes, encoding: str) -> tuple[bytes, str | None, str | None]:
    names = [part.strip().lower() for part in encoding.split(",") if part.strip()]
    applied: list[str] = []
    notes: list[str] = []
    current = body
    for name in reversed(names):
        if name in ("identity", ""):
            continue
        try:
            if name in ("gzip", "x-gzip"):
                current, capped, complete = _inflate(current, 31)
            elif name == "deflate":
                try:
                    current, capped, complete = _inflate(current, 15)
                except zlib.error:
                    current, capped, complete = _inflate(current, -15)
            else:
                notes.append(f"unsupported encoding {name}")
                return body, None, "; ".join(notes)
        except zlib.error:
            notes.append(f"decode failed ({name})")
            return body, None, "; ".join(notes)
        applied.append(name)
        if capped:
            notes.append(f"decode capped at {MAX_DECODED_BYTES} bytes")
        elif not complete:
            notes.append("decoded stream incomplete")
    label = "+".join(reversed(applied)) if applied else None
    return current, label, "; ".join(notes) or None


def _jpeg_end(data: bytes, start: int) -> int | None:
    if data[start + 3 : start + 4] == b"" or data[start + 3] not in (
        0xE0,
        0xE1,
        0xE2,
        0xE8,
        0xEE,
        0xDB,
        0xC0,
        0xC2,
        0xC4,
        0xFE,
        0xDD,
    ):
        return None
    pos = start + 2
    segments = 0
    while segments < 1000:
        if pos + 4 > len(data):
            return len(data) if segments >= 2 else None
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker == 0xDA:
            eoi = data.find(b"\xff\xd9", pos + 2 + struct.unpack_from(">H", data, pos + 2)[0])
            return len(data) if eoi == -1 else eoi + 2
        if marker in (0xFF, 0x00) or 0xD0 <= marker <= 0xD9:
            return None
        length = struct.unpack_from(">H", data, pos + 2)[0]
        if length < 2:
            return None
        pos += 2 + length
        segments += 1
        if pos > len(data):
            return len(data) if segments >= 3 else None
    return None


def _skip_subblocks(data: bytes, pos: int) -> int | None:
    while pos < len(data):
        size = data[pos]
        pos += 1 + size
        if size == 0:
            return pos
    return None


def _gif_end(data: bytes, start: int) -> int | None:
    if start + 13 > len(data):
        return None
    width, height, flags = struct.unpack_from("<HHB", data, start + 6)
    if width == 0 or height == 0:
        return None
    pos = start + 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    blocks = 0
    while pos < len(data) and blocks < 100000:
        marker = data[pos]
        if marker == 0x3B:
            return pos + 1 if blocks else None
        if marker == 0x2C:
            if pos + 11 > len(data):
                return None
            local = data[pos + 9]
            pos += 10 + (3 * 2 ** ((local & 7) + 1) if local & 0x80 else 0)
            pos += 1
            nxt = _skip_subblocks(data, pos)
            if nxt is None:
                return len(data) if blocks else None
            pos = nxt
        elif marker == 0x21:
            nxt = _skip_subblocks(data, pos + 2)
            if nxt is None:
                return len(data) if blocks else None
            pos = nxt
        else:
            return None
        blocks += 1
    return len(data) if blocks else None


def _png_end(data: bytes, start: int) -> int | None:
    if data[start + 8 : start + 16] != b"\x00\x00\x00\rIHDR" or start + 33 > len(data):
        return None
    width, height = struct.unpack_from(">II", data, start + 16)
    if not (0 < width < 1 << 24 and 0 < height < 1 << 24):
        return None
    pos = start + 8
    for _ in range(100000):
        if pos + 12 > len(data):
            return len(data)
        length = struct.unpack_from(">I", data, pos)[0]
        tag = data[pos + 4 : pos + 8]
        if not tag.isalpha():
            return None
        pos += 12 + length
        if tag == b"IEND":
            return min(pos, len(data))
    return None


def _riff_end(data: bytes, start: int, form: bytes, chunk: bytes | None) -> int | None:
    if data[start + 8 : start + 12] != form or start + 16 > len(data):
        return None
    size = struct.unpack_from("<I", data, start + 4)[0]
    if size < 4 or (chunk is not None and data[start + 12 : start + 16] != chunk):
        return None
    return min(start + 8 + size, len(data))


def _pdf_end(data: bytes, start: int) -> int | None:
    if not re.match(rb"%PDF-[12]\.\d", data[start : start + 8]):
        return None
    limit = min(start + SCAN_WINDOW, len(data))
    nxt = data.find(b"%PDF-", start + 5, limit)
    bound = nxt if nxt != -1 else limit
    eof = data.rfind(b"%%EOF", start, bound)
    if eof != -1:
        return min(eof + 5, len(data))
    return bound if b"obj" in data[start : start + 2048] else None


def _zip_info(data: bytes, start: int) -> tuple[int, str] | None:
    if start + 30 > len(data):
        return None
    version, _flags, _method = struct.unpack_from("<HHH", data, start + 4)
    name_len = struct.unpack_from("<H", data, start + 26)[0]
    name = data[start + 30 : start + 30 + name_len]
    if version & 0xFF > 63 or name_len == 0 or len(name) < name_len or not all(32 <= b < 127 for b in name):
        return None
    text = name.decode("ascii")
    subtype = ""
    for prefix, label in (
        ("word/", "docx"),
        ("xl/", "xlsx"),
        ("ppt/", "pptx"),
        ("META-INF/", "jar"),
        ("AndroidManifest.xml", "apk"),
        ("mimetype", "odf"),
        ("[Content_Types].xml", "ooxml"),
    ):
        if text.startswith(prefix):
            subtype = label
            break
    return pcap._carve_end(data, start, "zip"), subtype


def _inflate_end(data: bytes, start: int, decompressor) -> int | None:
    chunk = bytes(data[start : start + SCAN_WINDOW])
    try:
        produced = decompressor.decompress(chunk, CHECK_INFLATE_BYTES)
    except (OSError, ValueError, EOFError, lzma.LZMAError, zlib.error):
        return None
    if decompressor.eof:
        return start + len(chunk) - len(decompressor.unused_data)
    return min(start + SCAN_WINDOW, len(data)) if produced else None


def _tar_end(data: bytes, start: int) -> int | None:
    if start + 512 > len(data):
        return None
    header = data[start : start + 512]
    try:
        stored = int(header[148:155].split(b"\x00")[0].strip() or b"x", 8)
    except ValueError:
        return None
    if stored != sum(header) - sum(header[148:156]) + 8 * 32:
        return None
    pos = start
    entries = 0
    while pos + 512 <= len(data) and entries < 100000:
        block = data[pos : pos + 512]
        if block == bytes(512):
            return min(pos + 1024, len(data))
        try:
            size = int(block[124:135].split(b"\x00")[0].strip() or b"0", 8)
        except ValueError:
            return pos
        pos += 512 + ((size + 511) // 512) * 512
        entries += 1
    return min(pos, len(data))


def _sqlite_end(data: bytes, start: int) -> int | None:
    if start + 100 > len(data):
        return None
    page = struct.unpack_from(">H", data, start + 16)[0]
    pages = struct.unpack_from(">I", data, start + 28)[0]
    if page == 1:
        page = 65536
    if page < 512 or page & (page - 1) or pages == 0:
        return None
    return min(start + page * pages, len(data))


def _mp4_end(data: bytes, start: int) -> int | None:
    size = struct.unpack_from(">I", data, start)[0] if start + 12 <= len(data) else 0
    brand = data[start + 8 : start + 12]
    if size < 16 or size > 4096 or not all(32 <= b < 127 for b in brand):
        return None
    pos = start
    boxes = 0
    while pos + 8 <= len(data) and boxes < 10000:
        box_size = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4 : pos + 8]
        if not all(32 <= b < 127 or b == 0xA9 for b in kind):
            break
        if box_size == 0:
            return len(data)
        if box_size == 1:
            if pos + 16 > len(data):
                break
            box_size = struct.unpack_from(">Q", data, pos + 8)[0]
        if box_size < 8:
            break
        pos += box_size
        boxes += 1
    return min(pos, len(data)) if boxes >= 2 else None


def _ogg_end(data: bytes, start: int) -> int | None:
    pos = start
    pages = 0
    while pos + 27 <= len(data) and data[pos : pos + 4] == b"OggS" and data[pos + 4] == 0 and pages < 100000:
        segments = data[pos + 26]
        if pos + 27 + segments > len(data):
            break
        pos += 27 + segments + sum(data[pos + 27 : pos + 27 + segments])
        pages += 1
    return min(pos, len(data)) if pages else None


def _pcap_end(data: bytes, start: int) -> int | None:
    try:
        header = pcap.read_global_header(data[start : start + 24])
    except pcap.PcapFormatError:
        return None
    if header["version"][0] != 2 or header["linktype"] > 300:
        return None
    pos = start + 24
    packets = 0
    limit = min(header["snaplen"] or 262144, 262144)
    while pos + 16 <= len(data):
        incl, orig = struct.unpack_from(header["endian"] + "II", data, pos + 8)
        if incl > limit or incl > orig or pos + 16 + incl > len(data):
            break
        pos += 16 + incl
        packets += 1
    return pos if packets else None


def _pcapng_end(data: bytes, start: int) -> int | None:
    if data[start + 8 : start + 12] not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        return None
    endian = "<" if data[start + 8 : start + 12] == b"\x4d\x3c\x2b\x1a" else ">"
    pos = start
    blocks = 0
    while pos + 12 <= len(data) and blocks < 1000000:
        length = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if length < 12 or length % 4 or pos + length > len(data):
            break
        if struct.unpack_from(endian + "I", data, pos + length - 4)[0] != length:
            break
        pos += length
        blocks += 1
    return pos if blocks >= 2 else None


def _pem_end(data: bytes, start: int) -> tuple[int, str] | None:
    match = _PEM_BEGIN_RE.match(data, start)
    if match is None:
        return None
    label = match.group(1)
    terminator = b"-----END " + label + b"-----"
    end = data.find(terminator, match.end(), match.end() + SCAN_WINDOW)
    if end == -1:
        return None
    body = b"".join(data[match.end() : end].split())
    try:
        if not base64.b64decode(body, validate=True):
            return None
    except (binascii.Error, ValueError):
        return None
    return end + len(terminator), label.decode("ascii")


def _x509_end(data: bytes, start: int) -> int | None:
    if start + 4 > len(data):
        return None
    length = struct.unpack_from(">H", data, start + 2)[0]
    parsed = pcap_tls.parse_x509(data[start : start + 4 + length])
    return start + parsed["der_length"] if parsed else None


def _elf_end(data: bytes, start: int) -> tuple[int, bool] | None:
    if start + 64 > len(data) or data[start + 4] not in (1, 2) or data[start + 5] not in (1, 2) or data[start + 6] != 1:
        return None
    endian = "<" if data[start + 5] == 1 else ">"
    if struct.unpack_from(endian + "H", data, start + 16)[0] > 4:
        return None
    if data[start + 4] == 1:
        shoff = struct.unpack_from(endian + "I", data, start + 32)[0]
        shentsize, shnum = struct.unpack_from(endian + "HH", data, start + 46)
        valid = shentsize == 40
    else:
        shoff = struct.unpack_from(endian + "Q", data, start + 40)[0]
        shentsize, shnum = struct.unpack_from(endian + "HH", data, start + 58)
        valid = shentsize == 64
    end = start + shoff + shnum * shentsize
    if valid and shoff and shnum and end <= len(data):
        return end, True
    return min(start + SCAN_WINDOW, len(data)), False


def _window(data: bytes, start: int) -> int:
    return min(start + SCAN_WINDOW, len(data))


def _check_ole(data: bytes, start: int) -> int | None:
    if start + 32 > len(data):
        return None
    byte_order, shift = struct.unpack_from("<HH", data, start + 28)
    return _window(data, start) if byte_order == 0xFFFE and shift in (9, 12) else None


def _check_class(data: bytes, start: int) -> int | None:
    if start + 10 > len(data):
        return None
    major = struct.unpack_from(">H", data, start + 6)[0]
    pool = struct.unpack_from(">H", data, start + 8)[0]
    return _window(data, start) if 45 <= major <= 70 and pool >= 2 else None


def _check_mp3(data: bytes, start: int) -> int | None:
    if start + 10 > len(data) or data[start + 3] not in (2, 3, 4) or data[start + 4] == 0xFF:
        return None
    if data[start + 5] & 0x0F or any(b & 0x80 for b in data[start + 6 : start + 10]):
        return None
    return _window(data, start)


def _check_flac(data: bytes, start: int) -> int | None:
    ok = start + 8 <= len(data) and data[start + 4] & 0x7F == 0 and data[start + 5 : start + 8] == b"\x00\x00\x22"
    return _window(data, start) if ok else None


def _check_rar(data: bytes, start: int) -> int | None:
    tail = data[start + 6 : start + 8]
    return _window(data, start) if tail[:1] == b"\x00" or tail == b"\x01\x00" else None


def _check_7z(data: bytes, start: int) -> int | None:
    if start + 32 > len(data) or data[start + 6] != 0 or not 1 <= data[start + 7] <= 4:
        return None
    if zlib.crc32(data[start + 12 : start + 32]) != struct.unpack_from("<I", data, start + 8)[0]:
        return None
    offset, size = struct.unpack_from("<QQ", data, start + 12)
    return min(start + 32 + offset + size, len(data))


def _check_pe(data: bytes, start: int) -> int | None:
    return pcap._validated_carve_end(data, start, "pe")


def _check_bmp(data: bytes, start: int) -> int | None:
    return pcap._validated_carve_end(data, start, "bmp")


def _check_gz(data: bytes, start: int) -> int | None:
    return pcap._validated_carve_end(data, start, "gz")


def _tuple(result: int | tuple[int, str] | tuple[int, bool] | None, bounded: bool) -> tuple[int, bool, str] | None:
    if result is None:
        return None
    if isinstance(result, int):
        return result, bounded, ""
    if isinstance(result[1], str):
        return result[0], bounded, result[1]
    return result[0], result[1], ""


_SIGNATURES: list[tuple[bytes, int, str, Callable | None, bool]] = [
    (b"\x89PNG\r\n\x1a\n", 0, "png", _png_end, True),
    (b"\xff\xd8\xff", 0, "jpg", _jpeg_end, True),
    (b"GIF87a", 0, "gif", _gif_end, True),
    (b"GIF89a", 0, "gif", _gif_end, True),
    (b"BM", 0, "bmp", _check_bmp, True),
    (b"RIFF", 0, "wav", lambda d, s: _riff_end(d, s, b"WAVE", b"fmt "), True),
    (b"RIFF", 0, "avi", lambda d, s: _riff_end(d, s, b"AVI ", None), True),
    (b"RIFF", 0, "webp", lambda d, s: _riff_end(d, s, b"WEBP", None), True),
    (b"%PDF-", 0, "pdf", _pdf_end, True),
    (b"PK\x03\x04", 0, "zip", _zip_info, True),
    (b"\x1f\x8b", 0, "gz", _check_gz, True),
    (b"BZh", 0, "bz2", None, True),
    (b"\xfd7zXZ\x00", 0, "xz", None, True),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", _check_7z, True),
    (b"Rar!\x1a\x07", 0, "rar", _check_rar, False),
    (b"ustar", 257, "tar", _tar_end, True),
    (b"SQLite format 3\x00", 0, "sqlite", _sqlite_end, True),
    (b"\x7fELF", 0, "elf", _elf_end, True),
    (b"MZ", 0, "pe", _check_pe, False),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole", _check_ole, False),
    (b"ID3", 0, "mp3", _check_mp3, False),
    (b"ftyp", 4, "mp4", _mp4_end, True),
    (b"OggS", 0, "ogg", _ogg_end, True),
    (b"fLaC", 0, "flac", _check_flac, False),
    (b"\xca\xfe\xba\xbe", 0, "class", _check_class, False),
    (b"\xd4\xc3\xb2\xa1", 0, "pcap", _pcap_end, True),
    (b"\xa1\xb2\xc3\xd4", 0, "pcap", _pcap_end, True),
    (b"\x4d\x3c\xb2\xa1", 0, "pcap", _pcap_end, True),
    (b"\xa1\xb2\x3c\x4d", 0, "pcap", _pcap_end, True),
    (b"\x0a\x0d\x0d\x0a", 0, "pcapng", _pcapng_end, True),
    (b"-----BEGIN ", 0, "pem", _pem_end, True),
    (b"\x30\x82", 0, "x509", _x509_end, True),
]


def _validate(
    data: bytes, start: int, kind: str, check: Callable | None, bounded: bool
) -> tuple[int, bool, str] | None:
    try:
        if kind == "bz2":
            if data[start + 4 : start + 10] != b"1AY&SY" or not 0x31 <= data[start + 3] <= 0x39:
                return None
            return _tuple(_inflate_end(data, start, bz2.BZ2Decompressor()), bounded)
        if kind == "xz":
            return _tuple(_inflate_end(data, start, lzma.LZMADecompressor(format=lzma.FORMAT_XZ)), bounded)
        return _tuple(check(data, start), bounded)
    except (struct.error, IndexError, ValueError, MemoryError):
        return None


def scan_signatures(data: bytes) -> list[dict]:
    hits: list[dict] = []
    for magic, back, kind, check, bounded in _SIGNATURES:
        found = 0
        position = data.find(magic)
        while position != -1 and found < MAX_HITS_PER_KIND:
            start = position - back
            if start >= 0:
                result = _validate(data, start, kind, check, bounded)
                if result is not None and result[0] > start:
                    hits.append({"kind": kind, "offset": start, "end": result[0], "subtype": result[2]})
                    found += 1
                    position = data.find(magic, max(position + len(magic), result[0] + back if result[1] else 0))
                    continue
            position = data.find(magic, position + 1)
    return hits


def validate_at(data: bytes, kind: str) -> bool:
    for magic, back, sig_kind, check, bounded in _SIGNATURES:
        if sig_kind == kind and data[back : back + len(magic)] == magic:
            return _validate(data, 0, kind, check, bounded) is not None
    return False


def sniff_body(body: bytes) -> dict | None:
    for magic, back, kind, check, bounded in _SIGNATURES:
        if back == 0 and body.startswith(magic):
            result = _validate(body, 0, kind, check, bounded)
            if result is not None:
                return {"kind": kind, "subtype": result[2]}
    return None


def _packet_at(dirs: list[dict], offset: int) -> int | None:
    for meta in dirs:
        if meta["start"] <= offset < meta["start"] + max(meta["length"], 1):
            layout = meta["layout"]
            if not layout:
                return None
            starts = [entry[0] for entry in layout]
            return layout[max(bisect.bisect_right(starts, offset) - 1, 0)][2]
    return None


def _name_from_http(message: dict, request_path: str | None) -> tuple[str, str | None]:
    disposition = message["headers"].get("content-disposition", "")
    found = _FILENAME_RE.search(disposition)
    name = ""
    if found:
        name = (found.group(1) or found.group(2) or "").strip()
    path = message["path"] or request_path
    if not name and path:
        name = path.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return clean_name(name), path


def _kind_from_content_type(content_type: str) -> str:
    main = content_type.split(";")[0].strip().lower()
    if main in _CONTENT_TYPE_KINDS:
        return _CONTENT_TYPE_KINDS[main]
    if main.startswith("text/"):
        return "text"
    return "data"


def _row(**fields: object) -> dict:
    base = {
        "kind": "data",
        "subtype": "",
        "name": "",
        "source": "scan",
        "stream": None,
        "packet": None,
        "offset": None,
        "content_type": None,
        "encoding": None,
        "url": None,
        "validated": False,
        "object": None,
        "count": 1,
        "note": None,
    }
    base.update(fields)
    return base


def _http_candidates(index: int, entry: dict) -> list[tuple[dict, bytes]]:
    out: list[tuple[dict, bytes]] = []
    data = entry["data"]
    dirs = entry.get("dirs") or []
    parsed = [iter_http_messages(data[meta["start"] : meta["start"] + meta["length"]]) for meta in dirs]
    paths = [m["path"] for messages in parsed for m in messages if m["direction"] == "request"]
    response_number = 0
    for meta, messages in zip(dirs, parsed, strict=True):
        for message in messages:
            request_path = None
            if message["direction"] == "response":
                request_path = paths[response_number] if response_number < len(paths) else None
                response_number += 1
            body = message["body"]
            if not body:
                continue
            raw_offset = meta["start"] + message["body_start"]
            content_type = message["headers"].get("content-type")
            decoded, encoding, note = decode_content(body, message["headers"].get("content-encoding", ""))
            if message["truncated"]:
                note = "; ".join(filter(None, [note, "body truncated in capture"]))
            sniffed = sniff_body(decoded)
            kind = sniffed["kind"] if sniffed else _kind_from_content_type(content_type or "")
            name, path = _name_from_http(message, request_path)
            host = message["headers"].get("host")
            row = _row(
                kind=kind,
                subtype=sniffed["subtype"] if sniffed else "",
                name=name,
                source="http_body",
                stream=index,
                packet=_packet_at(dirs, raw_offset),
                offset=raw_offset,
                content_type=content_type,
                encoding=encoding,
                url=f"{host}{path}" if host and path else path,
                validated=sniffed is not None,
                note=note,
            )
            out.append((row, decoded))
            for part_name, part, position in _multipart_files(content_type or "", decoded):
                part_sniffed = sniff_body(part)
                part_row = _row(
                    kind=part_sniffed["kind"] if part_sniffed else "data",
                    subtype=part_sniffed["subtype"] if part_sniffed else "",
                    name=part_name,
                    source="http_body",
                    stream=index,
                    packet=row["packet"] if encoding else _packet_at(dirs, raw_offset + position),
                    offset=None if encoding else raw_offset + position,
                    url=row["url"],
                    validated=part_sniffed is not None,
                    note="uploaded in a multipart form",
                )
                out.append((part_row, part))
    return out


def _multipart_files(content_type: str, body: bytes) -> list[tuple[str, bytes, int]]:
    found = _BOUNDARY_RE.search(content_type)
    if not content_type.lower().startswith("multipart/form-data") or found is None:
        return []
    marker = b"--" + found.group(1).encode("latin-1")
    parts: list[tuple[str, bytes, int]] = []
    start = body.find(marker)
    for _ in range(MAX_MULTIPART_PARTS):
        end = body.find(b"\r\n" + marker, start + len(marker)) if start != -1 else -1
        if end == -1:
            break
        head_end = body.find(b"\r\n\r\n", start, min(end, start + MAX_HEADER_BYTES))
        if head_end != -1:
            named = _FILENAME_RE.search(body[start:head_end].decode("utf-8", "replace"))
            name = clean_name((named.group(1) or named.group(2) or "").strip()) if named else ""
            if name:
                parts.append((name, body[head_end + 4 : end], head_end + 4))
        start = end + 2
    return parts


def add_extract(capture: pcap.Capture, data: bytes, name: str, source: str, parent: dict, note: str) -> dict:
    stored = capture.stats.setdefault("_files", [])
    sha = hashlib.sha256(data).hexdigest()
    for entry in stored:
        if entry["row"]["source"] == source and entry["row"]["sha256"] == sha:
            return entry["row"]
    sniffed = sniff_body(data)
    row = _row(
        kind=sniffed["kind"] if sniffed else "data",
        name=name,
        source=source,
        stream=parent["stream"],
        packet=parent["packet"],
        validated=True,
        note=note,
    )
    row.update(id=len(stored), sha256=sha, size=len(data))
    stored.append({"row": row, "data": data})
    return row


def _cert_name(subject: str, sha: str) -> str:
    for part in subject.split(", "):
        if part.startswith("CN=") and len(part) > 3:
            return (clean_name(part[3:]) or f"cert-{sha[:12]}") + ".cer"
    return f"cert-{sha[:12]}.cer"


def build_files(capture: pcap.Capture, streams: list[dict]) -> list[dict]:
    material = capture.stats.get("_stream_material") or []
    candidates: list[tuple[dict, bytes]] = []
    for obj in capture.stats.get("_objects") or []:
        stream = obj.get("stream")
        packet = obj.get("packet")
        if packet is None and stream is not None and stream < len(material):
            packet = _packet_at(material[stream].get("dirs") or [], obj["offset"])
        candidates.append(
            (
                _row(
                    kind=obj["kind"],
                    source="carve",
                    stream=stream,
                    packet=packet,
                    offset=obj["offset"],
                    validated=validate_at(obj["data"], obj["kind"]),
                    object=obj["index"],
                ),
                obj["data"],
            )
        )
    for index, entry in enumerate(material):
        if entry.get("tls_class") or index >= len(streams):
            continue
        if entry.get("l4") == "tcp":
            candidates.extend(_http_candidates(index, entry))
        data = entry["data"]
        for hit in scan_signatures(data):
            candidates.append(
                (
                    _row(
                        kind=hit["kind"],
                        subtype=hit["subtype"],
                        source="scan",
                        stream=index,
                        packet=_packet_at(entry.get("dirs") or [], hit["offset"]),
                        offset=hit["offset"],
                        validated=True,
                    ),
                    bytes(data[hit["offset"] : hit["end"]]),
                )
            )
    candidates.extend(capture.stats.get("_mail_files") or [])
    candidates.extend(capture.stats.get("_ftp_files") or [])
    for cert in capture.stats.get("_tls_certs") or []:
        info = cert["info"]
        candidates.append(
            (
                _row(
                    kind="x509",
                    name=_cert_name(info["subject"], info["sha256"]),
                    source="tls_cert",
                    stream=cert["stream"],
                    packet=cert.get("pkt"),
                    validated=True,
                    note=info["subject"] or None,
                ),
                cert["der"],
            )
        )
    merged: dict[tuple, tuple[dict, bytes]] = {}
    order: list[tuple] = []
    copies: dict[str, list[tuple]] = {}
    collapsed: set[tuple] = set()
    for row, data in candidates:
        if not data:
            continue
        sha = hashlib.sha256(data).hexdigest()
        row["sha256"] = sha
        row["size"] = len(data)
        key = (sha, None if row["source"] == "tls_cert" else row["stream"])
        existing = merged.get(key)
        if existing is None:
            same = copies.setdefault(sha, [])
            if key in collapsed:
                continue
            if row["source"] != "tls_cert" and len(same) >= MAX_COPIES:
                collapsed.add(key)
                merged[same[0]][0]["count"] += 1
                continue
            if len(order) >= MAX_FILES:
                capture.stats["files_capped"] = True
                continue
            merged[key] = (row, data)
            order.append(key)
            same.append(key)
            continue
        kept, _kept_data = existing
        if kept["source"] == "tls_cert":
            kept["count"] += 1
            continue
        if _SOURCE_RANK[row["source"]] < _SOURCE_RANK[kept["source"]]:
            row["count"] = kept["count"]
            row["object"] = row["object"] if row["object"] is not None else kept["object"]
            row["validated"] = row["validated"] or kept["validated"]
            merged[key] = (row, data)
        else:
            kept["object"] = kept["object"] if kept["object"] is not None else row["object"]
            kept["validated"] = kept["validated"] or row["validated"]
            kept["name"] = kept["name"] or row["name"]
    capture.stats.setdefault("files_capped", False)
    finals = [merged[key] for key in order]
    finals.sort(
        key=lambda item: (
            item[0]["stream"] is None,
            item[0]["stream"] if item[0]["stream"] is not None else 0,
            item[0]["offset"] if item[0]["offset"] is not None else -1,
            item[0]["sha256"],
        )
    )
    stored: list[dict] = []
    rows: list[dict] = []
    for number, (row, data) in enumerate(finals):
        row["id"] = number
        rows.append(row)
        stored.append({"row": row, "data": data})
    capture.stats["_files"] = stored
    return rows


def get_file(capture: pcap.Capture, file_id: int) -> tuple[dict, bytes]:
    stored = capture.stats.get("_files") or []
    if file_id < 0 or file_id >= len(stored):
        raise IndexError(f"unknown file {file_id}")
    entry = stored[file_id]
    return entry["row"], entry["data"]
