from __future__ import annotations

import base64
import html
import os
import quopri
import re
from email.header import decode_header, make_header
from urllib.parse import unquote_to_bytes

from triage_web import pcap, pcap_files

MAX_MESSAGES = int(os.environ.get("TRIAGE_PCAP_MAX_MAIL_MESSAGES", "64"))
MAX_MESSAGE_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_MAIL_BYTES", str(8 * 1024 * 1024)))
MAX_PART_BYTES = pcap_files.MAX_DECODED_BYTES
MAX_DEPTH = 5
MAX_PARTS = 64
MAX_HEADER_BYTES = 64 * 1024
MAX_BOUNDARY_CHARS = 70
MAX_BODY_CHARS = 4000
MAX_FIELD_CHARS = 200
MAX_NOTES = 16

_DATA_RE = re.compile(rb"(?m)^DATA\r?\n")
_POP3_RE = re.compile(rb"(?m)^\+OK[^\r\n]*\r?\n(?=[A-Za-z][A-Za-z0-9-]{0,40}:[ \t])")
_IMAP_RE = re.compile(rb"(?m)^(?:\* \d+ FETCH |[A-Za-z0-9]+ APPEND )[^\r\n]*?\{(\d{1,9})\+?\}\r\n")
_TAG_RE = re.compile(r"<[^>]{0,2000}>")
_B64_JUNK_RE = re.compile(rb"[^A-Za-z0-9+/]")
_STUFF_RE = re.compile(rb"(?m)^\.\.")


def _fold(raw: bytes) -> tuple[list[tuple[str, str]], int]:
    head = raw[:MAX_HEADER_BYTES]
    ends = [i for i in (head.find(b"\r\n\r\n"), head.find(b"\n\n")) if i >= 0]
    if raw.startswith(b"\r\n"):
        return [], 2
    if raw.startswith(b"\n"):
        return [], 1
    if not ends:
        return [], -1
    end = min(ends)
    skip = 4 if raw[end : end + 4] == b"\r\n\r\n" else 2
    headers: list[tuple[str, str]] = []
    for line in head[:end].decode("latin-1").splitlines():
        if line[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
        elif ":" in line:
            name, _, value = line.partition(":")
            headers.append((name.strip().lower(), value.strip()))
    return headers, end + skip


def _header(headers: list[tuple[str, str]], name: str) -> str:
    return next((value for key, value in headers if key == name), "")


def _params(value: str) -> tuple[str, dict[str, str]]:
    pieces: list[str] = []
    current: list[str] = []
    quoted = False
    for ch in value:
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            pieces.append("".join(current))
            current = []
        else:
            current.append(ch)
    pieces.append("".join(current))
    params: dict[str, str] = {}
    for piece in pieces[1:]:
        key, sep, raw = piece.partition("=")
        if sep:
            params[key.strip().lower()] = raw.strip().strip('"')
    return pieces[0].strip().lower(), params


def _decode_words(value: str) -> str:
    try:
        return str(make_header(decode_header(value)))
    except (ValueError, LookupError, UnicodeError):
        return value


def _filename(disposition: tuple[str, dict], ctype: tuple[str, dict]) -> str:
    for params in (disposition[1], ctype[1]):
        starred = params.get("filename*") or params.get("name*")
        if starred and "''" in starred:
            charset, _, text = starred.partition("''")
            try:
                return unquote_to_bytes(text).decode(charset or "utf-8", errors="replace")
            except LookupError:
                return text
        plain = params.get("filename") or params.get("name")
        if plain:
            return _decode_words(plain)
    return ""


def _decode_transfer(body: bytes, encoding: str) -> tuple[bytes, str | None]:
    if encoding == "base64":
        cleaned = _B64_JUNK_RE.sub(b"", body)
        if len(cleaned) % 4 == 1:
            cleaned = cleaned[:-1]
        cleaned += b"=" * (-len(cleaned) % 4)
        return base64.b64decode(cleaned), "base64"
    if encoding == "quoted-printable":
        return quopri.decodestring(body), "quoted-printable"
    return body, None


def _text(data: bytes, charset: str) -> str:
    try:
        return data.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


class _Walk:
    def __init__(self) -> None:
        self.parts = 0
        self.texts: list[str] = []
        self.html: list[str] = []
        self.attachments: list[dict] = []
        self.notes: list[str] = []

    def note(self, text: str) -> None:
        if len(self.notes) < MAX_NOTES:
            self.notes.append(text)


def _split_multipart(body: bytes, boundary: str) -> list[bytes]:
    delimiter = re.compile(rb"(?m)^--" + re.escape(boundary.encode("latin-1")) + rb"(--)?[ \t]*\r?$")
    marks = list(delimiter.finditer(body))
    parts: list[bytes] = []
    for current, following in zip(marks, [*marks[1:], None], strict=True):
        if current.group(1):
            break
        start = body.find(b"\n", current.end()) + 1 if current.end() < len(body) else len(body)
        end = following.start() if following else len(body)
        chunk = body[start:end]
        parts.append(chunk[:-2] if chunk.endswith(b"\r\n") else chunk[:-1] if chunk.endswith(b"\n") else chunk)
        if len(parts) >= MAX_PARTS:
            break
    return parts


def _walk(raw: bytes, depth: int, walk: _Walk) -> None:
    if depth > MAX_DEPTH:
        walk.note(f"nesting deeper than {MAX_DEPTH} levels skipped")
        return
    headers, body_start = _fold(raw)
    if body_start < 0:
        return
    body = raw[body_start:]
    ctype = _params(_header(headers, "content-type") or "text/plain")
    disposition = _params(_header(headers, "content-disposition"))
    main, _, sub = ctype[0].partition("/")
    if main == "multipart":
        boundary = ctype[1].get("boundary", "")
        if not boundary or len(boundary) > MAX_BOUNDARY_CHARS:
            return
        for part in _split_multipart(body, boundary):
            if walk.parts >= MAX_PARTS:
                walk.note(f"more than {MAX_PARTS} parts, remainder skipped")
                return
            _walk(part, depth + 1, walk)
        return
    if main == "message" and sub == "rfc822":
        _walk(body, depth + 1, walk)
        return
    walk.parts += 1
    name = _filename(disposition, ctype)
    label = name or ctype[0]
    if len(body) > MAX_PART_BYTES * 2:
        walk.note(f"part {label!r} skipped: exceeds {MAX_PART_BYTES} bytes")
        return
    data, encoding = _decode_transfer(body, _header(headers, "content-transfer-encoding").strip().lower())
    if len(data) > MAX_PART_BYTES:
        walk.note(f"part {label!r} skipped: exceeds {MAX_PART_BYTES} bytes")
        return
    attachment = bool(name) or disposition[0] == "attachment" or main not in ("text", "")
    if not attachment and main == "text":
        text = _text(data, ctype[1].get("charset", ""))
        (walk.html if sub == "html" else walk.texts).append(text)
        return
    walk.attachments.append({"name": name, "data": data, "content_type": ctype[0], "encoding": encoding})


def _unstuff(raw: bytes) -> bytes:
    return _STUFF_RE.sub(b".", raw)


def _smtp_messages(data: bytes) -> list[tuple[int, bytes, str]]:
    found: list[tuple[int, bytes, str]] = []
    pos = 0
    while len(found) < MAX_MESSAGES:
        match = _DATA_RE.search(data, pos)
        if not match:
            break
        end = data.find(b"\r\n.\r\n", match.end() - 2)
        stop = len(data) if end < 0 else end + 2
        found.append((match.end(), _unstuff(data[match.end() : stop]), "smtp"))
        if end < 0:
            break
        pos = end + 5
    return found


def _pop3_messages(data: bytes) -> list[tuple[int, bytes, str]]:
    found: list[tuple[int, bytes, str]] = []
    pos = 0
    while len(found) < MAX_MESSAGES:
        match = _POP3_RE.search(data, pos)
        if not match:
            break
        end = data.find(b"\r\n.\r\n", match.end() - 2)
        stop = len(data) if end < 0 else end + 2
        found.append((match.end(), _unstuff(data[match.end() : stop]), "pop3"))
        pos = stop if end < 0 else end + 5
    return found


def _imap_messages(data: bytes) -> list[tuple[int, bytes, str]]:
    found: list[tuple[int, bytes, str]] = []
    pos = 0
    while len(found) < MAX_MESSAGES:
        match = _IMAP_RE.search(data, pos)
        if not match:
            break
        size = int(match.group(1))
        pos = match.end() + min(size, len(data))
        if size > MAX_MESSAGE_BYTES:
            found.append((match.end(), b"", "imap:oversize"))
        else:
            found.append((match.end(), data[match.end() : match.end() + size], "imap"))
    return found


def _field(headers: list[tuple[str, str]], name: str) -> str:
    return _decode_words(_header(headers, name))[:MAX_FIELD_CHARS]


def _body_text(walk: _Walk) -> str:
    texts = [t.strip() for t in walk.texts if t.strip()]
    if not texts:
        texts = [_TAG_RE.sub(" ", html.unescape(t)).strip() for t in walk.html]
        texts = [re.sub(r"[ \t]+", " ", t) for t in texts if t]
    body = "\n\n".join(texts).replace("\r\n", "\n").replace("\r", "\n")
    return body if len(body) <= MAX_BODY_CHARS else body[:MAX_BODY_CHARS] + "…"


def analyze_mail(capture: pcap.Capture, streams: list[dict]) -> list[dict]:
    material = capture.stats.get("_stream_material") or []
    findings: list[dict] = []
    files: list[tuple[dict, bytes]] = []
    total = 0
    for index, entry in enumerate(material):
        if entry.get("tls_class") or entry.get("l4") != "tcp" or index >= len(streams):
            continue
        data = entry["data"]
        dirs = entry.get("dirs") or []
        for meta in dirs:
            chunk = data[meta["start"] : meta["start"] + meta["length"]]
            candidates: list[tuple[int, bytes, str]] = []
            if b"DATA" in chunk:
                candidates += _smtp_messages(chunk)
            if b"+OK" in chunk:
                candidates += _pop3_messages(chunk)
            if b" FETCH " in chunk or b" APPEND " in chunk:
                candidates += _imap_messages(chunk)
            for offset, raw, protocol in candidates:
                if total >= MAX_MESSAGES:
                    break
                location = {
                    "stream": index,
                    "packet": pcap_files._packet_at(dirs, meta["start"] + offset),
                }
                if protocol.endswith(":oversize") or len(raw) > MAX_MESSAGE_BYTES:
                    findings.append(_note(location, f"message skipped: exceeds {MAX_MESSAGE_BYTES} bytes"))
                    continue
                total += 1
                _message(raw, protocol.split(":")[0], location, meta["start"] + offset, findings, files)
    capture.stats["_mail_files"] = files
    return findings


def _note(location: dict, text: str) -> dict:
    return {
        "strategy": "mail_note",
        "value": text,
        "detail": None,
        "location": location,
        "confidence": "shape-only",
        "count": 1,
    }


def _message(
    raw: bytes, protocol: str, location: dict, offset: int, findings: list[dict], files: list[tuple[dict, bytes]]
) -> None:
    headers, _ = _fold(raw)
    walk = _Walk()
    _walk(raw, 0, walk)
    subject = _field(headers, "subject")
    sender = _field(headers, "from")
    recipient = _field(headers, "to")
    summary = f"Subject: {subject} | From: {sender} | To: {recipient} | {protocol.upper()}"
    body = _body_text(walk)
    if body:
        findings.append(
            {
                "strategy": "mail_body",
                "value": body,
                "detail": summary,
                "location": location,
                "confidence": "shape-only",
                "count": 1,
            }
        )
    for text in walk.notes:
        findings.append(_note(location, text))
    for item in walk.attachments:
        sniffed = pcap_files.sniff_body(item["data"])
        magic = pcap._magic_kind(item["data"])
        files.append(
            (
                pcap_files._row(
                    kind=sniffed["kind"]
                    if sniffed
                    else magic or pcap_files._kind_from_content_type(item["content_type"]),
                    subtype=sniffed["subtype"] if sniffed else "",
                    name=pcap_files.clean_name(item["name"]),
                    source="mail",
                    stream=location["stream"],
                    packet=location["packet"],
                    offset=offset,
                    content_type=item["content_type"],
                    encoding=item["encoding"],
                    validated=sniffed is not None,
                    note=f"{protocol.upper()} attachment: {subject or 'no subject'} "
                    f"(from {sender or '?'} to {recipient or '?'})",
                ),
                item["data"],
            )
        )
