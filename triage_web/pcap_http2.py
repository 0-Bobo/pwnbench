from __future__ import annotations

import os

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

MAX_FRAME_BYTES = 1 << 24
MAX_HEADER_BLOCK_BYTES = 256 * 1024
MAX_HEADERS = 512
MAX_STRING_BYTES = 64 * 1024
MAX_TABLE_BYTES = 1 << 20
MAX_STREAMS = int(os.environ.get("TRIAGE_PCAP_MAX_H2_STREAMS", "2048"))
MAX_BODY_BYTES = 32 * 1024 * 1024

_STATIC = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
]

_CODE_LENGTHS = [
    13,
    23,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    24,
    30,
    28,
    28,
    30,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    30,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    28,
    6,
    10,
    10,
    12,
    13,
    6,
    8,
    11,
    10,
    10,
    8,
    11,
    8,
    6,
    6,
    6,
    5,
    5,
    5,
    6,
    6,
    6,
    6,
    6,
    6,
    6,
    7,
    8,
    15,
    6,
    12,
    10,
    13,
    6,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    7,
    8,
    7,
    8,
    13,
    19,
    13,
    14,
    6,
    15,
    5,
    6,
    5,
    6,
    5,
    6,
    6,
    6,
    5,
    7,
    7,
    6,
    6,
    6,
    5,
    6,
    7,
    6,
    5,
    5,
    6,
    7,
    7,
    7,
    7,
    7,
    15,
    11,
    14,
    13,
    28,
    20,
    22,
    20,
    20,
    22,
    22,
    22,
    23,
    22,
    23,
    23,
    23,
    23,
    23,
    24,
    23,
    24,
    24,
    22,
    23,
    24,
    23,
    23,
    23,
    23,
    21,
    22,
    23,
    22,
    23,
    23,
    24,
    22,
    21,
    20,
    22,
    22,
    23,
    23,
    21,
    23,
    22,
    22,
    24,
    21,
    22,
    23,
    23,
    21,
    21,
    22,
    21,
    23,
    22,
    23,
    23,
    20,
    22,
    22,
    22,
    23,
    22,
    22,
    23,
    26,
    26,
    20,
    19,
    22,
    23,
    22,
    25,
    26,
    26,
    26,
    27,
    27,
    26,
    24,
    25,
    19,
    21,
    26,
    27,
    27,
    26,
    27,
    24,
    21,
    21,
    26,
    26,
    28,
    27,
    27,
    27,
    20,
    24,
    20,
    21,
    22,
    21,
    21,
    23,
    22,
    22,
    25,
    25,
    24,
    24,
    26,
    23,
    26,
    27,
    26,
    26,
    27,
    27,
    27,
    27,
    27,
    28,
    27,
    27,
    27,
    27,
    27,
    26,
    30,
]


def _build_decoder() -> dict[tuple[int, int], int]:
    table: dict[tuple[int, int], int] = {}
    code = 0
    previous = 0
    for symbol in sorted(range(257), key=lambda s: (_CODE_LENGTHS[s], s)):
        code <<= _CODE_LENGTHS[symbol] - previous
        previous = _CODE_LENGTHS[symbol]
        table[(previous, code)] = symbol
        code += 1
    return table


_HUFFMAN = _build_decoder()


def huffman_decode(data: bytes) -> bytes:
    out = bytearray()
    code = 0
    length = 0
    for byte in data:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            symbol = _HUFFMAN.get((length, code))
            if symbol is not None:
                if symbol == 256:
                    raise ValueError("EOS inside a Huffman string")
                out.append(symbol)
                code = 0
                length = 0
            elif length > 30:
                raise ValueError("invalid Huffman code")
    if length > 7 or code != (1 << length) - 1:
        raise ValueError("invalid Huffman padding")
    return bytes(out)


class HpackDecoder:
    def __init__(self) -> None:
        self.dynamic: list[tuple[str, str]] = []
        self.size = 0
        self.limit = 4096

    def _integer(self, data: bytes, pos: int, prefix: int) -> tuple[int, int]:
        if pos >= len(data):  # pragma: no cover - defensive, _string guards first
            raise ValueError("truncated integer")
        mask = (1 << prefix) - 1
        value = data[pos] & mask
        pos += 1
        if value < mask:
            return value, pos
        shift = 0
        while True:
            if pos >= len(data) or shift > 28:
                raise ValueError("bad integer")
            byte = data[pos]
            pos += 1
            value += (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value, pos

    def _string(self, data: bytes, pos: int) -> tuple[str, int]:
        if pos >= len(data):
            raise ValueError("truncated string")
        huffman = bool(data[pos] & 0x80)
        length, pos = self._integer(data, pos, 7)
        if length > MAX_STRING_BYTES or pos + length > len(data):
            raise ValueError("bad string length")
        raw = data[pos : pos + length]
        return (huffman_decode(raw) if huffman else raw).decode("latin-1"), pos + length

    def _entry(self, index: int) -> tuple[str, str]:
        if index == 0:
            raise ValueError("index 0")
        if index <= len(_STATIC):
            return _STATIC[index - 1]
        index -= len(_STATIC) + 1
        if index >= len(self.dynamic):
            raise ValueError("index beyond the dynamic table")
        return self.dynamic[index]

    def _add(self, name: str, value: str) -> None:
        self.dynamic.insert(0, (name, value))
        self.size += len(name) + len(value) + 32
        self._evict()

    def _evict(self) -> None:
        while self.size > self.limit and self.dynamic:
            name, value = self.dynamic.pop()
            self.size -= len(name) + len(value) + 32

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        pos = 0
        while pos < len(block):
            if len(headers) >= MAX_HEADERS:
                raise ValueError("too many headers")
            first = block[pos]
            if first & 0x80:
                index, pos = self._integer(block, pos, 7)
                headers.append(self._entry(index))
            elif first & 0x20 and not first & 0x40:
                size, pos = self._integer(block, pos, 5)
                if size > MAX_TABLE_BYTES:
                    raise ValueError("table size update too large")
                self.limit = size
                self._evict()
            else:
                indexed = bool(first & 0x40)
                index, pos = self._integer(block, pos, 6 if indexed else 4)
                if index:
                    name = self._entry(index)[0]
                else:
                    name, pos = self._string(block, pos)
                value, pos = self._string(block, pos)
                headers.append((name, value))
                if indexed:
                    self._add(name, value)
        return headers


_REASONS = {
    200: "OK",
    201: "Created",
    204: "No Content",
    206: "Partial Content",
    301: "Moved Permanently",
    302: "Found",
    304: "Not Modified",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
_SKIP_RESPONSE = frozenset({"transfer-encoding", "connection", "keep-alive"})


def _clean(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ")


def _message(headers: list[tuple[str, str]], body: bytes, is_client: bool) -> bytes:
    pseudo = {name: value for name, value in headers if name.startswith(":")}
    plain = [(name, _clean(value)) for name, value in headers if not name.startswith(":")]
    if is_client:
        head = f"{_clean(pseudo.get(':method', 'GET'))} {_clean(pseudo.get(':path', '/'))} HTTP/1.1\r\n"
        if ":authority" in pseudo and not any(name == "host" for name, _ in plain):
            plain.insert(0, ("host", _clean(pseudo[":authority"])))
    else:
        status = pseudo.get(":status", "200")
        reason = _REASONS.get(int(status), "") if status.isdigit() else ""
        head = f"HTTP/1.1 {_clean(status)} {reason}".rstrip() + "\r\n"
        plain = [(n, v) for n, v in plain if n not in _SKIP_RESPONSE]
    if body and not any(name == "content-length" for name, _ in plain):
        plain.append(("content-length", str(len(body))))
    lines = "".join(f"{name}: {value}\r\n" for name, value in plain)
    return (head + lines + "\r\n").encode("latin-1", "replace") + body


def convert_direction(data: bytes, is_client: bool) -> tuple[list[tuple[int, bytes]], str | None]:
    pos = len(PREFACE) if is_client and data.startswith(PREFACE) else 0
    decoder = HpackDecoder()
    streams: dict[int, dict] = {}
    order: list[int] = []
    pending: dict | None = None
    note: str | None = None
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos : pos + 3], "big")
        ftype, flags = data[pos + 3], data[pos + 4]
        stream_id = int.from_bytes(data[pos + 5 : pos + 9], "big") & 0x7FFFFFFF
        if length > MAX_FRAME_BYTES:
            note = "oversized HTTP/2 frame"
            break
        if pos + 9 + length > len(data):
            break
        payload = data[pos + 9 : pos + 9 + length]
        frame_at = pos
        pos += 9 + length
        if ftype in (1, 9):
            fragment = payload
            if ftype == 1:
                if flags & 0x08:
                    if not fragment or fragment[0] > len(fragment) - 1:
                        note = "bad HTTP/2 padding"
                        break
                    fragment = fragment[1 : len(fragment) - fragment[0]]
                if flags & 0x20:
                    fragment = fragment[5:]
                pending = {"id": stream_id, "block": bytearray(), "end_stream": bool(flags & 1), "at": frame_at}
            elif pending is None:
                continue
            pending["block"] += fragment
            if len(pending["block"]) > MAX_HEADER_BLOCK_BYTES:
                note = "HTTP/2 header block too large"
                break
            if flags & 0x04:
                try:
                    headers = decoder.decode(bytes(pending["block"]))
                except ValueError as error:
                    note = f"HPACK decoding stopped: {error}"
                    break
                entry = streams.get(pending["id"])
                if entry is None:
                    if len(streams) >= MAX_STREAMS:
                        note = "HTTP/2 stream limit reached"
                        break
                    entry = streams[pending["id"]] = {"headers": None, "body": bytearray(), "at": pending["at"]}
                    order.append(pending["id"])
                if entry["headers"] is None and not dict(headers).get(":status", "2").startswith("1"):
                    entry["headers"] = headers
                pending = None
        elif ftype == 0:
            entry = streams.get(stream_id)
            if entry is None:
                continue
            body = payload
            if flags & 0x08 and body:
                if body[0] > len(body) - 1:
                    continue
                body = body[1 : len(body) - body[0]]
            if len(entry["body"]) + len(body) <= MAX_BODY_BYTES:
                entry["body"] += body
    messages = [
        (streams[sid]["at"], _message(streams[sid]["headers"], bytes(streams[sid]["body"]), is_client))
        for sid in order
        if streams[sid]["headers"] is not None
    ]
    return messages, note
