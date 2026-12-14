from __future__ import annotations

import ipaddress
import os
import re
import re._parser as _sre
import time
from collections.abc import Callable

from triage_web import pcap

MAX_EXPR_CHARS = 512
MAX_TOKENS = 256
MAX_DEPTH = 32
MAX_REGEX_CHARS = 128
MAX_MATCH_BYTES = 64 * 1024
MAX_PAGE = 1000
MAX_DETAIL_BYTES = 16 * 1024
MAX_FOLLOW_BYTES = int(os.environ.get("TRIAGE_PCAP_MAX_FOLLOW_BYTES", str(1024 * 1024)))
EVAL_SECONDS = float(os.environ.get("TRIAGE_PCAP_FILTER_SECONDS", "5"))
MAX_INFO_CHARS = 120

_WORD_RE = re.compile(r"[A-Za-z0-9_./:*\-]+")
_METHOD_RE = re.compile(rb"^([A-Z]{3,10}) (\S{1,2048}) HTTP/1\.[01]\r?\n")
_HOST_RE = re.compile(rb"\r?\nHost:[ \t]*([^\r\n]{1,255})", re.IGNORECASE)
_SMTP_START = (b"EHLO ", b"HELO ", b"MAIL FROM", b"RCPT TO", b"DATA\r", b"STARTTLS", b"RSET", b"QUIT")
_HTTP_START = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"HTTP/1.")
_PORT_PROTOS = {
    25: "smtp",
    587: "smtp",
    2525: "smtp",
    110: "pop3",
    143: "imap",
    80: "http",
    8080: "http",
    21: "ftp",
    20: "ftp",
    23: "telnet",
    445: "smb",
}
_DISPLAY_ORDER = (
    "arp",
    "dns",
    "http",
    "tls",
    "smtp",
    "pop3",
    "imap",
    "ftp",
    "telnet",
    "smb",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "ipv6",
    "ip",
    "eth",
)
_PROTOCOLS = frozenset((*_DISPLAY_ORDER, "frame", "data"))
_KEYWORDS = {"and", "or", "not", "contains", "icontains", "matches"}
_OPS = {"==", "!=", "<", ">", "<=", ">="}
_TEXT_OPS = {"contains", "icontains", "matches"}


class FilterError(ValueError):
    pass


def _tokenize(text: str) -> list[tuple[str, object, int]]:
    if len(text) > MAX_EXPR_CHARS:
        raise FilterError(f"filter is too long (max {MAX_EXPR_CHARS} characters)")
    tokens: list[tuple[str, object, int]] = []
    pos = 0
    while pos < len(text):
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if len(tokens) >= MAX_TOKENS:
            raise FilterError(f"filter has too many terms (max {MAX_TOKENS})")
        two = text[pos : pos + 2]
        if ch in "()":
            tokens.append((ch, ch, pos))
            pos += 1
        elif two in ("==", "!=", "<=", ">="):
            tokens.append(("op", two, pos))
            pos += 2
        elif two in ("&&", "||"):
            tokens.append(("word", "and" if two == "&&" else "or", pos))
            pos += 2
        elif ch in "<>":
            tokens.append(("op", ch, pos))
            pos += 1
        elif ch == "!":
            tokens.append(("word", "not", pos))
            pos += 1
        elif ch == '"':
            value, pos = _read_string(text, pos)
            tokens.append(("str", value, pos))
        else:
            match = _WORD_RE.match(text, pos)
            if not match:
                raise FilterError(f"unexpected character {ch!r} at position {pos}")
            word = match.group(0)
            pos = match.end()
            if word == "hex" and text[pos : pos + 1] == '"':
                value, pos = _read_string(text, pos)
                tokens.append(("hex", _parse_hex(value), pos))
            else:
                tokens.append(("word", word, match.start()))
    return tokens


def _read_string(text: str, pos: int) -> tuple[str, int]:
    out: list[str] = []
    i = pos + 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and text[i + 1 : i + 2] == '"':
            out.append('"')
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise FilterError("unterminated string literal")


def _parse_hex(text: str) -> bytes:
    cleaned = text.replace(":", "").replace(" ", "")
    if not cleaned or len(cleaned) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise FilterError(f"invalid hex bytes {text!r}")
    return bytes.fromhex(cleaned)


def _walk_regex(items: object, inside_repeat: bool) -> None:
    for op, av in items:
        if op in (_sre.GROUPREF, _sre.GROUPREF_EXISTS):
            raise FilterError("regex backreferences are not allowed")
        repeat = op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT)
        if repeat:
            _low, high, sub = av
            if inside_repeat and high > 1:
                raise FilterError("regex has a nested quantifier")
            _walk_regex(sub, inside_repeat or high > 1)
        elif op is _sre.BRANCH:
            if inside_repeat:
                raise FilterError("regex has a nested quantifier")
            for branch in av[1]:
                _walk_regex(branch, inside_repeat)
        elif op is _sre.SUBPATTERN:
            _walk_regex(av[3], inside_repeat)
        elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
            _walk_regex(av[1], inside_repeat)


def _compile_regex(pattern: str, as_bytes: bool) -> re.Pattern:
    if len(pattern) > MAX_REGEX_CHARS:
        raise FilterError(f"regex too long (max {MAX_REGEX_CHARS} characters)")
    try:
        _walk_regex(_sre.parse(pattern), False)
        return re.compile(pattern.encode("utf-8") if as_bytes else pattern)
    except (re.error, RecursionError, OverflowError) as exc:
        raise FilterError(f"invalid regex: {exc}") from exc


class _Ctx:
    def __init__(self, rec: dict, packet: pcap.Packet, linktype: int) -> None:
        self.rec = rec
        self.packet = packet
        self.linktype = linktype
        self._frame: dict | bool | None = False

    def dissected(self) -> dict | None:
        if self._frame is False:
            self._frame = pcap.dissect_packet(self.packet, self.linktype)
        return self._frame

    def payload(self) -> bytes | None:
        frame = self.dissected()
        if frame is None or frame["l4"] in ("none",):
            return None
        return frame["payload"]


def _ints(*keys: str, l4: str | None = None) -> Callable[[_Ctx], list]:
    def get(ctx: _Ctx) -> list:
        rec = ctx.rec
        if l4 is not None and rec["l4"] != l4:
            return []
        return [rec[k] for k in keys if rec[k] is not None]

    return get


def _l3(keys: tuple[str, ...], version: str) -> Callable[[_Ctx], list]:
    def get(ctx: _Ctx) -> list:
        rec = ctx.rec
        if rec["l3"] != version:
            return []
        return [rec[k] for k in keys]

    return get


def _seq(key: str) -> Callable[[_Ctx], list]:
    return lambda ctx: list(ctx.rec[key])


def _scalar(key: str) -> Callable[[_Ctx], list]:
    return lambda ctx: [] if ctx.rec[key] is None else [ctx.rec[key]]


def _stream(l4: str) -> Callable[[_Ctx], list]:
    return lambda ctx: [ctx.rec["stream"]] if ctx.rec["stream"] is not None and ctx.rec["l4"] == l4 else []


_FIELDS: dict[str, tuple[str, Callable[[_Ctx], list]]] = {
    "frame.number": ("int", _ints("no")),
    "frame.len": ("int", _ints("length")),
    "eth.addr": ("mac", _ints("eth_src", "eth_dst")),
    "eth.src": ("mac", _ints("eth_src")),
    "eth.dst": ("mac", _ints("eth_dst")),
    "ip.addr": ("ip", _l3(("src", "dst"), "ipv4")),
    "ip.src": ("ip", _l3(("src",), "ipv4")),
    "ip.dst": ("ip", _l3(("dst",), "ipv4")),
    "ipv6.addr": ("ip", _l3(("src", "dst"), "ipv6")),
    "ipv6.src": ("ip", _l3(("src",), "ipv6")),
    "ipv6.dst": ("ip", _l3(("dst",), "ipv6")),
    "tcp.port": ("int", _ints("sport", "dport", l4="tcp")),
    "tcp.srcport": ("int", _ints("sport", l4="tcp")),
    "tcp.dstport": ("int", _ints("dport", l4="tcp")),
    "udp.port": ("int", _ints("sport", "dport", l4="udp")),
    "udp.srcport": ("int", _ints("sport", l4="udp")),
    "udp.dstport": ("int", _ints("dport", l4="udp")),
    "tcp.stream": ("int", _stream("tcp")),
    "udp.stream": ("int", _stream("udp")),
    "dns.qry.name": ("str", _seq("dns")),
    "http.request.method": ("str", _scalar("http_method")),
    "http.request.uri": ("str", _scalar("http_uri")),
    "http.request.host": ("str", _scalar("http_host")),
    "http.host": ("str", _scalar("http_host")),
    "tls.handshake.extensions_server_name": ("str", _scalar("sni")),
}
_BYTES_FIELDS = {"frame", "data", "tcp", "udp"}


def _payload_of(name: str, ctx: _Ctx) -> bytes | None:
    if name == "frame":
        return ctx.packet.data
    plain = ctx.rec.get("plain")
    if plain is not None and name in ("data", "tcp"):
        return plain
    payload = ctx.payload()
    if payload is None:
        return None
    if name == "data":
        return payload
    return payload if ctx.rec["l4"] == name else None


def _has_proto(name: str, ctx: _Ctx) -> bool:
    return name in ctx.rec["protos"]


def _int_value(token: tuple, field: str) -> int:
    kind, value, _ = token
    if kind == "word":
        try:
            return int(str(value), 0)
        except ValueError:
            pass
    raise FilterError(f"expected an integer value for {field!r}")


def _text_value(token: tuple, field: str) -> str:
    kind, value, _ = token
    if kind in ("str", "word") and value not in _KEYWORDS:
        return str(value)
    raise FilterError(f"expected a string value for {field!r}")


def _compare(op: str, left: int, right: int) -> bool:
    if op == "==":
        return left == right
    if op == "<":
        return left < right
    if op == ">":
        return left > right
    if op == "<=":
        return left <= right
    return left >= right


class _Parser:
    def __init__(self, tokens: list[tuple[str, object, int]]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> tuple | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> tuple:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def keyword(self, *names: str) -> bool:
        token = self.peek()
        return token is not None and token[0] == "word" and str(token[1]).lower() in names

    def parse(self) -> Callable[[_Ctx], bool]:
        node = self.parse_or(0)
        token = self.peek()
        if token is not None:
            raise FilterError(f"unexpected {token[1]!r} at position {token[2]}")
        return node

    def parse_or(self, depth: int) -> Callable[[_Ctx], bool]:
        node = self.parse_and(depth)
        while self.keyword("or"):
            self.take()
            right = self.parse_and(depth)
            node = (lambda a, b: lambda ctx: a(ctx) or b(ctx))(node, right)
        return node

    def parse_and(self, depth: int) -> Callable[[_Ctx], bool]:
        node = self.parse_not(depth)
        while self.keyword("and"):
            self.take()
            right = self.parse_not(depth)
            node = (lambda a, b: lambda ctx: a(ctx) and b(ctx))(node, right)
        return node

    def parse_not(self, depth: int) -> Callable[[_Ctx], bool]:
        if depth > MAX_DEPTH:
            raise FilterError(f"filter is nested too deep (max {MAX_DEPTH})")
        if self.keyword("not"):
            self.take()
            inner = self.parse_not(depth + 1)
            return lambda ctx: not inner(ctx)
        return self.parse_primary(depth)

    def parse_primary(self, depth: int) -> Callable[[_Ctx], bool]:
        token = self.peek()
        if token is None:
            raise FilterError("unexpected end of expression")
        if token[0] == "(":
            self.take()
            inner = self.parse_or(depth + 1)
            closing = self.peek()
            if closing is None or closing[0] != ")":
                raise FilterError("unbalanced parentheses")
            self.take()
            return inner
        if token[0] != "word" or str(token[1]).lower() in _KEYWORDS:
            raise FilterError(f"unexpected {token[1]!r} at position {token[2]}")
        self.take()
        return self.parse_field(str(token[1]).lower())

    def parse_field(self, name: str) -> Callable[[_Ctx], bool]:
        known = name in _FIELDS or name in _BYTES_FIELDS or name in _PROTOCOLS
        if not known:
            raise FilterError(f"unknown field {name!r}")
        op_token = self.peek()
        is_op = op_token is not None and (
            op_token[0] == "op" or (op_token[0] == "word" and str(op_token[1]).lower() in _TEXT_OPS)
        )
        if not is_op:
            return self.presence(name)
        self.take()
        op = str(op_token[1]).lower()
        value = self.peek()
        if value is None or value[0] in ("(", ")", "op") or (value[0] == "word" and value[1] in _KEYWORDS):
            raise FilterError(f"expected a value after {op!r}")
        self.take()
        if name in _BYTES_FIELDS:
            return self.bytes_test(name, op, value)
        if name in _PROTOCOLS:
            raise FilterError(f"protocol {name!r} takes no comparison")
        kind, getter = _FIELDS[name]
        if kind == "int":
            return self.int_test(name, op, value, getter)
        if kind == "ip":
            return self.ip_test(name, op, value, getter)
        if kind == "mac":
            return self.mac_test(name, op, value, getter)
        return self.str_test(name, op, value, getter)

    def presence(self, name: str) -> Callable[[_Ctx], bool]:
        if name in _FIELDS:
            getter = _FIELDS[name][1]
            return lambda ctx: bool(getter(ctx))
        if name == "frame":
            return lambda ctx: True
        if name == "data":
            return lambda ctx: bool(_payload_of("data", ctx))
        return lambda ctx: _has_proto(name, ctx)

    def int_test(self, name: str, op: str, token: tuple, getter: Callable) -> Callable[[_Ctx], bool]:
        if op in _TEXT_OPS:
            raise FilterError(f"{op!r} needs a string or bytes field, {name!r} is a number")
        target = _int_value(token, name)
        if op == "!=":
            return lambda ctx: all(v != target for v in getter(ctx)) and bool(getter(ctx))
        return lambda ctx: any(_compare(op, v, target) for v in getter(ctx))

    def ip_test(self, name: str, op: str, token: tuple, getter: Callable) -> Callable[[_Ctx], bool]:
        if op not in ("==", "!="):
            raise FilterError(f"{op!r} needs a string or bytes field, {name!r} is an address")
        text = _text_value(token, name)
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise FilterError(f"{token[1]!r} is not a valid address or network") from exc

        def inside(value: str) -> bool:
            addr = ipaddress.ip_address(value)
            return addr.version == net.version and addr in net

        if op == "==":
            return lambda ctx: any(inside(v) for v in getter(ctx))
        return lambda ctx: bool(getter(ctx)) and not any(inside(v) for v in getter(ctx))

    def mac_test(self, name: str, op: str, token: tuple, getter: Callable) -> Callable[[_Ctx], bool]:
        if op not in ("==", "!="):
            raise FilterError(f"{op!r} needs a string or bytes field, {name!r} is an address")
        target = _text_value(token, name).lower().replace("-", ":")
        if op == "==":
            return lambda ctx: target in getter(ctx)
        return lambda ctx: bool(getter(ctx)) and target not in getter(ctx)

    def str_test(self, name: str, op: str, token: tuple, getter: Callable) -> Callable[[_Ctx], bool]:
        if op in ("<", ">", "<=", ">="):
            raise FilterError(f"{op!r} is not valid for the text field {name!r}")
        text = _text_value(token, name)
        if op == "matches":
            regex = _compile_regex(text, False)
            return lambda ctx: any(regex.search(v[:MAX_MATCH_BYTES]) for v in getter(ctx))
        if op == "contains":
            return lambda ctx: any(text in v for v in getter(ctx))
        if op == "icontains":
            lowered = text.lower()
            return lambda ctx: any(lowered in v.lower() for v in getter(ctx))
        if op == "==":
            return lambda ctx: text in getter(ctx)
        return lambda ctx: bool(getter(ctx)) and text not in getter(ctx)

    def bytes_test(self, name: str, op: str, token: tuple) -> Callable[[_Ctx], bool]:
        if op not in _TEXT_OPS:
            raise FilterError(f"{name!r} supports contains, icontains and matches, not {op!r}")
        kind, value, _ = token
        if op == "matches":
            if kind != "str":
                raise FilterError("matches needs a quoted regex")
            regex = _compile_regex(str(value), True)
            return lambda ctx: _search(regex, _payload_of(name, ctx))
        if kind == "hex":
            needle = value
        elif kind == "str":
            needle = str(value).encode("utf-8")
        elif kind == "word" and ":" in str(value):
            needle = _parse_hex(str(value))
        else:
            raise FilterError('expected a quoted string or hex bytes (aa:bb or hex"aabb")')
        if not needle:
            raise FilterError("an empty search string matches nothing useful")
        if op == "icontains":
            lowered = needle.lower()
            return lambda ctx: _icontains(lowered, _payload_of(name, ctx))
        return lambda ctx: (data := _payload_of(name, ctx)) is not None and needle in data


def _search(regex: re.Pattern, data: bytes | None) -> bool:
    return data is not None and regex.search(data[:MAX_MATCH_BYTES]) is not None


def _icontains(lowered: bytes, data: bytes | None) -> bool:
    return data is not None and lowered in data.lower()


def compile_filter(text: str) -> Callable[[_Ctx], bool] | None:
    if not text or not text.strip():
        return None
    return _Parser(_tokenize(text)).parse()


def _printable(raw: bytes, limit: int = MAX_INFO_CHARS) -> str:
    line = raw.split(b"\n", 1)[0].rstrip(b"\r")[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in line)


def _protocols(frame: dict | None, payload: bytes, dns_names: list[str], sni: str | None) -> set[str]:
    protos = {"frame", "eth"}
    if frame is None:
        return protos
    l3 = frame["l3"]
    if l3 == "arp":
        protos.add("arp")
        return protos
    if l3 == "ipv4":
        protos.add("ip")
    elif l3 == "ipv6":
        protos.add("ipv6")
    l4 = frame["l4"]
    if l4 in ("tcp", "udp"):
        protos.add(l4)
    note = frame.get("proto_note") or ""
    if note == "ip proto 1":
        protos.add("icmp")
    elif note == "ip proto 58":
        protos.add("icmpv6")
    if l4 not in ("tcp", "udp") or not payload:
        return protos
    ports = (frame["sport"], frame["dport"])
    if 53 in ports and (dns_names or l4 == "udp"):
        protos.add("dns")
    for port in ports:
        label = _PORT_PROTOS.get(port)
        if label:
            protos.add(label)
    if l4 == "tcp":
        if payload.startswith(_SMTP_START):
            protos.add("smtp")
        if payload.startswith(_HTTP_START):
            protos.add("http")
        if pcap._tls_record_head(payload) or 443 in ports or 8443 in ports or sni:
            protos.add("tls")
    return protos


def _tcp_flags_info(frame: dict, payload: bytes) -> str:
    marks = [name for name, on in (("SYN", frame["flags_syn"]), ("FIN", frame["flags_fin"])) if on]
    tail = f" [{','.join(marks)}]" if marks else ""
    return f"{frame['sport']} → {frame['dport']}{tail} Len={len(payload)}"


def _info(frame: dict | None, protos: set[str], payload: bytes, dns_names: list[str], sni: str | None) -> str:
    if frame is None:
        return ""
    if "arp" in protos:
        arp = frame["arp"]
        if arp["oper"] == 1:
            return f"Who has {frame['dst']}? Tell {frame['src']}"
        return f"{frame['src']} is at {':'.join(arp['sha'][i : i + 2] for i in range(0, 12, 2))}"
    if "dns" in protos and dns_names:
        return f"Standard query {dns_names[0]}"
    if "icmp" in protos or "icmpv6" in protos:
        return f"ICMP type {payload[0] if payload else 0}"
    if "tls" in protos and sni:
        return f"Client Hello (SNI={sni})"
    if payload and any(p in protos for p in ("http", "smtp", "pop3", "imap", "ftp", "telnet")):
        return _printable(payload)
    if frame["l4"] == "tcp":
        return _tcp_flags_info(frame, payload)
    if frame["l4"] == "udp":
        return f"{frame['sport']} → {frame['dport']} Len={len(payload)}"
    return frame.get("proto_note") or ""


def _dns_names(frame: dict, payload: bytes) -> list[str]:
    if frame["l4"] not in ("udp", "tcp") or 53 not in (frame["sport"], frame["dport"]) or not payload:
        return []
    body = payload[2:] if frame["l4"] == "tcp" else payload
    message = pcap.parse_dns_message(body)
    if not message:
        return []
    return [q["name"] for q in message["questions"]][:16]


def _http_facts(payload: bytes) -> tuple[str | None, str | None, str | None]:
    head = payload[:4096]
    match = _METHOD_RE.match(head)
    if not match:
        return None, None, None
    host = _HOST_RE.search(head)
    return (
        match.group(1).decode("latin-1"),
        match.group(2).decode("latin-1"),
        host.group(1).decode("latin-1").strip() if host else None,
    )


def _record(pkt: pcap.Packet, frame: dict | None, stream: int | None) -> dict:
    payload = frame["payload"] if frame and frame["l4"] != "none" else b""
    names = _dns_names(frame, payload) if frame else []
    sni = pcap._client_hello_sni(payload) if frame and frame["l4"] == "tcp" else None
    protos = _protocols(frame, payload, names, sni)
    method, uri, host = _http_facts(payload) if "http" in protos else (None, None, None)
    display = next((name for name in _DISPLAY_ORDER if name in protos), "frame" if frame is None else "eth")
    if frame is None:
        src = dst = ""
    elif frame["l3"] in ("ipv4", "ipv6", "arp"):
        src, dst = frame["src"], frame["dst"]
    else:
        src, dst = frame.get("mac_src") or "", frame.get("mac_dst") or ""
    return {
        "no": pkt.index + 1,
        "ts": pkt.ts,
        "src": src,
        "dst": dst,
        "proto": display,
        "length": pkt.orig_len,
        "info": _info(frame, protos, payload, names, sni),
        "stream": stream,
        "protos": frozenset(protos),
        "l3": frame["l3"] if frame else None,
        "l4": frame["l4"] if frame else None,
        "sport": frame["sport"] if frame else None,
        "dport": frame["dport"] if frame else None,
        "eth_src": frame.get("mac_src") if frame else None,
        "eth_dst": frame.get("mac_dst") if frame else None,
        "dns": names,
        "http_method": method,
        "http_uri": uri,
        "http_host": host,
        "sni": sni,
    }


def index_capture(capture: pcap.Capture, streams: list[dict]) -> None:
    flow_ids: dict[tuple, int] = {}
    rows: list[dict] = []
    for pkt in capture.packets:
        frame = pcap.dissect_packet(pkt, capture.linktype)
        stream = None
        if frame is not None and frame["l4"] in ("tcp", "udp"):
            fwd = (frame["src"], frame["sport"], frame["dst"], frame["dport"])
            rev = (frame["dst"], frame["dport"], frame["src"], frame["sport"])
            key = tuple(sorted([fwd, rev]))
            if key not in flow_ids and len(flow_ids) < len(streams):
                flow_ids[key] = len(flow_ids)
            stream = flow_ids.get(key)
        rows.append(_record(pkt, frame, stream))
    _apply_decrypted(capture, rows)
    capture.stats["_pkt_index"] = rows


def _apply_decrypted(capture: pcap.Capture, rows: list[dict]) -> None:
    for entry in capture.stats.get("_stream_material") or []:
        if not entry.get("decrypted"):
            continue
        for meta in entry["dirs"]:
            for start, length, pkt, _ts in meta["layout"]:
                if pkt is None or not length or pkt >= len(rows):
                    continue
                rec = rows[pkt]
                chunk = entry["data"][start : start + length]
                rec["plain"] = rec["plain"] + chunk if rec.get("plain") else chunk
                method, uri, host = _http_facts(chunk)
                if method and rec["http_method"] is None:
                    rec["http_method"], rec["http_uri"], rec["http_host"] = method, uri, host
                    rec["protos"] = rec["protos"] | {"http"}
                    rec["proto"] = "http"
                    rec["info"] = f"{method} {uri} (decrypted)"


def _public(rec: dict) -> dict:
    return {
        "no": rec["no"],
        "time": rec["ts"],
        "src": rec["src"],
        "dst": rec["dst"],
        "proto": rec["proto"],
        "length": rec["length"],
        "info": rec["info"],
        "stream": rec["stream"],
    }


def query_packets(capture: pcap.Capture, expression: str, offset: int, limit: int) -> dict:
    node = compile_filter(expression)
    offset = max(0, offset)
    limit = min(max(1, limit), MAX_PAGE)
    index = capture.stats.get("_pkt_index") or []
    rows: list[dict] = []
    matched = 0
    deadline = time.monotonic() + EVAL_SECONDS
    for rec in index:
        if node is not None:
            if time.monotonic() > deadline:
                raise FilterError(f"filter exceeded the {EVAL_SECONDS:g}s time budget")
            if not node(_Ctx(rec, capture.packets[rec["no"] - 1], capture.linktype)):
                continue
        if offset <= matched < offset + limit:
            rows.append(_public(rec))
        matched += 1
    return {"total": len(index), "matched": matched, "offset": offset, "limit": limit, "rows": rows}


def _record_for(capture: pcap.Capture, number: int) -> dict:
    index = capture.stats.get("_pkt_index") or []
    if number < 1 or number > len(index):
        raise IndexError(f"unknown frame {number}")
    return index[number - 1]


def packet_detail(capture: pcap.Capture, number: int) -> dict:
    rec = _record_for(capture, number)
    data = capture.packets[number - 1].data
    shown = data[:MAX_DETAIL_BYTES]
    lines = []
    for offset in range(0, len(shown), 16):
        chunk = shown[offset : offset + 16]
        lines.append(
            {
                "offset": offset,
                "hex": " ".join(f"{b:02x}" for b in chunk),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
            }
        )
    return {
        "no": number,
        "length": rec["length"],
        "captured": len(data),
        "truncated": len(data) > len(shown),
        "lines": lines,
        "stream": rec["stream"],
        "summary": _public(rec),
    }


def follow_stream(capture: pcap.Capture, number: int) -> dict | None:
    rec = _record_for(capture, number)
    stream = rec["stream"]
    material = capture.stats.get("_stream_material") or []
    if stream is None or stream >= len(material):
        return None
    entry = material[stream]
    data = entry["data"]
    events: list[tuple[int, int, int, int]] = []
    for direction, meta in enumerate(entry["dirs"]):
        for start, length, pkt, _ts in meta["layout"]:
            events.append((pkt, start, direction, length))
    events.sort()
    segments: list[dict] = []
    remaining = MAX_FOLLOW_BYTES
    truncated = False
    for _pkt, start, direction, length in events:
        if remaining <= 0:
            truncated = True
            break
        take = min(length, remaining)
        if take < length:
            truncated = True
        text = data[start : start + take].decode("latin-1")
        remaining -= take
        if segments and segments[-1]["direction"] == direction:
            segments[-1]["text"] += text
        else:
            segments.append({"direction": direction, "text": text})
    return {
        "stream": stream,
        "proto": entry["proto"],
        "endpoints": [f"{m['src']}:{m['sport']} → {m['dst']}:{m['dport']}" for m in entry["dirs"]],
        "segments": segments,
        "truncated": truncated,
        "bytes": entry["bytes"],
    }
