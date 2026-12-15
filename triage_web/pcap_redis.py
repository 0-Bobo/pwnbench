from __future__ import annotations

import base64
import binascii
import bisect
import os
import re

MAX_DEPTH = 8
MAX_ELEMENTS = 4096
MAX_NODES = 65536
MAX_BULK_BYTES = 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_ITEMS = int(os.environ.get("TRIAGE_PCAP_MAX_REDIS_ITEMS", "50000"))
MAX_COMMANDS = int(os.environ.get("TRIAGE_PCAP_MAX_REDIS_COMMANDS", "5000"))
MAX_KEYS = int(os.environ.get("TRIAGE_PCAP_MAX_REDIS_KEYS", "5000"))
MAX_MEMBERS = 10000
MAX_VALUE_BYTES = 1024 * 1024
MAX_CANDIDATES = 96
MAX_JOIN_BYTES = 64 * 1024
MAX_SESSIONS = 16
MAX_SHOWN_CHARS = 2000
MAX_SINGLE_VALUES = 200

KNOWN_COMMANDS = frozenset(
    {
        "SET",
        "GET",
        "SETEX",
        "PSETEX",
        "SETNX",
        "MSET",
        "MSETNX",
        "MGET",
        "APPEND",
        "SETRANGE",
        "GETRANGE",
        "GETSET",
        "GETDEL",
        "INCR",
        "DECR",
        "INCRBY",
        "DECRBY",
        "STRLEN",
        "DEL",
        "UNLINK",
        "EXISTS",
        "EXPIRE",
        "PEXPIRE",
        "TTL",
        "PTTL",
        "TYPE",
        "KEYS",
        "SCAN",
        "RENAME",
        "LPUSH",
        "RPUSH",
        "LPUSHX",
        "RPUSHX",
        "LPOP",
        "RPOP",
        "LRANGE",
        "LLEN",
        "LINDEX",
        "LSET",
        "HSET",
        "HMSET",
        "HSETNX",
        "HGET",
        "HGETALL",
        "HMGET",
        "HDEL",
        "SADD",
        "SREM",
        "SMEMBERS",
        "SISMEMBER",
        "ZADD",
        "ZRANGE",
        "ZREM",
        "PING",
        "ECHO",
        "AUTH",
        "SELECT",
        "INFO",
        "CONFIG",
        "CLIENT",
        "HELLO",
        "QUIT",
        "FLUSHALL",
        "FLUSHDB",
        "DBSIZE",
        "SAVE",
        "BGSAVE",
        "COMMAND",
        "PUBLISH",
        "SUBSCRIBE",
        "MULTI",
        "EXEC",
        "DISCARD",
        "WATCH",
        "EVAL",
        "SLAVEOF",
        "REPLICAOF",
        "MONITOR",
    }
)

_RESP_LEAD = b"*$+-:_"
_INT_RE = re.compile(rb"-?[0-9]{1,12}")
_SUFFIX_RE = re.compile(r"^(.*?)([0-9]+)$", re.DOTALL)
_HEX_RE = re.compile(rb"(?:[0-9a-fA-F]{2})+")


class _Incomplete(Exception):
    pass


class _Malformed(Exception):
    pass


def _line(data: bytes, pos: int) -> tuple[bytes, int]:
    end = data.find(b"\r\n", pos)
    if end < 0:
        if len(data) - pos > MAX_LINE_BYTES:
            raise _Malformed
        raise _Incomplete
    if end - pos > MAX_LINE_BYTES:
        raise _Malformed
    return data[pos:end], end + 2


def _number(raw: bytes) -> int:
    if not _INT_RE.fullmatch(raw):
        raise _Malformed
    return int(raw)


def _value(data: bytes, pos: int, depth: int, budget: list[int]) -> tuple[tuple, int]:
    if depth > MAX_DEPTH:
        raise _Malformed
    budget[0] -= 1
    if budget[0] < 0:
        raise _Malformed
    if pos >= len(data):
        raise _Incomplete
    lead = data[pos : pos + 1]
    if lead not in (b"+", b"-", b":", b"$", b"*", b"_"):
        raise _Malformed
    body, after = _line(data, pos + 1)
    if lead == b"_":
        return ("bulk", None), after
    if lead == b"+":
        return ("simple", body), after
    if lead == b"-":
        return ("error", body), after
    if lead == b":":
        return ("int", _number(body)), after
    count = _number(body)
    if lead == b"$":
        if count == -1:
            return ("bulk", None), after
        if count < 0 or count > MAX_BULK_BYTES:
            raise _Malformed
        end = after + count
        if len(data) < end + 2:
            if data[end : end + 2] not in (b"\r\n"[: len(data) - end] if len(data) > end else b"",):
                if len(data) > end:
                    raise _Malformed
            raise _Incomplete
        if data[end : end + 2] != b"\r\n":
            raise _Malformed
        return ("bulk", data[after:end]), end + 2
    if count == -1:
        return ("array", None), after
    if count < 0 or count > MAX_ELEMENTS:
        raise _Malformed
    elements = []
    cursor = after
    for _ in range(count):
        element, cursor = _value(data, cursor, depth + 1, budget)
        elements.append(element)
    return ("array", elements), cursor


def _inline(data: bytes, pos: int) -> tuple[tuple | None, int]:
    end = data.find(b"\n", pos)
    if end < 0:
        if len(data) - pos > MAX_LINE_BYTES:
            raise _Malformed
        raise _Incomplete
    if end - pos > MAX_LINE_BYTES:
        raise _Malformed
    raw = data[pos:end].rstrip(b"\r")
    if any(not (32 <= byte < 127 or byte == 9) for byte in raw):
        raise _Malformed
    tokens = raw.split()
    if not tokens:
        return None, end + 1
    if tokens[0].upper().decode("ascii") not in KNOWN_COMMANDS:
        raise _Malformed
    return ("inline", tokens), end + 1


def parse_resp(data: bytes, inline: bool = True) -> tuple[list[tuple[int, tuple]], str]:
    items: list[tuple[int, tuple]] = []
    pos = 0
    try:
        while pos < len(data):
            if len(items) >= MAX_ITEMS:
                raise _Malformed
            if data[pos : pos + 1] in (b"*", b"$", b"+", b"-", b":", b"_"):
                value, after = _value(data, pos, 0, [MAX_NODES])
            elif inline:
                value, after = _inline(data, pos)
            else:
                raise _Malformed
            if value is not None:
                items.append((pos, value))
            pos = after
    except _Incomplete:
        return items, "partial"
    except _Malformed:
        return items, "malformed"
    return items, "complete"


def _command_parts(value: tuple) -> list[bytes] | None:
    kind, payload = value
    if kind == "inline":
        return list(payload)
    if kind == "array" and payload:
        parts = []
        for element in payload:
            if element[0] != "bulk" or element[1] is None:
                return None
            parts.append(element[1])
        if parts[0] and parts[0].isalpha():
            return parts
    return None


def _show(raw: bytes) -> str:
    text = "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in raw[:MAX_SHOWN_CHARS])
    return text


def _show_reply(reply: tuple | None) -> str:
    if reply is None:
        return ""
    kind, payload = reply
    if kind == "simple":
        return "+" + _show(payload)
    if kind == "error":
        return "-" + _show(payload)
    if kind == "int":
        return f":{payload}"
    if kind == "bulk":
        return "(nil)" if payload is None else '"' + _show(payload[:200]) + '"'
    if kind == "array":
        return "(nil)" if payload is None else f"[{len(payload)} elements]"
    return ""


def _position(layout: list[tuple[int, int, int, float]], starts: list[int], offset: int) -> tuple[int | None, float]:
    index = bisect.bisect_right(starts, offset) - 1
    if index >= 0:
        return layout[index][2], layout[index][3]
    return None, 0.0


def _direction_commands(entry: dict, meta: dict) -> list[dict] | None:
    data = entry["data"][meta["start"] : meta["start"] + meta["length"]]
    if not data:
        return None
    on_default_port = 6379 in (meta["dport"], meta["sport"])
    items, status = parse_resp(data, inline=on_default_port)
    commands = []
    known = 0
    for offset, value in items:
        parts = _command_parts(value)
        if parts is None:
            continue
        name = parts[0].upper().decode("latin-1")
        if name in KNOWN_COMMANDS:
            known += 1
        commands.append({"offset": offset, "name": name, "args": parts[1:]})
    if not commands:
        return None
    if on_default_port:
        if status == "malformed" and not known:
            return None
    elif not known or any(value[0] == "inline" for _off, value in items):
        return None
    return commands


def _stream_commands(index: int, entry: dict) -> tuple[str, list[dict]] | None:
    if entry.get("tls_class") or entry.get("l4") != "tcp":
        return None
    dirs = sorted(entry.get("dirs") or [], key=lambda meta: 6379 not in (meta["dport"], meta["sport"]))
    for meta in dirs:
        commands = _direction_commands(entry, meta)
        if commands is None:
            continue
        other = next((m for m in entry["dirs"] if m is not meta), None)
        replies: list[tuple] = []
        if other is not None:
            reply_data = entry["data"][other["start"] : other["start"] + other["length"]]
            replies = [value for _off, value in parse_resp(reply_data, inline=False)[0]]
        layout = meta["layout"]
        starts = [item[0] for item in layout]
        for position, command in enumerate(commands):
            pkt, ts = _position(layout, starts, meta["start"] + command["offset"])
            command.update(
                {
                    "stream": index,
                    "packet": pkt,
                    "ts": ts,
                    "position": position,
                    "reply": replies[position] if position < len(replies) else None,
                }
            )
        return f"{meta['dst']}:{meta['dport']}", commands
    return None


def _accepted(command: dict) -> bool:
    reply = command["reply"]
    return reply is None or reply[0] != "error"


def _as_int(raw: bytes) -> int | None:
    try:
        return int(raw)
    except ValueError:
        return None


class _State:
    def __init__(self) -> None:
        self.entries: dict[bytes, dict] = {}
        self.clock = 0

    def _slot(self, key: bytes, kind: str) -> dict | None:
        entry = self.entries.get(key)
        if entry is not None and entry["type"] != kind:
            return None
        if entry is None:
            if len(self.entries) >= MAX_KEYS:
                return None
            empty = {"string": b"", "list": [], "hash": {}, "set": [], "zset": {}}[kind]
            entry = {"type": kind, "value": empty, "order": 0}
            self.entries[key] = entry
        self.clock += 1
        entry["order"] = self.clock
        return entry

    def put_string(self, key: bytes, value: bytes) -> None:
        old = self.entries.pop(key, None)
        entry = self._slot(key, "string")
        if entry is None:
            if old is not None:
                self.entries[key] = old
            return
        entry["value"] = value[:MAX_VALUE_BYTES]

    def apply(self, command: dict) -> None:
        name, args, reply = command["name"], command["args"], command["reply"]
        refused = reply is not None and (
            (reply[0] == "bulk" and reply[1] is None) or (reply[0] == "int" and reply[1] == 0 and name in _NX_ZERO)
        )
        if refused and name in _CONDITIONAL:
            return
        handler = _HANDLERS.get(name)
        if handler is not None:
            handler(self, args)


def _h_set(state: _State, args: list[bytes]) -> None:
    if len(args) >= 2:
        state.put_string(args[0], args[1])


def _h_setex(state: _State, args: list[bytes]) -> None:
    if len(args) >= 3:
        state.put_string(args[0], args[2])


def _h_mset(state: _State, args: list[bytes]) -> None:
    for index in range(0, len(args) - 1, 2):
        state.put_string(args[index], args[index + 1])


def _h_append(state: _State, args: list[bytes]) -> None:
    if len(args) >= 2:
        entry = state._slot(args[0], "string")
        if entry is not None:
            entry["value"] = (entry["value"] + args[1])[:MAX_VALUE_BYTES]


def _h_setrange(state: _State, args: list[bytes]) -> None:
    if len(args) < 3:
        return
    offset = _as_int(args[1])
    if offset is None or offset < 0 or offset + len(args[2]) > MAX_VALUE_BYTES:
        return
    entry = state._slot(args[0], "string")
    if entry is None:
        return
    current = entry["value"].ljust(offset, b"\x00")
    entry["value"] = current[:offset] + args[2] + current[offset + len(args[2]) :]


def _h_push(front: bool, only_existing: bool):
    def handler(state: _State, args: list[bytes]) -> None:
        if len(args) < 2 or (only_existing and args[0] not in state.entries):
            return
        entry = state._slot(args[0], "list")
        if entry is None:
            return
        for member in args[1:]:
            if len(entry["value"]) >= MAX_MEMBERS:
                break
            if front:
                entry["value"].insert(0, member)
            else:
                entry["value"].append(member)

    return handler


def _h_hset(state: _State, args: list[bytes]) -> None:
    if len(args) < 3:
        return
    entry = state._slot(args[0], "hash")
    if entry is None:
        return
    for index in range(1, len(args) - 1, 2):
        if len(entry["value"]) < MAX_MEMBERS or args[index] in entry["value"]:
            entry["value"][args[index]] = args[index + 1]


def _h_sadd(state: _State, args: list[bytes]) -> None:
    if len(args) < 2:
        return
    entry = state._slot(args[0], "set")
    if entry is None:
        return
    for member in args[1:]:
        if member not in entry["value"] and len(entry["value"]) < MAX_MEMBERS:
            entry["value"].append(member)


def _h_zadd(state: _State, args: list[bytes]) -> None:
    rest = args[1:]
    while rest and rest[0].upper() in (b"NX", b"XX", b"GT", b"LT", b"CH", b"INCR"):
        rest = rest[1:]
    if not args or len(rest) < 2:
        return
    entry = state._slot(args[0], "zset")
    if entry is None:
        return
    for index in range(0, len(rest) - 1, 2):
        if len(entry["value"]) < MAX_MEMBERS or rest[index + 1] in entry["value"]:
            entry["value"][rest[index + 1]] = rest[index]


def _h_del(state: _State, args: list[bytes]) -> None:
    for key in args:
        state.entries.pop(key, None)


def _h_flush(state: _State, args: list[bytes]) -> None:
    state.entries.clear()


def _h_rename(state: _State, args: list[bytes]) -> None:
    if len(args) >= 2 and args[0] in state.entries:
        entry = state.entries.pop(args[0])
        state.entries.pop(args[1], None)
        state.entries[args[1]] = entry


_NX_ZERO = frozenset({"SETNX", "HSETNX", "MSETNX"})
_CONDITIONAL = frozenset({"SET", "SETNX", "HSETNX", "MSETNX"})
_HANDLERS = {
    "SET": _h_set,
    "SETNX": _h_set,
    "GETSET": _h_set,
    "SETEX": _h_setex,
    "PSETEX": _h_setex,
    "MSET": _h_mset,
    "MSETNX": _h_mset,
    "APPEND": _h_append,
    "SETRANGE": _h_setrange,
    "LPUSH": _h_push(True, False),
    "RPUSH": _h_push(False, False),
    "LPUSHX": _h_push(True, True),
    "RPUSHX": _h_push(False, True),
    "HSET": _h_hset,
    "HMSET": _h_hset,
    "HSETNX": _h_hset,
    "SADD": _h_sadd,
    "ZADD": _h_zadd,
    "DEL": _h_del,
    "UNLINK": _h_del,
    "FLUSHALL": _h_flush,
    "FLUSHDB": _h_flush,
    "RENAME": _h_rename,
}


def _members(entry: dict) -> list[bytes]:
    kind, value = entry["type"], entry["value"]
    if kind == "string":
        return [value]
    if kind in ("list", "set"):
        return list(value)
    if kind == "hash":
        return list(value.values())
    return list(value)


def _display_value(entry: dict) -> str:
    kind, value = entry["type"], entry["value"]
    if kind == "string":
        return _show(value)
    if kind == "hash":
        return ", ".join(f"{_show(k)}={_show(v)}" for k, v in value.items())[:MAX_SHOWN_CHARS]
    if kind == "zset":
        return ", ".join(f"{_show(m)}:{_show(s)}" for m, s in value.items())[:MAX_SHOWN_CHARS]
    return ", ".join(_show(member) for member in value)[:MAX_SHOWN_CHARS]


def _decode_hex(value: bytes) -> bytes | None:
    if len(value) % 2 or not _HEX_RE.fullmatch(value):
        return None
    return bytes.fromhex(value.decode("ascii"))


def _decode_b64(value: bytes) -> bytes | None:
    if len(value) % 4 or not value:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


_DECODERS = (("", lambda v: v), ("hex-decoded", _decode_hex), ("base64-decoded", _decode_b64))


def _groups(state: _State) -> list[tuple[str, list[tuple[str, list[bytes]]]]]:
    strings = [(key, entry) for key, entry in state.entries.items() if entry["type"] == "string"]
    groups: list[tuple[str, list[tuple[str, list[bytes]]]]] = []
    prefixes: dict[str, list[tuple[int, bytes, dict]]] = {}
    for key, entry in strings:
        match = _SUFFIX_RE.match(key.decode("latin-1"))
        if match:
            prefixes.setdefault(match.group(1), []).append((int(match.group(2)), key, entry))
    for members in prefixes.values():
        if len(members) < 2:
            continue
        by_suffix = sorted(members, key=lambda item: (item[0], item[1]))
        by_arrival = sorted(members, key=lambda item: item[2]["order"])
        label = f"{len(members)} keys {_show(by_suffix[0][1])}..{_show(by_suffix[-1][1])}"
        groups.append(
            (
                label,
                [
                    ("suffix order", [item[2]["value"] for item in by_suffix]),
                    ("arrival order", [item[2]["value"] for item in by_arrival]),
                    ("reversed suffix order", [item[2]["value"] for item in reversed(by_suffix)]),
                ],
            )
        )
    if len(strings) >= 2:
        by_key = sorted(strings, key=lambda item: item[0])
        by_arrival = sorted(strings, key=lambda item: item[1]["order"])
        groups.append(
            (
                f"all {len(strings)} string keys",
                [
                    ("key order", [entry["value"] for _k, entry in by_key]),
                    ("arrival order", [entry["value"] for _k, entry in by_arrival]),
                ],
            )
        )
    for key, entry in state.entries.items():
        if entry["type"] == "string":
            continue
        values = _members(entry)
        if entry["type"] == "hash":
            fields = list(entry["value"].items())
            suffixes = [_SUFFIX_RE.match(field.decode("latin-1")) for field, _v in fields]
            if fields and all(suffixes):
                ranked = sorted(zip(suffixes, fields, strict=True), key=lambda item: int(item[0].group(2)))
                values = [item[1][1] for item in ranked]
        elif entry["type"] == "zset":
            scored = sorted(entry["value"].items(), key=lambda item: (_as_float(item[1]), item[0]))
            values = [member for member, _score in scored]
        groups.append(
            (f"{entry['type']} {_show(key)}", [("stored order", values), ("reversed order", list(reversed(values)))])
        )
    singles = [(key, entry["value"]) for key, entry in strings][:MAX_SINGLE_VALUES]
    for key, value in singles:
        groups.append((f"value of {_show(key)}", [("single value", [value])]))
    return groups


def _as_float(raw: bytes) -> float:
    try:
        return float(raw)
    except ValueError:
        return 0.0


def assemble(state: _State) -> list[dict]:
    seen: set[str] = set()
    candidates: list[dict] = []
    for label, orders in _groups(state):
        for decoder_label, decode in _DECODERS:
            for order_label, values in orders:
                decoded = [decode(value) for value in values]
                if any(piece is None for piece in decoded):
                    continue
                joined = b"".join(decoded)[:MAX_JOIN_BYTES]
                text = joined.decode("latin-1")
                if not text or text in seen:
                    continue
                seen.add(text)
                parts = [label, order_label] + ([decoder_label] if decoder_label else [])
                candidates.append({"text": text, "label": ", ".join(parts)})
                if len(candidates) >= MAX_CANDIDATES:
                    return candidates
    return candidates


def build_sessions(material: list[dict]) -> list[dict]:
    servers: dict[str, list[dict]] = {}
    for index, entry in enumerate(material):
        found = _stream_commands(index, entry)
        if found is None:
            continue
        server, commands = found
        if server not in servers and len(servers) >= MAX_SESSIONS:
            continue
        servers.setdefault(server, []).extend(commands)
    sessions = []
    for server, commands in servers.items():
        commands.sort(key=lambda c: (c["ts"], c["stream"], c["position"]))
        commands = commands[:MAX_COMMANDS]
        state = _State()
        for command in commands:
            if _accepted(command):
                state.apply(command)
        sessions.append(
            {
                "server": server,
                "streams": sorted({c["stream"] for c in commands}),
                "packet": min((c["packet"] for c in commands if c["packet"] is not None), default=None),
                "commands": [
                    {
                        "stream": c["stream"],
                        "packet": c["packet"],
                        "ts": c["ts"],
                        "command": " ".join([c["name"]] + [_show(arg) for arg in c["args"]])[:MAX_SHOWN_CHARS],
                        "reply": _show_reply(c["reply"]),
                        "accepted": _accepted(c),
                    }
                    for c in commands
                ],
                "keyspace": [
                    {"key": _show(key), "type": entry["type"], "value": _display_value(entry)}
                    for key, entry in state.entries.items()
                ],
                "_state": state,
            }
        )
    return sessions
