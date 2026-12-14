from __future__ import annotations

import os
import re

from triage_web import pcap_files

MAX_TRANSFERS = int(os.environ.get("TRIAGE_PCAP_MAX_FTP_TRANSFERS", "256"))
MAX_COMMANDS = 4096
MAX_LINE_BYTES = 4096
MAX_ARG_CHARS = 200
MAX_SESSIONS = 32

FTP_VERBS = frozenset(
    "USER PASS ACCT CWD CDUP XCUP PWD XPWD MKD XMKD RMD XRMD DELE RNFR RNTO TYPE MODE STRU PASV EPSV PORT EPRT "
    "LIST NLST MLSD MLST RETR STOR APPE STOU REST SIZE MDTM SYST FEAT OPTS AUTH PBSZ PROT QUIT NOOP HELP SITE ABOR "
    "STAT ALLO".split()
)
_UPLOAD = frozenset({"STOR", "STOU", "APPE"})
_DOWNLOAD = frozenset({"RETR"})
_LISTING = frozenset({"LIST", "NLST", "MLSD"})
_TRANSFER = _UPLOAD | _DOWNLOAD | _LISTING

_COMMAND_RE = re.compile(rb"^([A-Za-z]{3,4})(?: (.*))?$")
_REPLY_RE = re.compile(rb"^(\d{3})([ -])(.*)$")
_HOSTPORT_RE = re.compile(rb"(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})")
_EPSV_RE = re.compile(rb"\|\|\|(\d{1,5})\|")
_EPRT_RE = re.compile(rb"^\|(\d)\|([^|]{1,60})\|(\d{1,5})\|$")
_SIZE_FACT_RE = re.compile(r"(?:^|;)size=(\d+)(?:;|$)")
_EXT_ALIASES = {"jpeg": "jpg", "txt": "text", "htm": "html", "tgz": "gz", "exe": "pe", "dll": "pe", "cer": "x509"}
_MAGIC_KINDS = {"png", "jpg", "gif", "bmp", "webp", "pdf", "zip", "gz", "bz2", "xz", "7z", "rar", "sqlite", "elf", "pe"}
_EXT_KINDS = {ext.lstrip("."): kind for kind, ext in pcap_files.KIND_EXTENSIONS.items()}


def _text(raw: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "?" for b in raw[:MAX_ARG_CHARS])


def parse_commands(data: bytes) -> list[tuple[int, str, str]]:
    commands: list[tuple[int, str, str]] = []
    pos = 0
    while pos < len(data) and len(commands) < MAX_COMMANDS:
        end = data.find(b"\n", pos)
        stop = len(data) if end < 0 else end
        line = data[pos:stop].rstrip(b"\r")
        if len(line) > MAX_LINE_BYTES:
            break
        match = _COMMAND_RE.match(line)
        if match and match.group(1).upper().decode("ascii") in FTP_VERBS:
            commands.append((pos, match.group(1).upper().decode("ascii"), _text(match.group(2) or b"")))
        elif line.strip():
            return [] if not commands else commands
        pos = stop + 1
    return commands


def parse_replies(data: bytes) -> list[tuple[int, int, str]]:
    replies: list[tuple[int, int, str]] = []
    pos = 0
    open_code: bytes | None = None
    start = 0
    while pos < len(data) and len(replies) < MAX_COMMANDS:
        end = data.find(b"\n", pos)
        stop = len(data) if end < 0 else end
        line = data[pos:stop].rstrip(b"\r")
        if len(line) > MAX_LINE_BYTES:
            break
        match = _REPLY_RE.match(line)
        if open_code is None:
            if match:
                if match.group(2) == b"-":
                    open_code, start = match.group(1), pos
                else:
                    replies.append((pos, int(match.group(1)), _text(match.group(3))))
        elif match and match.group(1) == open_code and match.group(2) == b" ":
            replies.append((start, int(open_code), _text(match.group(3))))
            open_code = None
        pos = stop + 1
    return replies


def _slice(entry: dict, meta: dict) -> bytes:
    return entry["data"][meta["start"] : meta["start"] + meta["length"]]


def _control_candidate(entry: dict) -> tuple[dict, dict | None, list[tuple[int, str, str]]] | None:
    if entry.get("tls_class") or entry.get("l4") != "tcp":
        return None
    dirs = entry.get("dirs") or []
    for meta in dirs:
        data = _slice(entry, meta)
        if not data:
            continue
        commands = parse_commands(data)
        if commands:
            other = next((m for m in dirs if m is not meta), None)
            return meta, other, commands
    return None


def _command_packet(meta: dict, offset: int) -> int | None:
    return pcap_files._packet_at([meta], meta["start"] + offset)


def _pair(commands: list[tuple[int, str, str]], replies: list[tuple[int, int, str]]) -> list[dict]:
    if replies and replies[0][1] == 220:
        replies = replies[1:]
    cursor = 0
    paired = []
    for offset, verb, arg in commands:
        first = replies[cursor] if cursor < len(replies) else None
        final = first
        if first is not None:
            cursor += 1
            if 100 <= first[1] < 200 and cursor < len(replies):
                final = replies[cursor]
                cursor += 1
        paired.append(
            {
                "offset": offset,
                "verb": verb,
                "arg": arg,
                "first": first[1] if first else None,
                "code": final[1] if final else None,
                "text": final[2] if final else "",
            }
        )
    return paired


def _endpoint(command: dict, server_ip: str) -> tuple[str, int] | None:
    verb, arg, code = command["verb"], command["arg"], command["code"]
    raw = arg.encode("ascii", "replace")
    if verb == "PASV" and code == 227:
        match = _HOSTPORT_RE.search(command["text"].encode("ascii", "replace"))
        if match:
            parts = [int(g) for g in match.groups()]
            if max(parts) <= 255:
                return ".".join(map(str, parts[:4])), parts[4] * 256 + parts[5]
    if verb == "EPSV" and code == 229:
        match = _EPSV_RE.search(command["text"].encode("ascii", "replace"))
        if match and int(match.group(1)) <= 65535:
            return server_ip, int(match.group(1))
    if verb == "PORT" and code is not None and 200 <= code < 300:
        match = _HOSTPORT_RE.fullmatch(raw)
        if match:
            parts = [int(g) for g in match.groups()]
            if max(parts) <= 255:
                return ".".join(map(str, parts[:4])), parts[4] * 256 + parts[5]
    if verb == "EPRT" and code is not None and 200 <= code < 300:
        match = _EPRT_RE.match(raw)
        if match and int(match.group(3)) <= 65535:
            return match.group(2).decode("ascii", "replace"), int(match.group(3))
    return None


def _find_stream(
    material: list[dict], used: set[int], control: int, endpoint: tuple[str, int], server_ip: str, after: int | None
) -> int | None:
    ip, port = endpoint
    best: int | None = None
    for index, entry in enumerate(material):
        if index == control or index in used or entry.get("l4") != "tcp" or entry.get("tls_class"):
            continue
        if after is not None and entry.get("first_packet", 0) < after:
            continue
        for meta in entry.get("dirs") or []:
            if (meta["dport"] == port and meta["dst"] in (ip, server_ip)) or (
                meta["sport"] == port and meta["src"] in (ip, server_ip)
            ):
                if best is None or entry["first_packet"] < material[best]["first_packet"]:
                    best = index
                break
    return best


def _header_kind(data: bytes) -> str | None:
    for magic, back, kind, _check, _bounded in pcap_files._SIGNATURES:
        if back == 0 and data.startswith(magic):
            return kind
    return None


def _file_row(name: str, data: bytes) -> tuple[str, bool, bool, str | None]:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    ext_kind = _EXT_ALIASES.get(ext) or _EXT_KINDS.get(ext)
    header = _header_kind(data)
    valid = pcap_files.sniff_body(data) is not None
    if ext_kind in _MAGIC_KINDS and header != ext_kind:
        preview = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:16])
        return ext_kind, False, True, f"magic mismatch: .{ext} file has no {ext_kind} header, first bytes {preview!r}"
    if header is not None:
        if not valid:
            return header, False, True, f"{header} header present but the structure is invalid (truncated or corrupted)"
        return header, True, False, None
    return ext_kind or "data", False, False, None


def analyze_ftp(capture, streams: list[dict]) -> list[dict]:
    material = capture.stats.get("_stream_material") or []
    sessions: list[dict] = []
    files: list[tuple[dict, bytes]] = []
    used: set[int] = set()
    budget = MAX_TRANSFERS
    for index, entry in enumerate(material):
        if len(sessions) >= MAX_SESSIONS or index >= len(streams):
            break
        found = _control_candidate(entry)
        if found is None:
            continue
        client_dir, server_dir, commands = found
        replies = parse_replies(_slice(entry, server_dir)) if server_dir else []
        if not replies:
            continue
        paired = _pair(commands, replies)
        client_ip, server_ip = client_dir["src"], client_dir["dst"]
        session = {
            "control": index,
            "client": client_ip,
            "server": server_ip,
            "user": None,
            "transfers": [],
        }
        pending: tuple[str, int] | None = None
        listing_sizes: dict[str, int] = {}
        session_files: list[tuple[dict, bytes]] = []
        for command in paired:
            verb = command["verb"]
            if verb == "USER":
                session["user"] = command["arg"]
            endpoint = _endpoint(command, server_ip)
            if endpoint is not None:
                pending = endpoint
                continue
            if verb not in _TRANSFER or len(session["transfers"]) >= budget:
                continue
            first = command["first"]
            record = {"verb": verb, "name": command["arg"], "status": "ok", "bytes": None, "stream": None}
            session["transfers"].append(record)
            if first is not None and first >= 400:
                record["status"] = f"rejected ({first})"
                pending = None
                continue
            endpoint, pending = pending, None
            if endpoint is None:
                record["status"] = "no data connection announced"
                continue
            pkt = _command_packet(client_dir, command["offset"])
            data_index = _find_stream(material, used, index, endpoint, server_ip, pkt)
            if data_index is None:
                record["status"] = "no data connection captured"
                continue
            used.add(data_index)
            data_entry = material[data_index]
            want = client_ip if verb in _UPLOAD else server_ip
            metas = data_entry.get("dirs") or []
            meta = next((m for m in metas if m["src"] == want), None)
            if meta is None and metas:
                meta = max(metas, key=lambda m: m["length"])
            data = _slice(data_entry, meta) if meta else b""
            record.update({"bytes": len(data), "stream": data_index})
            if not data:
                continue
            packet = pcap_files._packet_at(metas, meta["start"])
            if verb in _LISTING:
                name = f"{verb.lower()}_listing.txt"
                row = pcap_files._row(
                    kind="text", name=name, source="ftp", stream=data_index, packet=packet, offset=0, validated=True
                )
                row.update(
                    {"direction": "listing", "control_stream": index, "command": f"{verb} {command['arg']}".strip()}
                )
                if verb == "MLSD":
                    for line in data.decode("latin-1").splitlines():
                        facts, _space, listed = line.partition(" ")
                        fact = _SIZE_FACT_RE.search(facts)
                        if fact and listed:
                            listing_sizes[listed.strip()] = int(fact.group(1))
                session_files.append((row, data))
                continue
            name = pcap_files.clean_name(command["arg"]) or "ftp_transfer"
            kind, validated, damaged, note = _file_row(name, data)
            row = pcap_files._row(
                kind=kind, name=name, source="ftp", stream=data_index, packet=packet, offset=0, validated=validated
            )
            row.update(
                {
                    "direction": "upload" if verb in _UPLOAD else "download",
                    "control_stream": index,
                    "command": f"{verb} {command['arg']}",
                }
            )
            if damaged:
                row["damaged"] = True
                record["damaged"] = True
            row["note"] = note
            session_files.append((row, data))
        for row, data in session_files:
            listed = listing_sizes.get(row["name"])
            if listed is not None and row["direction"] != "listing":
                extra = (
                    "size matches the directory listing"
                    if listed == len(data)
                    else f"listing says {listed} bytes, captured {len(data)}"
                )
                row["note"] = f"{row['note']}; {extra}" if row["note"] else extra
        budget -= len(session["transfers"])
        files.extend(session_files)
        sessions.append(session)
    capture.stats["_ftp"] = sessions
    capture.stats["_ftp_files"] = files
    return sessions
