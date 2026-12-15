from __future__ import annotations

import bisect
import hashlib
import hmac
import os
import re
import struct

from triage_web import pcap, pcap_http2, pcap_tls

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

MAX_KEYLOG_LINES = int(os.environ.get("TRIAGE_PCAP_MAX_KEYLOG_LINES", "20000"))
MAX_DECRYPT_RECORDS = int(os.environ.get("TRIAGE_PCAP_MAX_DECRYPT_RECORDS", "100000"))
MAX_WALK_RECORDS = 200000
MAX_SECRET_BYTES = 64

LABELS_13 = (
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
)
LABELS = frozenset((*LABELS_13, "CLIENT_RANDOM"))
_RANDOM_RE = re.compile(r"[0-9a-fA-F]{64}")
_HEX_RE = re.compile(rf"(?:[0-9a-fA-F]{{2}}){{1,{MAX_SECRET_BYTES}}}")

_SUITES_13 = {0x1301: ("sha256", 16, False), 0x1302: ("sha384", 32, False), 0x1303: ("sha256", 32, True)}
_SUITES_12: dict[int, tuple[str, int, str, int]] = {}
for _ids, _spec in (
    ((0x009C, 0x009E, 0xC02B, 0xC02F), ("gcm", 16, "sha256", 0)),
    ((0x009D, 0x009F, 0xC02C, 0xC030), ("gcm", 32, "sha384", 0)),
    ((0xCCA8, 0xCCA9, 0xCCAA), ("chacha", 32, "sha256", 0)),
    ((0x002F, 0x0033, 0xC009, 0xC013), ("cbc", 16, "sha256", 20)),
    ((0x0035, 0x0039, 0xC00A, 0xC014), ("cbc", 32, "sha256", 20)),
    ((0x003C, 0x0067, 0xC023, 0xC027), ("cbc", 16, "sha256", 32)),
    ((0x003D, 0x006B), ("cbc", 32, "sha256", 32)),
    ((0xC024, 0xC028), ("cbc", 32, "sha384", 48)),
):
    for _id in _ids:
        _SUITES_12[_id] = _spec
_HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAC_DIGEST = {20: hashlib.sha1, 32: hashlib.sha256, 48: hashlib.sha384}


def parse_keylog(text: str) -> dict[str, dict[str, bytes]]:
    parsed: dict[str, dict[str, bytes]] = {}
    for number, line in enumerate(text.splitlines()):
        if number >= MAX_KEYLOG_LINES:
            break
        parts = line.split()
        if len(parts) != 3 or parts[0] not in LABELS:
            continue
        if not _RANDOM_RE.fullmatch(parts[1]) or not _HEX_RE.fullmatch(parts[2]):
            continue
        parsed.setdefault(parts[1].lower(), {})[parts[0]] = bytes.fromhex(parts[2])
    return parsed


def _hkdf_expand(secret: bytes, info: bytes, length: int, digest: str) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), digest).digest()
        out += block
        counter += 1
    return out[:length]


def expand_label(secret: bytes, label: str, context: bytes, length: int, digest: str) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return _hkdf_expand(secret, info, length, digest)


def _prf(secret: bytes, label: bytes, seed: bytes, length: int, digest: str) -> bytes:
    seed = label + seed
    out = b""
    chain = seed
    while len(out) < length:
        chain = hmac.new(secret, chain, digest).digest()
        out += hmac.new(secret, chain + seed, digest).digest()
    return out[:length]


def _walk(data: bytes) -> list[tuple[int, int, bytes, bytes]]:
    records = []
    pos = 0
    while pos + 5 <= len(data) and len(records) < MAX_WALK_RECORDS:
        rtype = data[pos]
        length = struct.unpack_from(">H", data, pos + 3)[0]
        if not (
            20 <= rtype <= 24 and data[pos + 1] == 3 and data[pos + 2] <= 4 and length <= pcap_tls.MAX_RECORD_BYTES
        ):
            break
        if pos + 5 + length > len(data):
            break
        records.append((pos, rtype, data[pos : pos + 5], data[pos + 5 : pos + 5 + length]))
        pos += 5 + length
    return records


def _first_handshake(records: list[tuple[int, int, bytes, bytes]], want: int) -> bytes | None:
    joined = b""
    for _pos, rtype, _header, payload in records:
        if rtype != 22:
            break
        joined += payload
        if len(joined) > pcap_tls.MAX_HANDSHAKE_BYTES:
            return None
    cursor = 0
    while cursor + 4 <= len(joined):
        length = int.from_bytes(joined[cursor + 1 : cursor + 4], "big")
        if cursor + 4 + length > len(joined):
            return None
        if joined[cursor] == want:
            return joined[cursor + 4 : cursor + 4 + length]
        cursor += 4 + length
    return None


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_DECRYPT_RECORDS
        self.hit = False

    def take(self) -> bool:
        if self.left <= 0:
            self.hit = True
            return False
        self.left -= 1
        return True


def _aead(key: bytes, chacha: bool):
    return ChaCha20Poly1305(key) if chacha else AESGCM(key)


def _xor_nonce(iv: bytes, seq: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, seq.to_bytes(len(iv), "big"), strict=True))


def _open13(
    keys: tuple[bytes, bytes], chacha: bool, seq: int, header: bytes, payload: bytes
) -> tuple[int, bytes] | None:
    try:
        inner = _aead(keys[0], chacha).decrypt(_xor_nonce(keys[1], seq), payload, header)
    except Exception:
        return None
    inner = inner.rstrip(b"\x00")
    if not inner:
        return None
    return inner[-1], inner[:-1]


def _has_finished(message: bytes) -> bool:
    cursor = 0
    while cursor + 4 <= len(message):
        if message[cursor] == 20:
            return True
        cursor += 4 + int.from_bytes(message[cursor + 1 : cursor + 4], "big")
    return False


def _decrypt13(
    records: list[tuple[int, int, bytes, bytes]],
    secrets: dict[str, bytes],
    suite: int,
    is_client: bool,
    budget: _Budget,
) -> tuple[list[tuple[int, bytes]], str | None]:
    digest, key_len, chacha = _SUITES_13[suite]
    side = "CLIENT" if is_client else "SERVER"

    def derive(label: str) -> tuple[bytes, bytes] | None:
        secret = secrets.get(label)
        if secret is None:
            return None
        return expand_label(secret, "key", b"", key_len, digest), expand_label(secret, "iv", b"", 12, digest)

    hs_keys = derive(f"{side}_HANDSHAKE_TRAFFIC_SECRET")
    app_keys = derive(f"{side}_TRAFFIC_SECRET_0")
    if hs_keys is None and app_keys is None:
        return [], "no key for this direction in the key log"
    phase = "hs"
    seq = 0
    chunks: list[tuple[int, bytes]] = []
    for pos, rtype, header, payload in records:
        if rtype != 23:
            continue
        if not budget.take():
            return chunks, "record limit reached"
        if phase == "hs":
            if hs_keys is not None:
                opened = _open13(hs_keys, chacha, seq, header, payload)
                if opened is not None:
                    seq += 1
                    if opened[0] == 22 and _has_finished(opened[1]):
                        phase, seq = "app", 0
                    continue
            if app_keys is not None:
                opened = _open13(app_keys, chacha, 0, header, payload)
                if opened is not None:
                    phase, seq = "app", 1
                    kind, plain = opened
                    if kind == 23:
                        chunks.append((pos, plain))
                    elif kind == 21:
                        return chunks, None
                    continue
            if hs_keys is not None:
                return chunks, "a handshake record failed authentication"
            continue
        if app_keys is None:
            return chunks, "the key log has no application traffic secret for this direction"
        opened = _open13(app_keys, chacha, seq, header, payload)
        if opened is None:
            return chunks, "a record failed authentication (wrong key or key update)"
        seq += 1
        kind, plain = opened
        if kind == 23:
            chunks.append((pos, plain))
        elif kind == 21:
            break
    return chunks, None


def _key_block_12(master: bytes, client_random: bytes, server_random: bytes, suite: int) -> dict[str, bytes]:
    kind, key_len, prf_digest, mac_len = _SUITES_12[suite]
    seed = server_random + client_random
    if kind == "gcm":
        raw = _prf(master, b"key expansion", seed, 2 * key_len + 8, prf_digest)
        return {
            "client_key": raw[:key_len],
            "server_key": raw[key_len : 2 * key_len],
            "client_iv": raw[2 * key_len : 2 * key_len + 4],
            "server_iv": raw[2 * key_len + 4 :],
        }
    if kind == "chacha":
        raw = _prf(master, b"key expansion", seed, 2 * 32 + 2 * 12, prf_digest)
        return {"client_key": raw[:32], "server_key": raw[32:64], "client_iv": raw[64:76], "server_iv": raw[76:88]}
    raw = _prf(master, b"key expansion", seed, 2 * mac_len + 2 * key_len + 32, prf_digest)
    return {
        "client_mac": raw[:mac_len],
        "server_mac": raw[mac_len : 2 * mac_len],
        "client_key": raw[2 * mac_len : 2 * mac_len + key_len],
        "server_key": raw[2 * mac_len + key_len : 2 * mac_len + 2 * key_len],
    }


def _open12(block: dict[str, bytes], suite: int, side: str, seq: int, header: bytes, payload: bytes) -> bytes | None:
    kind, _key_len, _prf_digest, mac_len = _SUITES_12[suite]
    key = block[f"{side}_key"]
    try:
        if kind == "gcm":
            if len(payload) < 8 + 16:
                return None
            aad = struct.pack(">Q", seq) + header[:3] + struct.pack(">H", len(payload) - 24)
            return AESGCM(key).decrypt(block[f"{side}_iv"] + payload[:8], payload[8:], aad)
        if kind == "chacha":
            if len(payload) < 16:
                return None
            aad = struct.pack(">Q", seq) + header[:3] + struct.pack(">H", len(payload) - 16)
            return ChaCha20Poly1305(key).decrypt(_xor_nonce(block[f"{side}_iv"], seq), payload, aad)
        if len(payload) < 32 or len(payload) % 16:
            return None
        decryptor = Cipher(algorithms.AES(key), modes.CBC(payload[:16])).decryptor()
        plain = decryptor.update(payload[16:]) + decryptor.finalize()
        pad = plain[-1]
        if pad + 1 + mac_len > len(plain) or plain[-pad - 1 :] != bytes([pad]) * (pad + 1):
            return None
        body = plain[: len(plain) - pad - 1]
        data, mac = body[:-mac_len], body[-mac_len:]
        aad = struct.pack(">Q", seq) + header[:3] + struct.pack(">H", len(data))
        expected = hmac.new(block[f"{side}_mac"], aad + data, _MAC_DIGEST[mac_len]).digest()
        return data if hmac.compare_digest(mac, expected) else None
    except Exception:
        return None


def _decrypt12(
    records: list[tuple[int, int, bytes, bytes]],
    block: dict[str, bytes],
    suite: int,
    is_client: bool,
    budget: _Budget,
) -> tuple[list[tuple[int, bytes]], str | None]:
    side = "client" if is_client else "server"
    chunks: list[tuple[int, bytes]] = []
    encrypted = False
    seq = 0
    for pos, rtype, header, payload in records:
        if not encrypted:
            encrypted = rtype == 20
            continue
        if not budget.take():
            return chunks, "record limit reached"
        plain = _open12(block, suite, side, seq, header, payload)
        if plain is None:
            return chunks, "a record failed authentication (wrong key)"
        seq += 1
        if rtype == 23:
            chunks.append((pos, plain))
        elif rtype == 21:
            break
    return chunks, None


def _cipher_name(suite: int) -> str:
    return pcap_tls._cipher_entry(suite)["name"]


def _decrypt_stream(entry: dict, keys: dict[str, dict[str, bytes]], budget: _Budget) -> dict:
    result: dict = {"version": None, "cipher": None, "note": None, "matched": False, "chunks": None}
    dirs = entry["dirs"]
    buffers = [entry["data"][meta["start"] : meta["start"] + meta["length"]] for meta in dirs]
    walked = [_walk(buffer) for buffer in buffers]
    client_at = next((i for i, recs in enumerate(walked) if _first_handshake(recs, 1) is not None), None)
    server_at = next((i for i, recs in enumerate(walked) if _first_handshake(recs, 2) is not None), None)
    if client_at is None or server_at is None or client_at == server_at:
        result["note"] = "no ClientHello and ServerHello in this stream"
        return result
    client_hello = pcap_tls._parse_client_hello(_first_handshake(walked[client_at], 1))
    server_hello = pcap_tls._parse_server_hello(_first_handshake(walked[server_at], 2))
    if client_hello.get("malformed") or server_hello.get("malformed") or "cipher" not in server_hello:
        result["note"] = "malformed hello"
        return result
    keyset = keys.get(client_hello["random"])
    if keyset is None:
        result["note"] = "no matching keys"
        return result
    result["matched"] = True
    suite = server_hello["cipher"]["id"]
    result["cipher"] = _cipher_name(suite)
    server_random = bytes.fromhex(server_hello["random"])
    is_13 = server_hello.get("selected_version") == 0x0304
    if is_13 and server_random == _HRR_RANDOM:
        result["note"] = "HelloRetryRequest streams are not supported"
        return result
    notes = []
    per_dir: dict[int, list[tuple[int, bytes]]] = {}
    if is_13:
        result["version"] = "TLS 1.3"
        if suite not in _SUITES_13:
            result["note"] = f"unsupported cipher suite {result['cipher']}"
            return result
        for index, is_client in ((client_at, True), (server_at, False)):
            chunks, note = _decrypt13(walked[index], keyset, suite, is_client, budget)
            per_dir[index] = chunks
            if note:
                notes.append(f"{'client' if is_client else 'server'}: {note}")
    else:
        result["version"] = "TLS 1.2"
        master = keyset.get("CLIENT_RANDOM")
        if suite not in _SUITES_12:
            result["note"] = f"unsupported cipher suite {result['cipher']}"
            return result
        if master is None:
            result["note"] = "the key log has no CLIENT_RANDOM line for this TLS 1.2 stream"
            return result
        block = _key_block_12(master, bytes.fromhex(client_hello["random"]), server_random, suite)
        for index, is_client in ((client_at, True), (server_at, False)):
            chunks, note = _decrypt12(walked[index], block, suite, is_client, budget)
            per_dir[index] = chunks
            if note:
                notes.append(f"{'client' if is_client else 'server'}: {note}")
    if budget.hit:
        notes.append("record limit reached")
    result["chunks"] = per_dir
    result["client_at"] = client_at
    result["note"] = "; ".join(notes) or None
    return result


def _as_http1(chunks: dict[int, list[tuple[int, bytes]]], client_at: int) -> dict[int, list[tuple[int, bytes]]] | None:
    joined = {index: b"".join(plain for _pos, plain in items) for index, items in chunks.items()}
    if not joined.get(client_at, b"").startswith(pcap_http2.PREFACE):
        return None
    converted: dict[int, list[tuple[int, bytes]]] = {}
    for index, items in chunks.items():
        starts = []
        total = 0
        for _pos, plain in items:
            starts.append(total)
            total += len(plain)
        messages, _note = pcap_http2.convert_direction(joined[index], index == client_at)
        converted[index] = [
            (items[max(bisect.bisect_right(starts, offset) - 1, 0)][0], message) for offset, message in messages
        ]
    return converted if converted.get(client_at) else None


def _install(entry: dict, row: dict, chunks: dict[int, list[tuple[int, bytes]]], info: dict, client_at: int) -> int:
    http1 = _as_http1(chunks, client_at)
    if http1 is not None:
        chunks = http1
        info["http2"] = True
    old_dirs = entry["dirs"]
    data = b""
    new_dirs = []
    for index, meta in enumerate(old_dirs):
        start = len(data)
        layout = []
        old_starts = [item[0] for item in meta["layout"]]
        for pos, plain in chunks.get(index, []):
            pkt, ts = pcap_tls._locate(meta["layout"], old_starts, meta["start"] + pos)
            layout.append((len(data), len(plain), pkt, ts))
            data += plain
        new_dirs.append({**meta, "start": start, "length": len(data) - start, "layout": layout})
    entry["tls_raw"] = {"data": entry["data"], "dirs": old_dirs, "bytes": entry["bytes"]}
    entry["data"] = data
    entry["dirs"] = new_dirs
    entry["bytes"] = len(data)
    entry["tls_class"] = False
    entry["decrypted"] = info
    first = next((d for d in new_dirs if d["length"]), None)
    if first is not None and pcap.parse_http(data[first["start"] : first["start"] + first["length"]]) is not None:
        entry["proto"] = "http"
        row["proto"] = "http"
    row["bytes"] = len(data)
    row["decrypted"] = True
    return len(data)


def decrypt_streams(capture, streams: list[dict], keylog_text: str | None) -> dict:
    keys = parse_keylog(keylog_text or "")
    summary: dict = {
        "available": HAS_CRYPTOGRAPHY,
        "lines": sum(len(item) for item in keys.values()),
        "matched": 0,
        "decrypted": 0,
        "streams": [],
        "note": None,
    }
    if not keys:
        if (keylog_text or "").strip():
            summary["note"] = "no matching keys: no valid NSS key log lines were found in the input"
        return summary
    if not HAS_CRYPTOGRAPHY:
        summary["note"] = "TLS decryption needs the 'cryptography' package, which is not installed"
        return summary
    material = capture.stats.get("_stream_material") or []
    for index, entry in enumerate(material):
        if index >= len(streams) or not entry.get("tls_class") or entry.get("l4") != "tcp" or not entry.get("dirs"):
            continue
        budget = _Budget()
        result = _decrypt_stream(entry, keys, budget)
        if result["matched"]:
            summary["matched"] += 1
        produced = result["chunks"] is not None and any(result["chunks"].values())
        note = result["note"]
        if result["matched"] and not produced:
            note = f"matching keys were found but the stream could not be decrypted ({note or 'wrong secrets'})"
        if not result["matched"] and not result["version"] and note == "no matching keys":
            continue
        record = {
            "stream": index,
            "version": result["version"],
            "cipher": result["cipher"],
            "records": 0,
            "bytes": 0,
            "note": note,
        }
        if produced:
            record["records"] = sum(len(chunks) for chunks in result["chunks"].values())
            record["bytes"] = _install(
                entry,
                streams[index],
                result["chunks"],
                {"records": record["records"], "version": result["version"], "cipher": result["cipher"]},
                result["client_at"],
            )
            if entry["decrypted"].get("http2"):
                record["note"] = "; ".join(filter(None, [note, "HTTP/2 shown as HTTP/1.1"]))
            summary["decrypted"] += 1
        summary["streams"].append(record)
    if not summary["matched"]:
        summary["note"] = (
            f"no matching keys: none of the {summary['lines']} key log lines belong to a TLS stream in this capture"
        )
    return summary
