from __future__ import annotations

import bisect
import hashlib
import os
import struct

from triage_web import pcap

MAX_TLS_RECORDS = int(os.environ.get("TRIAGE_PCAP_MAX_TLS_RECORDS", "200000"))
MAX_TLS_PAGE = 1000
MAX_CERTS_PER_MESSAGE = 16
MAX_HANDSHAKE_BYTES = 1 << 20
MAX_RECORD_BYTES = 18432
MAX_LIST_ITEMS = 512
MAX_SUMMARY_HANDSHAKES = 24

VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
RECORD_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
    24: "heartbeat",
}
HANDSHAKE_NAMES = {
    0: "HelloRequest",
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    5: "EndOfEarlyData",
    8: "EncryptedExtensions",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
    21: "CertificateURL",
    22: "CertificateStatus",
    24: "KeyUpdate",
    25: "CompressedCertificate",
    254: "MessageHash",
}
ALERT_NAMES = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed",
    22: "record_overflow",
    30: "decompression_failure",
    40: "handshake_failure",
    41: "no_certificate",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
}
CIPHER_NAMES = {
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0004: "RC4-MD5",
    0x0005: "RC4-SHA",
    0x000A: "DES-CBC3-SHA",
    0x0016: "DHE-RSA-DES-CBC3-SHA",
    0x002F: "AES128-SHA",
    0x0033: "DHE-RSA-AES128-SHA",
    0x0035: "AES256-SHA",
    0x0039: "DHE-RSA-AES256-SHA",
    0x003C: "AES128-SHA256",
    0x003D: "AES256-SHA256",
    0x009C: "AES128-GCM-SHA256",
    0x009D: "AES256-GCM-SHA384",
    0x009E: "DHE-RSA-AES128-GCM-SHA256",
    0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0x5600: "TLS_FALLBACK_SCSV",
    0xC008: "ECDHE-ECDSA-DES-CBC3-SHA",
    0xC009: "ECDHE-ECDSA-AES128-SHA",
    0xC00A: "ECDHE-ECDSA-AES256-SHA",
    0xC012: "ECDHE-RSA-DES-CBC3-SHA",
    0xC013: "ECDHE-RSA-AES128-SHA",
    0xC014: "ECDHE-RSA-AES256-SHA",
    0xC023: "ECDHE-ECDSA-AES128-SHA256",
    0xC024: "ECDHE-ECDSA-AES256-SHA384",
    0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC028: "ECDHE-RSA-AES256-SHA384",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xCCAA: "DHE-RSA-CHACHA20-POLY1305",
}
EXTENSION_NAMES = {
    0: "server_name",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "alpn",
    18: "signed_certificate_timestamp",
    21: "padding",
    23: "extended_master_secret",
    27: "compress_certificate",
    28: "record_size_limit",
    35: "session_ticket",
    41: "pre_shared_key",
    42: "early_data",
    43: "supported_versions",
    44: "cookie",
    45: "psk_key_exchange_modes",
    51: "key_share",
    0x4469: "application_settings",
    0xFE0D: "encrypted_client_hello",
    0xFF01: "renegotiation_info",
}
GROUP_NAMES = {
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    29: "x25519",
    30: "x448",
    256: "ffdhe2048",
    257: "ffdhe3072",
    258: "ffdhe4096",
    0x11EC: "X25519MLKEM768",
    0x6399: "X25519Kyber768Draft00",
}
_VERSION_NUMBERS = {label: number for number, label in VERSIONS.items()}
JA4_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}

_X509_NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
}
_X509_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.3.101.112": "Ed25519",
}
_X509_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.110": "X25519",
}
_MAX_DER_DEPTH_ITEMS = 256


class _Short(Exception):
    pass


class _Reader:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else min(end, len(data))

    def left(self) -> int:
        return self.end - self.pos

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.end:
            raise _Short
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def sub(self, count: int) -> _Reader:
        chunk = _Reader(self.data, self.pos, self.pos + count)
        if self.pos + count > self.end:
            raise _Short
        self.pos += count
        return chunk


def _is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _version_name(value: int) -> str:
    return VERSIONS.get(value, f"0x{value:04x}")


def _cipher_entry(value: int) -> dict:
    if _is_grease(value):
        return {"id": value, "name": "GREASE"}
    return {"id": value, "name": CIPHER_NAMES.get(value, f"0x{value:04x}")}


def _md5_hex(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _text(raw: bytes) -> str:
    return "".join(ch if ch >= " " and ch != "\x7f" else "?" for ch in raw.decode("latin-1"))


def _u16_list(reader: _Reader) -> list[int]:
    values: list[int] = []
    while reader.left() >= 2 and len(values) < MAX_LIST_ITEMS:
        values.append(reader.u16())
    return values


def _parse_extension(ext_type: int, body: bytes, out: dict, is_client: bool) -> None:
    reader = _Reader(body)
    try:
        if ext_type == 0 and is_client:
            reader.u16()
            while reader.left() >= 3:
                name_type = reader.u8()
                name = reader.take(reader.u16())
                if name_type == 0 and "sni" not in out:
                    out["sni"] = name.decode("latin-1")
        elif ext_type == 16:
            sub = reader.sub(reader.u16())
            names = []
            while sub.left() >= 1 and len(names) < 64:
                names.append(_text(sub.take(sub.u8())))
            out["alpn"] = names
        elif ext_type == 43:
            if is_client:
                sub = reader.sub(reader.u8())
                out["supported_versions_raw"] = _u16_list(sub)
            else:
                out["selected_version"] = reader.u16()
        elif ext_type == 10 and is_client:
            out["groups_raw"] = _u16_list(reader.sub(reader.u16()))
        elif ext_type == 11 and is_client:
            out["point_formats"] = list(reader.take(reader.u8()))
        elif ext_type == 13 and is_client:
            out["sigalgs_raw"] = _u16_list(reader.sub(reader.u16()))
        elif ext_type == 51 and not is_client and reader.left() >= 2:
            out["key_share_group"] = reader.u16()
    except _Short:
        out["malformed"] = True


def _parse_extensions(reader: _Reader, out: dict, is_client: bool) -> None:
    listing = []
    try:
        block = reader.sub(reader.u16())
    except _Short:
        out["malformed"] = True
        return
    while block.left() >= 4 and len(listing) < MAX_LIST_ITEMS:
        ext_type = block.u16()
        length = block.u16()
        body = block.data[block.pos : min(block.pos + length, block.end)]
        block.pos = min(block.pos + length, block.end)
        listing.append(
            {
                "type": ext_type,
                "name": EXTENSION_NAMES.get(ext_type, "GREASE" if _is_grease(ext_type) else ""),
                "length": length,
            }
        )
        _parse_extension(ext_type, body, out, is_client)
    out["extensions"] = listing


def _ja4(out: dict) -> str:
    ciphers = [c["id"] for c in out["offered_ciphers"] if not _is_grease(c["id"])]
    exts = [e["type"] for e in out["extensions"] if not _is_grease(e["type"])]
    versions = [v for v in out.get("supported_versions_raw", []) if not _is_grease(v)]
    version = JA4_VERSIONS.get(max(versions) if versions else out["legacy_version"], "00")
    alpn = out.get("alpn") or []
    if alpn and alpn[0]:
        first, last = alpn[0][0], alpn[0][-1]
        pair = "".join(ch if ch.isalnum() else "9" for ch in (first, last))
    else:
        pair = "00"
    head = f"t{version}{'d' if 'sni' in out else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{pair}"
    cipher_part = _sha12(",".join(f"{c:04x}" for c in sorted(ciphers))) if ciphers else "0" * 12
    hashed_exts = sorted(e for e in exts if e not in (0, 16))
    if hashed_exts:
        ext_text = ",".join(f"{e:04x}" for e in hashed_exts)
        sigalgs = [a for a in out.get("sigalgs_raw", []) if not _is_grease(a)]
        if sigalgs:
            ext_text += "_" + ",".join(f"{a:04x}" for a in sigalgs)
        ext_part = _sha12(ext_text)
    else:
        ext_part = "0" * 12
    return f"{head}_{cipher_part}_{ext_part}"


def _parse_client_hello(body: bytes) -> dict:
    out: dict = {"type": "ClientHello", "offered_ciphers": [], "extensions": []}
    reader = _Reader(body)
    try:
        out["legacy_version"] = reader.u16()
        out["version"] = _version_name(out["legacy_version"])
        out["random"] = reader.take(32).hex()
        out["session_id"] = reader.take(reader.u8()).hex()
        cipher_reader = reader.sub(reader.u16())
        out["offered_ciphers"] = [_cipher_entry(c) for c in _u16_list(cipher_reader)]
        out["compression"] = list(reader.take(reader.u8()))
        if reader.left() >= 2:
            _parse_extensions(reader, out, True)
    except _Short:
        out["malformed"] = True
    if "legacy_version" in out:
        out["supported_versions"] = [
            _version_name(v) for v in out.get("supported_versions_raw", []) if not _is_grease(v)
        ]
        out["groups"] = [GROUP_NAMES.get(g, f"0x{g:04x}") for g in out.get("groups_raw", []) if not _is_grease(g)]
        out["sigalgs"] = [f"0x{a:04x}" for a in out.get("sigalgs_raw", [])]
        ciphers = [c["id"] for c in out["offered_ciphers"] if not _is_grease(c["id"])]
        exts = [e["type"] for e in out["extensions"] if not _is_grease(e["type"])]
        groups = [g for g in out.get("groups_raw", []) if not _is_grease(g)]
        ja3 = ",".join(
            [
                str(out["legacy_version"]),
                "-".join(map(str, ciphers)),
                "-".join(map(str, exts)),
                "-".join(map(str, groups)),
                "-".join(map(str, out.get("point_formats", []))),
            ]
        )
        out["ja3"] = ja3
        out["ja3_hash"] = _md5_hex(ja3)
        out["ja4"] = _ja4(out)
    return out


def _parse_server_hello(body: bytes) -> dict:
    out: dict = {"type": "ServerHello", "extensions": []}
    reader = _Reader(body)
    try:
        out["legacy_version"] = reader.u16()
        out["version"] = _version_name(out["legacy_version"])
        out["random"] = reader.take(32).hex()
        out["session_id"] = reader.take(reader.u8()).hex()
        cipher_id = reader.u16()
        out["cipher"] = _cipher_entry(cipher_id)
        out["compression"] = reader.u8()
        if reader.left() >= 2:
            _parse_extensions(reader, out, False)
    except _Short:
        out["malformed"] = True
    if "selected_version" in out:
        out["negotiated_version"] = _version_name(out["selected_version"])
    elif "legacy_version" in out:
        out["negotiated_version"] = out["version"]
    if "cipher" in out:
        exts = [e["type"] for e in out["extensions"] if not _is_grease(e["type"])]
        ja3s = f"{out['legacy_version']},{out['cipher']['id']},{'-'.join(map(str, exts))}"
        out["ja3s"] = ja3s
        out["ja3s_hash"] = _md5_hex(ja3s)
    return out


def _der_read(buf: bytes, pos: int, end: int) -> tuple[int, int, int, int]:
    if pos + 2 > end:
        raise ValueError
    tag = buf[pos]
    first = buf[pos + 1]
    cursor = pos + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 3 or cursor + count > end:
            raise ValueError
        length = int.from_bytes(buf[cursor : cursor + count], "big")
        cursor += count
    if cursor + length > end:
        raise ValueError
    return tag, cursor, cursor + length, cursor + length


def _der_oid(buf: bytes, start: int, end: int) -> str:
    if start >= end:
        raise ValueError
    parts = [str(buf[start] // 40), str(buf[start] % 40)]
    value = 0
    for byte in buf[start + 1 : end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _der_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:
        return _text(raw.decode("utf-16-be", errors="replace").encode("latin-1", errors="replace"))
    if tag == 0x0C:
        return "".join(ch if ch >= " " and ch != "\x7f" else "?" for ch in raw.decode("utf-8", errors="replace"))
    if tag in (0x13, 0x16, 0x14, 0x1A, 0x12):
        return _text(raw)
    return raw.hex()


def _der_name(buf: bytes, start: int, end: int) -> str:
    parts: list[str] = []
    pos = start
    count = 0
    while pos < end and count < _MAX_DER_DEPTH_ITEMS:
        tag, c0, c1, pos = _der_read(buf, pos, end)
        if tag != 0x31:
            raise ValueError
        inner = c0
        while inner < c1:
            atag, a0, a1, inner = _der_read(buf, inner, c1)
            if atag != 0x30:
                raise ValueError
            otag, o0, o1, nxt = _der_read(buf, a0, a1)
            if otag != 0x06:
                raise ValueError
            oid = _der_oid(buf, o0, o1)
            vtag, v0, v1, _ = _der_read(buf, nxt, a1)
            parts.append(f"{_X509_NAME_OIDS.get(oid, oid)}={_der_string(vtag, buf[v0:v1])}")
        count += 1
    return ", ".join(parts)


def _der_time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", errors="replace")
    if tag == 0x17 and len(text) == 13 and text[:12].isdigit() and text[12] == "Z":
        year = int(text[:2])
        text = ("20" if year < 50 else "19") + text
    elif not (tag == 0x18 and len(text) == 15 and text[:14].isdigit() and text[14] == "Z"):
        return _text(raw)
    return f"{text[0:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"


def _der_sans(buf: bytes, start: int, end: int) -> list[str]:
    tag, c0, c1, _ = _der_read(buf, start, end)
    if tag != 0x30:
        raise ValueError
    names: list[str] = []
    pos = c0
    while pos < c1 and len(names) < 64:
        gtag, g0, g1, pos = _der_read(buf, pos, c1)
        raw = buf[g0:g1]
        if gtag == 0x82 or gtag == 0x81 or gtag == 0x86:
            names.append(_text(raw))
        elif gtag == 0x87 and len(raw) == 4:
            names.append(".".join(str(b) for b in raw))
        elif gtag == 0x87 and len(raw) == 16:
            names.append(raw.hex(":", 2))
    return names


def _der_extensions(buf: bytes, start: int, end: int) -> tuple[list[str], bool | None]:
    tag, c0, c1, _ = _der_read(buf, start, end)
    if tag != 0x30:
        raise ValueError
    sans: list[str] = []
    ca: bool | None = None
    pos = c0
    count = 0
    while pos < c1 and count < _MAX_DER_DEPTH_ITEMS:
        etag, e0, e1, pos = _der_read(buf, pos, c1)
        count += 1
        if etag != 0x30:
            raise ValueError
        otag, o0, o1, nxt = _der_read(buf, e0, e1)
        if otag != 0x06:
            raise ValueError
        oid = _der_oid(buf, o0, o1)
        vtag, v0, v1, vnext = _der_read(buf, nxt, e1)
        if vtag == 0x01:
            vtag, v0, v1, vnext = _der_read(buf, vnext, e1)
        if vtag != 0x04:
            continue
        if oid == "2.5.29.17":
            sans = _der_sans(buf, v0, v1)
        elif oid == "2.5.29.19":
            btag, b0, b1, _ = _der_read(buf, v0, v1)
            ca = False
            if btag == 0x30 and b0 < b1:
                ftag, f0, f1, _ = _der_read(buf, b0, b1)
                ca = ftag == 0x01 and f1 > f0 and buf[f0] != 0
    return sans, ca


def parse_x509(der: bytes) -> dict | None:
    try:
        tag, c0, c1, total = _der_read(der, 0, len(der))
        if tag != 0x30:
            return None
        ttag, t0, t1, _after_tbs = _der_read(der, c0, c1)
        if ttag != 0x30:
            return None
        pos = t0
        tag, v0, v1, pos = _der_read(der, pos, t1)
        version = 0
        if tag == 0xA0:
            itag, i0, i1, _ = _der_read(der, v0, v1)
            if itag != 0x02 or i1 - i0 != 1 or der[i0] > 2:
                return None
            version = der[i0]
            tag, v0, v1, pos = _der_read(der, pos, t1)
        if tag != 0x02:
            return None
        serial = der[v0:v1].lstrip(b"\x00").hex() or "0"
        stag, s0, s1, pos = _der_read(der, pos, t1)
        if stag != 0x30:
            return None
        otag, o0, o1, _ = _der_read(der, s0, s1)
        signature = _X509_SIGNATURE_OIDS.get(_der_oid(der, o0, o1), _der_oid(der, o0, o1)) if otag == 0x06 else ""
        itag, i0, i1, pos = _der_read(der, pos, t1)
        if itag != 0x30:
            return None
        issuer = _der_name(der, i0, i1)
        vtag, va0, va1, pos = _der_read(der, pos, t1)
        if vtag != 0x30:
            return None
        nb_tag, nb0, nb1, nxt = _der_read(der, va0, va1)
        na_tag, na0, na1, _ = _der_read(der, nxt, va1)
        subtag, su0, su1, pos = _der_read(der, pos, t1)
        if subtag != 0x30:
            return None
        subject = _der_name(der, su0, su1)
        ktag, k0, k1, pos = _der_read(der, pos, t1)
        if ktag != 0x30:
            return None
        key_algorithm = ""
        atag, a0, a1, _ = _der_read(der, k0, k1)
        if atag == 0x30:
            oid_tag, oi0, oi1, _ = _der_read(der, a0, a1)
            if oid_tag == 0x06:
                oid = _der_oid(der, oi0, oi1)
                key_algorithm = _X509_KEY_OIDS.get(oid, oid)
        sans: list[str] = []
        ca: bool | None = None
        count = 0
        while pos < t1 and count < 4:
            xtag, x0, x1, pos = _der_read(der, pos, t1)
            count += 1
            if xtag == 0xA3:
                sans, ca = _der_extensions(der, x0, x1)
    except (ValueError, IndexError):
        return None
    cert_der = der[:total]
    return {
        "subject": subject,
        "issuer": issuer,
        "serial": serial,
        "version": version + 1,
        "not_before": _der_time(nb_tag, der[nb0:nb1]),
        "not_after": _der_time(na_tag, der[na0:na1]),
        "sans": sans,
        "ca": ca,
        "signature_algorithm": signature,
        "key_algorithm": key_algorithm,
        "self_signed": bool(subject) and subject == issuer,
        "size": len(cert_der),
        "sha256": hashlib.sha256(cert_der).hexdigest(),
        "der_length": total,
    }


def _parse_certificate(body: bytes, ctx: dict) -> dict:
    out: dict = {"type": "Certificate", "certificates": []}
    entries = None
    try:
        total = int.from_bytes(body[:3], "big")
        if len(body) >= 3 and total == len(body) - 3:
            entries = _Reader(body, 3)
        elif body:
            context = body[0]
            list_len = int.from_bytes(body[1 + context : 4 + context], "big")
            if 4 + context + list_len == len(body):
                entries = _Reader(body, 4 + context)
                out["tls13_format"] = True
        if entries is None:
            out["malformed"] = True
            return out
        while entries.left() >= 3 and len(out["certificates"]) < MAX_CERTS_PER_MESSAGE:
            der = entries.take(entries.u24())
            if out.get("tls13_format"):
                entries.take(entries.u16())
            parsed = parse_x509(der)
            if parsed is None:
                out["certificates"].append({"subject": "", "issuer": "", "size": len(der), "unparsed": True})
                continue
            out["certificates"].append(parsed)
            ctx["certs"].append({"der": der, "info": parsed, "pkt": ctx.get("pkt")})
    except _Short:
        out["malformed"] = True
    return out


def _parse_handshake_message(hs_type: int, body: bytes, ctx: dict) -> dict:
    if hs_type == 1:
        message = _parse_client_hello(body)
    elif hs_type == 2:
        message = _parse_server_hello(body)
    elif hs_type == 11:
        message = _parse_certificate(body, ctx)
    else:
        message = {"type": HANDSHAKE_NAMES.get(hs_type, f"type {hs_type}")}
        if hs_type == 12 and len(body) >= 3 and body[0] == 3:
            group = struct.unpack_from(">H", body, 1)[0]
            message["curve"] = GROUP_NAMES.get(group, f"0x{group:04x}")
        if hs_type == 4 and len(body) >= 4:
            message["lifetime_hint"] = struct.unpack_from(">I", body, 0)[0]
    message["length"] = len(body)
    return message


def _message_info(message: dict) -> str:
    kind = message["type"]
    if kind == "ClientHello":
        bits = [kind]
        if "sni" in message:
            bits.append(f"sni={message['sni']}")
        if message.get("alpn"):
            bits.append("alpn=" + ",".join(message["alpn"]))
        bits.append(f"ciphers={len(message['offered_ciphers'])}")
        return " ".join(bits)
    if kind == "ServerHello":
        cipher = message.get("cipher", {}).get("name", "?")
        return f"{kind} {message.get('negotiated_version', '?')} {cipher}"
    if kind == "Certificate":
        subjects = [c.get("subject") or "?" for c in message["certificates"]]
        return f"{kind} {len(subjects)} cert{'s' if len(subjects) != 1 else ''}: " + " | ".join(subjects[:3])
    if kind == "ServerKeyExchange" and "curve" in message:
        return f"{kind} {message['curve']}"
    return kind


def _locate(
    layout: list[tuple[int, int, int, float]], starts: list[int], offset: int
) -> tuple[int | None, float | None]:
    if not layout:
        return None, None
    idx = bisect.bisect_right(starts, offset) - 1
    if idx < 0:
        idx = 0
    entry = layout[idx]
    return entry[2], entry[3]


def _hello_start(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 3 and data[2] <= 4 and data[5] in (1, 2)


def _walk_direction(
    data: bytes,
    layout: list[tuple[int, int, int, float]],
    meta: dict,
    stream: int,
    is_client: bool,
    ctx: dict,
    budget: list[int],
) -> tuple[list[dict], dict]:
    starts = [entry[0] for entry in layout]
    rows: list[dict] = []
    state = {"encrypted": False, "buffer": bytearray(), "note": None, "truncated": False, "capped": False}
    pos = 0
    total = len(data)
    while pos < total:
        if budget[0] <= 0:
            state["capped"] = True
            break
        if total - pos < 5:
            state["truncated"] = True
            state["note"] = "partial record header at end of stream"
            break
        rtype = data[pos]
        major, minor = data[pos + 1], data[pos + 2]
        length = struct.unpack_from(">H", data, pos + 3)[0]
        if not (20 <= rtype <= 24 and major == 3 and minor <= 4 and length <= MAX_RECORD_BYTES):
            state["note"] = f"desync at stream offset {pos}: not a TLS record header"
            break
        payload = data[pos + 5 : pos + 5 + length]
        truncated = len(payload) < length
        pkt, ts = _locate(layout, starts, pos)
        pkt_end, _ = _locate(layout, starts, max(pos, min(pos + 5 + length, total) - 1))
        row = {
            "stream": stream,
            "pkt": pkt,
            "pkt_end": pkt_end,
            "ts": ts,
            "src": meta["src"],
            "dst": meta["dst"],
            "sport": meta["sport"],
            "dport": meta["dport"],
            "dir": "c2s" if is_client else "s2c",
            "rtype": RECORD_TYPES[rtype],
            "version": _version_name((major << 8) | minor),
            "length": length,
            "available": len(payload),
            "hs": [],
            "sni": None,
            "alpn": None,
            "encrypted": False,
            "truncated": truncated,
            "detail": {},
        }
        ctx["pkt"] = pkt
        _fill_row(row, rtype, payload, state, ctx, truncated)
        rows.append(row)
        budget[0] -= 1
        pos += 5 + length
        if truncated:
            state["truncated"] = True
            break
    if state["buffer"] and not state["note"]:
        state["note"] = "incomplete handshake message at end of stream"
        state["truncated"] = True
    return rows, state


def _fill_row(row: dict, rtype: int, payload: bytes, state: dict, ctx: dict, truncated: bool) -> None:
    detail = row["detail"]
    if rtype == 23:
        row["encrypted"] = True
        row["info"] = f"Application Data {row['length']} B"
    elif rtype == 20:
        state["encrypted"] = True
        row["info"] = "Change Cipher Spec"
    elif rtype == 21:
        if not state["encrypted"] and len(payload) == 2 and payload[1] in ALERT_NAMES:
            level = {1: "warning", 2: "fatal"}.get(payload[0], str(payload[0]))
            detail["alert"] = {"level": level, "description": ALERT_NAMES[payload[1]]}
            row["info"] = f"Alert {level} {ALERT_NAMES[payload[1]]}"
        else:
            row["encrypted"] = True
            row["info"] = "Alert (encrypted)"
    elif rtype == 24:
        row["encrypted"] = state["encrypted"]
        row["info"] = f"Heartbeat {row['length']} B"
    else:
        _fill_handshake_row(row, payload, state, ctx, truncated)
    row.setdefault("info", row["rtype"])


def _fill_handshake_row(row: dict, payload: bytes, state: dict, ctx: dict, truncated: bool) -> None:
    detail = row["detail"]
    detail["handshakes"] = []
    if state["encrypted"]:
        row["encrypted"] = True
        row["hs"] = ["Encrypted Handshake"]
        row["info"] = f"Encrypted Handshake {row['length']} B"
        return
    buffer: bytearray = state["buffer"]
    carried = bool(buffer)
    buffer.extend(payload)
    names: list[str] = []
    while len(buffer) >= 4:
        hs_type = buffer[0]
        length = int.from_bytes(buffer[1:4], "big")
        if hs_type not in HANDSHAKE_NAMES or length > MAX_HANDSHAKE_BYTES:
            detail["note"] = "not a recognisable handshake message"
            row["hs"] = names or ["Unrecognised Handshake"]
            row["info"] = "Handshake (unrecognised)"
            buffer.clear()
            state["encrypted"] = True
            return
        if len(buffer) < 4 + length:
            break
        message = _parse_handshake_message(hs_type, bytes(buffer[4 : 4 + length]), ctx)
        del buffer[: 4 + length]
        detail["handshakes"].append(message)
        names.append(HANDSHAKE_NAMES[hs_type])
        if message["type"] == "ClientHello":
            row["sni"] = message.get("sni")
            row["alpn"] = message.get("alpn")
    row["hs"] = names
    if buffer or carried:
        detail["fragment"] = True
        detail["pending_bytes"] = len(buffer)
    if truncated:
        detail["note"] = "record truncated in capture"
    if detail["handshakes"]:
        row["info"] = " + ".join(_message_info(m) for m in detail["handshakes"])
    elif buffer:
        row["info"] = f"Handshake fragment ({len(buffer)} B buffered)"
    else:
        row["info"] = "Handshake"


def _summarise(
    stream: int, meta_row: dict, rows: list[dict], notes: list[str], truncated: bool, decrypted: bool = False
) -> dict:
    summary: dict = {
        "stream": stream,
        "src": meta_row["src"],
        "dst": meta_row["dst"],
        "sport": meta_row["sport"],
        "dport": meta_row["dport"],
        "sni": None,
        "version": None,
        "cipher": None,
        "alpn_offered": [],
        "alpn": [],
        "ja3": None,
        "ja3_hash": None,
        "ja4": None,
        "ja3s_hash": None,
        "certs": [],
        "handshakes": [],
        "appdata_records": 0,
        "appdata_bytes": 0,
        "alerts": [],
        "records": len(rows),
        "first_pkt": rows[0]["pkt"] if rows else None,
        "truncated": truncated,
        "note": "; ".join(notes),
        "decrypted": bool(decrypted),
    }
    record_versions: list[int] = []
    for row in rows:
        if row["version"] in _VERSION_NUMBERS:
            record_versions.append(_VERSION_NUMBERS[row["version"]])
        if row["rtype"] == "application_data":
            summary["appdata_records"] += 1
            summary["appdata_bytes"] += row["length"]
        alert = row["detail"].get("alert")
        if alert:
            summary["alerts"].append(f"{alert['level']} {alert['description']}")
        for message in row["detail"].get("handshakes", []):
            if len(summary["handshakes"]) < MAX_SUMMARY_HANDSHAKES:
                summary["handshakes"].append(message["type"])
            if message["type"] == "ClientHello" and summary["ja4"] is None:
                summary["sni"] = message.get("sni")
                summary["alpn_offered"] = message.get("alpn") or []
                summary["ja3"] = message.get("ja3")
                summary["ja3_hash"] = message.get("ja3_hash")
                summary["ja4"] = message.get("ja4")
            elif message["type"] == "ServerHello" and summary["cipher"] is None:
                summary["cipher"] = message.get("cipher", {}).get("name")
                summary["version"] = message.get("negotiated_version")
                summary["alpn"] = message.get("alpn") or []
                summary["ja3s_hash"] = message.get("ja3s_hash")
            elif message["type"] == "Certificate" and not summary["certs"]:
                summary["certs"] = [c.get("subject", "") for c in message["certificates"][:8]]
    if summary["version"] is None and record_versions:
        summary["version"] = _version_name(max(record_versions))
    return summary


def analyze_tls(capture: pcap.Capture, streams: list[dict]) -> dict:
    material = capture.stats.get("_stream_material") or []
    records: list[dict] = []
    certs: list[dict] = []
    summaries: list[dict] = []
    budget = [MAX_TLS_RECORDS]
    capped = False
    for index, row in enumerate(streams):
        if index >= len(material):
            break
        entry = material[index]
        source = entry.get("tls_raw") or entry
        dirs = source.get("dirs") or []
        if entry.get("l4") != "tcp" or not dirs:
            continue
        combined = source["data"]
        buffers = [combined[d["start"] : d["start"] + d["length"]] for d in dirs]
        if not (row.get("tls") or any(_hello_start(b) for b in buffers)):
            continue
        if not any(pcap._tls_record_like(b) for b in buffers):
            continue
        client_index = next((i for i, b in enumerate(buffers) if len(b) > 5 and b[0] == 0x16 and b[5] == 1), None)
        if client_index is None:
            server_index = next((i for i, b in enumerate(buffers) if len(b) > 5 and b[0] == 0x16 and b[5] == 2), None)
            client_index = 0 if server_index != 0 else (1 if len(buffers) > 1 else 0)
        stream_rows: list[dict] = []
        notes: list[str] = []
        truncated = False
        ctx = {"certs": []}
        for position, (data, meta) in enumerate(zip(buffers, dirs, strict=True)):
            if not pcap._tls_record_like(data):
                continue
            relative = [(s - meta["start"], n, p, t) for s, n, p, t in meta["layout"]]
            walked, state = _walk_direction(data, relative, meta, index, position == client_index, ctx, budget)
            stream_rows.extend(walked)
            if state["note"]:
                notes.append(f"{'client' if position == client_index else 'server'}: {state['note']}")
            truncated = truncated or state["truncated"]
            capped = capped or state["capped"]
        if not stream_rows:
            continue
        stream_rows.sort(key=lambda r: (r["pkt"] if r["pkt"] is not None else 1 << 60, r["dir"] != "c2s"))
        certs.extend({"stream": index, **item} for item in ctx["certs"])
        records.extend(stream_rows)
        summaries.append(_summarise(index, row, stream_rows, notes, truncated, bool(entry.get("decrypted"))))
        if budget[0] <= 0:
            capped = True
            break
    for number, record in enumerate(records):
        record["id"] = number
    capture.stats["_tls_records"] = records
    capture.stats["_tls_certs"] = certs
    return {"streams": summaries, "records": len(records), "capped": capped}


def _compact(row: dict) -> dict:
    return {key: value for key, value in row.items() if key != "detail"}


def query_records(
    capture: pcap.Capture,
    stream: int | None = None,
    rtype: str | None = None,
    hs: str | None = None,
    text: str = "",
    hide_appdata: bool = False,
    offset: int = 0,
    limit: int = 200,
) -> dict:
    rows = capture.stats.get("_tls_records") or []
    limit = max(1, min(limit, MAX_TLS_PAGE))
    offset = max(0, offset)
    needle = text.lower()
    matched: list[dict] = []
    for row in rows:
        if stream is not None and row["stream"] != stream:
            continue
        if rtype and row["rtype"] != rtype:
            continue
        if hide_appdata and row["rtype"] == "application_data":
            continue
        if hs and hs.lower() not in (name.lower() for name in row["hs"]):
            continue
        if needle:
            hay = " ".join([row["info"], row["src"], row["dst"], row["rtype"], row["sni"] or "", *row["hs"]]).lower()
            if needle not in hay:
                continue
        matched.append(row)
    page = matched[offset : offset + limit]
    return {"total": len(matched), "offset": offset, "limit": limit, "rows": [_compact(r) for r in page]}


def record_detail(capture: pcap.Capture, record_id: int) -> dict:
    rows = capture.stats.get("_tls_records") or []
    if record_id < 0 or record_id >= len(rows):
        raise IndexError(f"unknown TLS record {record_id}")
    return rows[record_id]
