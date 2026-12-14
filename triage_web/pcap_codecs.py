"""Codec plugins + the structural-fallback analyzer for the findings layer
(the SCTP/M3UA "whispers" class).

Two duties, both pure byte transforms under the pcap stack's parse-never-run
discipline. This module imports the standard library ONLY and is imported BY
pcap.py one-way (the pcap_redis precedent: the reverse import would be a
cycle), so it has no access to pcap helpers: the finding-row orchestration
lives in pcap.py, the byte math lives here.

- Codecs: GSM 03.38 7-bit packing, MAP address BCD (semi-octet) decoding,
  and repeating-XOR with a known-plaintext crib. Each turns candidate byte
  windows from reassembled streams into decoded text that pcap.py's findings
  layer re-scans for flag shapes and grades with the oracle, the same
  decode-and-rescan chain scan_base64/scan_hex use. Windows are found by
  bounded structural gates (e.g. the MAP USSD discriminator ``04 01 0f 04``),
  never by sweeping every offset.
- Structural fallback: when traffic is not TCP/UDP/SCTP-recognized, profile
  the raw messages (field-boundary entropy, repeated fixed headers, TLV
  framing, per-direction length histogram) so the findings layer can surface
  an honest inference row. Honesty rule: structure may be inferred and is
  always labelled as such; protocol IDENTITY is claimed only when a fixed
  signature matches (currently the M3UA transfer profile).
"""

from __future__ import annotations

import math
import re

# ---------------------------------------------------------------------------
# GSM 03.38 7-bit packing (3GPP TS 23.038 default alphabet)
# ---------------------------------------------------------------------------


def _build_gsm7_septets() -> dict[int, str]:
    table = {
        0x00: "@",
        0x01: "£",
        0x02: "$",
        0x03: "¥",
        0x04: "è",
        0x05: "é",
        0x06: "ù",
        0x07: "ì",
        0x08: "ò",
        0x09: "Ç",
        0x0A: "\n",
        0x0B: "Ø",
        0x0C: "ø",
        0x0D: "\r",
        0x0E: "Å",
        0x0F: "å",
        0x10: "Δ",
        0x11: "_",
        0x12: "Φ",
        0x13: "Γ",
        0x14: "Λ",
        0x15: "Ω",
        0x16: "Π",
        0x17: "Ψ",
        0x18: "Σ",
        0x19: "Θ",
        0x1A: "Ξ",
        0x1C: "Æ",
        0x1D: "æ",
        0x1E: "ß",
        0x1F: "É",
        0x40: "¡",
        0x5B: "Ä",
        0x5C: "Ö",
        0x5D: "Ñ",
        0x5E: "Ü",
        0x5F: "§",
        0x60: "¿",
        0x7B: "ä",
        0x7C: "ö",
        0x7D: "ñ",
        0x7E: "ü",
        0x7F: "à",
    }
    table[0x20] = " "
    for code in range(0x21, 0x40):
        table[code] = chr(code)
    table[0x24] = "¤"  # the one ASCII deviation in 0x21-0x3F
    for code in range(0x41, 0x5B):
        table[code] = chr(code)
    for code in range(0x61, 0x7B):
        table[code] = chr(code)
    return table


GSM7_SEPTETS: dict[int, str] = _build_gsm7_septets()

# The 0x1B escape table. Dropping this slot (or treating 0x1B as a normal
# septet) shifts every later character by one, the classic USSD decode bug.
GSM7_EXTENSION: dict[int, str] = {
    0x0A: "\n",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}

_GSM7_REVERSE: dict[str, int] = {ch: code for code, ch in GSM7_SEPTETS.items()}
_GSM7_REVERSE_EXT: dict[str, int] = {ch: code for code, ch in GSM7_EXTENSION.items()}


def _gsm7_septet_values(data: bytes) -> list[int]:
    """Contiguous 7-bit unpacking: 7 septets ride in 8 octets, LSB-first."""
    values: list[int] = []
    accumulator = 0
    bits = 0
    for byte in data:
        accumulator |= byte << bits
        bits += 8
        while bits >= 7:
            values.append(accumulator & 0x7F)
            accumulator >>= 7
            bits -= 7
    return values


def gsm7_unpack(data: bytes) -> str:
    """Decode GSM 03.38 7-bit-packed octets. An 0x1B escape consumes the
    following septet via GSM7_EXTENSION (unknown escapes and a dangling
    trailing escape decode to nothing: never invent a character)."""
    out: list[str] = []
    septets = _gsm7_septet_values(data)
    index = 0
    while index < len(septets):
        code = septets[index]
        if code == 0x1B:
            index += 1
            if index < len(septets):
                out.append(GSM7_EXTENSION.get(septets[index], ""))
        else:
            out.append(GSM7_SEPTETS.get(code, ""))
        index += 1
    return "".join(out)


def gsm7_pack(text: str) -> bytes:
    """Inverse of gsm7_unpack; raises ValueError for characters outside the
    alphabet (honest failure over silent loss) and zero-pads the final
    partial octet, matching the USSD-String wire shape."""
    septets: list[int] = []
    for ch in text:
        if ch in _GSM7_REVERSE:
            septets.append(_GSM7_REVERSE[ch])
        elif ch in _GSM7_REVERSE_EXT:
            septets.extend((0x1B, _GSM7_REVERSE_EXT[ch]))
        else:
            raise ValueError(f"character not in the GSM 03.38 alphabet: {ch!r}")
    out = bytearray()
    accumulator = 0
    bits = 0
    for septet in septets:
        accumulator |= septet << bits
        bits += 7
        while bits >= 8:
            out.append(accumulator & 0xFF)
            accumulator >>= 8
            bits -= 8
    if bits:
        out.append(accumulator & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------------------
# BCD (semi-octet) address decoding: MAP MSISDN param values
# ---------------------------------------------------------------------------


def bcd_decode(raw: bytes) -> str | None:
    """Decode a MAP address value: a TON/NPI type octet then digit pairs,
    low nibble first, 0x0F as end-of-number filler. A TON of 1 (international)
    earns the leading ``+``. Any non-digit nibble that is not the final
    filler fails the decode (returns None): the honesty gate that keeps
    random bytes from becoming invented phone numbers."""
    if not raw:
        return None
    digits: list[str] = []
    body = raw[1:]
    for index, byte in enumerate(body):
        low, high = byte & 0x0F, byte >> 4
        if low > 9:
            return None
        digits.append(str(low))
        if high == 0x0F:
            return _bcd_address(raw[0], digits) if index == len(body) - 1 else None
        if high > 9:
            return None
        digits.append(str(high))
    return _bcd_address(raw[0], digits)


def _bcd_address(type_octet: int, digits: list[str]) -> str | None:
    if not digits:
        return None
    prefix = "+" if (type_octet >> 4) & 0x07 == 1 else ""
    return prefix + "".join(digits)


# ---------------------------------------------------------------------------
# Repeating-XOR with a known-plaintext crib
# ---------------------------------------------------------------------------

_BRACKET_ESCAPES = (b"\\{", b"\\[", b"\\(")


def crib_from_pattern(pattern: bytes | re.Pattern[bytes] | None) -> str | None:
    """The literal ``PREFIX`` + opening bracket of a compiled flag-shape
    pattern (compile_flag_format's byte source is exactly that shape), as the
    default known-plaintext crib. None when there is no pattern or the
    prefix is not short printable ASCII."""
    if pattern is None:
        return None
    source = getattr(pattern, "pattern", pattern)
    for escape in _BRACKET_ESCAPES:
        head = source.split(escape, 1)[0]
        if len(head) == len(source):
            continue  # bracket shape not present in this pattern
        head = head[1:] if head.startswith(b"^") else head  # a regex anchor is not payload text
        crib = head.decode("latin-1", "replace") + escape[-1:].decode("latin-1")
        if 3 <= len(crib) <= 32 and all(32 <= ord(ch) < 127 for ch in crib):
            return crib
        return None
    return None


def xor_crib_keys(cipher: bytes, crib: bytes, offset: int, max_key_len: int = 16) -> list[bytes]:
    """Candidate repeating keys derived from a known-plaintext crib assumed
    at ``offset``: for each candidate key length L ≤ min(len(crib),
    max_key_len), key slot j collects cipher^crib over every crib byte with
    (offset + i) % L == j; a length survives only when every slot agrees
    (under-length keys mix distinct key positions and disagree) and every
    slot is covered. Returns keys in slot order; empty when nothing is
    derivable."""
    span = min(len(crib), len(cipher) - offset)
    if offset < 0 or span < 1:
        return []
    keys: list[bytes] = []
    for length in range(1, min(len(crib), max_key_len) + 1):
        if span < length:
            break  # too little known plaintext to pin every slot
        slots: dict[int, set[int]] = {}
        for i in range(span):
            slots.setdefault((offset + i) % length, set()).add(cipher[offset + i] ^ crib[i])
        if len(slots) == length and all(len(values) == 1 for values in slots.values()):
            keys.append(bytes(next(iter(slots[slot])) for slot in range(length)))
    return keys


# ---------------------------------------------------------------------------
# Structural fallback analyzer (unknown protocols)
# ---------------------------------------------------------------------------

# Detection floors: fewer messages/bytes than this is chatter, not a channel.
MIN_STRUCT_MESSAGES = 4
MIN_STRUCT_BYTES = 64
_MAX_SAMPLE_MESSAGES = 16
_MAX_ENTROPY_BYTES = 64 * 1024
_MIN_PREFIX_BYTES = 4
_MAX_PREFIX_BYTES = 32

# TLV families tried in order. ``includes_header`` marks the M3UA/RFC 4666
# convention (the length field counts the tag+len header itself, padded to a
# 4-byte boundary); the others are the generic conventions (BER short form
# is the last). ``start`` offsets cover both bare TLV payloads and fixed
# pre-headers (M3UA's 8-byte common header).
TLV_SCHEMES: list[dict] = [
    {"label": "TLV(u16BE tag, u16BE len+hdr, pad4)", "tag_size": 2, "len_size": 2, "includes_header": True, "align": 4},
    {"label": "TLV(u16BE tag, u16BE len)", "tag_size": 2, "len_size": 2, "includes_header": False, "align": 1},
    {"label": "TLV(u8 tag, u8 len+hdr)", "tag_size": 1, "len_size": 1, "includes_header": True, "align": 1},
    {"label": "TLV(u8 tag, u8 len)", "tag_size": 1, "len_size": 1, "includes_header": False, "align": 1},
]
_TLV_STARTS = (0, 8)
_TLV_MIN_CONSUMED = 0.85
_TLV_MIN_FIELDS = 4
_TLV_MIN_DISTINCT_TAGS = 2

# The one signature the analyzer may NAME when it matches exactly: the M3UA
# transfer profile (version 1, reserved 0, class 1 type 1 common header, then
# a Protocol Data parameter, tag 0x0210: RFC 4666 §8.2).
_M3UA_PREFIX = b"\x01\x00\x01\x01"
_M3UA_PROTOCOL_DATA_TAG = b"\x02\x10"


def byte_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte over the sampled bytes (8.0 = uniform)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            share = count / total
            entropy -= share * math.log2(share)
    return entropy


def common_prefix(messages: list[bytes], cap: int = _MAX_PREFIX_BYTES) -> bytes:
    """Longest common leading byte run across the sampled messages, capped:
    the "repeated fixed header" signal (e.g. a leading ``01 00 01 01``)."""
    prefix = messages[0][:cap]
    for message in messages[1:]:
        end = 0
        limit = min(len(prefix), len(message))
        while end < limit and prefix[end] == message[end]:
            end += 1
        prefix = prefix[:end]
        if not prefix:
            break
    return prefix


def walk_tlv(message: bytes, scheme: dict, start: int, max_fields: int = 64) -> dict | None:
    """One TLV walk of ``message`` under ``scheme`` from ``start``. Every
    step validates before it slices (length floor, end within the message)
    and any violation fails the whole walk, a scheme only survives when it
    explains essentially all of every sampled message."""
    header = scheme["tag_size"] + scheme["len_size"]
    offset = start
    fields = 0
    tags: set[bytes] = set()
    while offset + header <= len(message) and fields < max_fields:
        length = int.from_bytes(message[offset + scheme["tag_size"] : offset + header], "big")
        if scheme["includes_header"]:
            if length < header:
                return None
            value_len = length - header
        else:
            value_len = length
        end = offset + header + value_len
        if end > len(message):
            return None
        fields += 1
        tags.add(message[offset : offset + scheme["tag_size"]])
        offset = end + (scheme["align"] - end % scheme["align"]) % scheme["align"]
    if fields == 0:
        return None
    return {
        "fields": fields,
        "tags": tags,
        "consumed": min(offset, len(message)),
        "ratio": min(offset, len(message)) / len(message),
    }


def find_tlv_scheme(messages: list[bytes]) -> dict | None:
    """The (scheme, start) pair that consistently frames every sampled
    message: none when no family explains the bytes (honest "no framing
    matched"). More total fields wins ties deterministically."""
    best: dict | None = None
    for scheme in TLV_SCHEMES:
        for start in _TLV_STARTS:
            total_fields = 0
            tags: set[bytes] = set()
            for message in messages:
                if not message:
                    return best
                walked = walk_tlv(message, scheme, start)
                if walked is None or walked["ratio"] < _TLV_MIN_CONSUMED:
                    total_fields = 0
                    break
                total_fields += walked["fields"]
                tags |= walked["tags"]
            if total_fields >= _TLV_MIN_FIELDS and len(tags) >= _TLV_MIN_DISTINCT_TAGS:
                if best is None or total_fields > best["fields"]:
                    best = {**scheme, "start": start, "fields": total_fields, "distinct": len(tags)}
    return best


def structural_profile(directions: list[list[bytes]]) -> dict | None:
    """The full structural profile of a message group split per direction:
    per-direction length histogram, common fixed header, TLV framing, and
    field-boundary entropy. None below the detection floors (chatter, not a
    channel: honest absence). Message lists must already be size-capped by
    the caller."""
    messages = [message for direction in directions for message in direction]
    if len(messages) < MIN_STRUCT_MESSAGES or sum(map(len, messages)) < MIN_STRUCT_BYTES:
        return None
    sample = messages[:_MAX_SAMPLE_MESSAGES]
    lengths = sorted(len(message) for message in messages)
    prefix = common_prefix(sample)
    tlv = find_tlv_scheme(sample)
    entropy = byte_entropy(b"".join(sample)[:_MAX_ENTROPY_BYTES])
    profile = {
        "directions": sum(1 for direction in directions if direction),
        "messages": len(messages),
        "min_len": lengths[0],
        "max_len": lengths[-1],
        "median_len": lengths[len(lengths) // 2],
        "prefix": prefix if len(prefix) >= _MIN_PREFIX_BYTES else b"",
        "tlv": tlv,
        "entropy": entropy,
        "signature": None,
    }
    if (
        profile["prefix"].startswith(_M3UA_PREFIX)
        and tlv is not None
        and tlv["includes_header"]
        and tlv["tag_size"] == 2
        and tlv["start"] == 8
        and any(message[8:10] == _M3UA_PROTOCOL_DATA_TAG for message in sample if len(message) >= 10)
    ):
        profile["signature"] = "M3UA"
    return profile


def structural_value(profile: dict) -> str:
    """The finding-row value line. Honesty rule made literal: a matched
    signature may name the protocol; everything else is labelled an
    inference and never claims identity."""
    tlv = profile.get("tlv")
    shape = f"{tlv['label']} from byte {tlv['start']}, {tlv['distinct']} tag(s)" if tlv else "no TLV framing matched"
    identity = (
        f"{profile['signature']} (signature matched)"
        if profile.get("signature")
        else "protocol not identified (inferred structure only)"
    )
    return (
        f"{identity}: {shape}, {profile['directions']} direction(s), "
        f"median len {profile['median_len']}, entropy {profile['entropy']:.1f}/8.0"
    )
