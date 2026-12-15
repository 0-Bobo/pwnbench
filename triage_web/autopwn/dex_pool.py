"""Minimal DEX string-pool dump: header string_ids + string_data walk only.

No class/field/method/code parsing (deliberately not a full DEX loader).
Decodes MUTF-8 (Dalvik modified UTF-8) exactly: an embedded NUL arrives as the
two-byte C0 80 sequence and astral characters as CESU-8 surrogate pairs, so
pool contents round-trip losslessly: apk.parse_dex's lossy ``replace`` decode
collapses C0 80 into replacement characters, which breaks exact string matching
(e.g. the whispers Polybius rows contain NUL filler cells).

Per the DEX spec string_ids are sorted by UTF-16 code units, so the returned
order is pool order, not the challenge class's field initialization order.
"""

from __future__ import annotations

import struct

DEFAULT_LIMIT = 8192


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
        if shift > 28:
            raise ValueError("uleb128 too long")


def mutf8_decode(raw: bytes) -> str:
    """Dalvik MUTF-8 bytes -> str; invalid sequences become U+FFFD (per byte)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b < 0x80:
            out.append(chr(b))
            i += 1
            continue
        if b == 0xC0 and i + 1 < n and raw[i + 1] == 0x80:
            out.append("\x00")  # MUTF-8 encoded NUL
            i += 2
            continue
        cp: int | None = None
        if 0xC2 <= b <= 0xDF and i + 1 < n and raw[i + 1] & 0xC0 == 0x80:
            cp = ((b & 0x1F) << 6) | (raw[i + 1] & 0x3F)
            i += 2
        elif 0xE0 <= b <= 0xEF and i + 2 < n and raw[i + 1] & 0xC0 == 0x80 and raw[i + 2] & 0xC0 == 0x80:
            cp = ((b & 0x0F) << 12) | ((raw[i + 1] & 0x3F) << 6) | (raw[i + 2] & 0x3F)
            if (
                0xD800 <= cp <= 0xDBFF
                and i + 5 < n
                and raw[i + 3] == 0xED
                and 0xB0 <= raw[i + 4] <= 0xBF
                and raw[i + 5] & 0xC0 == 0x80
            ):
                lo = ((raw[i + 3] & 0x0F) << 12) | ((raw[i + 4] & 0x3F) << 6) | (raw[i + 5] & 0x3F)
                if 0xDC00 <= lo <= 0xDFFF:
                    out.append(chr(0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)))
                    i += 6
                    continue
            i += 3
        else:
            i += 1
        if cp is None:
            out.append("\ufffd")
        else:
            out.append(chr(cp))
    return "".join(out)


def dex_strings(data: bytes, *, limit: int = DEFAULT_LIMIT) -> list[str]:
    """DexInfo-style string pool: utf16_size uleb128 + MUTF-8 bytes + NUL.

    Stops early (keeping what parsed) on a truncated or corrupt pool; raises
    ValueError when the bytes are not a DEX image at all.
    """
    if len(data) < 0x40 or data[:4] != b"dex\n":
        raise ValueError("not a DEX image (bad magic)")
    n_ids, ids_off = struct.unpack_from("<II", data, 0x38)
    out: list[str] = []
    for idx in range(min(n_ids, limit)):
        off = struct.unpack_from("<I", data, ids_off + 4 * idx)[0]
        try:
            _, off = _uleb128(data, off)  # utf16_size prefix (sanity only)
            end = data.index(b"\x00", off)
            out.append(mutf8_decode(data[off:end]))
        except (IndexError, struct.error, ValueError):
            break
    return out
