from __future__ import annotations

import hmac
import struct
from collections.abc import Callable
from functools import lru_cache

from triage_web.crypto.toolkit import (
    ToolError,
    b_out,
    bytes_p,
    choice_p,
    int_p,
    tool,
)

TRIAGE_CRYPTO_BLOCK_MAX_BYTES = 64 * 1024
M32 = 0xFFFFFFFF
DIRECTION = ["encrypt", "decrypt"]
PADDING = ["pkcs7", "none", "zero"]


def _check_size(data: bytes) -> None:
    if len(data) > TRIAGE_CRYPTO_BLOCK_MAX_BYTES:
        raise ToolError(f"data exceeds the {TRIAGE_CRYPTO_BLOCK_MAX_BYTES}-byte cap for pure-Python block ciphers")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def _pad(data: bytes, block: int, padding: str) -> bytes:
    if padding == "pkcs7":
        n = block - len(data) % block
        return data + bytes([n]) * n
    if padding == "zero":
        return data + b"\0" * (-len(data) % block)
    if len(data) % block:
        raise ToolError(f"data length must be a multiple of {block} bytes when padding is 'none'")
    return data


def _unpad(data: bytes, block: int, padding: str) -> bytes:
    if padding == "pkcs7":
        n = data[-1] if data else 0
        if not 1 <= n <= block or data[-n:] != bytes([n]) * n:
            raise ToolError("invalid PKCS#7 padding (wrong key, IV or mode?)")
        return data[:-n]
    if padding == "zero":
        return data.rstrip(b"\0")
    return data


def _ctr_stream(enc: Callable[[bytes], bytes], counter: bytes, length: int) -> bytes:
    block = len(counter)
    value = int.from_bytes(counter, "big")
    out = bytearray()
    while len(out) < length:
        out += enc(value.to_bytes(block, "big"))
        value = (value + 1) % (1 << (8 * block))
    return bytes(out[:length])


def block_mode(
    enc: Callable[[bytes], bytes],
    dec: Callable[[bytes], bytes],
    block: int,
    data: bytes,
    iv: bytes,
    mode: str,
    direction: str,
    padding: str,
) -> bytes:
    _check_size(data)
    if mode != "ecb" and len(iv) != block:
        raise ToolError(f"iv must be exactly {block} bytes for {mode.upper()}")
    if mode == "ctr":
        stream = _ctr_stream(enc, iv, len(data))
        return _xor_bytes(data, stream) if data else b""
    if direction == "encrypt":
        data = _pad(data, block, padding)
        out = bytearray()
        prev = iv
        for i in range(0, len(data), block):
            chunk = data[i : i + block]
            if mode == "cbc":
                chunk = _xor_bytes(chunk, prev)
            prev = enc(chunk)
            out += prev
        return bytes(out)
    if len(data) % block or not data:
        raise ToolError(f"ciphertext length must be a non-zero multiple of {block} bytes")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), block):
        chunk = data[i : i + block]
        plain = dec(chunk)
        out += _xor_bytes(plain, prev) if mode == "cbc" else plain
        prev = chunk
    return _unpad(bytes(out), block, padding)


def _rot8(v: int, n: int) -> int:
    return ((v << n) | (v >> (8 - n))) & 0xFF


def _gen_sbox() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        sbox[p] = q ^ _rot8(q, 1) ^ _rot8(q, 2) ^ _rot8(q, 3) ^ _rot8(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


SBOX, INV_SBOX = _gen_sbox()


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


_MUL = {n: [_gmul(i, n) for i in range(256)] for n in (2, 3, 9, 11, 13, 14)}


def aes_expand_key(key: bytes) -> list[list[int]]:
    if len(key) not in (16, 24, 32):
        raise ToolError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    rounds = nk + 6
    words = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - nk], t, strict=True)])
    return [[b for w in words[4 * r : 4 * r + 4] for b in w] for r in range(rounds + 1)]


def _sub_shift(s: list[int], box: list[int], inverse: bool) -> list[int]:
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            src = (c + (-r if inverse else r)) % 4
            out[4 * c + r] = box[s[4 * src + r]]
    return out


def aes_encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    m2, m3 = _MUL[2], _MUL[3]
    s = [b ^ k for b, k in zip(block, rk[0], strict=True)]
    for rnd in range(1, len(rk)):
        s = _sub_shift(s, SBOX, False)
        if rnd != len(rk) - 1:
            t = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
                t += [
                    m2[a0] ^ m3[a1] ^ a2 ^ a3,
                    a0 ^ m2[a1] ^ m3[a2] ^ a3,
                    a0 ^ a1 ^ m2[a2] ^ m3[a3],
                    m3[a0] ^ a1 ^ a2 ^ m2[a3],
                ]
            s = t
        s = [b ^ k for b, k in zip(s, rk[rnd], strict=True)]
    return bytes(s)


def aes_decrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
    s = [b ^ k for b, k in zip(block, rk[-1], strict=True)]
    for rnd in range(len(rk) - 2, -1, -1):
        s = _sub_shift(s, INV_SBOX, True)
        s = [b ^ k for b, k in zip(s, rk[rnd], strict=True)]
        if rnd:
            t = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
                t += [
                    m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3],
                    m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
                    m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3],
                    m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3],
                ]
            s = t
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    y = 0
    for part in (aad, ct):
        for i in range(0, len(part), 16):
            y = _gf128_mul(y ^ int.from_bytes(part[i : i + 16].ljust(16, b"\0"), "big"), h)
    return _gf128_mul(y ^ ((len(aad) * 8) << 64 | len(ct) * 8), h)


def _inc32(block: bytes) -> bytes:
    return block[:12] + ((int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def aes_gcm(rk: list[list[int]], iv: bytes, data: bytes, aad: bytes, decrypt: bool) -> tuple[bytes, bytes]:
    def enc(block: bytes) -> bytes:
        return aes_encrypt_block(rk, block)

    h = int.from_bytes(enc(bytes(16)), "big")
    j0 = iv + bytes([0, 0, 0, 1]) if len(iv) == 12 else _ghash(h, b"", iv).to_bytes(16, "big")
    out = _xor_bytes(data, _ctr_stream_gcm(enc, _inc32(j0), len(data))) if data else b""
    ct = data if decrypt else out
    return out, _xor_bytes(enc(j0), _ghash(h, aad, ct).to_bytes(16, "big"))


def _ctr_stream_gcm(enc: Callable[[bytes], bytes], counter: bytes, length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        out += enc(counter)
        counter = _inc32(counter)
    return bytes(out[:length])


@tool(
    "aes",
    "symmetric",
    "AES",
    "AES-128/192/256 in ECB, CBC, CTR or GCM (pure Python, 64 KiB cap). GCM returns the tag; to decrypt supply it.",
    [
        bytes_p("data", "Data", "hex"),
        bytes_p("key", "Key (16/24/32 bytes)", "hex"),
        choice_p("mode", "Mode", ["ecb", "cbc", "ctr", "gcm"], "cbc"),
        choice_p("direction", "Direction", DIRECTION),
        bytes_p("iv", "IV / nonce / initial counter", "hex", False),
        choice_p("padding", "Padding (ECB/CBC)", PADDING),
        bytes_p("aad", "Additional data (GCM)", "text", False),
        bytes_p("tag", "Tag (GCM decrypt)", "hex", False),
    ],
)
def aes(data: bytes, key: bytes, mode: str, direction: str, iv: bytes, padding: str, aad: bytes, tag: bytes) -> dict:
    rk = aes_expand_key(key)
    if mode == "gcm":
        _check_size(data)
        if not iv:
            raise ToolError("GCM needs a nonce (12 bytes recommended)")
        if direction == "decrypt":
            if len(tag) != 16:
                raise ToolError("GCM decryption needs the 16-byte tag")
            out, computed = aes_gcm(rk, iv, data, aad, True)
            if not hmac.compare_digest(computed, tag):
                raise ToolError("GCM authentication failed (wrong key, nonce, AAD or tag)")
            return {**b_out(out), "authenticated": True}
        out, computed = aes_gcm(rk, iv, data, aad, False)
        return {**b_out(out), "tag": computed.hex()}
    out = block_mode(
        lambda b: aes_encrypt_block(rk, b), lambda b: aes_decrypt_block(rk, b), 16, data, iv, mode, direction, padding
    )
    return b_out(out)


@tool(
    "aes_ecb_detect",
    "symmetric",
    "ECB detector",
    "Count repeated 16-byte (or custom size) blocks - a sign of ECB mode.",
    [bytes_p("data", "Ciphertext", "hex"), int_p("block", "Block size", 16, 4, 64)],
)
def aes_ecb_detect(data: bytes, block: int) -> dict:
    chunks = [data[i : i + block] for i in range(0, len(data) - block + 1, block)]
    repeats = len(chunks) - len(set(chunks))
    return {
        "output": "likely ECB" if repeats else "no repeated blocks",
        "blocks": len(chunks),
        "repeated_blocks": repeats,
    }


IP = [
    58,
    50,
    42,
    34,
    26,
    18,
    10,
    2,
    60,
    52,
    44,
    36,
    28,
    20,
    12,
    4,
    62,
    54,
    46,
    38,
    30,
    22,
    14,
    6,
    64,
    56,
    48,
    40,
    32,
    24,
    16,
    8,
    57,
    49,
    41,
    33,
    25,
    17,
    9,
    1,
    59,
    51,
    43,
    35,
    27,
    19,
    11,
    3,
    61,
    53,
    45,
    37,
    29,
    21,
    13,
    5,
    63,
    55,
    47,
    39,
    31,
    23,
    15,
    7,
]
FP = [IP.index(i + 1) + 1 for i in range(64)]
EXP = [
    32,
    1,
    2,
    3,
    4,
    5,
    4,
    5,
    6,
    7,
    8,
    9,
    8,
    9,
    10,
    11,
    12,
    13,
    12,
    13,
    14,
    15,
    16,
    17,
    16,
    17,
    18,
    19,
    20,
    21,
    20,
    21,
    22,
    23,
    24,
    25,
    24,
    25,
    26,
    27,
    28,
    29,
    28,
    29,
    30,
    31,
    32,
    1,
]
PBOX = [
    16,
    7,
    20,
    21,
    29,
    12,
    28,
    17,
    1,
    15,
    23,
    26,
    5,
    18,
    31,
    10,
    2,
    8,
    24,
    14,
    32,
    27,
    3,
    9,
    19,
    13,
    30,
    6,
    22,
    11,
    4,
    25,
]
PC1 = [
    57,
    49,
    41,
    33,
    25,
    17,
    9,
    1,
    58,
    50,
    42,
    34,
    26,
    18,
    10,
    2,
    59,
    51,
    43,
    35,
    27,
    19,
    11,
    3,
    60,
    52,
    44,
    36,
    63,
    55,
    47,
    39,
    31,
    23,
    15,
    7,
    62,
    54,
    46,
    38,
    30,
    22,
    14,
    6,
    61,
    53,
    45,
    37,
    29,
    21,
    13,
    5,
    28,
    20,
    12,
    4,
]
PC2 = [
    14,
    17,
    11,
    24,
    1,
    5,
    3,
    28,
    15,
    6,
    21,
    10,
    23,
    19,
    12,
    4,
    26,
    8,
    16,
    7,
    27,
    20,
    13,
    2,
    41,
    52,
    31,
    37,
    47,
    55,
    30,
    40,
    51,
    45,
    33,
    48,
    44,
    49,
    39,
    56,
    34,
    53,
    46,
    42,
    50,
    36,
    29,
    32,
]
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
SBOXES = [
    [
        14,
        4,
        13,
        1,
        2,
        15,
        11,
        8,
        3,
        10,
        6,
        12,
        5,
        9,
        0,
        7,
        0,
        15,
        7,
        4,
        14,
        2,
        13,
        1,
        10,
        6,
        12,
        11,
        9,
        5,
        3,
        8,
        4,
        1,
        14,
        8,
        13,
        6,
        2,
        11,
        15,
        12,
        9,
        7,
        3,
        10,
        5,
        0,
        15,
        12,
        8,
        2,
        4,
        9,
        1,
        7,
        5,
        11,
        3,
        14,
        10,
        0,
        6,
        13,
    ],
    [
        15,
        1,
        8,
        14,
        6,
        11,
        3,
        4,
        9,
        7,
        2,
        13,
        12,
        0,
        5,
        10,
        3,
        13,
        4,
        7,
        15,
        2,
        8,
        14,
        12,
        0,
        1,
        10,
        6,
        9,
        11,
        5,
        0,
        14,
        7,
        11,
        10,
        4,
        13,
        1,
        5,
        8,
        12,
        6,
        9,
        3,
        2,
        15,
        13,
        8,
        10,
        1,
        3,
        15,
        4,
        2,
        11,
        6,
        7,
        12,
        0,
        5,
        14,
        9,
    ],
    [
        10,
        0,
        9,
        14,
        6,
        3,
        15,
        5,
        1,
        13,
        12,
        7,
        11,
        4,
        2,
        8,
        13,
        7,
        0,
        9,
        3,
        4,
        6,
        10,
        2,
        8,
        5,
        14,
        12,
        11,
        15,
        1,
        13,
        6,
        4,
        9,
        8,
        15,
        3,
        0,
        11,
        1,
        2,
        12,
        5,
        10,
        14,
        7,
        1,
        10,
        13,
        0,
        6,
        9,
        8,
        7,
        4,
        15,
        14,
        3,
        11,
        5,
        2,
        12,
    ],
    [
        7,
        13,
        14,
        3,
        0,
        6,
        9,
        10,
        1,
        2,
        8,
        5,
        11,
        12,
        4,
        15,
        13,
        8,
        11,
        5,
        6,
        15,
        0,
        3,
        4,
        7,
        2,
        12,
        1,
        10,
        14,
        9,
        10,
        6,
        9,
        0,
        12,
        11,
        7,
        13,
        15,
        1,
        3,
        14,
        5,
        2,
        8,
        4,
        3,
        15,
        0,
        6,
        10,
        1,
        13,
        8,
        9,
        4,
        5,
        11,
        12,
        7,
        2,
        14,
    ],
    [
        2,
        12,
        4,
        1,
        7,
        10,
        11,
        6,
        8,
        5,
        3,
        15,
        13,
        0,
        14,
        9,
        14,
        11,
        2,
        12,
        4,
        7,
        13,
        1,
        5,
        0,
        15,
        10,
        3,
        9,
        8,
        6,
        4,
        2,
        1,
        11,
        10,
        13,
        7,
        8,
        15,
        9,
        12,
        5,
        6,
        3,
        0,
        14,
        11,
        8,
        12,
        7,
        1,
        14,
        2,
        13,
        6,
        15,
        0,
        9,
        10,
        4,
        5,
        3,
    ],
    [
        12,
        1,
        10,
        15,
        9,
        2,
        6,
        8,
        0,
        13,
        3,
        4,
        14,
        7,
        5,
        11,
        10,
        15,
        4,
        2,
        7,
        12,
        9,
        5,
        6,
        1,
        13,
        14,
        0,
        11,
        3,
        8,
        9,
        14,
        15,
        5,
        2,
        8,
        12,
        3,
        7,
        0,
        4,
        10,
        1,
        13,
        11,
        6,
        4,
        3,
        2,
        12,
        9,
        5,
        15,
        10,
        11,
        14,
        1,
        7,
        6,
        0,
        8,
        13,
    ],
    [
        4,
        11,
        2,
        14,
        15,
        0,
        8,
        13,
        3,
        12,
        9,
        7,
        5,
        10,
        6,
        1,
        13,
        0,
        11,
        7,
        4,
        9,
        1,
        10,
        14,
        3,
        5,
        12,
        2,
        15,
        8,
        6,
        1,
        4,
        11,
        13,
        12,
        3,
        7,
        14,
        10,
        15,
        6,
        8,
        0,
        5,
        9,
        2,
        6,
        11,
        13,
        8,
        1,
        4,
        10,
        7,
        9,
        5,
        0,
        15,
        14,
        2,
        3,
        12,
    ],
    [
        13,
        2,
        8,
        4,
        6,
        15,
        11,
        1,
        10,
        9,
        3,
        14,
        5,
        0,
        12,
        7,
        1,
        15,
        13,
        8,
        10,
        3,
        7,
        4,
        12,
        5,
        6,
        11,
        0,
        14,
        9,
        2,
        7,
        11,
        4,
        1,
        9,
        12,
        14,
        2,
        0,
        6,
        10,
        13,
        15,
        3,
        5,
        8,
        2,
        1,
        14,
        7,
        4,
        10,
        8,
        13,
        15,
        12,
        9,
        0,
        3,
        5,
        6,
        11,
    ],
]


def _permute(value: int, table: list[int], width: int) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (width - pos)) & 1)
    return out


def des_subkeys(key: bytes) -> list[int]:
    k = _permute(int.from_bytes(key, "big"), PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    keys = []
    for s in SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        keys.append(_permute((c << 28) | d, PC2, 56))
    return keys


def _feistel(r: int, subkey: int) -> int:
    x = _permute(r, EXP, 32) ^ subkey
    out = 0
    for i in range(8):
        chunk = (x >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0x20) >> 4) | (chunk & 1)
        out = (out << 4) | SBOXES[i][row * 16 + ((chunk >> 1) & 0xF)]
    return _permute(out, PBOX, 32)


def des_block(subkeys: list[int], block: bytes) -> bytes:
    v = _permute(int.from_bytes(block, "big"), IP, 64)
    left, right = v >> 32, v & 0xFFFFFFFF
    for k in subkeys:
        left, right = right, left ^ _feistel(right, k)
    return _permute((right << 32) | left, FP, 64).to_bytes(8, "big")


def _des_funcs(key: bytes) -> tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]]:
    if len(key) == 8:
        ks = des_subkeys(key)
        return lambda b: des_block(ks, b), lambda b: des_block(ks[::-1], b)
    if len(key) not in (16, 24):
        raise ToolError("DES key must be 8 bytes (3DES: 16 or 24 bytes)")
    k1, k2, k3 = key[:8], key[8:16], key[16:24] or key[:8]
    s1, s2, s3 = des_subkeys(k1), des_subkeys(k2), des_subkeys(k3)
    return (
        lambda b: des_block(s3, des_block(s2[::-1], des_block(s1, b))),
        lambda b: des_block(s1[::-1], des_block(s2, des_block(s3[::-1], b))),
    )


@tool(
    "des",
    "symmetric",
    "DES / 3DES",
    "Single DES (8-byte key) or Triple DES EDE (16/24-byte key) in ECB, CBC or CTR.",
    [
        bytes_p("data", "Data", "hex"),
        bytes_p("key", "Key (8, 16 or 24 bytes)", "hex"),
        choice_p("mode", "Mode", ["ecb", "cbc", "ctr"], "cbc"),
        choice_p("direction", "Direction", DIRECTION),
        bytes_p("iv", "IV (8 bytes)", "hex", False),
        choice_p("padding", "Padding (ECB/CBC)", PADDING),
    ],
)
def des(data: bytes, key: bytes, mode: str, direction: str, iv: bytes, padding: str) -> dict:
    enc, dec = _des_funcs(key)
    return b_out(block_mode(enc, dec, 8, data, iv, mode, direction, padding))


@lru_cache(maxsize=1)
def _pi_words() -> tuple[int, ...]:
    bits = 32 * 1042 + 64
    one = 1 << (bits + 32)

    def arctan_inv(x: int) -> int:
        term = one // x
        total = term
        x2 = x * x
        k = 1
        sign = -1
        while term:
            term //= x2
            k += 2
            total += sign * (term // k)
            sign = -sign
        return total

    pi = 4 * (4 * arctan_inv(5) - arctan_inv(239))
    frac = (pi - 3 * one) >> 32
    frac >>= bits - 32 * 1042
    return tuple((frac >> (32 * (1041 - i))) & 0xFFFFFFFF for i in range(1042))


class _Blowfish:
    def __init__(self, key: bytes) -> None:
        if not 4 <= len(key) <= 56:
            raise ToolError("Blowfish key must be 4 to 56 bytes")
        words = _pi_words()
        self.p = list(words[:18])
        self.s = [list(words[18 + 256 * i : 18 + 256 * (i + 1)]) for i in range(4)]
        for i in range(18):
            chunk = bytes(key[(4 * i + j) % len(key)] for j in range(4))
            self.p[i] ^= int.from_bytes(chunk, "big")
        left = right = 0
        for i in range(0, 18, 2):
            left, right = self._crypt(left, right, False)
            self.p[i], self.p[i + 1] = left, right
        for box in self.s:
            for i in range(0, 256, 2):
                left, right = self._crypt(left, right, False)
                box[i], box[i + 1] = left, right

    def _f(self, x: int) -> int:
        s = self.s
        return (((s[0][x >> 24] + s[1][(x >> 16) & 255]) & M32) ^ s[2][(x >> 8) & 255]) + s[3][x & 255] & M32

    def _crypt(self, left: int, right: int, decrypt: bool) -> tuple[int, int]:
        p = self.p[::-1] if decrypt else self.p
        for i in range(16):
            left ^= p[i]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= p[16]
        left ^= p[17]
        return left, right

    def block(self, data: bytes, decrypt: bool) -> bytes:
        left, right = struct.unpack(">II", data)
        return struct.pack(">II", *self._crypt(left, right, decrypt))


@tool(
    "blowfish",
    "symmetric",
    "Blowfish",
    "Blowfish (4-56 byte key) in ECB, CBC or CTR.",
    [
        bytes_p("data", "Data", "hex"),
        bytes_p("key", "Key (4-56 bytes)", "hex"),
        choice_p("mode", "Mode", ["ecb", "cbc", "ctr"], "cbc"),
        choice_p("direction", "Direction", DIRECTION),
        bytes_p("iv", "IV (8 bytes)", "hex", False),
        choice_p("padding", "Padding (ECB/CBC)", PADDING),
    ],
)
def blowfish(data: bytes, key: bytes, mode: str, direction: str, iv: bytes, padding: str) -> dict:
    cipher = _Blowfish(key)
    return b_out(
        block_mode(
            lambda b: cipher.block(b, False), lambda b: cipher.block(b, True), 8, data, iv, mode, direction, padding
        )
    )


def _quarter(s: list[int], a: int, b: int, c: int, d: int) -> None:
    def rotl(v: int, n: int) -> int:
        return ((v << n) | (v >> (32 - n))) & M32

    s[a] = (s[a] + s[b]) & M32
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
        *struct.unpack("<8I", key),
        counter & M32,
        *struct.unpack("<3I", nonce),
    ]
    work = list(state)
    for _ in range(10):
        _quarter(work, 0, 4, 8, 12)
        _quarter(work, 1, 5, 9, 13)
        _quarter(work, 2, 6, 10, 14)
        _quarter(work, 3, 7, 11, 15)
        _quarter(work, 0, 5, 10, 15)
        _quarter(work, 1, 6, 11, 12)
        _quarter(work, 2, 7, 8, 13)
        _quarter(work, 3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & M32 for a, b in zip(work, state, strict=True)))


@tool(
    "chacha20",
    "symmetric",
    "ChaCha20",
    "RFC 8439 ChaCha20 stream cipher (32-byte key, 12-byte nonce); encryption and decryption are identical.",
    [
        bytes_p("data", "Data", "hex"),
        bytes_p("key", "Key (32 bytes)", "hex"),
        bytes_p("nonce", "Nonce (12 bytes)", "hex"),
        int_p("counter", "Initial block counter", 0, 0, 0xFFFFFFFF),
    ],
)
def chacha20(data: bytes, key: bytes, nonce: bytes, counter: int) -> dict:
    if len(key) != 32 or len(nonce) != 12:
        raise ToolError("ChaCha20 needs a 32-byte key and a 12-byte nonce")
    _check_size(data)
    blocks = (len(data) + 63) // 64
    if counter + blocks > 1 << 32:
        raise ToolError("block counter would overflow")
    stream = b"".join(chacha20_block(key, counter + i, nonce) for i in range(blocks))
    return b_out(_xor_bytes(data, stream[: len(data)]) if data else b"")


def rc4_stream(key: bytes, length: int, drop: int) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for n in range(drop + length):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        if n >= drop:
            out.append(s[(s[i] + s[j]) & 255])
    return bytes(out)


@tool(
    "rc4",
    "symmetric",
    "RC4",
    "RC4 / ARC4 stream cipher with optional RC4-drop[n].",
    [
        bytes_p("data", "Data", "hex"),
        bytes_p("key", "Key (1-256 bytes)", "hex"),
        int_p("drop", "Drop first n keystream bytes", 0, 0, 4096),
    ],
)
def rc4(data: bytes, key: bytes, drop: int) -> dict:
    if not 1 <= len(key) <= 256:
        raise ToolError("RC4 key must be 1 to 256 bytes")
    return b_out(_xor_bytes(data, rc4_stream(key, len(data), drop)) if data else b"")
