from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import re
import struct
import zlib

from triage_web.crypto.toolkit import (
    ToolError,
    b_out,
    big_p,
    bool_p,
    bytes_p,
    choice_p,
    int_p,
    text_p,
    tool,
)

try:
    import bcrypt as _bcrypt

    HAS_BCRYPT = True
except ImportError:
    _bcrypt = None
    HAS_BCRYPT = False

M32 = 0xFFFFFFFF


def _ints(text: str) -> list[int]:
    return [int(v) for v in text.split()]


def _rol(x: int, n: int) -> int:
    x &= M32
    return ((x << n) | (x >> (32 - n))) & M32


def _md_pad(data: bytes, big_endian: bool = False) -> bytes:
    pad = b"\x80" + b"\0" * ((55 - len(data)) % 64)
    return data + pad + struct.pack(">Q" if big_endian else "<Q", len(data) * 8 & 0xFFFFFFFFFFFFFFFF)


def md4(data: bytes) -> bytes:
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    msg = _md_pad(data)
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off : off + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in range(16):
            k = i
            s = (3, 7, 11, 19)[i % 4]
            f = (b & c) | (~b & d)
            a, b, c, d = d, _rol(a + f + x[k], s), b, c
        for i in range(16):
            k = (i % 4) * 4 + i // 4
            s = (3, 5, 9, 13)[i % 4]
            f = (b & c) | (b & d) | (c & d)
            a, b, c, d = d, _rol(a + f + x[k] + 0x5A827999, s), b, c
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            s = (3, 9, 11, 15)[i % 4]
            f = b ^ c ^ d
            a, b, c, d = d, _rol(a + f + x[order[i]] + 0x6ED9EBA1, s), b, c
        a, b, c, d = (a + aa) & M32, (b + bb) & M32, (c + cc) & M32, (d + dd) & M32
    return struct.pack("<4I", a, b, c, d)


_RMD_R1 = _ints(
    "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 7 4 13 1 10 6 15 3 12 0 9 5 2 14 11 8 3 10 14 4 9 15 8 1 2 7 0 "
    "6 13 11 5 12 1 9 11 10 0 8 12 4 13 3 7 15 14 5 6 2 4 0 5 9 7 12 2 10 14 1 3 8 11 6 15 13 "
)
_RMD_R2 = _ints(
    "5 14 7 0 9 2 11 4 13 6 15 8 1 10 3 12 6 11 3 7 0 13 5 10 14 15 8 12 4 9 1 2 15 5 1 3 7 14 6 9 11 8 "
    "12 2 10 0 4 13 8 6 4 1 3 11 15 0 5 12 2 13 9 7 10 14 12 15 10 4 1 5 8 7 6 2 13 14 0 3 9 11 "
)
_RMD_S1 = _ints(
    "11 14 15 12 5 8 7 9 11 13 14 15 6 7 9 8 7 6 8 13 11 9 7 15 7 12 15 9 11 7 13 12 11 13 6 7 14 9 13 15 "
    "14 8 13 6 5 12 7 5 11 12 14 15 14 15 9 8 9 14 5 6 8 6 5 12 9 15 5 11 6 8 13 12 5 12 13 14 11 8 5 6 "
)
_RMD_S2 = _ints(
    "8 9 9 11 13 15 15 5 7 7 8 11 14 14 12 6 9 13 15 7 12 8 9 11 7 7 12 7 6 15 13 11 9 7 15 11 8 6 6 14 "
    "12 13 5 14 13 13 7 5 15 5 8 11 14 14 6 14 6 9 12 9 12 5 15 8 8 5 12 9 12 5 14 6 8 13 6 5 15 13 11 11 "
)
_RMD_K1 = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_K2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(data: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = _md_pad(data)
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off : off + 64])
        a1, b1, c1, d1, e1 = h
        a2, b2, c2, d2, e2 = h
        for j in range(80):
            t = (_rol(a1 + _rmd_f(j, b1, c1, d1) + x[_RMD_R1[j]] + _RMD_K1[j // 16], _RMD_S1[j]) + e1) & M32
            a1, e1, d1, c1, b1 = e1, d1, _rol(c1, 10), b1, t
            t = (_rol(a2 + _rmd_f(79 - j, b2, c2, d2) + x[_RMD_R2[j]] + _RMD_K2[j // 16], _RMD_S2[j]) + e2) & M32
            a2, e2, d2, c2, b2 = e2, d2, _rol(c2, 10), b2, t
        t = (h[1] + c1 + d2) & M32
        h = [t, (h[2] + d1 + e2) & M32, (h[3] + e1 + a2) & M32, (h[4] + a1 + b2) & M32, (h[0] + b1 + c2) & M32]
    return struct.pack("<5I", *h)


def _ntlm(data: bytes) -> bytes:
    return md4(data.decode("utf-8", "replace").encode("utf-16-le"))


HASHLIB_ALGOS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "blake2b",
    "blake2s",
)
ALGORITHMS = ("md4", "ripemd160", "ntlm", *HASHLIB_ALGOS, "shake_128", "shake_256")
BLOCK_SIZE = {
    "md4": 64,
    "ripemd160": 64,
    "md5": 64,
    "sha1": 64,
    "sha224": 64,
    "sha256": 64,
    "sha384": 128,
    "sha512": 128,
    "sha3_224": 144,
    "sha3_256": 136,
    "sha3_384": 104,
    "sha3_512": 72,
    "blake2b": 128,
    "blake2s": 64,
}


def digest(algorithm: str, data: bytes, length: int = 32) -> bytes:
    if algorithm == "md4":
        return md4(data)
    if algorithm == "ripemd160":
        return ripemd160(data)
    if algorithm == "ntlm":
        return _ntlm(data)
    if algorithm.startswith("shake_"):
        return hashlib.new(algorithm, data).digest(length)
    return hashlib.new(algorithm, data).digest()


@tool(
    "hash",
    "hash",
    "Hash",
    "MD4, MD5, SHA-1/2/3, SHAKE, BLAKE2, RIPEMD-160, NTLM.",
    [
        bytes_p("data", "Data"),
        choice_p("algorithm", "Algorithm", list(ALGORITHMS), "sha256"),
        int_p("length", "Output bytes (SHAKE only)", 32, 1, 1024),
    ],
)
def hash_tool(data: bytes, algorithm: str, length: int) -> dict:
    d = digest(algorithm, data, length)
    return {"output": d.hex(), "algorithm": algorithm, "base64": base64.b64encode(d).decode()}


@tool(
    "hash_all",
    "hash",
    "Hash with every algorithm",
    "Digest the input with every supported algorithm.",
    [bytes_p("data", "Data")],
)
def hash_all(data: bytes) -> dict:
    rows = {a: digest(a, data).hex() for a in ALGORITHMS}
    return {"output": "\n".join(f"{a}: {h}" for a, h in rows.items()), "digests": rows}


@tool(
    "hmac",
    "hash",
    "HMAC",
    "RFC 2104 HMAC over any block-based hash above.",
    [
        bytes_p("data", "Message"),
        bytes_p("key", "Key"),
        choice_p("algorithm", "Algorithm", list(BLOCK_SIZE), "sha256"),
    ],
)
def hmac_tool(data: bytes, key: bytes, algorithm: str) -> dict:
    block = BLOCK_SIZE[algorithm]
    if len(key) > block:
        key = digest(algorithm, key)
    key = key.ljust(block, b"\0")
    inner = digest(algorithm, bytes(k ^ 0x36 for k in key) + data)
    out = digest(algorithm, bytes(k ^ 0x5C for k in key) + inner)
    return {"output": out.hex(), "algorithm": algorithm}


CRC_CATALOG = {
    "crc8": (8, 0x07, 0x00, False, False, 0x00),
    "crc8_maxim": (8, 0x31, 0x00, True, True, 0x00),
    "crc16_ccitt_false": (16, 0x1021, 0xFFFF, False, False, 0x0000),
    "crc16_xmodem": (16, 0x1021, 0x0000, False, False, 0x0000),
    "crc16_kermit": (16, 0x1021, 0x0000, True, True, 0x0000),
    "crc16_arc": (16, 0x8005, 0x0000, True, True, 0x0000),
    "crc16_modbus": (16, 0x8005, 0xFFFF, True, True, 0x0000),
    "crc16_x25": (16, 0x1021, 0xFFFF, True, True, 0xFFFF),
    "crc24_openpgp": (24, 0x864CFB, 0xB704CE, False, False, 0x000000),
    "crc32": (32, 0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "crc32_bzip2": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0xFFFFFFFF),
    "crc32_mpeg2": (32, 0x04C11DB7, 0xFFFFFFFF, False, False, 0x00000000),
    "crc32c": (32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF),
    "crc64_ecma182": (64, 0x42F0E1EBA9EA3693, 0, False, False, 0),
    "crc64_xz": (64, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF, True, True, 0xFFFFFFFFFFFFFFFF),
}


def _reflect(value: int, width: int) -> int:
    return int(f"{value:0{width}b}"[::-1], 2)


def crc_compute(data: bytes, width: int, poly: int, init: int, refin: bool, refout: bool, xorout: int) -> int:
    mask = (1 << width) - 1
    table = []
    for byte in range(256):
        if refin:
            r = byte
            rpoly = _reflect(poly, width)
            for _ in range(8):
                r = (r >> 1) ^ rpoly if r & 1 else r >> 1
        else:
            r = byte << (width - 8) if width >= 8 else byte
            for _ in range(8):
                r = ((r << 1) ^ poly) & mask if r >> (width - 1) & 1 else (r << 1) & mask
        table.append(r)
    crc = _reflect(init, width) if refin else init
    for b in data:
        if refin:
            crc = (crc >> 8) ^ table[(crc ^ b) & 0xFF]
        else:
            crc = ((crc << 8) & mask) ^ table[((crc >> (width - 8)) ^ b) & 0xFF]
    if refin != refout:
        crc = _reflect(crc, width)
    return (crc ^ xorout) & mask


@tool(
    "crc",
    "hash",
    "CRC",
    "Catalogued CRC-8/16/24/32/64 variants, or 'custom' with explicit Rocksoft parameters (width 8-64).",
    [
        bytes_p("data", "Data"),
        choice_p("algorithm", "Variant", [*CRC_CATALOG, "custom"], "crc32"),
        int_p("width", "Width (custom)", 32, 8, 64),
        big_p("poly", "Polynomial (custom)", "0x04C11DB7", False),
        big_p("init", "Init (custom)", "0xFFFFFFFF", False),
        big_p("xorout", "XOR out (custom)", "0xFFFFFFFF", False),
        bool_p("refin", "Reflect input (custom)", True),
        bool_p("refout", "Reflect output (custom)", True),
    ],
)
def crc(data: bytes, algorithm: str, width: int, poly: int, init: int, xorout: int, refin: bool, refout: bool) -> dict:
    if algorithm == "custom":
        params = (width, poly, init, refin, refout, xorout)
        if any(v >> width for v in (poly, init, xorout)):
            raise ToolError("poly, init and xorout must fit in the CRC width")
    else:
        params = CRC_CATALOG[algorithm]
    value = crc_compute(data, *params)
    return {"output": f"{value:0{params[0] // 4}x}", "decimal": str(value), "algorithm": algorithm}


FNV = {
    "fnv1_32": (32, 0x811C9DC5, 0x01000193, False),
    "fnv1a_32": (32, 0x811C9DC5, 0x01000193, True),
    "fnv1_64": (64, 0xCBF29CE484222325, 0x100000001B3, False),
    "fnv1a_64": (64, 0xCBF29CE484222325, 0x100000001B3, True),
}
CHECKSUMS = ["adler32", "crc32_zlib", "djb2", "sdbm", *FNV]


@tool(
    "checksum",
    "hash",
    "Simple checksums",
    "Adler-32, zlib CRC-32, FNV-1/1a (32/64-bit), DJB2, SDBM.",
    [bytes_p("data", "Data"), choice_p("algorithm", "Algorithm", CHECKSUMS, "adler32")],
)
def checksum(data: bytes, algorithm: str) -> dict:
    if algorithm == "adler32":
        v = zlib.adler32(data)
        width = 32
    elif algorithm == "crc32_zlib":
        v = zlib.crc32(data)
        width = 32
    elif algorithm == "djb2":
        v = 5381
        for b in data:
            v = (v * 33 + b) & M32
        width = 32
    elif algorithm == "sdbm":
        v = 0
        for b in data:
            v = (b + (v << 6) + (v << 16) - v) & M32
        width = 32
    else:
        width, v, prime, alt = FNV[algorithm]
        mask = (1 << width) - 1
        for b in data:
            v = ((v ^ b) * prime) & mask if alt else ((v * prime) & mask) ^ b
    return {"output": f"{v:0{width // 4}x}", "decimal": str(v)}


_PBKDF2_ALGOS = ["sha1", "sha224", "sha256", "sha384", "sha512", "md5"]
TRIAGE_CRYPTO_PBKDF2_MAX_ITERS = 2_000_000


@tool(
    "pbkdf2",
    "hash",
    "PBKDF2",
    "Derive a key (hex) and optionally verify it against an expected value.",
    [
        bytes_p("password", "Password"),
        bytes_p("salt", "Salt"),
        choice_p("algorithm", "Hash", _PBKDF2_ALGOS, "sha256"),
        int_p("iterations", "Iterations", 10000, 1, TRIAGE_CRYPTO_PBKDF2_MAX_ITERS),
        int_p("length", "Output bytes", 32, 1, 1024),
        text_p("expected", "Expected hex (verify)", "", False, False),
    ],
)
def pbkdf2(password: bytes, salt: bytes, algorithm: str, iterations: int, length: int, expected: str) -> dict:
    out = hashlib.pbkdf2_hmac(algorithm, password, salt, iterations, length).hex()
    result = {"output": out}
    if expected.strip():
        if not expected.isascii():
            raise ToolError("expected: must be ASCII hex digits")
        result["match"] = _hmac.compare_digest(out, expected.strip().lower())
    return result


@tool(
    "scrypt",
    "hash",
    "scrypt",
    "Derive a key with scrypt (memory use capped at 32 MiB).",
    [
        bytes_p("password", "Password"),
        bytes_p("salt", "Salt"),
        int_p("n", "N (power of two)", 16384, 2, 32768),
        int_p("r", "r", 8, 1, 32),
        int_p("p", "p", 1, 1, 16),
        int_p("length", "Output bytes", 32, 1, 256),
    ],
)
def scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, length: int) -> dict:
    if n & (n - 1):
        raise ToolError("N must be a power of two")
    if 128 * n * r > 32 * 1024 * 1024:
        raise ToolError("scrypt memory use exceeds the 32 MiB cap")
    out = hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=length, maxmem=64 * 1024 * 1024)
    return {"output": out.hex()}


_BCRYPT_RE = re.compile(r"^\$2[abxy]?\$(\d{2})\$[./A-Za-z0-9]{53}$")
TRIAGE_CRYPTO_BCRYPT_MAX_COST = 14


@tool(
    "bcrypt_verify",
    "hash",
    "bcrypt verify",
    "Check a password against a bcrypt hash (needs the optional 'bcrypt' package).",
    [bytes_p("password", "Password"), text_p("hash", "bcrypt hash", "", True, False)],
)
def bcrypt_verify(password: bytes, hash: str) -> dict:
    m = _BCRYPT_RE.match(hash.strip())
    if not m:
        raise ToolError("not a bcrypt hash")
    cost = int(m.group(1))
    if cost > TRIAGE_CRYPTO_BCRYPT_MAX_COST:
        raise ToolError(f"bcrypt cost {cost} exceeds the cap of {TRIAGE_CRYPTO_BCRYPT_MAX_COST}")
    if not HAS_BCRYPT:
        raise ToolError("bcrypt backend not installed (pip install bcrypt)")
    if len(password) > 72:
        raise ToolError("bcrypt only uses the first 72 bytes; shorten the password")
    ok = _bcrypt.checkpw(password, hash.strip().encode("ascii"))
    return {"output": "match" if ok else "no match", "match": ok, "cost": cost}


_HEX_LENGTHS = {
    8: ["CRC-32", "Adler-32", "FNV-1/1a 32"],
    16: ["MySQL 3.x (OLD_PASSWORD)", "Half MD5", "CRC-64", "FNV-1/1a 64"],
    32: ["MD5", "NTLM", "MD4", "LM", "MD2", "Double MD5", "RIPEMD-128"],
    40: ["SHA-1", "RIPEMD-160", "MySQL 4.1+ (without *)", "Double SHA-1"],
    48: ["Tiger-192", "HAVAL-192"],
    56: ["SHA-224", "SHA3-224", "BLAKE2s-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256", "Keccak-256", "GOST R 34.11-94"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "Whirlpool", "BLAKE2b-512"],
}
_PREFIXES = (
    (r"^\$2[abxy]?\$\d{2}\$", "bcrypt"),
    (r"^\$1\$", "MD5 crypt"),
    (r"^\$apr1\$", "Apache APR1 MD5"),
    (r"^\$5\$", "SHA-256 crypt"),
    (r"^\$6\$", "SHA-512 crypt"),
    (r"^\$y\$", "yescrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$pbkdf2-sha\d+\$", "PBKDF2 (passlib)"),
    (r"^pbkdf2_sha\d+\$", "Django PBKDF2"),
    (r"^\$scrypt\$", "scrypt"),
    (r"^\$[PH]\$", "phpass (WordPress / phpBB)"),
    (r"^\{SSHA\}", "Salted SHA-1 (LDAP)"),
    (r"^\{SHA\}", "SHA-1 base64 (LDAP)"),
    (r"^\{SSHA512\}", "Salted SHA-512 (LDAP)"),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL 4.1+"),
    (r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$", "JSON Web Token"),
    (r"^[0-9A-Fa-f]{32}:[0-9A-Za-z]{1,32}$", "Salted MD5 (hash:salt)"),
    (r"^[0-9A-Fa-f]{64}:[0-9A-Za-z]{1,32}$", "Salted SHA-256 (hash:salt)"),
)
_B64_LENGTHS = {28: "SHA-1 (base64)", 24: "MD5 (base64)", 44: "SHA-256 (base64)", 88: "SHA-512 (base64)"}


@tool(
    "hash_identify",
    "hash",
    "Hash identifier",
    "Guess the algorithm of a hash from its length, alphabet and prefix.",
    [text_p("hash", "Hash", "", True, False)],
)
def hash_identify(hash: str) -> dict:
    h = hash.strip()
    found: list[str] = [name for pattern, name in _PREFIXES if re.match(pattern, h)]
    if re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) in _HEX_LENGTHS:
        found += _HEX_LENGTHS[len(h)]
    elif re.fullmatch(r"[A-Za-z0-9+/]+={1,2}", h) and len(h) in _B64_LENGTHS:
        found.append(_B64_LENGTHS[len(h)])
    return {"output": "\n".join(found) if found else "no match", "candidates": found, "length": len(h)}


@tool(
    "hash_wordlist",
    "hash",
    "Hash dictionary attack",
    "Hash each candidate word (one per line) and compare with the target digest.",
    [
        text_p("target", "Target digest (hex)", "", True, False),
        choice_p("algorithm", "Algorithm", [a for a in ALGORITHMS if not a.startswith("shake")], "md5"),
        text_p("wordlist", "Wordlist"),
        bool_p("variants", "Also try upper/lower/capitalised variants"),
    ],
)
def hash_wordlist(target: str, algorithm: str, wordlist: str, variants: bool) -> dict:
    want = target.strip().lower()
    tried = 0
    for word in wordlist.splitlines():
        word = word.rstrip("\r")
        if not word:
            continue
        candidates = {word, word.lower(), word.upper(), word.capitalize()} if variants else {word}
        for cand in sorted(candidates):
            tried += 1
            if digest(algorithm, cand.encode("utf-8")).hex() == want:
                return {"output": cand, "found": True, "tried": tried, **b_out(cand.encode("utf-8"))}
    return {"output": "not found", "found": False, "tried": tried}
