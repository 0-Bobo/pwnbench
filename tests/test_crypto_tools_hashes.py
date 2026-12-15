from __future__ import annotations

import hashlib
import hmac as std_hmac
import zlib

import pytest

from triage_web.crypto import toolkit, tools_hashes
from triage_web.crypto.tools_hashes import CRC_CATALOG, md4, ripemd160

BCRYPT_HASH = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(toolkit.ToolError, match=match):
        toolkit.run(tool, params)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "e33b4ddc9c38f2199c3e7b164fcc0536",
        ),
    ],
)
def test_md4_known_answers(message: bytes, expected: str) -> None:
    assert md4(message).hex() == expected


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        pytest.param(b"a" * 1000000, "52783243c1697bdbe16d37f97f68f08325dc1528", id="million-a"),
    ],
)
def test_ripemd160_known_answers(message: bytes, expected: str) -> None:
    assert ripemd160(message).hex() == expected


def test_hash_tool_matches_reference_digests() -> None:
    assert run("hash", data="abc", algorithm="md5", length=32)["output"] == "900150983cd24fb0d6963f7d28e17f72"
    assert run("hash", data="abc", algorithm="sha1", length=32)["output"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert run("hash", data="abc", algorithm="sha256", length=32)["output"] == hashlib.sha256(b"abc").hexdigest()
    assert run("hash", data="abc", algorithm="sha3_256", length=32)["output"] == (
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    )
    assert run("hash", data="password", algorithm="ntlm", length=32)["output"] == "8846f7eaee8fb117ad06bdd830b7586c"
    assert run("hash", data="", algorithm="shake_128", length=16)["output"] == "7f9c2ba4e88f827d616045507605853e"
    assert run("hash", data="abc", algorithm="shake_256", length=5)["output"] == hashlib.shake_256(b"abc").hexdigest(5)
    assert run("hash", data="abc", algorithm="md4", length=32)["base64"] == "pEgBeq8h2FJfwQroeqZynQ=="
    assert run("hash", data="616263", data_fmt="hex", algorithm="ripemd160", length=32)["output"].startswith("8eb208f7")
    for algo in tools_hashes.HASHLIB_ALGOS:
        assert run("hash", data="x", algorithm=algo, length=32)["output"] == hashlib.new(algo, b"x").hexdigest()


def test_hash_all_lists_every_algorithm() -> None:
    out = run("hash_all", data="abc")
    assert set(out["digests"]) == set(tools_hashes.ALGORITHMS)
    assert out["digests"]["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert out["output"].count("\n") == len(tools_hashes.ALGORITHMS) - 1


def test_hmac_known_answers_and_long_keys() -> None:
    args = {"data": "what do ya want for nothing?", "key": "Jefe"}
    assert (
        run("hmac", algorithm="sha256", **args)["output"]
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )
    assert run("hmac", algorithm="md5", **args)["output"] == "750c783e6ab0b503eaa86e310a5db738"
    assert run("hmac", algorithm="sha1", **args)["output"] == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    for algo in tools_hashes.HASHLIB_ALGOS:
        for key in ("k", "K" * 200):
            expected = std_hmac.new(key.encode(), b"msg", algo).hexdigest()
            assert run("hmac", data="msg", key=key, algorithm=algo)["output"] == expected
    long_key = "K" * 100
    hashed = md4(long_key.encode()).hex()
    assert (
        run("hmac", data="m", key=long_key, algorithm="md4")["output"]
        == run("hmac", data="m", key=hashed, key_fmt="hex", algorithm="md4")["output"]
    )
    assert len(run("hmac", data="m", key="k", algorithm="ripemd160")["output"]) == 40


CRC_CHECK = {
    "crc8": "f4",
    "crc8_maxim": "a1",
    "crc16_ccitt_false": "29b1",
    "crc16_xmodem": "31c3",
    "crc16_kermit": "2189",
    "crc16_arc": "bb3d",
    "crc16_modbus": "4b37",
    "crc16_x25": "906e",
    "crc24_openpgp": "21cf02",
    "crc32": "cbf43926",
    "crc32_bzip2": "fc891918",
    "crc32_mpeg2": "0376e6e7",
    "crc32c": "e3069283",
    "crc64_ecma182": "6c40df5f0b497347",
    "crc64_xz": "995dc9bbdf1939fa",
}


@pytest.mark.parametrize("name", list(CRC_CATALOG))
def test_crc_catalog_check_values(name: str) -> None:
    assert run("crc", data="123456789", algorithm=name)["output"] == CRC_CHECK[name]


def test_crc_custom_and_errors() -> None:
    custom = run(
        "crc",
        data="123456789",
        algorithm="custom",
        width=16,
        poly="0x1021",
        init="0xFFFF",
        xorout="0",
        refin=False,
        refout=False,
    )
    assert custom["output"] == "29b1" and custom["decimal"] == "10673"
    mixed = run(
        "crc", data="123456789", algorithm="custom", width=8, poly="7", init="0", xorout="0", refin=True, refout=False
    )
    assert len(mixed["output"]) == 2 and mixed["output"] != run("crc", data="123456789", algorithm="crc8")["output"]
    fails("crc", "must fit", data="a", algorithm="custom", width=8, poly="0x1FF", init="0", xorout="0")
    assert run("crc", data="", algorithm="crc32")["output"] == "00000000"


def test_simple_checksums() -> None:
    assert run("checksum", data="Wikipedia", algorithm="adler32")["output"] == "11e60398"
    assert run("checksum", data="123456789", algorithm="crc32_zlib")["output"] == f"{zlib.crc32(b'123456789'):08x}"
    assert run("checksum", data="hello", algorithm="djb2")["decimal"] == "261238937"
    sdbm = 0
    for b in b"hello":
        sdbm = (b + (sdbm << 6) + (sdbm << 16) - sdbm) & 0xFFFFFFFF
    assert run("checksum", data="hello", algorithm="sdbm")["decimal"] == str(sdbm)
    assert run("checksum", data="a", algorithm="fnv1_32")["output"] == "050c5d7e"
    assert run("checksum", data="a", algorithm="fnv1a_32")["output"] == "e40c292c"
    assert run("checksum", data="a", algorithm="fnv1_64")["output"] == "af63bd4c8601b7be"
    assert run("checksum", data="a", algorithm="fnv1a_64")["output"] == "af63dc4c8601ec8c"


def test_pbkdf2_rfc6070_and_verification() -> None:
    base = {"password": "password", "salt": "salt", "algorithm": "sha1", "length": 20}
    assert run("pbkdf2", iterations=1, expected="", **base)["output"] == "0c60c80f961f0e71f3a9b524af6012062fe037a6"
    ok = run("pbkdf2", iterations=4096, expected="4B007901B765489ABEAD49D926F721D065A429C1", **base)
    assert ok["match"] is True
    bad = run("pbkdf2", iterations=2, expected="00", **base)
    assert bad["match"] is False and "match" not in run("pbkdf2", iterations=2, **base)
    fails("pbkdf2", "must be between", iterations=0, **base)


def test_scrypt_rfc7914_and_caps() -> None:
    out = run("scrypt", password="", salt="", n=16, r=1, p=1, length=64)["output"]
    assert out == (
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
    )
    fails("scrypt", "power of two", password="a", salt="b", n=1000, r=1, p=1, length=16)
    fails("scrypt", "32 MiB", password="a", salt="b", n=32768, r=32, p=1, length=16)


def test_bcrypt_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    assert tools_hashes.HAS_BCRYPT
    ok = run("bcrypt_verify", password="U*U", hash=BCRYPT_HASH)
    assert ok == {"output": "match", "match": True, "cost": 5}
    assert run("bcrypt_verify", password="wrong", hash=BCRYPT_HASH)["match"] is False
    fails("bcrypt_verify", "not a bcrypt hash", password="a", hash="nope")
    too_costly = "$2b$15$" + "A" * 53
    fails("bcrypt_verify", "exceeds the cap", password="a", hash=too_costly)
    fails("bcrypt_verify", "first 72 bytes", password="a" * 73, hash=BCRYPT_HASH)
    monkeypatch.setattr(tools_hashes, "HAS_BCRYPT", False)
    fails("bcrypt_verify", "not installed", password="a", hash=BCRYPT_HASH)
    assert toolkit.catalog()["backends"] == {"bcrypt": False}


def test_hash_identify() -> None:
    def names(h: str) -> list[str]:
        return run("hash_identify", hash=h)["candidates"]

    assert names("5f4dcc3b5aa765d61d8327deb882cf99")[0] == "MD5"
    assert "SHA-1" in names("a9993e364706816aba3e25717850c26c9cd0d89d")
    assert "SHA-256" in names(hashlib.sha256(b"").hexdigest())
    assert "SHA-512" in names(hashlib.sha512(b"").hexdigest())
    assert names(BCRYPT_HASH) == ["bcrypt"]
    assert "SHA-512 crypt" in names("$6$salt$" + "a" * 86)
    assert "MD5 crypt" in names("$1$salt$abcdefghijklmnopqrstuv")
    assert "MySQL 4.1+" in names("*" + "A" * 40)
    assert "JSON Web Token" in names("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc")
    assert "SHA-1 (base64)" in names("2jmj7l5rSw0yVb/vlWAYkK/YBwk=")
    assert "Salted MD5 (hash:salt)" in names("5f4dcc3b5aa765d61d8327deb882cf99:salty")
    none = run("hash_identify", hash="hello world")
    assert none["output"] == "no match" and none["candidates"] == []


def test_hash_wordlist() -> None:
    target = hashlib.md5(b"Dragon").hexdigest()
    words = "\r\nletmein\r\n\r\nPassword1\r\ndragon\r\n"
    found = run("hash_wordlist", target=target, algorithm="md5", wordlist=words, variants=True)
    assert found["found"] is True and found["output"] == "Dragon" and found["tried"] >= 3
    assert run("hash_wordlist", target=target, algorithm="md5", wordlist=words, variants=False)["found"] is False
    miss = run("hash_wordlist", target="00", algorithm="sha256", wordlist="a\nb", variants=False)
    assert miss == {"output": "not found", "found": False, "tried": 2}
    direct = run(
        "hash_wordlist",
        target=hashlib.sha1(b"abc").hexdigest().upper(),
        algorithm="sha1",
        wordlist="abc",
        variants=False,
    )
    assert direct["output"] == "abc" and direct["hex"] == "616263"
