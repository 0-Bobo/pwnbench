from __future__ import annotations

import pytest

from triage_web.crypto import toolkit, tools_symmetric
from triage_web.crypto.tools_symmetric import chacha20_block, rc4_stream

SP800_KEY = "2b7e151628aed2a6abf7158809cf4f3c"
SP800_PT = "6bc1bee22e409f96e93d7e117393172a"
FOX = "The quick brown fox jumps over the lazy dog"
IV16 = "000102030405060708090a0b0c0d0e0f"


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(toolkit.ToolError, match=match):
        toolkit.run(tool, params)


def aes(**kw):
    kw.setdefault("direction", "encrypt")
    kw.setdefault("padding", "none")
    return run("aes", data_fmt="hex", key_fmt="hex", iv_fmt="hex", **kw)


@pytest.mark.parametrize(
    ("key", "plain", "mode", "iv", "expected"),
    [
        (SP800_KEY, SP800_PT, "ecb", "", "3ad77bb40d7a3660a89ecaf32466ef97"),
        (SP800_KEY, SP800_PT, "cbc", IV16, "7649abac8119b246cee98e9b12e9197d"),
        (SP800_KEY, SP800_PT, "ctr", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "874d6191b620e3261bef6864990db6ce"),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            SP800_PT,
            "ecb",
            "",
            "f3eed1bdb5d2a03c064b5a7e3db181f8",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "ecb",
            "",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "00112233445566778899aabbccddeeff",
            "ecb",
            "",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "ecb",
            "",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ],
)
def test_aes_known_answers_both_directions(key: str, plain: str, mode: str, iv: str, expected: str) -> None:
    assert aes(data=plain, key=key, mode=mode, iv=iv)["hex"] == expected
    assert aes(data=expected, key=key, mode=mode, iv=iv, direction="decrypt")["hex"] == plain


GCM_KEY = "feffe9928665731c6d6a8f9467308308"
GCM_PT = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
GCM_AAD = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
GCM_IV60 = "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b534b6d0b5e2cdbb8dd77a5e5bfd59d13ea5d4ddc"[
    :120
]


@pytest.mark.parametrize(
    ("iv", "ciphertext", "tag"),
    [
        (
            "cafebabefacedbaddecaf888",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        ),
        (
            "cafebabefacedbad",
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb",
        ),
        (
            GCM_IV60,
            "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
            "619cc5aefffe0bfa462af43c1699d050",
        ),
    ],
)
def test_aes_gcm_nist_vectors(iv: str, ciphertext: str, tag: str) -> None:
    common = {"key": GCM_KEY, "mode": "gcm", "iv": iv, "aad": GCM_AAD, "aad_fmt": "hex"}
    enc = aes(data=GCM_PT, **common)
    assert enc["hex"] == ciphertext and enc["tag"] == tag
    dec = aes(data=ciphertext, direction="decrypt", tag=tag, tag_fmt="hex", **common)
    assert dec["hex"] == GCM_PT and dec["authenticated"] is True
    assert aes(data="", **common)["hex"] == ""


def test_aes_gcm_rejects_tampering_and_missing_inputs() -> None:
    enc = aes(data=GCM_PT, key=GCM_KEY, mode="gcm", iv="cafebabefacedbaddecaf888")
    base = {"key": GCM_KEY, "mode": "gcm", "iv": "cafebabefacedbaddecaf888", "direction": "decrypt", "tag_fmt": "hex"}
    fails(
        "aes",
        "authentication failed",
        data=enc["hex"],
        data_fmt="hex",
        key_fmt="hex",
        iv_fmt="hex",
        tag=enc["tag"][:-1] + "0",
        **base,
    )
    fails(
        "aes",
        "authentication failed",
        data="00" + enc["hex"][2:],
        data_fmt="hex",
        key_fmt="hex",
        iv_fmt="hex",
        tag=enc["tag"],
        **base,
    )
    fails("aes", "16-byte tag", data=enc["hex"], data_fmt="hex", key_fmt="hex", iv_fmt="hex", **base)
    fails("aes", "needs a nonce", data="00", data_fmt="hex", key=GCM_KEY, key_fmt="hex", mode="gcm")


def test_aes_padding_modes_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    key, iv = SP800_KEY, IV16
    default = run(
        "aes",
        data=FOX,
        data_fmt="text",
        key=key,
        key_fmt="hex",
        mode="cbc",
        iv=iv,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    plain = run(
        "aes",
        data=default["hex"],
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="cbc",
        iv=iv,
        iv_fmt="hex",
        direction="decrypt",
        padding="pkcs7",
    )
    assert plain["output"] == FOX
    zero = aes(data="aabb", key=key, mode="ecb", padding="zero")
    assert len(zero["hex"]) == 32
    assert aes(data=zero["hex"], key=key, mode="ecb", padding="zero", direction="decrypt")["hex"] == "aabb"
    fails(
        "aes",
        "multiple of 16",
        data="aabb",
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="ecb",
        padding="none",
        direction="encrypt",
    )
    fails(
        "aes",
        "invalid PKCS#7",
        data="00" * 16,
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="ecb",
        direction="decrypt",
        padding="pkcs7",
    )
    fails(
        "aes",
        "non-zero multiple",
        data="aabb",
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="ecb",
        direction="decrypt",
        padding="none",
    )
    fails(
        "aes",
        "non-zero multiple",
        data="",
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="ecb",
        direction="decrypt",
        padding="none",
    )
    fails(
        "aes",
        "iv must be exactly 16",
        data="00" * 16,
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="cbc",
        iv="00",
        iv_fmt="hex",
        direction="encrypt",
    )
    fails(
        "aes",
        "key must be 16, 24 or 32",
        data="00",
        data_fmt="hex",
        key="00",
        key_fmt="hex",
        mode="ecb",
        direction="encrypt",
    )
    assert aes(data="", key=key, mode="ctr", iv=iv)["hex"] == ""
    monkeypatch.setattr(tools_symmetric, "TRIAGE_CRYPTO_BLOCK_MAX_BYTES", 8)
    fails("aes", "-byte cap", data="00" * 16, data_fmt="hex", key=key, key_fmt="hex", mode="ecb", direction="encrypt")
    fails(
        "aes",
        "-byte cap",
        data="00" * 16,
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="gcm",
        iv="00" * 12,
        iv_fmt="hex",
    )


def test_aes_cbc_and_ctr_text_vectors() -> None:
    key = "0123456789abcdef23456789abcdef01"
    cbc = run(
        "aes",
        data=FOX,
        data_fmt="text",
        key=key,
        key_fmt="hex",
        mode="cbc",
        iv=IV16,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        cbc["hex"] == "30237418638ffe17584822c7ca27a614129cb4dc7fa3d25de55ca5ebf25f7718e2e3390f3b9aa3e2ad40509e7521277a"
    )
    ctr = run(
        "aes",
        data=FOX,
        data_fmt="text",
        key=key,
        key_fmt="hex",
        mode="ctr",
        iv=IV16,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert ctr["hex"] == "ece7cdfe787cb1afecae6296b11bd1a8aaa6184cdb6357d74be449439b1b12b6ed98522eec85471154bb99"
    back = run(
        "aes",
        data=ctr["hex"],
        data_fmt="hex",
        key=key,
        key_fmt="hex",
        mode="ctr",
        iv=IV16,
        iv_fmt="hex",
        direction="decrypt",
        padding="pkcs7",
    )
    assert back["output"] == FOX


def test_ecb_detector() -> None:
    block = "00112233445566778899aabbccddeeff"
    hit = run("aes_ecb_detect", data=block * 2 + "ff" * 16, data_fmt="hex", block=16)
    assert hit["output"] == "likely ECB" and hit["repeated_blocks"] == 1 and hit["blocks"] == 3
    clean = run("aes_ecb_detect", data=block + "ff" * 16, data_fmt="hex", block=16)
    assert clean["output"] == "no repeated blocks"


DES_KEY3 = "0123456789abcdef23456789abcdef01456789abcdef0123"
DES_IV = "1234567890abcdef"


def test_des_and_triple_des() -> None:
    kw = {"data_fmt": "hex", "key_fmt": "hex", "iv_fmt": "hex", "padding": "none", "direction": "encrypt"}
    assert (
        run("des", data="0123456789abcdef", key="133457799bbcdff1", mode="ecb", iv="", **kw)["hex"]
        == "85e813540f0ab405"
    )
    assert (
        run(
            "des", data="85e813540f0ab405", key="133457799bbcdff1", mode="ecb", iv="", **{**kw, "direction": "decrypt"}
        )["hex"]
        == "0123456789abcdef"
    )
    cbc3 = run(
        "des",
        data=FOX,
        data_fmt="text",
        key=DES_KEY3,
        key_fmt="hex",
        mode="cbc",
        iv=DES_IV,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        cbc3["hex"]
        == "5ba523a59a5109710da06400f058192a743dc4df1c592655aa25ac89162263a0d5d823257bf02dcd542def5f70fc2712"
    )
    dec = run(
        "des",
        data=cbc3["hex"],
        data_fmt="hex",
        key=DES_KEY3,
        key_fmt="hex",
        mode="cbc",
        iv=DES_IV,
        iv_fmt="hex",
        direction="decrypt",
        padding="pkcs7",
    )
    assert dec["output"] == FOX
    single = run(
        "des",
        data=FOX,
        data_fmt="text",
        key=DES_KEY3[:16],
        key_fmt="hex",
        mode="cbc",
        iv=DES_IV,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        single["hex"]
        == "33d21ca3eebde709ec40331bc453d5f8b193481acff2385f563fd2050dad667c2495d7db6418790deb72a308dd0096e5"
    )
    two_key = run(
        "des",
        data=FOX,
        data_fmt="text",
        key=DES_KEY3[:32],
        key_fmt="hex",
        mode="ecb",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        two_key["hex"]
        == "04a3aaa7954df2419077d0909fa91b884cabd61fc58e0cbbf2aede989ca9f21a11d6b8b591c2b21d758dbc5408702053"
    )
    ctr = run(
        "des",
        data=FOX,
        data_fmt="text",
        key=DES_KEY3[:16],
        key_fmt="hex",
        mode="ctr",
        iv=DES_IV,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        run(
            "des",
            data=ctr["hex"],
            data_fmt="hex",
            key=DES_KEY3[:16],
            key_fmt="hex",
            mode="ctr",
            iv=DES_IV,
            iv_fmt="hex",
            direction="decrypt",
            padding="pkcs7",
        )["output"]
        == FOX
    )
    fails("des", "8 bytes", data="00", data_fmt="hex", key="0011", key_fmt="hex", mode="ecb", direction="encrypt")


def test_blowfish() -> None:
    kw = {
        "data_fmt": "hex",
        "key_fmt": "hex",
        "iv_fmt": "hex",
        "padding": "none",
        "direction": "encrypt",
        "mode": "ecb",
        "iv": "",
    }
    assert run("blowfish", data="0000000000000000", key="0000000000000000", **kw)["hex"] == "4ef997456198dd78"
    assert run("blowfish", data="0123456789abcdef", key="fedcba9876543210", **kw)["hex"] == "0aceab0fc6a0a28d"
    assert (
        run("blowfish", data="0aceab0fc6a0a28d", key="fedcba9876543210", **{**kw, "direction": "decrypt"})["hex"]
        == "0123456789abcdef"
    )
    key = b"TESTKEY".hex()
    cbc = run(
        "blowfish",
        data=FOX,
        data_fmt="text",
        key=key,
        key_fmt="hex",
        mode="cbc",
        iv=DES_IV,
        iv_fmt="hex",
        direction="encrypt",
        padding="pkcs7",
    )
    assert (
        cbc["hex"] == "de7276be3f2528aa25423446372d2645ae0649d196cd650a0d74508fa8ab7f07537e9b26040bf1491a285e5abd0c3d8a"
    )
    ecb = run(
        "blowfish", data=FOX, data_fmt="text", key=key, key_fmt="hex", mode="ecb", direction="encrypt", padding="pkcs7"
    )
    assert (
        ecb["hex"] == "d66e1b2a9338242e906adedb4d29592a08f14ffec54282f50504f1c5266091747693fa023884792a466d0fe6964ac392"
    )
    assert (
        run(
            "blowfish",
            data=ecb["hex"],
            data_fmt="hex",
            key=key,
            key_fmt="hex",
            mode="ecb",
            direction="decrypt",
            padding="pkcs7",
        )["output"]
        == FOX
    )
    fails("blowfish", "4 to 56", data="00", key="aabb", key_fmt="hex", mode="ecb", direction="encrypt")


def test_chacha20() -> None:
    key = bytes(range(32))
    block = chacha20_block(key, 1, bytes.fromhex("000000090000004a00000000"))
    assert block.hex().startswith("10f1e7e4d13b5915500fdd1fa32071c4")
    plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    args = {"key": key.hex(), "key_fmt": "hex", "nonce": "000000000000004a00000000", "nonce_fmt": "hex", "counter": 1}
    enc = run("chacha20", data=plain.hex(), data_fmt="hex", **args)
    assert enc["hex"].startswith("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b")
    assert run("chacha20", data=enc["hex"], data_fmt="hex", **args)["hex"] == plain.hex()
    assert run("chacha20", data="", **args)["hex"] == ""
    fails(
        "chacha20", "32-byte key", data="00", data_fmt="hex", key="00", key_fmt="hex", nonce="00" * 12, nonce_fmt="hex"
    )
    fails(
        "chacha20",
        "overflow",
        data="00" * 128,
        data_fmt="hex",
        key_fmt="hex",
        nonce_fmt="hex",
        key=key.hex(),
        nonce="00" * 12,
        counter=0xFFFFFFFF,
    )


def test_rc4() -> None:
    assert (
        run("rc4", data=b"Plaintext".hex(), data_fmt="hex", key=b"Key".hex(), key_fmt="hex", drop=0)["hex"]
        == "bbf316e8d940af0ad3"
    )
    assert (
        run("rc4", data=b"pedia".hex(), data_fmt="hex", key=b"Wiki".hex(), key_fmt="hex", drop=0)["hex"] == "1021bf0420"
    )
    assert (
        run("rc4", data="bbf316e8d940af0ad3", data_fmt="hex", key="Key", key_fmt="text", drop=0)["output"]
        == "Plaintext"
    )
    assert rc4_stream(b"Key", 7, 3) == rc4_stream(b"Key", 10, 0)[3:]
    assert run("rc4", data="", key="k", key_fmt="text", drop=0)["hex"] == ""
    fails("rc4", "1 to 256", data="00", data_fmt="hex", key="", key_fmt="text", drop=0)
