from __future__ import annotations

import random

import pytest

from triage_web.crypto import textstats, toolkit

PROSE = (
    "It was the best of times it was the worst of times it was the age of wisdom it was the age of foolishness "
    "it was the epoch of belief it was the epoch of incredulity it was the season of light it was the season of "
    "darkness it was the spring of hope it was the winter of despair we had everything before us we had nothing "
    "before us we were all going direct to heaven we were all going direct the other way in short the period was "
    "so far like the present period that some of its noisiest authorities insisted on its being received for good "
    "or for evil in the superlative degree of comparison only"
)


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(toolkit.ToolError, match=match):
        toolkit.run(tool, params)


def test_frequency() -> None:
    uni = run("frequency", text="Hello, World", n=1, letters=True, top=3)
    assert uni["total"] == 10 and uni["rows"][0] == {"gram": "L", "count": 3, "percent": 30.0}
    assert uni["output"].splitlines()[0] == "'L': 3 (30.0%)"
    bi = run("frequency", text="hello hello", n=2, letters=True, top=50)
    assert {r["gram"]: r["count"] for r in bi["rows"]}["EL"] == 2
    raw = run("frequency", text="a b a", n=1, letters=False, top=10)
    assert raw["rows"][0]["gram"] in ("a", " ") and raw["total"] == 5


def test_index_of_coincidence_and_friedman() -> None:
    plain = run("index_of_coincidence", text=PROSE, period=1)
    assert 0.06 < plain["ic"] < 0.08 and plain["verdict"].startswith("English-like")
    assert plain["normalized"] > 1.5 and plain["chi_squared_english"] > 0
    cipher = run("polyalphabetic", text=PROSE, key="LEMON", cipher="vigenere", mode="encrypt", keep=False)["output"]
    flat = run("index_of_coincidence", text=cipher, period=1)
    assert flat["ic"] < 0.055 and flat["verdict"].startswith("flat") and 2 <= flat["friedman_key_length"] <= 8
    assert run("index_of_coincidence", text=cipher, period=5)["period_mean_ic"] > 0.06
    assert run("index_of_coincidence", text="ABCDEFGHIJKLMNOPQRSTUVWXYZ", period=1)["friedman_key_length"] is None
    fails("index_of_coincidence", "at least two", text="A", period=1)


def test_kasiski() -> None:
    cipher = run("polyalphabetic", text=PROSE, key="LEMON", cipher="vigenere", mode="encrypt", keep=False)["output"]
    out = run("kasiski", text=cipher, ngram=3, max_factor=20)
    assert out["output"] == "most likely key length: 5" and out["key_lengths"][0]["length"] == 5
    assert out["repeats"] and len(out["repeats"][0]["positions"]) >= 2
    none = run("kasiski", text="ABCDEFGHIJ", ngram=3, max_factor=20)
    assert none["output"] == "no repeated sequences found" and none["key_lengths"] == []


def test_entropy_and_hamming() -> None:
    rnd = run("entropy", data=bytes(range(256)).hex(), data_fmt="hex")
    assert (
        rnd["entropy"] == 8.0
        and rnd["verdict"] == "looks random, compressed or encrypted"
        and rnd["unique_bytes"] == 256
    )
    text = run("entropy", data=PROSE, data_fmt="text")
    assert text["verdict"] == "looks like text" and 3.5 < text["entropy"] < 4.8
    binary = run("entropy", data="00" * 40 + "ff" * 3, data_fmt="hex")
    assert binary["verdict"] == "structured binary"
    fails("entropy", "must not be empty", data="", data_fmt="text")
    assert run("hamming_distance", a="this is a test", a_fmt="text", b="wokka wokka!!!", b_fmt="text")["bits"] == 37
    assert run("hamming_distance", a="", a_fmt="text", b="", b_fmt="text")["normalized"] == 0.0
    fails("hamming_distance", "same length", a="ab", a_fmt="text", b="a", b_fmt="text")


def names(text: str) -> list[str]:
    return [r["name"] for r in run("cipher_identify", text=text)["candidates"]]


def test_cipher_identify_encodings() -> None:
    assert names("... --- ...")[0] == "Morse code"
    assert names("01001000 01101001")[0] == "Binary"
    assert "Bacon (0/1 form)" in names("0100101001")
    assert "Hexadecimal" in names("deadbeef")
    assert "Hash digest" in names("5f4dcc3b5aa765d61d8327deb882cf99")
    assert "Bacon cipher" in names("AABBB AABAA ABABB")
    assert names("SGVsbG8gd29ybGQ=")[0] == "Base64"
    assert "Base64" in names("abcdabcd")
    assert "Base32" in names("MZXW6YTBOI======")
    assert "Base58" in names("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert "Polybius square / tap code digits" in names("23 15 31 31 34")
    assert "A1Z26" in names("8-5-12-12-15")
    assert "URL encoding" in names("hello%20world%21")
    assert "HTML entities" in names("a &amp; b &#39;")
    assert "Unicode escapes" in names("\\u0041 and U+0042")
    assert names("!!!") == ["Unknown / custom"]


def test_cipher_identify_letter_ciphers() -> None:
    mono = run("caesar", text=PROSE, shift=5, mode="encrypt", keep=False)["output"]
    assert names(mono)[0].startswith("Monoalphabetic")
    assert any(n.startswith("Transposition") for n in names(mono))
    vig = run("polyalphabetic", text=PROSE, key="LEMON", cipher="vigenere", mode="encrypt", keep=False)["output"]
    assert names(vig)[0].startswith("Polyalphabetic with a short key")
    rng = random.Random(0)
    flat = "".join(rng.choice("ABCDEFGHIKLMNOPQRSTUVWXYZ") for _ in range(401))
    flat_names = names(flat)
    assert flat_names[0].startswith("Polyalphabetic with a long key")
    assert any(n.startswith("Digraph") for n in flat_names)
    adfgx = "".join(rng.choice("ADFGX") for _ in range(40))
    adfgx_names = names(adfgx)
    assert "ADFGX cipher" in adfgx_names and "ADFGVX cipher" in adfgx_names
    assert "ADFGVX cipher" in names("".join(rng.choice("ADFGVX") for _ in range(40)))
    pf = run("playfair", text=PROSE, key="MONARCHY", mode="encrypt")["output"]
    assert "Playfair" in names(pf)


def test_cipher_identify_stats_and_errors() -> None:
    out = run("cipher_identify", text="SGVsbG8gd29ybGQ=")
    assert out["stats"]["length"] == 16 and out["stats"]["entropy"] > 3 and out["output"].startswith("Base64")
    assert run("cipher_identify", text="12 34")["stats"]["ic"] is None
    fails("cipher_identify", "empty", text="   ")


def test_textstats_edge_guards() -> None:
    assert textstats.chi_squared("") == 0.0
    assert textstats.index_of_coincidence("A") == 0.0
    assert textstats.shannon_entropy(b"") == 0.0
    assert textstats.byte_ic(b"A") == 0.0
    assert textstats.plaintext_score(b"") == 0.0
    assert textstats.plaintext_score(b"\x00\x01\x02") < textstats.plaintext_score(b"hello world")
    assert textstats.normalized_hamming(b"abc", 5) == float("inf")
    assert textstats.hamming(b"\x00", b"\xff") == 8
    assert textstats.letters_only("a1-Bz") == "ABZ"
