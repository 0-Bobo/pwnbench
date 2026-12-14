from __future__ import annotations

import pytest

from triage_web.crypto import toolkit
from triage_web.crypto.tools_encoding import SCHEMES


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(toolkit.ToolError, match=match):
        toolkit.run(tool, params)


ENCODE_VECTORS = [
    ("base2", "Hi", "01001000 01101001"),
    ("base8", "Hi", "110 151"),
    ("base10", "Hi", "72 105"),
    ("base16", "Hi", "4869"),
    ("base32", "foobar", "MZXW6YTBOI======"),
    ("base32hex", "foobar", "CPNMUOJ1E8======"),
    ("base45", "AB", "BB8"),
    ("base45", "ietf!", "QED8WEX0"),
    ("base45", "base-45", "UJCLQE7W581"),
    ("base58", "Hello World!", "2NEpo7TZRRrLZSi2U"),
    ("base58", "\x00\x00a", "112g"),
    ("base64", "foobar", "Zm9vYmFy"),
    ("base64url", "\xfb\xff", "w7vDvw=="),
    ("ascii85", "Man ", "9jqo^"),
    ("base85", "Hello", "NM&qnZv"),
    ("base91", "test", "fPNKd"),
]


@pytest.mark.parametrize(("scheme", "text", "expected"), ENCODE_VECTORS)
def test_base_encode_known_answers_and_decode_inverse(scheme: str, text: str, expected: str) -> None:
    assert run("base_encode", data=text, scheme=scheme)["output"] == expected
    assert run("base_decode", data=expected, scheme=scheme)["output"] == text


@pytest.mark.parametrize("scheme", list(SCHEMES))
@pytest.mark.parametrize("raw", [b"", b"a", b"ab", b"abc", b"\x00\x00hello world", bytes(range(256))])
def test_every_scheme_round_trips_arbitrary_bytes(scheme: str, raw: bytes) -> None:
    enc = run("base_encode", data=raw.hex(), data_fmt="hex", scheme=scheme)["output"]
    assert run("base_decode", data=enc, scheme=scheme)["hex"] == raw.hex()


@pytest.mark.parametrize(
    ("scheme", "bad"),
    [
        ("base2", "0101"),
        ("base2", "0102 0000"),
        ("base8", "9"),
        ("base8", "777"),
        ("base10", "256"),
        ("base10", "x"),
        ("base16", "zz"),
        ("base32", "1"),
        ("base32hex", "ZZ"),
        ("base45", "!"),
        ("base45", "GGW"),
        ("base45", "A"),
        ("base45", "::"),
        ("base58", "0OIl"),
        ("base62", "-"),
        ("base64", "!!!!"),
        ("base64url", "a"),
        ("ascii85", "vvvvv"),
        ("base85", "\u00e9"),
        ("base91", "'"),
    ],
)
def test_base_decode_rejects_malformed_input(scheme: str, bad: str) -> None:
    fails(
        "base_decode",
        "invalid|not valid|not in the alphabet|not a byte|out of range|multiple of 8|not base91",
        data=bad,
        scheme=scheme,
    )


def test_base_decode_tolerates_whitespace_and_padding() -> None:
    assert run("base_decode", data="Zm9v\nYmFy", scheme="base64")["output"] == "foobar"
    assert run("base_decode", data="Zm9vYg", scheme="base64")["output"] == "foob"
    assert run("base_decode", data="mzxw6ytboi", scheme="base32")["output"] == "foobar"
    assert run("base_decode", data="0x48 69", scheme="base16")["output"] == "Hi"
    assert run("base_decode", data="0100 1000 01101001", scheme="base2")["output"] == "Hi"


def test_url_html_unicode_punycode() -> None:
    assert run("url_codec", text="a b&c/é", mode="encode", plus=False)["output"] == "a%20b%26c%2F%C3%A9"
    assert run("url_codec", text="a b", mode="encode", plus=True)["output"] == "a+b"
    assert run("url_codec", text="a%20b%C3%A9", mode="decode", plus=False)["output"] == "a bé"
    assert run("url_codec", text="a+b%2B", mode="decode", plus=True)["output"] == "a b+"
    assert (
        run("html_entities", text="<a href='x'>&</a>", mode="encode", numeric=False)["output"]
        == "&lt;a href=&#x27;x&#x27;&gt;&amp;&lt;/a&gt;"
    )
    assert run("html_entities", text="a<é", mode="encode", numeric=True)["output"] == "a&#60;&#233;"
    assert run("html_entities", text="&lt;&#65;&eacute;", mode="decode", numeric=False)["output"] == "<Aé"
    assert run("unicode_escape", text="é\n", mode="encode", style="\\uXXXX")["output"] == "\\u00e9\n"
    assert run("unicode_escape", text="é", mode="encode", style="U+XXXX")["output"] == "U+00E9"
    assert run("unicode_escape", text="é", mode="encode", style="&#N;")["output"] == "&#233;"
    assert run("unicode_escape", text="é€", mode="encode", style="\\x")["output"] == "\\xe9\\u20ac"
    assert run("unicode_escape", text="\U0001f600", mode="encode", style="\\uXXXX")["output"] == "\\ud83d\\ude00"
    assert (
        run("unicode_escape", text="U+0041 &#66; \\x43 \\u0044 \\ud83d\\ude00 &#9999999;", mode="decode", style="\\x")[
            "output"
        ]
        == "A B C D \U0001f600 ?"
    )
    assert run("punycode", text="münchen", mode="encode")["output"] == "mnchen-3ya"
    assert run("punycode", text="mnchen-3ya", mode="decode")["output"] == "münchen"
    fails("punycode", "invalid punycode", text="é", mode="decode")


def test_morse() -> None:
    assert run("morse", text="SOS 1", mode="encode")["output"] == "... --- ... / .----"
    assert run("morse", text="... --- ... / .----", mode="decode")["output"] == "SOS 1"
    assert run("morse", text=".... .. | .-   -.-- ...-.-", mode="decode")["output"] == "HI A Y?"
    fails("morse", "no Morse code", text="é", mode="encode")


def test_braille() -> None:
    assert run("braille", text="abc 12!", mode="encode")["output"] == "⠁⠃⠉⠀⠼⠁⠃⠖"
    assert run("braille", text="⠁⠃⠉⠀⠼⠁⠃⠖⠿", mode="decode")["output"] == "abc 12!?"
    assert run("braille", text="⠼⠁⠀⠁", mode="decode")["output"] == "1 a"
    fails("braille", "no braille cell", text="é", mode="encode")


def test_bacon() -> None:
    assert run("bacon", text="HELLO", mode="encode", variant="26")["output"] == "AABBB AABAA ABABB ABABB ABBBA"
    assert run("bacon", text="AABBB AABAA ABABB ABABB ABBBA", mode="decode", variant="26")["output"] == "HELLO"
    assert run("bacon", text="LO", mode="encode", variant="24")["output"] == "ABABA ABBAB"
    assert (
        run("bacon", text="J V", mode="encode", variant="24")["output"]
        == run("bacon", text="I U", mode="encode", variant="24")["output"]
    )
    assert run("bacon", text="ABABA ABBAB", mode="decode", variant="24")["output"] == "LO"
    assert run("bacon", text="01000 11111", mode="decode", variant="24")["output"] == "I?"
    fails("bacon", "multiple of five", text="ABAB", mode="decode", variant="26")


def test_tap_code_nato_a1z26_multitap() -> None:
    tap = run("tap_code", text="hello kite", mode="encode")["output"]
    assert tap.startswith(".. ... | . ..... | ... . | ... . | ... ....")
    assert run("tap_code", text=tap, mode="decode")["output"] == "HELLO CITE"
    assert run("tap_code", text="23 15 31 31 34 / 11", mode="decode")["output"] == "HELLO A"
    fails("tap_code", "cannot be tap-coded", text="1", mode="encode")
    fails("tap_code", "bad tap token", text="... ", mode="decode")
    assert run("nato", text="Hi 5", mode="encode")["output"] == "Hotel India / Five"
    assert run("nato", text="Hotel India / Five alpha juliet nope", mode="decode")["output"] == "HI 5AJ?"
    fails("nato", "not in the NATO", text="!", mode="encode")
    assert run("a1z26", text="hello world", mode="encode", sep="-")["output"] == "8-5-12-12-15 23-15-18-12-4"
    assert run("a1z26", text="hello", mode="encode")["output"] == "8-5-12-12-15"
    assert run("a1z26", text="8-5-12-12-15 23 99", mode="decode", sep="-")["output"] == "HELLO W ?"
    assert run("a1z26", text="1 2 3", mode="encode", sep=",")["output"] == ""
    assert run("multitap", text="hello world", mode="encode")["output"] == "44 33 555 555 666 0 9 666 777 555 3"
    assert run("multitap", text="44 33 555 555 666 0 9 666 777 555 3 1", mode="decode")["output"] == "HELLO WORLD?"
    fails("multitap", "not on the keypad", text="1", mode="encode")


def test_baudot() -> None:
    assert run("baudot", text="HI 5", mode="encode")["output"] == "10100 00110 00100 11011 10000"
    assert run("baudot", text="10100 00110 00100 11011 10000", mode="decode")["output"] == "HI 5"
    assert run("baudot", text="A5A", mode="encode")["output"] == "00011 11011 10000 11111 00011"
    assert run("baudot", text="00000", mode="decode")["output"] == "?"
    fails("baudot", "not in ITA2", text="~", mode="encode")
    fails("baudot", "bad ITA2 group", text="1010", mode="decode")
    fails("baudot", "bad ITA2 group", text="10x00", mode="decode")


def test_roman_and_text_transform() -> None:
    assert run("roman", text="1994", mode="encode")["output"] == "MCMXCIV"
    assert run("roman", text="mcmxciv", mode="decode")["output"] == "1994"
    fails("roman", "1 to 3999", text="0", mode="encode")
    fails("roman", "1 to 3999", text="4000", mode="encode")
    fails("roman", "canonical", text="ABC", mode="decode")
    fails("roman", "canonical", text="", mode="decode")
    assert run("text_transform", text="ab cd", op="reverse", size=5)["output"] == "dc ba"
    assert run("text_transform", text="a1 b2", op="letters_only", size=5)["output"] == "ab"
    assert run("text_transform", text="a  b", op="strip_spaces", size=5)["output"] == "ab"
    assert run("text_transform", text="Ab", op="swapcase", size=5)["output"] == "aB"
    assert run("text_transform", text="Ab", op="upper", size=5)["output"] == "AB"
    assert run("text_transform", text="Ab", op="lower", size=5)["output"] == "ab"
    assert run("text_transform", text="one two three", op="reverse_words", size=5)["output"] == "three two one"
    assert run("text_transform", text="abcdefghij kl", op="group", size=5)["output"] == "abcde fghij kl"


def test_remaining_encoding_edges() -> None:
    assert run("base_encode", data="7f", data_fmt="hex", scheme="base62")["output"] == "23"
    assert run("baudot", text="11011 10000 11111 00011", mode="decode")["output"] == "5A"
    fails("tap_code", "odd number", text="123", mode="decode")
