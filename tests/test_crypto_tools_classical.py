from __future__ import annotations

import pytest

from triage_web.crypto import toolkit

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


def test_caesar_family() -> None:
    assert run("caesar", text="Hello, World!", shift=3, mode="encrypt", keep=True)["output"] == "Khoor, Zruog!"
    assert run("caesar", text="Khoor, Zruog!", shift=3, mode="decrypt", keep=True)["output"] == "Hello, World!"
    assert run("caesar", text="Khoor, Zruog!", shift=-3, mode="encrypt", keep=False)["output"] == "HelloWorld"
    assert run("caesar", text="abc", shift=-1, mode="encrypt", keep=True)["output"] == "zab"
    assert run("rot47", text="Hello")["output"] == "w6==@"
    assert run("rot47", text=run("rot47", text="Hi there é")["output"])["output"] == "Hi there é"
    best = run("caesar_bruteforce", text="KHOOR ZRUOG QLFH WR PHHW BRX")
    assert best["best_shift"] == 3 and best["output"] == "HELLO WORLD NICE TO MEET YOU"
    assert len(best["candidates"]) == 26
    assert run("caesar_bruteforce", text="123")["candidates"][0]["chi2"] == 0.0
    assert run("atbash", text="Hello, World", keep=True)["output"] == "Svool, Dliow"
    assert run("atbash", text="Hello, World", keep=False)["output"] == "SvoolDliow"


def test_affine() -> None:
    assert run("affine", text="AFFINE CIPHER", a=5, b=8, mode="encrypt", keep=True)["output"] == "IHHWVC SWFRCP"
    assert run("affine", text="IHHWVC SWFRCP", a=5, b=8, mode="decrypt", keep=True)["output"] == "AFFINE CIPHER"
    fails("affine", "coprime", text="A", a=13, b=1, mode="encrypt")


POLY_VECTORS = [
    ("vigenere", "ATTACKATDAWN", "LEMON", "LXFOPVEFRNHR"),
    ("beaufort", "HELLO", "KEY", "DANZQ"),
    ("variant_beaufort", "HELLO", "KEY", "XANBK"),
    ("autokey", "ATTACKATDAWN", "QUEENLY", "QNXEPVYTWTWP"),
    ("porta", "HELLO", "KEY", "ZTXQM"),
    ("running_key", "HELLO", "XMCKLXMCKL", "EQNVZ"),
    ("trithemius", "ABC", "", "ACE"),
]


@pytest.mark.parametrize(("cipher", "plain", "key", "cipher_text"), POLY_VECTORS)
def test_polyalphabetic_known_answers_and_inverse(cipher: str, plain: str, key: str, cipher_text: str) -> None:
    assert run("polyalphabetic", text=plain, key=key, cipher=cipher, mode="encrypt", keep=True)["output"] == cipher_text
    assert run("polyalphabetic", text=cipher_text, key=key, cipher=cipher, mode="decrypt", keep=True)["output"] == plain


def test_polyalphabetic_edges() -> None:
    assert (
        run("polyalphabetic", text="HELLO", key="123", cipher="gronsfeld", mode="encrypt", keep=True)["output"]
        == "IGOMQ"
    )
    assert (
        run("polyalphabetic", text="IGOMQ", key="123", cipher="gronsfeld", mode="decrypt", keep=True)["output"]
        == "HELLO"
    )
    out = run("polyalphabetic", text="Attack at Dawn!", key="lemon", cipher="vigenere", mode="encrypt", keep=True)[
        "output"
    ]
    assert out == "Lxfopv ef Rnhr!"
    assert (
        run("polyalphabetic", text="Attack at Dawn!", key="lemon", cipher="vigenere", mode="encrypt", keep=False)[
            "output"
        ]
        == "LxfopvefRnhr"
    )
    assert (
        run("polyalphabetic", text="Qnxepv, ytw!", key="queenly", cipher="autokey", mode="decrypt", keep=False)[
            "output"
        ]
        == "Attackatd"
    )
    fails("polyalphabetic", "at least one letter", text="A", key="123", cipher="vigenere", mode="encrypt")
    fails("polyalphabetic", "digits", text="A", key="abc", cipher="gronsfeld", mode="encrypt")
    fails("polyalphabetic", "at least as long", text="HELLO", key="AB", cipher="running_key", mode="encrypt")


def test_vigenere_solver() -> None:
    ct = run("polyalphabetic", text=PROSE, key="LEMON", cipher="vigenere", mode="encrypt", keep=False)["output"]
    sol = run("vigenere_solve", text=ct, max_key_length=20, key_length=0)
    assert sol["key"] == "LEMON" and sol["key_length"] == 5
    assert sol["output"].replace(" ", "").upper() == "".join(PROSE.upper().split())
    assert run("vigenere_solve", text=ct, max_key_length=20, key_length=5)["key"] == "LEMON"
    shifted = run("caesar", text=PROSE, shift=7, mode="encrypt", keep=False)["output"]
    assert run("vigenere_solve", text=shifted, max_key_length=10, key_length=0)["key"] == "H"
    flat = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 3
    assert run("vigenere_solve", text=flat, max_key_length=4, key_length=0)["key_length"] >= 1
    fails("vigenere_solve", "at least 20", text="ABC", max_key_length=5, key_length=0)


def test_substitution_and_guess() -> None:
    key = "QWERTYUIOPASDFGHJKLZXCVBNM"
    enc = run("substitution", text="Hello World", key=key, mode="encrypt", keep=True)["output"]
    assert enc == "Itssg Vgksr"
    assert run("substitution", text=enc, key=key, mode="decrypt", keep=True)["output"] == "Hello World"
    fails("substitution", "permutation", text="a", key="ABC", mode="encrypt")
    fails("substitution", "permutation", text="a", key="A" * 26, mode="encrypt")
    ct = run("substitution", text=PROSE, key=key, mode="encrypt", keep=False)["output"]
    guess = run("substitution_guess", text=ct)
    assert len(guess["key"]) == 26 and sorted(guess["key"]) == sorted("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    assert set(guess["mapping"].values()) == set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    assert guess["mapping"][key[ord("E") - 65]] == "E"
    fails("substitution_guess", "at least 40", text="HELLO")


def test_playfair() -> None:
    enc = run("playfair", text="hide the gold in the tree stump", key="PLAYFAIR EXAMPLE", mode="encrypt")
    assert enc["output"] == "BMODZBXDNABEKUDMUIXMMOUVIF"
    assert enc["square"] == "PLAYFIREXMBCDGHKNOQSTUVWZ"
    dec = run("playfair", text=enc["output"], key="PLAYFAIR EXAMPLE", mode="decrypt")["output"]
    assert dec == "HIDETHEGOLDINTHETREXESTUMP"
    assert len(run("playfair", text="XX J", key="", mode="encrypt")["output"]) % 2 == 0
    fails("playfair", "even number", text="ABC", key="K", mode="decrypt")


def test_two_digraph_squares() -> None:
    enc = run("four_square", text="help me obiwan kenobi", key1="example", key2="keyword", mode="encrypt")["output"]
    assert enc.startswith("FYNF")
    assert (
        run("four_square", text=enc, key1="example", key2="keyword", mode="decrypt")["output"] == "HELPMEOBIWANKENOBI"
    )
    assert run("four_square", text="ABC", key1="a", key2="b", mode="encrypt")["output"] != ""
    fails("four_square", "even number", text="ABC", key1="a", key2="b", mode="decrypt")
    two = run("two_square", text="HELPME", key1="EXAMPLE", key2="KEYWORD", mode="encrypt")["output"]
    assert two.startswith("GX")
    assert run("two_square", text=two, key1="EXAMPLE", key2="KEYWORD", mode="decrypt")["output"] == "HELPME"


def test_bifid_trifid() -> None:
    sq = "BGWKZQPNDSIOAXEFCLUMTHYVR"
    assert run("bifid", text="FLEEATONCE", key=sq, period=0, mode="encrypt")["output"] == "UAEOLWRINS"
    assert run("bifid", text="UAEOLWRINS", key=sq, period=0, mode="decrypt")["output"] == "FLEEATONCE"
    text = "DEFENDTHEEASTWALL"
    for period in (3, 5, 0):
        enc = run("bifid", text=text, key="KEYWORD", period=period, mode="encrypt")["output"]
        assert run("bifid", text=enc, key="KEYWORD", period=period, mode="decrypt")["output"] == text
    assert run("bifid", text="", key="", period=0, mode="encrypt")["output"] == ""
    assert run("trifid", text="HELLOWORLD", key="", period=1, mode="encrypt")["output"] == "HELLOWORLD"
    for period in (5, 0):
        enc = run("trifid", text="WE ARE DISCOVERED+", key="FELIXMARDSTBCGHJKNOPQUVWYZ+", period=period, mode="encrypt")
        dec = run("trifid", text=enc["output"], key="FELIXMARDSTBCGHJKNOPQUVWYZ+", period=period, mode="decrypt")
        assert dec["output"] == "WEAREDISCOVERED+" and len(enc["cube"]) == 27


def test_polybius_nihilist() -> None:
    assert run("polybius", text="Hello", key="", size="5", mode="encrypt")["output"] == "23 15 31 31 34"
    assert run("polybius", text="23 15 31 31 34", key="", size="5", mode="decrypt")["output"] == "HELLO"
    assert run("polybius", text="jj", key="", size="5", mode="encrypt")["output"] == "24 24"
    assert run("polybius", text="A1!", key="", size="6", mode="encrypt")["output"] == "11 54"
    assert run("polybius", text="11 54", key="", size="6", mode="decrypt")["output"] == "A1"
    fails("polybius", "odd number", text="123", key="", size="5", mode="decrypt")
    fails("polybius", "outside the 5x5", text="16", key="", size="5", mode="decrypt")
    assert run("nihilist", text="AB", square_key="", key="AB", mode="encrypt")["output"] == "22 24"
    assert run("nihilist", text="22 24", square_key="", key="AB", mode="decrypt")["output"] == "AB"
    fails("nihilist", "key must contain letters", text="A", square_key="", key="123", mode="encrypt")
    fails("nihilist", "square coordinate", text="99", square_key="", key="A", mode="decrypt")


def test_transpositions() -> None:
    assert run("columnar", text="WEAREDISCOVERED", key="ZEBRAS", mode="encrypt", pad="")["output"] == "EVACDESERODEWIR"
    assert run("columnar", text="EVACDESERODEWIR", key="ZEBRAS", mode="decrypt", pad="")["output"] == "WEAREDISCOVERED"
    padded = run("columnar", text="WEAREDISCOVERED", key="ZEBRAS", mode="encrypt", pad="X")["output"]
    assert len(padded) == 18
    assert run("columnar", text=padded, key="ZEBRAS", mode="decrypt", pad="")["output"] == "WEAREDISCOVEREDXXX"
    fails("columnar", "alphanumeric", text="A", key="!!", mode="encrypt", pad="")
    enc = run("double_transposition", text="ATTACKATDAWNXX", key1="ZEBRA", key2="SKULL", mode="encrypt")["output"]
    assert enc == "AAATAWXDCTXTNK"
    assert (
        run("double_transposition", text=enc, key1="ZEBRA", key2="SKULL", mode="decrypt")["output"] == "ATTACKATDAWNXX"
    )
    rail = run("rail_fence", text="WEAREDISCOVEREDFLEEATONCE", rails=3, offset=0, mode="encrypt")["output"]
    assert rail == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert run("rail_fence", text=rail, rails=3, offset=0, mode="decrypt")["output"] == "WEAREDISCOVEREDFLEEATONCE"
    shifted = run("rail_fence", text="HELLOWORLD", rails=4, offset=3, mode="encrypt")["output"]
    assert run("rail_fence", text=shifted, rails=4, offset=3, mode="decrypt")["output"] == "HELLOWORLD"
    assert run("scytale", text="HELLOWORLD", diameter=2, mode="encrypt")["output"] == "HLOOLELWRD"
    assert run("scytale", text="HLOOLELWRD", diameter=2, mode="decrypt")["output"] == "HELLOWORLD"


def test_hill() -> None:
    key = "6 24 1 13 16 10 20 17 15"
    assert run("hill", text="ACT", key=key, mode="encrypt")["output"] == "POH"
    assert run("hill", text="POH", key=key, mode="decrypt")["output"] == "ACT"
    assert run("hill", text="HI", key="3 3 2 5", mode="encrypt")["output"] == "TC"
    assert run("hill", text="TC", key="3 3 2 5", mode="decrypt")["output"] == "HI"
    assert run("hill", text="A", key="3 3 2 5", mode="encrypt")["output"] == "RL"
    k4 = "1 0 0 0 0 1 0 0 0 0 1 0 0 0 0 1"
    assert run("hill", text="ABCD", key=k4, mode="encrypt")["output"] == "ABCD"
    fails("hill", "4, 9 or 16", text="A", key="1 2 3", mode="encrypt")
    fails("hill", "not invertible", text="AB", key="2 4 6 8", mode="encrypt")
    fails("hill", "not invertible", text="AB", key="2 4 6 8", mode="decrypt")
    fails("hill", "multiple of 2", text="ABC", key="3 3 2 5", mode="decrypt")


def test_enigma() -> None:
    assert run("enigma", text="AAAAA")["output"] == "BDZGO"
    assert run("enigma", text="BDZGO")["output"] == "AAAAA"
    assert run("enigma", text="AAA", positions="ADU")["final_positions"] == "BFX"
    settings = {"rotors": "IV V VI", "reflector": "C", "positions": "QEV", "rings": "BCD", "plugboard": "AB CD EF"}
    msg = "THE QUICK BROWN FOX"
    enc = run("enigma", text=msg, **settings)["output"]
    assert enc != msg.replace(" ", "") and run("enigma", text=enc, **settings)["output"] == "THEQUICKBROWNFOX"
    long = run("enigma", text="A" * 700, rotors="VI VII VIII")["output"]
    assert "A" not in long
    fails("enigma", "three distinct rotors", text="A", rotors="I I II")
    fails("enigma", "three distinct rotors", text="A", rotors="I II IX")
    fails("enigma", "three letters", text="A", positions="AB")
    fails("enigma", "bad plugboard", text="A", plugboard="AA")
    fails("enigma", "bad plugboard", text="A", plugboard="AB BC")


def test_xor_tools() -> None:
    x = bytes(b ^ 0x5A for b in PROSE.encode())
    single = run("xor_single_bruteforce", data=x.hex(), data_fmt="hex", top=3)
    assert single["key_hex"] == "5a" and single["output"] == PROSE and len(single["candidates"]) == 3
    fails("xor_single_bruteforce", "must not be empty", data="", data_fmt="hex")
    assert run("xor", data="abc", key="ab", key_fmt="text")["hex"] == "000002"
    fails("xor", "key must not be empty", data="abc", key="", key_fmt="hex")
    for key in (b"ICE", b"KEYS", b"SECRET"):
        ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(PROSE.encode()))
        ranked = run("xor_keylen", data=ct.hex(), data_fmt="hex", max_length=40)
        assert ranked["likely_length"] == len(key) and ranked["output"] == str(len(key))
        assert ranked["candidates"][0]["ic"] > 0.08
        crack = run("xor_repeating_crack", data=ct.hex(), data_fmt="hex", key_length=0, max_length=40)
        assert crack["key_text"] == key.decode() and crack["output"] == PROSE
        assert run("xor_repeating_crack", data=ct.hex(), data_fmt="hex", key_length=len(key))["key_hex"] == key.hex()
    one = run("xor_keylen", data=x.hex(), data_fmt="hex", max_length=5)
    assert one["candidates"][0]["distance"] is None or one["likely_length"] >= 1
    fails("xor_keylen", "too short", data="0102", data_fmt="hex", max_length=40)
    fails("xor_repeating_crack", "must not be empty", data="", data_fmt="hex")
    fails("xor_repeating_crack", "exceeds the data length", data="0102", data_fmt="hex", key_length=9)


def test_keyword_squares_and_autokey_keep_punctuation() -> None:
    assert run("playfair", text="AB", key="JACK", mode="encrypt")["square"].startswith("IACK")
    out = run("polyalphabetic", text="Attack at Dawn!", key="queenly", cipher="autokey", mode="encrypt", keep=True)[
        "output"
    ]
    assert out == "Qnxepv yt Wtwp!"
    assert (
        run("polyalphabetic", text=out, key="queenly", cipher="autokey", mode="decrypt", keep=True)["output"]
        == "Attack at Dawn!"
    )
