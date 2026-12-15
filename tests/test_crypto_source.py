from __future__ import annotations

import pytest

from triage_web.crypto import source_parse
from triage_web.crypto.source_parse import build_combined_view, parse_source

ENCRYPT_SOURCE = """
import hashlib, random, base64
from Crypto.Cipher import AES

alphabet = "abcdefghijklmnopqrstuvwxyz"
n = 0x1000000000000000f
e = 3
KEY = b"sixteen byte key"
iv = bytes.fromhex("00112233445566778899aabbccddeeff")
rounds: int = 5
weights = [1, 2, 3]
flagenc = "deadbeef"
mod = int("ff", 16)
skipped = some_call()
a, b = 1, 2
flag = True

def encrypt(msg, key):
    out = []
    for i, ch in enumerate(msg):
        out.append(chr((ord(ch) - 97 + i) % 26 + 97))
    key = key[1:] + key[:1]
    c = pow(m, e, n) ^ 5
    h = hashlib.sha256(b"x").hexdigest()
    cipher = AES.new(KEY, AES.MODE_CBC, iv)
    random.seed(1)
    return base64.b64encode(bytes(out))
"""


def test_constants_and_roles_are_extracted_without_executing_anything() -> None:
    report = parse_source(ENCRYPT_SOURCE)
    assert report.parsed is True
    by_name = {c["name"]: c for c in report.constants}
    assert (
        by_name["n"]["type"] == "int"
        and by_name["n"]["value"] == str(0x1000000000000000F)
        and by_name["n"]["bits"] == 65
    )
    assert by_name["e"]["value"] == "3"
    assert by_name["alphabet"]["role"] == "alphabet"
    assert by_name["KEY"]["type"] == "bytes" and by_name["iv"]["type"] == "bytes"
    assert by_name["mod"]["value"] == "255" and by_name["rounds"]["value"] == "5"
    assert by_name["weights"]["type"] == "int_list" and by_name["flagenc"]["type"] == "str"
    assert "skipped" not in by_name and "flag" not in by_name and "a" not in by_name
    assert report.labels.splitlines() == [f"n = {0x1000000000000000F}", "e = 3"]
    assert report.ciphertext_hint == "deadbeef"


def test_encrypt_routine_shapes_are_detected() -> None:
    kinds = {s["kind"] for s in parse_source(ENCRYPT_SOURCE).shapes}
    assert kinds == {"char_arithmetic", "mod26", "rotating_key", "rsa_modexp", "xor", "hash", "aes", "prng", "encoding"}
    assert {s["kind"] for s in parse_source("x = pow(2, 3)\ny = a ^ b").shapes} == {"xor"}
    assert parse_source("import secrets\nsecrets.token_bytes(4)").shapes == []
    assert parse_source("f(x)\nobj.method(1)\n(a + b)\nk[1:] + j[:1]\nk[1] + k[2]").shapes == []
    assert {s["kind"] for s in parse_source("k = k[2:] + k[:2]").shapes} == {"rotating_key"}


def test_unparseable_and_hostile_sources_degrade_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = parse_source("def (:\n n = 5")
    assert broken.parsed is False and broken.constants == [] and "not parseable" in broken.ignored[0]
    huge = parse_source(f"n = {'9' * 3000}\nok = 1")
    assert huge.constants[-1]["name"] == "ok" and any("parse cap" in i for i in huge.ignored)
    deep = parse_source("x = " + "(" * 400 + "1" + ")" * 400)
    assert deep.parsed is False or deep.constants is not None
    monkeypatch.setattr(source_parse, "MAX_NODES", 5)
    assert any("syntax nodes" in i for i in parse_source("a = 1\nb = 2\nc = 3\nd = 4\n").ignored)
    monkeypatch.undo()
    monkeypatch.setattr(source_parse, "MAX_CONSTANTS", 2)
    assert len(parse_source("a = 1\nb = 2\nc = 3\nd = 4\n").constants) == 2
    assert (
        parse_source("x: int\ny = [1, 'a']\nz = int('zz', 16)\nw = bytes.fromhex('zz')\nv = int('5', 10, 1)").constants
        == []
    )
    assert parse_source("v = int(foo)\nw = f(1)").constants == []
    assert parse_source("v = int('7', 8)").constants[0]["value"] == "7"
    assert parse_source("t = (1, 2)\nname.attr = 3\nlong = '" + "a" * 300 + "'").constants[0]["value"] == "1, 2"
    assert parse_source("long = '" + "a" * 300 + "'").constants[0]["value"].endswith("...")
    assert parse_source("b = True").constants == []


def test_combined_view_without_source_is_the_plain_view() -> None:
    view, report = build_combined_view(b"hello world", "hello world", None)
    assert report is None and view.ints == {}


def test_combined_view_merges_source_constants_with_output() -> None:
    n = (1 << 600) + 3
    view, report = build_combined_view(b"c = 27", "c = 27", f"n = {n}\ne = 3\n")
    assert view.triples[0].n == n and view.triples[0].e == 3 and view.triples[0].c == 27
    assert report["parsed"] is True and "n = " in report["labels"]
    bare, _ = build_combined_view(b"27", "27", f"n = {n}\ne = 3\n")
    assert bare.triples[0].c == 27
    labelled, _ = build_combined_view(b"27", "27", f"n = {n}\ne = 3\nct = 8\n")
    assert labelled.triples[0].c == 8
    plain_text, report2 = build_combined_view(b"c = 27", "c = 27", f"n = {n}\ne = 3\ndef (:")
    assert report2["parsed"] is False and plain_text.triples[0].e == 3
    hinted, _ = build_combined_view(b"", "", 'ct = "AAAABAAAAB"\n')
    assert hinted.data == b"AAAABAAAAB"
