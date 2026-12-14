from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from triage_web import server
from triage_web.crypto import toolkit
from triage_web.crypto.toolkit import ToolError, UnknownToolError


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(ToolError, match=match):
        toolkit.run(tool, params)


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


def test_catalog_lists_every_category_with_unique_tools() -> None:
    cat = toolkit.catalog()
    assert [c["id"] for c in cat["categories"]] == list(toolkit.CATEGORY_TITLES)
    ids = [t["id"] for c in cat["categories"] for t in c["tools"]]
    assert len(ids) == len(set(ids)) == cat["count"] >= 90
    assert all(re.fullmatch(r"[a-z0-9_]+", i) for i in ids)
    assert cat["limits"]["max_input_chars"] == toolkit.TRIAGE_CRYPTO_TOOL_MAX_INPUT
    assert cat["backends"] == {"bcrypt": cat["backends"]["bcrypt"]}
    assert all(c["tools"] for c in cat["categories"])


def test_every_tool_schema_is_self_describing() -> None:
    for c in toolkit.catalog()["categories"]:
        for t in c["tools"]:
            assert t["category"] == c["id"]
            assert t["title"] and t["description"]
            names = [p["name"] for p in t["params"]]
            assert len(names) == len(set(names))
            for p in t["params"]:
                assert p["kind"] in toolkit.KINDS
                assert {"name", "label", "required", "default", "help"} <= set(p)
                if p["kind"] == "choice":
                    assert p["choices"] and p["default"] in p["choices"]
                if p["kind"] == "bytes":
                    assert p["default_format"] in p["formats"]


def test_unknown_tool_and_decorator_invariants() -> None:
    with pytest.raises(UnknownToolError):
        toolkit.get_tool("no_such_tool")
    with pytest.raises(AssertionError):
        toolkit.tool("Bad-Id", "encoding", "t", "d", [])(dict)
    with pytest.raises(AssertionError):
        toolkit.tool("fine_id", "nocategory", "t", "d", [])(dict)
    with pytest.raises(AssertionError):
        toolkit.tool("caesar", "classical", "t", "d", [])(dict)
    with pytest.raises(AssertionError):
        toolkit.tool("dup_params", "encoding", "t", "d", [toolkit.text_p("a", "A"), toolkit.text_p("a", "B")])(dict)
    with pytest.raises(AssertionError):
        toolkit.tool("empty_choice", "encoding", "t", "d", [toolkit.Param("c", "choice", "C")])(dict)


def test_validation_rejects_unknown_missing_and_malformed_parameters() -> None:
    fails("caesar", "unknown parameter", text="a", bogus=1)
    with pytest.raises(ToolError, match="JSON object"):
        toolkit.run("caesar", ["not", "a", "dict"])
    fails("caesar", "text: required")
    fails("caesar", "expected a string", text=5)
    fails("caesar", "shift: not an integer", text="a", shift="abc")
    fails("caesar", "shift: expected an integer", text="a", shift=True)
    fails("caesar", "shift: expected an integer", text="a", shift=1.5)
    fails("caesar", "shift: must be between", text="a", shift=10**7)
    fails("caesar", "mode: must be one of", text="a", mode="sideways")
    fails("caesar", "keep: expected a boolean", text="a", keep="maybe")
    assert run("caesar", text="abc", shift=1, mode="encrypt", keep="false")["output"] == "bcd"
    assert run("caesar", text="abc", shift="1", mode="encrypt", keep="0")["output"] == "bcd"
    assert run("caesar", text="abc", shift=1, mode="encrypt", keep=True)["output"] == "bcd"
    assert run("caesar", text="abc")["output"] == "nop"


def test_bytes_parameters_accept_every_format_and_reject_garbage() -> None:
    assert run("xor", data="41 42", data_fmt="hex", key="01", key_fmt="hex")["hex"] == "4043"
    assert run("xor", data="0x41:42", data_fmt="hex", key="01", key_fmt="hex")["hex"] == "4043"
    assert run("xor", data="QUI=", data_fmt="base64", key="01", key_fmt="hex")["hex"] == "4043"
    assert run("xor", data="QUI", data_fmt="base64", key="01", key_fmt="hex")["hex"] == "4043"
    assert run("xor", data="01000001 01000010", data_fmt="binary", key="01", key_fmt="hex")["hex"] == "4043"
    assert run("xor", data="AB", key="1", key_fmt="text")["hex"] == "7073"
    assert run("xor", data="AB", key="01")["hex"] == "4043"
    fails("xor", "data: not valid hex", data="zz", data_fmt="hex", key="01")
    fails("xor", "data: not valid base64", data="!!", data_fmt="base64", key="01")
    fails("xor", "data: not valid binary", data="012", data_fmt="binary", key="01")
    fails("xor", "data: not valid binary", data="0101", data_fmt="binary", key="01")
    fails("xor", "data_fmt: must be one of", data="A", data_fmt="rot13", key="01")
    fails("xor", "key: required", data="A")


def test_bigint_and_list_parameters() -> None:
    assert run("gcd_lcm", numbers="12, 18 0x18")["gcd"] == "6"
    assert run("gcd_lcm", numbers=[12, "18"])["lcm"] == "36"
    assert run("modinv", a="1_0", m="0x11")["decimal"] == "12"
    assert run("modinv", a=3, m=7)["decimal"] == "5"
    fails("gcd_lcm", "at least two", numbers="5")
    fails("gcd_lcm", "not an integer", numbers="5 x")
    fails("gcd_lcm", "expected an integer", numbers=[5, 1.5])
    fails("modinv", "integer literal too long", a="1" * 9000, m=7)
    fails("modinv", "exceeds 8192 bits", a=1 << 9000, m=7)
    fails("modinv", "a: required", m=7)


def test_list_and_text_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(toolkit, "TRIAGE_CRYPTO_TOOL_MAX_LIST", 3)
    fails("gcd_lcm", "more than 3 items", numbers="1 2 3 4")
    monkeypatch.setattr(toolkit, "TRIAGE_CRYPTO_TOOL_MAX_INPUT", 8)
    fails("caesar", "exceeds the 8-character cap", text="x" * 9)
    fails("xor", "exceeds the 8-character cap", data="x" * 9, key="01")


def test_defaults_are_applied_and_parsed() -> None:
    assert run("hill", text="ACT")["output"] == "POH"
    assert run("crc", data="123456789")["output"] == "cbf43926"
    assert run("caesar", text="Aa")["output"] == "Nn"


def test_run_wraps_unexpected_arithmetic_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> dict:
        return {"output": str(1 // 0)}

    monkeypatch.setitem(toolkit.TOOLS, "boom", toolkit.Tool("boom", "analysis", "b", "b", (), boom))
    with pytest.raises(ToolError, match="boom: computation failed"):
        toolkit.run("boom", {})


def test_parse_body() -> None:
    assert toolkit.parse_body(b"") == {}
    assert toolkit.parse_body(b'{"a": 1}') == {"a": 1}
    with pytest.raises(ToolError, match="not valid JSON"):
        toolkit.parse_body(b"{")
    with pytest.raises(ToolError, match="not valid JSON"):
        toolkit.parse_body(b"[" * 100000)
    with pytest.raises(ToolError, match="JSON object"):
        toolkit.parse_body(b"[1]")


def test_b_out_prefers_utf8_and_falls_back_to_latin1() -> None:
    assert toolkit.b_out("héllo".encode())["output"] == "héllo"
    out = toolkit.b_out(b"\xff\xfe")
    assert out["output"] == "\xff\xfe" and out["hex"] == "fffe" and out["base64"] == "//4=" and out["length"] == 2


def test_api_catalog_and_run(client: TestClient) -> None:
    r = client.get("/api/crypto/tools")
    assert r.status_code == 200
    assert r.json()["count"] >= 90
    r = client.post("/api/crypto/tools/caesar", json={"text": "HELLO", "shift": 3, "mode": "encrypt"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["tool"] == "caesar" and body["result"]["output"] == "KHOOR"
    assert client.post("/api/crypto/tools/base_encode", content=b"").status_code == 400


def test_api_error_mapping(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    assert client.post("/api/crypto/tools/nope", json={}).status_code == 404
    r = client.post("/api/crypto/tools/caesar", json={"text": "a", "shift": "x"})
    assert r.status_code == 400 and "shift" in r.json()["detail"]
    assert client.post("/api/crypto/tools/caesar", content=b"{nope").status_code == 400
    assert client.post("/api/crypto/tools/caesar", json=[1]).status_code == 400
    monkeypatch.setattr(toolkit, "TRIAGE_CRYPTO_TOOL_MAX_BODY", 50)
    big = {"text": "x" * 200}
    assert client.post("/api/crypto/tools/caesar", json=big).status_code == 413
    r = client.post("/api/crypto/tools/caesar", content=b"x" * 200, headers={"content-length": "10"})
    assert r.status_code in (400, 413)


def test_api_body_cap_applies_without_a_content_length_header(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(toolkit, "TRIAGE_CRYPTO_TOOL_MAX_BODY", 50)

    def chunks():
        yield b'{"text": "'
        yield b"x" * 200
        yield b'"}'

    assert client.post("/api/crypto/tools/caesar", content=chunks()).status_code == 413
