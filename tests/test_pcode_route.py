from __future__ import annotations

import sys

import pytest
from fastapi.testclient import TestClient

from triage_web import server
from triage_web.engine import Disassembler

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def client(sample_path) -> TestClient:
    with TestClient(server.app) as c:
        resp = c.post("/api/load", data={"path": str(sample_path)})
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "ok"
        yield c


def test_pcode_decompile_route_returns_c(client: TestClient) -> None:
    funcs = client.get("/api/disasm/functions").json()["functions"]
    main = next((f for f in funcs if f["name"] == "main"), funcs[0])

    resp = client.get("/api/disasm/decompile/pcode", params={"vaddr": main["address"]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["func_name"]
    assert body["insn_count"] > 0
    assert body["code"].strip()


def test_pcode_decompile_route_on_unmapped_address(client: TestClient) -> None:
    resp = client.get("/api/disasm/decompile/pcode", params={"vaddr": "0xfffffff0"})
    assert resp.status_code == 200
    assert "no code" in resp.json()["code"]


def _analysis(insns: list[dict]) -> dict:
    return {"insns": insns, "address": 0x1000}


def test_decompile_with_pcode_reports_empty_input() -> None:
    engine = Disassembler()
    assert engine.decompile_with_pcode(_analysis([])) == "// no instructions"


def test_decompile_with_pcode_reports_no_ops() -> None:
    engine = Disassembler()
    nop = {"address": 0x1000, "mnemonic": "nop", "op_str": "", "bytes": b"\x90", "size": 1}
    assert engine.decompile_with_pcode(_analysis([nop])) == "// p-code translation produced no ops"


def test_decompile_with_pcode_falls_back_when_pcode_modules_missing(monkeypatch) -> None:
    engine = Disassembler()
    insn = {"address": 0x1000, "mnemonic": "mov", "op_str": "eax, 1", "bytes": b"\xb8\x01\x00\x00\x00", "size": 5}
    monkeypatch.setitem(sys.modules, "triage_web.cfg", None)
    code = engine.decompile_with_pcode(_analysis([insn]))
    assert code.strip()


def test_decompile_with_pcode_reports_translation_error(monkeypatch) -> None:
    engine = Disassembler()
    insn = {"address": 0x1000, "mnemonic": "mov", "op_str": "eax, 1", "bytes": b"\xb8\x01\x00\x00\x00", "size": 5}

    def boom(self, insns, loader=None, base_addr=0):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr("triage_web.pcode.Translator.translate", boom)
    code = engine.decompile_with_pcode(_analysis([insn]))
    assert "p-code error" in code
    assert "synthetic failure" in code


def test_decompile_with_pcode_reports_empty_emission(monkeypatch) -> None:
    engine = Disassembler()
    insn = {"address": 0x1000, "mnemonic": "mov", "op_str": "eax, 1", "bytes": b"\xb8\x01\x00\x00\x00", "size": 5}

    def empty(self):
        return "   \n"

    monkeypatch.setattr("triage_web.emit_c.CCodeGenerator.emit", empty)
    assert engine.decompile_with_pcode(_analysis([insn])) == "// no C code generated"


def test_decompile_with_pcode_demo_shows_both_sides() -> None:
    engine = Disassembler()
    insn = {"address": 0x1000, "mnemonic": "mov", "op_str": "eax, 1", "bytes": b"\xb8\x01\x00\x00\x00", "size": 5}
    code = engine.decompile_with_pcode_demo(_analysis([insn]))
    assert "LEGACY DECOMPILER" in code
    assert "P-CODE DECOMPILER" in code
