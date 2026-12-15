from __future__ import annotations

import pathlib

import pytest
from fastapi.testclient import TestClient

from triage_web import binwalk, server

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\xff" * 16 + b"IEND\xaeB`\x82"
ZIP = b"PK\x03\x04" + b"\x00" * 24 + b"PK\x05\x06" + b"\x00" * 18


def _elf_with_png(tmp_path) -> pathlib.Path:
    base = (SAMPLES / "keycheck").read_bytes()
    p = tmp_path / "keycheck_embedded"
    p.write_bytes(base + b"\x00" * 16 + PNG)
    return p


def test_scan_embedded_lists_magic_hits_with_offsets_and_sizes(tmp_path) -> None:
    p = _elf_with_png(tmp_path)
    hits = binwalk.scan_embedded(p.read_bytes())
    png_hits = [h for h in hits if h["kind"] == "png"]
    assert png_hits and png_hits[0]["offset"] > 0
    assert png_hits[0]["end"] > png_hits[0]["offset"]
    elf_hits = [h for h in hits if h["kind"] == "elf"]
    assert elf_hits and elf_hits[0]["offset"] == 0


def test_scan_embedded_caps_hits_and_is_offset_sorted(tmp_path) -> None:
    blob = (ZIP * 40) + PNG
    hits = binwalk.scan_embedded(blob, max_hits=25)
    assert len(hits) <= 25
    offsets = [h["offset"] for h in hits]
    assert offsets == sorted(offsets)


def test_extract_embedded_carves_the_exact_slice(tmp_path) -> None:
    p = _elf_with_png(tmp_path)
    out = binwalk.extract_embedded(str(p), p.read_bytes().find(PNG))
    carved = pathlib.Path(out["path"]).read_bytes()
    assert carved == PNG
    assert out["kind"] == "png"
    assert out["size"] == len(PNG)


def test_extract_embedded_rejects_unknown_offsets(tmp_path) -> None:
    p = _elf_with_png(tmp_path)
    with pytest.raises(ValueError):
        binwalk.extract_embedded(str(p), len(p.read_bytes()) - 2)


def test_binwalk_endpoint_scans_and_extracts(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = _elf_with_png(tmp_path)
    monkeypatch.setattr(server._session, "path", str(p))
    with TestClient(server.app) as client:
        rows = client.get("/api/binwalk").json()
        assert any(r["kind"] == "png" for r in rows)
        off = p.read_bytes().find(PNG)
        out = client.post("/api/binwalk/extract", data={"offset": str(off)}).json()
        assert pathlib.Path(out["path"]).read_bytes() == PNG


def test_scan_embedded_dedupes_same_offset_and_kind(monkeypatch: pytest.MonkeyPatch) -> None:
    def twice(data, stats):
        return [], [
            {"offset": 4, "data": b"abc", "kind": "zip"},
            {"offset": 4, "data": b"abc", "kind": "zip"},
        ]

    monkeypatch.setattr(binwalk.pcap, "carve_files", twice)
    hits = binwalk.scan_embedded(b"whatever")
    assert [h["offset"] for h in hits] == [4]


def test_binwalk_routes_require_a_loaded_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server._session, "path", None)
    with TestClient(server.app) as client:
        assert client.get("/api/binwalk").status_code == 400
        assert client.post("/api/binwalk/extract", data={"offset": "1"}).status_code == 400


def test_binwalk_extract_route_maps_value_errors(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    p = _elf_with_png(tmp_path)
    monkeypatch.setattr(server._session, "path", str(p))
    with TestClient(server.app) as client:
        bad = client.post("/api/binwalk/extract", data={"offset": "3"}).status_code
        assert bad == 400
