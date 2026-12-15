from __future__ import annotations

import struct
from pathlib import Path

import pytest
from _pcap_helpers import make_pcap
from fastapi.testclient import TestClient
from test_pcap_files import _gif, _http_flow, _http_response, _png, _upload

from triage_web import pcap_images, server


def _sized_jpeg(width: int, height: int) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + app0 + sof + sos + b"\x12\x34" + b"\xff\xd9"


def _bmp(width: int, height: int) -> bytes:
    body = bytes(width * height * 4)
    header = b"BM" + struct.pack("<IHHI", 54 + len(body), 0, 0, 54)
    return header + struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 32, 0, len(body), 0, 0, 0, 0) + body


def _webp(width: int, height: int) -> bytes:
    chunk = b"VP8X" + struct.pack("<I", 10) + bytes(4) + (width - 1).to_bytes(3, "little")
    chunk += (height - 1).to_bytes(3, "little")
    return b"RIFF" + struct.pack("<I", 4 + len(chunk)) + b"WEBP" + chunk


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


@pytest.fixture
def no_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_images, "find_ocr", lambda: None)


def _fake_ocr(monkeypatch: pytest.MonkeyPatch, text: str) -> list[str]:
    seen: list[str] = []

    def run(tool: str, path: str, timeout: float) -> str:
        seen.append(Path(path).suffix)
        return text

    monkeypatch.setattr(pcap_images, "find_ocr", lambda: "tesseract")
    monkeypatch.setattr(pcap_images, "_run_ocr", run)
    return seen


def _image_upload(client: TestClient, image: bytes) -> dict:
    return _upload(client, _http_flow(_http_response(image)))


def _ocr_findings(body: dict) -> list[dict]:
    return [f for f in body["findings"] if f["strategy"] == "ocr"]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (_png(40, 30), ("image/png", 40, 30)),
        (_sized_jpeg(640, 480), ("image/jpeg", 640, 480)),
        (_gif(), ("image/gif", 3, 3)),
        (_bmp(5, 4), ("image/bmp", 5, 4)),
        (_webp(300, 200), ("image/webp", 300, 200)),
    ],
)
def test_image_info_reads_type_and_dimensions(data: bytes, expected: tuple[str, int, int]) -> None:
    assert pcap_images.image_info(data) == expected


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff\xe0\x00\x00",
        b"RIFF\x00\x00\x00\x00WEBPjunk",
        _png(60000, 60000),
        _sized_jpeg(0, 10),
        b"HANSREISER" + _sized_jpeg(640, 480)[10:],
    ],
)
def test_image_info_rejects_unknown_truncated_and_oversized_images(data: bytes) -> None:
    assert pcap_images.image_info(data) is None


def test_preview_serves_the_image_inline_in_a_sandbox(client: TestClient, no_ocr: None) -> None:
    png = _png(40, 30)
    body = _image_upload(client, png)
    row = body["files"][0]
    assert row["preview"] is True
    resp = client.get(f"/api/pcap/preview/{body['capture_id']}/{row['id']}")
    assert resp.status_code == 200
    assert resp.content == png
    assert resp.headers["content-type"] == "image/png"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert resp.headers["content-disposition"] == "inline"


def test_preview_refuses_non_images_and_unknown_ids(client: TestClient, no_ocr: None) -> None:
    body = _image_upload(client, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    cid = body["capture_id"]
    assert body["files"][0]["preview"] is False
    assert client.get(f"/api/pcap/preview/{cid}/0").status_code == 415
    assert client.get(f"/api/pcap/preview/{cid}/99").status_code == 404
    assert client.get("/api/pcap/preview/" + "0" * 32 + "/0").status_code == 404


def test_without_tesseract_the_response_says_ocr_is_unavailable(client: TestClient, no_ocr: None) -> None:
    body = _image_upload(client, _png(40, 30))
    assert body["ocr"]["available"] is False
    assert body["ocr"]["images"] == 1
    assert body["ocr"]["scanned"] == 0
    assert "tesseract" in body["ocr"]["note"]
    assert not _ocr_findings(body)


def test_flag_read_from_an_image_becomes_a_finding(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_ocr(monkeypatch, "meow\n\nflag{drawn_on_it}\n")
    body = _image_upload(client, _png(40, 30))
    row = body["files"][0]
    assert seen == [".png"]
    assert row["ocr_text"] == "meow\nflag{drawn_on_it}"
    assert body["ocr"] == {"available": True, "images": 1, "scanned": 1, "note": None}
    found = _ocr_findings(body)
    assert [f["value"] for f in found] == ["flag{drawn_on_it}"]
    assert found[0]["location"]["file"] == row["id"]
    assert found[0]["confidence"] == "shape-only"


def test_misread_braces_are_reported_as_a_lead(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_ocr(monkeypatch, "ae\nagiS4mpl3Textsy 4\n&\n")
    found = _ocr_findings(_image_upload(client, _png(40, 30)))
    assert [f["value"] for f in found] == ["agiS4mpl3Textsy", "flag{S4mpl3Textsy}"]
    assert "check" in found[0]["detail"]


def test_ordinary_words_are_not_reported_as_a_lead(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_ocr(monkeypatch, "agility against the flagship\nflaglist agile1\n")
    assert not _ocr_findings(_image_upload(client, _png(40, 30)))


def test_custom_flag_format_marks_the_image_finding_verified(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ocr(monkeypatch, "ptm[from_pixels]")
    frames = _http_flow(_http_response(_png(40, 30)))
    capture = make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)])
    resp = client.post(
        "/api/pcap/analyze",
        files={"file": ("x.pcap", capture, "application/octet-stream")},
        data={"flag_format": "ptm[...]"},
    )
    found = resp.json()["findings"][0]
    assert (found["strategy"], found["value"], found["confidence"]) == ("ocr", "ptm[from_pixels]", "verified")


def test_tiny_images_are_not_sent_to_ocr(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_ocr(monkeypatch, "flag{never}")
    body = _image_upload(client, _png(2, 2))
    assert seen == []
    assert body["ocr"]["images"] == 1 and body["ocr"]["scanned"] == 0


def test_ocr_stops_at_the_image_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _fake_ocr(monkeypatch, "")
    monkeypatch.setattr(pcap_images, "MAX_OCR_IMAGES", 1)
    response = _http_response(_png(40, 30)) + _http_response(_png(50, 30))
    body = _upload(client, _http_flow(response))
    assert len(seen) == 1
    assert body["ocr"]["images"] == 2 and body["ocr"]["scanned"] == 1
    assert "1 of 2" in body["ocr"]["note"]


def test_ocr_failure_is_noted_and_does_not_fail_the_analysis(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_ocr(monkeypatch, "")

    def boom(tool: str, path: str, timeout: float) -> str:
        raise pcap_images.OcrError("tesseract timed out")

    monkeypatch.setattr(pcap_images, "_run_ocr", boom)
    body = _image_upload(client, _png(40, 30))
    assert body["status"] == "ok"
    assert "timed out" in body["ocr"]["note"]


def test_run_ocr_uses_an_argument_array_and_bounds_output(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict]] = []

    def fake_run(args: list[str], **kwargs: object):
        calls.append((args, kwargs))
        kwargs["stdout"].write(b"x" * (pcap_images.MAX_OCR_OUTPUT + 100))
        return type("Done", (), {"returncode": 0})()

    monkeypatch.setattr(pcap_images.subprocess, "run", fake_run)
    text = pcap_images._run_ocr("tesseract", "a.png", 5.0)
    assert len(text) == pcap_images.MAX_OCR_OUTPUT
    args, kwargs = calls[0]
    assert args == ["tesseract", "a.png", "stdout", "--psm", "11"]
    assert kwargs["timeout"] == 5.0 and "shell" not in kwargs


def test_jpeg_size_stops_at_sos_or_bogus_length() -> None:
    assert pcap_images._jpeg_size(b"\xff\xd8\xff\xe0\x00\x04abcd\xff\xda\x00\x02xxxxxxxxxx") is None
    assert pcap_images._jpeg_size(b"\xff\xd8\xff\xe0\x00\x01\x00xxxxxxx") is None
    assert pcap_images._webp_size(b"RIFF" + struct.pack("<I", 30) + b"WEBP" + b"XXXX" + bytes(18)) is None
    assert pcap_images._bmp_size(b"BM" + bytes(20)) is None


def test_find_ocr_delegates_to_tshark_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    from triage_web import pcap_tshark

    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: "/usr/bin/tesseract")
    assert pcap_images.find_ocr() == "/usr/bin/tesseract"


def test_run_ocr_maps_failures_to_ocr_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    def boom(args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args, timeout=1)

    monkeypatch.setattr(pcap_images.subprocess, "run", boom)
    with pytest.raises(pcap_images.OcrError, match="timed out"):
        pcap_images._run_ocr("tesseract", "x.png", 1.0)

    def nope(args, **kwargs):
        raise OSError("gone")

    monkeypatch.setattr(pcap_images.subprocess, "run", nope)
    with pytest.raises(pcap_images.OcrError, match="could not run"):
        pcap_images._run_ocr("tesseract", "x.png", 1.0)

    class Done:
        returncode = 3

    def fails(args, **kwargs):
        return Done()

    monkeypatch.setattr(pcap_images.subprocess, "run", fails)
    with pytest.raises(pcap_images.OcrError, match="exited with 3"):
        pcap_images._run_ocr("tesseract", "x.png", 1.0)


class _OcrDone:
    returncode = 0


def test_run_ocr_returns_decoded_stdout(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    def ok(args, **kwargs):
        kwargs["stdout"].write(b"flag{seen}\n")
        return _OcrDone()

    monkeypatch.setattr(pcap_images.subprocess, "run", ok)
    monkeypatch.setattr(pcap_images.tmpstore, "staging_dir", lambda: str(tmp_path))
    assert pcap_images._run_ocr("tesseract", "x.png", 5.0).strip() == "flag{seen}"


def test_webp_size_reads_lossless_lossy_and_unknown_chunks() -> None:
    bits = (19 | (9 << 14)).to_bytes(4, "little")
    lossless = (
        b"RIFF" + struct.pack("<I", 30) + b"WEBP" + b"VP8L" + struct.pack("<I", 10) + bytes([0x2F]) + bits + bytes(5)
    )
    assert pcap_images._webp_size(lossless) == (20, 10)
    lossy = (
        b"RIFF"
        + struct.pack("<I", 30)
        + b"WEBP"
        + b"VP8 "
        + struct.pack("<I", 14)
        + b"\x00\x00\x00"
        + b"\x9d\x01\x2a"
        + struct.pack("<HH", 320, 240)
        + bytes(4)
    )
    assert pcap_images._webp_size(lossy) == (320 & 0x3FFF, 240 & 0x3FFF)
    assert pcap_images._webp_size(b"RIFF" + struct.pack("<I", 30) + b"WEBP" + b"XXXX" + bytes(18)) is None


def test_bmp_size_reads_core_header_and_folds_negative_height() -> None:
    core = b"BM" + struct.pack("<IHHI", 54, 0, 0, 14) + struct.pack("<IHHHH", 12, 10, 20, 1, 24)
    assert pcap_images._bmp_size(core) == (10, 20)
    body = bytes(800)
    header = b"BM" + struct.pack("<IHHI", 54 + len(body), 0, 0, 54)
    neg = header + struct.pack("<IiiHHIIiiII", 40, 25, -20, 1, 32, 0, len(body), 0, 0, 0, 0) + body
    assert pcap_images._bmp_size(neg) == (25, 20)


def test_jpeg_size_gives_up_after_a_thousand_markers() -> None:
    data = b"\xff\xd8" + b"\xff\xe0\x00\x06abcd" * 1010
    assert pcap_images._jpeg_size(data) is None


def test_annotate_skips_scanning_when_the_budget_is_already_spent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_pcap_files import _http_flow, _http_response, _png

    from triage_web import pcap, pcap_files

    frames = _http_flow(_http_response(_png(64, 32), {}))
    capture = pcap.read_capture(make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    body = {"files": pcap_files.build_files(capture, streams), "findings": []}
    assert body["files"]
    clock = iter([0.0, 10**9])

    monkeypatch.setattr(pcap_images, "find_ocr", lambda: "tesseract")
    monkeypatch.setattr(pcap_images.time, "monotonic", lambda: next(clock, 10**9))
    calls: list = []
    monkeypatch.setattr(pcap_images, "_read_text", lambda *a, **k: calls.append(a) or "")
    pcap_images.annotate(capture, body, None)
    assert calls == []
