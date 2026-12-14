from __future__ import annotations

import os
import struct
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_pcap_files import _http_flow, _http_response, _png, _upload
from test_pcap_images import _sized_jpeg

from triage_web import pcap, pcap_files, pcap_images, pcap_stego, server, tmpstore


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


@pytest.fixture(autouse=True)
def no_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_images, "find_ocr", lambda: None)


def _fake_tools(
    monkeypatch: pytest.MonkeyPatch,
    outputs: dict[str, str] | None = None,
    hidden: dict[str, bytes] | None = None,
) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(args: list[str], timeout: float, cwd: str) -> tuple[int, str]:
        calls.append(args)
        tool = args[0]
        if tool == "steghide":
            password = args[args.index("-p") + 1]
            if password not in (hidden or {}):
                return 1, "steghide: could not extract any data with that passphrase!"
            Path(args[args.index("-xf") + 1]).write_bytes(hidden[password])
            return 0, "wrote extracted data"
        return 0, (outputs or {}).get(tool, "")

    monkeypatch.setattr(pcap_stego, "find_tool", lambda name: name)
    monkeypatch.setattr(pcap_stego, "_run", run)
    return calls


def _file_upload(client: TestClient, data: bytes) -> dict:
    return _upload(client, _http_flow(_http_response(data)))


def _stego(body: dict) -> list[dict]:
    return [f for f in body["findings"] if f["strategy"] == "stego"]


def _checks(row: dict) -> dict[str, str]:
    return {check["tool"]: check["output"] for check in row["stego"]["checks"]}


def test_png_runs_the_png_tools_and_reports_their_output(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_tools(
        monkeypatch,
        {"zsteg": 'b1,rgb,lsb,xy .. text: "flag{in_low_bits}"', "pngcheck": "OK: a.png", "exiftool": "Image Width: 40"},
    )
    body = _file_upload(client, _png(40, 30))
    assert sorted(call[0] for call in calls) == ["exiftool", "pngcheck", "zbarimg", "zsteg"]
    checks = _checks(body["files"][0])
    assert "flag{in_low_bits}" in checks["zsteg"]
    found = _stego(body)
    assert [f["value"] for f in found] == ["flag{in_low_bits}"]
    assert found[0]["detail"] == "found by zsteg"
    assert found[0]["location"]["file"] == body["files"][0]["id"]


def test_exiftool_lines_naming_the_staged_file_are_dropped(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    output = "File Name : tmp123.png\nDirectory : /tmp/x\nComment : ZmxhZ3tpbl9tZXRhZGF0YV9iNjR9\n"
    _fake_tools(monkeypatch, {"exiftool": output})
    body = _file_upload(client, _png(40, 30))
    assert _checks(body["files"][0])["exiftool"] == "Comment : ZmxhZ3tpbl9tZXRhZGF0YV9iNjR9"
    assert [f["value"] for f in _stego(body)] == ["flag{in_metadata_b64}"]


def test_data_after_the_image_end_is_reported_without_any_tool(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap_stego, "find_tool", lambda name: None)
    body = _file_upload(client, _png(40, 30) + b"flag{after_the_end}")
    rows = [r for r in body["files"] if r.get("stego")]
    assert any("flag{after_the_end}" in _checks(r).get("appended data", "") for r in rows)
    assert set(body["stego"]["missing"]) >= {"exiftool", "zsteg"}


def test_jpeg_tries_steghide_with_an_empty_password_and_keeps_the_extract(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_tools(monkeypatch, hidden={"": b"flag{empty_password}\n"})
    body = _file_upload(client, _sized_jpeg(640, 480))
    steghide = next(call for call in calls if call[0] == "steghide")
    assert steghide[steghide.index("-p") + 1] == ""
    assert "zsteg" not in [call[0] for call in calls]
    extracted = [r for r in body["files"] if r["source"] == "steghide"]
    assert len(extracted) == 1
    assert [f["value"] for f in _stego(body)] == ["flag{empty_password}"]
    resp = client.get(f"/api/pcap/file/{body['capture_id']}/{extracted[0]['id']}")
    assert resp.content == b"flag{empty_password}\n"


def test_typed_password_extracts_once_and_is_not_echoed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, hidden={"hunter2": b"flag{typed_password}"})
    body = _file_upload(client, _sized_jpeg(640, 480))
    assert not _stego(body)
    url = f"/api/pcap/stego/{body['capture_id']}/0"
    first = client.post(url, data={"password": "hunter2"})
    second = client.post(url, data={"password": "hunter2"})
    assert first.status_code == 200, first.text
    assert [f["value"] for f in _stego(first.json())] == ["flag{typed_password}"]
    assert len([r for r in second.json()["files"] if r["source"] == "steghide"]) == 1
    assert len(_stego(second.json())) == 1
    assert "hunter2" not in second.text


def test_wrong_password_is_reported(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, hidden={"right": b"x"})
    body = _file_upload(client, _sized_jpeg(640, 480))
    resp = client.post(f"/api/pcap/stego/{body['capture_id']}/0", data={"password": "wrong"})
    assert "could not extract" in _checks(resp.json()["files"][0])["steghide"]


def test_stego_route_rejects_unknown_ids_and_bad_passwords(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch)
    body = _file_upload(client, _png(40, 30))
    cid = body["capture_id"]
    assert client.post(f"/api/pcap/stego/{cid}/99").status_code == 404
    assert client.post("/api/pcap/stego/" + "0" * 32 + "/0").status_code == 404
    assert client.post(f"/api/pcap/stego/{cid}/0", data={"password": "a" * 300}).status_code == 413
    assert client.post(f"/api/pcap/stego/{cid}/0", data={"password": "a\x00b"}).status_code == 400


def test_automatic_pass_skips_non_media_files(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_tools(monkeypatch)
    body = _file_upload(client, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    assert calls == []
    assert body["stego"]["checked"] == 0


def test_automatic_pass_stops_at_the_file_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch)
    monkeypatch.setattr(pcap_stego, "MAX_FILES", 1)
    body = _upload(client, _http_flow(_http_response(_png(40, 30)) + _http_response(_png(50, 30))))
    assert body["stego"]["checked"] == 1
    assert "1 of 2" in body["stego"]["note"]


def test_a_failing_tool_does_not_fail_the_analysis(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch)

    def boom(args: list[str], timeout: float, cwd: str) -> tuple[int, str]:
        raise pcap_stego.StegoError(f"{args[0]} timed out")

    monkeypatch.setattr(pcap_stego, "_run", boom)
    body = _file_upload(client, _png(40, 30))
    assert body["status"] == "ok"
    assert "timed out" in _checks(body["files"][0])["exiftool"]


def test_run_uses_an_argument_array_and_bounds_output(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict]] = []

    def fake_run(args: list[str], **kwargs: object):
        calls.append((args, kwargs))
        kwargs["stdout"].write(b"\x1b[31m" + b"x" * (pcap_stego.MAX_OUTPUT + 100))
        return type("Done", (), {"returncode": 3})()

    monkeypatch.setattr(pcap_stego.subprocess, "run", fake_run)
    code, text = pcap_stego._run(["zsteg", "a.png"], 5.0, ".")
    assert code == 3
    assert "\x1b" not in text and len(text) <= pcap_stego.MAX_OUTPUT
    args, kwargs = calls[0]
    assert args == ["zsteg", "a.png"]
    assert kwargs["timeout"] == 5.0 and "shell" not in kwargs


def test_media_kind_rejects_oversized_and_reads_wav(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_images, "MAX_IMAGE_BYTES", 8)
    assert pcap_stego.media_kind(b"12345678901") is None


def test_media_kind_reads_wav() -> None:
    wave = b"RIFF" + struct.pack("<I", 40) + b"WAVE" + b"fmt " + struct.pack("<I", 16) + bytes(16) + b"data"
    assert pcap_stego.media_kind(wave) == "wav"


def test_run_maps_timeout_and_os_errors_to_stego_error(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    def slow(args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args, timeout=2)

    monkeypatch.setattr(pcap_stego.subprocess, "run", slow)
    monkeypatch.setattr(tmpstore, "staging_dir", lambda: str(tmp_path))
    with pytest.raises(pcap_stego.StegoError, match="timed out"):
        pcap_stego._run(["steghide", "x"], 2.0, ".")

    def gone(args, **kwargs):
        raise OSError(2, "no such file")

    monkeypatch.setattr(pcap_stego.subprocess, "run", gone)
    with pytest.raises(pcap_stego.StegoError, match="could not run steghide"):
        pcap_stego._run(["steghide", "x"], 2.0, ".")


def test_steghide_refuses_oversized_extracts(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_isfile = os.path.isfile

    def fake_isfile(path):
        return True if str(path).endswith("extracted.bin") else real_isfile(path)

    monkeypatch.setattr(pcap_stego.os.path, "isfile", fake_isfile)
    monkeypatch.setattr(pcap_stego.os.path, "getsize", lambda path: pcap_files.MAX_DOWNLOAD_BYTES + 1)
    img = tmp_path / "img.bmp"
    img.write_bytes(b"BMxx")
    monkeypatch.setattr(pcap_stego, "_run", lambda args, timeout, cwd: (0, ""))
    note, hidden = pcap_stego._steghide("steghide", str(img), "pw", str(tmp_path))
    assert note == "extracted data exceeds the size limit"
    assert hidden is None


def test_check_stops_when_the_deadline_has_passed(monkeypatch: pytest.MonkeyPatch) -> None:
    from test_pcap_files import _png

    monkeypatch.setattr(pcap_stego, "find_tool", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(pcap_stego.time, "monotonic", lambda: 10**9)
    checks, hidden, missing = pcap_stego._check(_png(), "png", "", 0.0)
    assert checks == [] and hidden is None and missing == set()


def test_check_file_returns_empty_for_non_media(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from _pcap_helpers import make_pcap

    payload = b"just text, not an image"
    frames = _http_flow(_http_response(payload, {"Content-Type": "application/octet-stream"}))
    capture = pcap.read_capture(make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    rows = pcap_files.build_files(capture, streams)
    assert rows
    found, missing = pcap_stego.check_file(capture, rows[0]["id"], "", None, time.monotonic() + 5)
    assert found == [] and missing == set()


def test_find_tool_delegates_to_tshark_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    from triage_web import pcap_tshark

    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: "/usr/bin/zsteg")
    assert pcap_stego.find_tool("zsteg") == "/usr/bin/zsteg"


def test_annotate_stops_when_the_stego_budget_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    from _pcap_helpers import make_pcap

    frames = _http_flow(_http_response(_png(), {"Content-Type": "image/png"}))
    capture = pcap.read_capture(make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    body = {"files": pcap_files.build_files(capture, streams), "findings": []}
    calls: list = []
    clock = iter([0.0, 10**9])
    monkeypatch.setattr(pcap_stego.time, "monotonic", lambda: next(clock, 10**10))
    monkeypatch.setattr(pcap_stego, "check_file", lambda *a, **k: calls.append(a) or ([], set()))
    pcap_stego.annotate(capture, body, None)
    assert calls == []
