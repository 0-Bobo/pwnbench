"""GET /api/pcap/extract object retrieval and report artifacts."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest
from _pcap_helpers import _analyzed_capture_id, _frames_capture, _row18_elf_capture_bytes, _stream_frame
from fastapi.testclient import TestClient

from triage_web import pcap, server, tmpstore


def test_extract_route_stages_the_row18_elf_object(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    r = app_client.post(f"/api/pcap/extract/{cid}/0")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["kind"] == "elf"
    staged = Path(body["path"])
    assert staged.exists()
    assert staged.name.startswith("triage_pcap_")
    assert staged.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert body["filename"] == staged.name
    # The staged file is inert data on disk: exactly the carved bytes,
    # never executed or interpreted by this surface.
    capture = pcap.get_capture(cid)
    assert staged.read_bytes() == capture.stats["_objects"][0]["data"]
    staged.unlink()


def test_extract_route_staged_file_is_mode_0o700(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    r = app_client.post(f"/api/pcap/extract/{cid}/0")
    assert r.status_code == 200
    staged = Path(r.json()["path"])
    assert (staged.stat().st_mode & 0o777) == 0o700
    staged.unlink()


def test_extract_route_carved_elf_loads_through_the_existing_load_pipeline(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, autopwn_samples: dict
) -> None:
    """PCAP criterion 3 end-to-end: a capture whose TCP stream embeds a REAL
    ELF → analyze → extract → POST /api/load path-form 200 with format ELF:
    the member reached BinaryLoader with ZERO /api/load changes."""
    elf_bytes = autopwn_samples["ret2win"].read_bytes()
    payload = _frames_capture([_stream_frame(50000, elf_bytes)])
    cid = _analyzed_capture_id(app_client, payload, monkeypatch)
    objects = [obj for obj in pcap.get_capture(cid).stats["_objects"] if obj["kind"] == "elf"]
    assert objects and objects[0]["data"] == elf_bytes
    r = app_client.post(f"/api/pcap/extract/{cid}/{objects[0]['index']}")
    assert r.status_code == 200
    staged = r.json()["path"]
    r2 = app_client.post("/api/load", data={"path": staged})
    assert r2.status_code == 200
    body = r2.json()
    assert body["status"] == "ok"
    assert body["info"]["format"] == "ELF"
    assert server._session.loader is not None
    # the staged file is held open inside the loader; close it before
    # removing the residue.
    server._session.loader.close()
    Path(staged).unlink()


def test_extract_route_maps_unknown_capture_id_and_index_to_404(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    r = app_client.post("/api/pcap/extract/nonexistent/0")
    assert r.status_code == 404
    assert r.json()["detail"] == "unknown capture_id"

    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    r2 = app_client.post(f"/api/pcap/extract/{cid}/99")
    assert r2.status_code == 404
    assert r2.json()["detail"] == "unknown object index"
    r3 = app_client.post(f"/api/pcap/extract/{cid}/-1")
    assert r3.status_code == 404


def test_extract_route_capped_copy_aborts_with_400_naming_the_cap(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pcap, "MAX_CARVE_BYTES", 16)
    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    tempdir = tmpstore.root()
    pre = set(tempdir.glob("triage_pcap_*object_0*"))
    r = app_client.post(f"/api/pcap/extract/{cid}/0")
    assert r.status_code == 400
    assert "MAX_CARVE_BYTES" in r.json()["detail"]
    assert "16" in r.json()["detail"]
    # The partial file was removed before aborting, no partial carve left.
    assert set(tempdir.glob("triage_pcap_*object_0*")) == pre


def test_extract_route_two_extracts_write_two_distinct_staged_files(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    r1 = app_client.post(f"/api/pcap/extract/{cid}/0")
    r2 = app_client.post(f"/api/pcap/extract/{cid}/0")
    assert r1.status_code == r2.status_code == 200
    path1, path2 = r1.json()["path"], r2.json()["path"]
    assert path1 != path2  # parallel extracts never share a target
    assert Path(path1).read_bytes() == Path(path2).read_bytes()
    Path(path1).unlink()
    Path(path2).unlink()


def test_extract_route_containment_double_check(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    cid = _analyzed_capture_id(app_client, _row18_elf_capture_bytes(), monkeypatch)
    monkeypatch.setattr(pcap, "_staged_object_name", lambda _idx, _kind: "../escape")
    tempdir = tmpstore.root()
    r = app_client.post(f"/api/pcap/extract/{cid}/0")
    assert r.status_code == 400
    assert "escapes the tempdir" in r.json()["detail"]
    assert not any(tempdir.parent.rglob("escape"))


# ---------------------------------------------------------------------------
# The analyze route's staged-upload fallback branches (server.py coverage):
# copy2 failure → the parse proceeds from the temp path; tmp cleanup failure
# → the staged path still wins; an unstageable filename → the temp path.
# ---------------------------------------------------------------------------


def _analyze_plain(app_client: TestClient) -> None:
    payload = _frames_capture([_stream_frame(50000, b"benign")])
    r = app_client.post("/api/pcap/analyze", files={"file": ("capture.pcap", payload, "application/octet-stream")})
    assert r.status_code == 200


def test_analyze_route_uses_the_temp_path_when_the_staged_copy_fails(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_copy2(src, dst, **kwargs):
        raise OSError("copy failed")

    monkeypatch.setattr(shutil, "copy2", failing_copy2)
    _analyze_plain(app_client)  # still 200: the capture parses from the temp path


def test_analyze_route_keeps_the_staged_path_when_tmp_cleanup_fails(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_unlink = os.unlink

    def failing_unlink(path, *args, **kwargs):
        if str(path).endswith(".pcap"):
            raise OSError("unlink failed")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", failing_unlink)
    _analyze_plain(app_client)  # still 200: the staged copy remains the target


def test_analyze_route_uses_the_temp_path_for_an_unstageable_filename(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_safe_staged_upload_path", lambda _name, **kwargs: None)
    _analyze_plain(app_client)  # still 200: the temp path carries the upload
