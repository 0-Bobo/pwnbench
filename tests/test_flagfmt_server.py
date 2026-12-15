"""Global flag format server wiring: /api/flag-format, the pcap upload
default, the autopwn oracle default, and the header box's data contract."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import triage_web.autopwn
import triage_web.pcap_archives as pcap_archives
import triage_web.pcap_images as pcap_images
import triage_web.pcap_nested as pcap_nested
import triage_web.pcap_stego as pcap_stego
from triage_web import flagfmt, server


@pytest.fixture(autouse=True)
def _flag_format_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_FLAG_FORMAT_DIR", str(tmp_path / ".triage"))


@pytest.fixture
def client() -> TestClient:
    with TestClient(server.app) as c:
        yield c


# ── /api/flag-format ────────────────────────────────────────────────────────


def test_get_returns_empty_by_default(client) -> None:
    resp = client.get("/api/flag-format")
    assert resp.status_code == 200
    assert resp.json() == {"active": "", "history": []}


def test_put_saves_and_returns_active_and_history(client) -> None:
    first = client.put("/api/flag-format", json={"flag_format": "SMDCC{...}"})
    assert first.status_code == 200
    assert first.json() == {"active": "SMDCC{...}", "history": ["SMDCC{...}"]}
    second = client.put("/api/flag-format", json={"flag_format": "CTF{...}"})
    assert second.json() == {"active": "CTF{...}", "history": ["CTF{...}", "SMDCC{...}"]}
    assert flagfmt.load() == "CTF{...}"


def test_put_clears_with_an_empty_string(client) -> None:
    client.put("/api/flag-format", json={"flag_format": "SMDCC{...}"})
    resp = client.put("/api/flag-format", json={"flag_format": ""})
    assert resp.status_code == 200
    assert resp.json() == {"active": "", "history": ["SMDCC{...}"]}


@pytest.mark.parametrize("payload", [{"flag_format": "!!!"}, {"flag_format": 123}, {}, {"other": "x"}])
def test_put_rejects_invalid_payloads_with_400(client, payload) -> None:
    resp = client.put("/api/flag-format", json=payload)
    assert resp.status_code == 400
    assert "detail" in resp.json()


# ── pcap upload default ─────────────────────────────────────────────────────


@pytest.fixture
def pcap_seam(monkeypatch):
    """Replace every capture-specific seam of /api/pcap/analyze with fakes
    that record the flag format the pipeline actually received."""
    seen = {}

    class FakeCapture:
        stats: dict = {}
        format = "Ethernet"
        linktype = 1

    def fake_read_any(data):
        return FakeCapture(), data, False

    def fake_pipeline(capture, filename, flag_pattern, keylog):
        seen["flag_format"] = capture.stats.get("_flag_format")
        return {"streams": [], "findings": [], "objects": []}

    def fake_annotate(*args, **kwargs):
        return None

    monkeypatch.setattr(server, "_read_any_capture", fake_read_any)
    monkeypatch.setattr(server, "_run_pcap_pipeline", fake_pipeline)
    monkeypatch.setattr(pcap_archives, "annotate", fake_annotate)
    monkeypatch.setattr(pcap_images, "merge_findings", lambda *args: None)
    monkeypatch.setattr(pcap_nested, "scan_nested", lambda *args: [])
    monkeypatch.setattr(pcap_images, "annotate", fake_annotate)
    monkeypatch.setattr(pcap_stego, "annotate", fake_annotate)
    monkeypatch.setattr(server.pcap, "register_capture", lambda capture: "test-capture-id")
    return seen


def _upload(client, **data):
    files = {"file": ("x.pcap", b"not-really-a-pcap", "application/octet-stream")}
    return client.post("/api/pcap/analyze", files=files, data=data or None)


def test_pcap_upload_defaults_to_the_active_format(client, pcap_seam) -> None:
    flagfmt.set_active("SMDCC{wh4t3v3r}")
    resp = _upload(client)
    assert resp.status_code == 200
    # The sample is translated into the pcap shorthand for the pcap seam.
    assert pcap_seam["flag_format"] == "SMDCC{...}"


def test_pcap_upload_explicit_form_field_wins(client, pcap_seam) -> None:
    flagfmt.set_active("SMDCC{...}")
    resp = _upload(client, flag_format="CTF{...}")
    assert resp.status_code == 200
    assert pcap_seam["flag_format"] == "CTF{...}"


def test_pcap_upload_without_an_active_format_is_unchanged(client, pcap_seam) -> None:
    resp = _upload(client)
    assert resp.status_code == 200
    assert pcap_seam["flag_format"] is None


# ── autopwn oracle default ──────────────────────────────────────────────────


@pytest.fixture
def autopwn_seam(monkeypatch):
    seen = {}

    def fake_solve(path, **kwargs):
        from types import SimpleNamespace

        seen["flag_pattern"] = kwargs.get("flag_pattern")
        return SimpleNamespace(
            path=path,
            success=False,
            flag=None,
            binary_flag=None,
            binary_flag_reason="",
            strategy="",
            seconds=0.0,
            plans=[],
            attempts=[],
            proof=None,
            notes=[],
            recon={},
        )

    monkeypatch.setattr(server, "_get_loader", lambda: None)
    monkeypatch.setattr(triage_web.autopwn, "solve", fake_solve)
    return seen


def test_autopwn_oracle_defaults_to_the_active_format(client, autopwn_seam) -> None:
    flagfmt.set_active("SMDCC{...}")
    resp = client.post("/api/autopwn")
    assert resp.status_code == 200
    assert autopwn_seam["flag_pattern"] == flagfmt.oracle_pattern()


def test_autopwn_oracle_untouched_without_an_active_format(client, autopwn_seam) -> None:
    resp = client.post("/api/autopwn")
    assert resp.status_code == 200
    assert autopwn_seam["flag_pattern"] is None


def test_autopwn_explicit_flag_pattern_wins(client, autopwn_seam) -> None:
    flagfmt.set_active("SMDCC{...}")
    resp = client.post("/api/autopwn?flag_pattern=%5EFLAG-")
    assert resp.status_code == 200
    assert autopwn_seam["flag_pattern"] == "^FLAG-"


def test_autopwn_stream_gets_the_same_default(client, autopwn_seam) -> None:
    flagfmt.set_active("SMDCC{...}")
    resp = client.get("/api/autopwn/stream", headers={"sec-fetch-site": "same-origin"})
    assert resp.status_code == 200
    assert autopwn_seam["flag_pattern"] == flagfmt.oracle_pattern()


def test_put_maps_persistence_failure_to_500(client, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(_text: str) -> str:
        raise OSError("disk on fire")

    monkeypatch.setattr(flagfmt, "set_active", explode)
    resp = client.put("/api/flag-format", json={"flag_format": "flag{"})
    assert resp.status_code == 500
    detail = resp.json()["detail"]
    assert "cannot persist flag format" in detail and "disk on fire" in detail
