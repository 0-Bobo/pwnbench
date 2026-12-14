from __future__ import annotations

import subprocess

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, tcp_segment
from fastapi.testclient import TestClient

from triage_web import pcap, pcap_tshark, server


def _capture_bytes(payload: bytes = b"hello") -> bytes:
    frame = eth_frame(0x0800, ipv4_packet(6, tcp_segment(40000, 80, 1, payload)))
    return make_pcap([(1, 0, frame)])


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


@pytest.fixture
def fake_tshark(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(args, **kwargs):
        calls.append(list(args))
        assert kwargs.get("shell") is not True
        assert kwargs["timeout"] > 0
        if "io,phs" in args:
            kwargs["stdout"].write(b"eth frames:1 bytes:60\n  ip frames:1 bytes:60\n    mqtt frames:1 bytes:60\n")
        elif "-V" in args:
            kwargs["stdout"].write(b"Frame 1: 60 bytes\n")
        elif "-T" in args:
            kwargs["stdout"].write(b"1\t0.000\t10.0.0.1\t10.0.0.2\tMQTT\t60\tPublish\n")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(pcap_tshark.subprocess, "run", run)
    return calls


def _analyze(client: TestClient, data: bytes, **form: str) -> dict:
    resp = client.post("/api/pcap/analyze", files={"file": ("x.pcap", data, "application/octet-stream")}, data=form)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_dissect_reports_unavailable_without_tshark(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: None)
    cid = _analyze(client, _capture_bytes())["capture_id"]
    resp = client.get(f"/api/pcap/dissect/{cid}")
    assert resp.status_code == 400
    assert "tshark" in resp.json()["detail"]


def test_dissect_returns_hierarchy_and_packets(client: TestClient, fake_tshark: list[list[str]]) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    body = client.get(f"/api/pcap/dissect/{cid}", params={"filter": "mqtt"}).json()
    assert [row["protocol"] for row in body["hierarchy"]] == ["eth", "ip", "mqtt"]
    assert body["hierarchy"][2]["depth"] == 2
    assert body["packets"][0]["protocol"] == "MQTT"
    listing = next(args for args in fake_tshark if "-T" in args)
    assert listing[listing.index("-Y") + 1] == "mqtt"
    assert "-n" in listing


def test_dissect_packet_detail(client: TestClient, fake_tshark: list[list[str]]) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    body = client.get(f"/api/pcap/dissect/{cid}/1").json()
    assert body["text"].startswith("Frame 1")


def test_dissect_flags_a_truncated_packet_list(
    client: TestClient, fake_tshark: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    assert client.get(f"/api/pcap/dissect/{cid}").json()["truncated"] is False
    monkeypatch.setattr(pcap_tshark, "MAX_OUTPUT_BYTES", 20)
    body = client.get(f"/api/pcap/dissect/{cid}").json()
    assert body["truncated"] is True
    assert body["matched"] == 0 and body["packets"] == []


@pytest.mark.parametrize("number", [0, 2])
def test_dissect_packet_out_of_range(client: TestClient, fake_tshark: list[list[str]], number: int) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    assert client.get(f"/api/pcap/dissect/{cid}/{number}").status_code == 404


def test_dissect_rejects_long_filter_and_unknown_capture(client: TestClient, fake_tshark: list[list[str]]) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    assert client.get(f"/api/pcap/dissect/{cid}", params={"filter": "a" * 600}).status_code == 400
    assert client.get("/api/pcap/dissect/nope").status_code == 404


def test_tshark_failure_and_timeout_become_400(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    cid = _analyze(client, _capture_bytes())["capture_id"]
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: f"/usr/bin/{name}")

    def failing(args, **kwargs):
        kwargs["stderr"].write(b"tshark: bad filter\n")
        return subprocess.CompletedProcess(args, 2)

    monkeypatch.setattr(pcap_tshark.subprocess, "run", failing)
    resp = client.get(f"/api/pcap/dissect/{cid}")
    assert resp.status_code == 400 and "bad filter" in resp.json()["detail"]

    def slow(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(pcap_tshark.subprocess, "run", slow)
    resp = client.get(f"/api/pcap/dissect/{cid}")
    assert resp.status_code == 400 and "timed out" in resp.json()["detail"]


def test_foreign_capture_format_is_converted_with_editcap(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    converted = _capture_bytes(b"flag{converted}")
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: f"/usr/bin/{name}")

    def run(args, **kwargs):
        with open(args[-1], "wb") as handle:
            handle.write(converted)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(pcap_tshark.subprocess, "run", run)
    body = _analyze(client, b"snoop\x00\x00\x00" + b"\x00" * 32)
    assert body["converted_from"] == "editcap"
    assert any("flag{converted}" in row["value"] for row in body["findings"])


def test_foreign_format_without_editcap_stays_400(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: None)
    resp = client.post("/api/pcap/analyze", files={"file": ("x.snoop", b"snoop\x00\x00\x00", "x/y")})
    assert resp.status_code == 400


@pytest.mark.parametrize("flag_format", ["ptm", "ptm{...}", "ptm{}"])
def test_custom_flag_format_is_found_and_verified(client: TestClient, flag_format: str) -> None:
    body = _analyze(client, _capture_bytes(b"x ptm{custom_one} y"), flag_format=flag_format)
    row = next(r for r in body["findings"] if r["value"] == "ptm{custom_one}")
    assert row["confidence"] == "verified"
    plain = _analyze(client, _capture_bytes(b"x ptm{custom_one} y"))
    assert not any(r["value"] == "ptm{custom_one}" for r in plain["findings"])


@pytest.mark.parametrize("bad", ["a" * 41, "{...}", "pt m(.*)+{"])
def test_custom_flag_format_rejects_bad_input(client: TestClient, bad: str) -> None:
    resp = client.post(
        "/api/pcap/analyze",
        files={"file": ("x.pcap", _capture_bytes(), "application/octet-stream")},
        data={"flag_format": bad},
    )
    assert resp.status_code == 400


def test_square_bracket_flag_format() -> None:
    assert pcap.compile_flag_format("KEY[...]").search(b"a KEY[abc] b").group() == b"KEY[abc]"


def test_clearing_the_key_log_forgets_the_keys(client: TestClient) -> None:
    line = "CLIENT_RANDOM " + "00" * 32 + " " + "11" * 48
    cid = _analyze(client, _capture_bytes(), keylog=line)["capture_id"]
    body = client.post(f"/api/pcap/keylog/{cid}", data={"clear": "true"}).json()
    assert body["capture_id"] == cid
    assert body["tls_keys"].get("lines", 0) == 0
    assert pcap.get_capture(cid).stats["_keylog"] == ""


def test_analyze_keeps_the_original_error_when_editcap_cannot_rescue(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A non-capture upload when editcap is also on PATH but fails: the 400
    # must carry both the parse error and the conversion failure.
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: f"/usr/bin/{name}")

    def explode(_data: bytes) -> bytes:
        raise pcap_tshark.TsharkError("editcap barfed")

    monkeypatch.setattr(pcap_tshark, "convert", explode)
    resp = client.post(
        "/api/pcap/analyze",
        files={"file": ("x.pcap", b"definitely not a capture", "application/octet-stream")},
    )
    assert resp.status_code == 400
    detail = resp.json()["detail"]
    assert "conversion failed" in detail and "editcap barfed" in detail
