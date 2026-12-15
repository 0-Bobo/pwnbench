from __future__ import annotations

import json
import pathlib
import sys
import types

import pytest
from _pcap_helpers import make_pcap
from fastapi.testclient import TestClient
from test_pcap_files import _http_response
from test_pcap_tls import tcp_flow

from triage_web import server

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def client():
    with TestClient(server.app) as c:
        yield c


def _upload(client: TestClient, frames: list[bytes]) -> dict:
    data = make_pcap([(3000 + i, 0, f) for i, f in enumerate(frames)])
    resp = client.post("/api/pcap/analyze", files={"file": ("x.pcap", data, "application/octet-stream")})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_trace_stream_flushes_answers_the_adapter_never_marked(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from triage_web.autopwn.tracer import TraceResult

    def _fake_run(self, binary, **kwargs):
        print("FAKE-RUN started", flush=True)
        snapshot = {
            "schema": "triage-trace/1",
            "ts": 1.0,
            "event": "stop",
            "regs": {"rax": 1},
            "stack_frames": [],
            "heap": [],
            "highlight": "",
            "sp": 0,
            "regions": [],
            "seq": 1,
        }
        return TraceResult(
            events=[snapshot],
            event_count=1,
            seconds=0.1,
            reason="completed",
            note="ok",
            snapshot_bytes=10,
            answers=[{"seq": 9, "candidates": ["flag{orphan}"]}],
        )

    monkeypatch.setattr("triage_web.autopwn.tracer.TraceAdapter.run", _fake_run)
    monkeypatch.setattr("triage_web.autopwn.tracer.gdb_probe", lambda: "native")
    assert client.post("/api/load", data={"path": str(SAMPLES / "memflag")}).status_code == 200
    with client.stream("GET", "/api/trace/stream") as r:
        assert r.status_code == 200
        events = [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]
    answers = [e for e in events if e["kind"] == "answers"]
    assert answers and answers[0]["candidates"] == ["flag{orphan}"]
    assert any(e["kind"] == "trace_done" for e in events)


def test_stego_route_rejects_non_media_files(client: TestClient) -> None:
    frames = tcp_flow(
        b"GET / HTTP/1.1\r\n\r\n", _http_response(b"plain text", {"Content-Type": "text/plain"}), dport=80
    )
    body = _upload(client, frames)
    row = body["files"][0]
    resp = client.post(f"/api/pcap/stego/{body['capture_id']}/{row['id']}", data={"password": ""})
    assert resp.status_code == 415
    assert "checks need an image" in resp.text


def test_dissect_route_maps_tshark_errors_to_400(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from triage_web import pcap_tshark

    frames = tcp_flow(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", dport=80)
    body = _upload(client, frames)
    monkeypatch.setattr(
        pcap_tshark,
        "packet_detail",
        lambda *a, **k: (_ for _ in ()).throw(pcap_tshark.TsharkError("tshark missing")),
    )
    resp = client.get(f"/api/pcap/dissect/{body['capture_id']}/1")
    assert resp.status_code == 400


def test_parse_target_args_falls_back_on_an_unterminated_quote() -> None:
    assert server._parse_target_args('a "b') == ("a", '"b')
    assert server._parse_target_args(None) == ()


def _parse_sse(r) -> list[dict]:
    return [json.loads(line[len("data: ") :]) for line in r.iter_lines() if line.startswith("data: ")]


def test_capa_route_reports_capabilities(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    # The handler only orchestrates four capa calls, so the test fakes the
    # capa module surface (via sys.modules) and runs identically on every dev
    # box and in CI: no dependence on flare-capa being installed.
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "rule.yml").write_text("rule:\n  meta:\n    name: x\n", encoding="utf-8")
    monkeypatch.setattr(server, "_find_capa_rules_dir", lambda: rules_dir)

    class _FakeResult:
        matches = {"crypto/uses-md5": [1, 2]}

    fake_capa = types.ModuleType("capa")
    fake_loader = types.ModuleType("capa.loader")
    fake_main = types.ModuleType("capa.main")
    fake_rules = types.ModuleType("capa.rules")
    fake_cache = types.ModuleType("capa.rules.cache")
    fake_rules.get_rules = lambda paths: object()
    fake_main.get_default_signatures = lambda: []
    fake_loader.get_extractor = lambda *a, **k: object()
    fake_main.find_capabilities = lambda *a, **k: _FakeResult()
    # `import capa.rules` binds the parent name; attribute access then needs
    # the parent-child links a real package would set up.
    fake_capa.loader = fake_loader
    fake_capa.main = fake_main
    fake_capa.rules = fake_rules
    fake_rules.cache = fake_cache
    for name, module in (
        ("capa", fake_capa),
        ("capa.loader", fake_loader),
        ("capa.main", fake_main),
        ("capa.rules", fake_rules),
        ("capa.rules.cache", fake_cache),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    assert client.post("/api/load", data={"path": str(SAMPLES / "elf64_crackme")}).status_code == 200
    resp = client.post("/api/capa")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["count"] == 1 and body["capabilities"][0]["rule"] == "crypto/uses-md5"


def test_find_capa_rules_dir_joins_capa_default_root_candidates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    # with capa.main importable, its default root joins the search after the
    # env var; a populated TRIAGE_CAPA_RULES dir wins deterministically.
    rules_dir = tmp_path / "envrules"
    rules_dir.mkdir()
    (rules_dir / "rule.yml").write_text("rule:\n  meta:\n    name: x\n", encoding="utf-8")
    monkeypatch.setenv("TRIAGE_CAPA_RULES", str(rules_dir))
    fake_capa = types.ModuleType("capa")
    fake_main = types.ModuleType("capa.main")
    fake_main.get_default_root = lambda: str(tmp_path / "caparoot")
    fake_capa.main = fake_main
    monkeypatch.setitem(sys.modules, "capa", fake_capa)
    monkeypatch.setitem(sys.modules, "capa.main", fake_main)
    assert server._find_capa_rules_dir() == rules_dir
