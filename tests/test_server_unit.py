from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import sys
import threading
import types

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from triage_web import server, solvers, tmpstore
from triage_web.autopwn import tracer
from triage_web.knowledge import AES_SBOX
from triage_web.server import Session


@pytest.fixture(autouse=True)
def _fresh_session(monkeypatch):
    s = Session()
    monkeypatch.setattr(server, "_session", s)
    yield
    if s.loader is not None:
        s.loader.close()


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


@pytest.fixture(autouse=True)
def _fresh_gdb_probe():
    tracer.gdb_probe.cache_clear()
    yield
    tracer.gdb_probe.cache_clear()


@pytest.mark.parametrize(
    ("method", "word"),
    [
        ("require_loader", "No binary loaded"),
        ("require_disasm", "Disassembler not initialized"),
        ("require_rop", "ROP engine not initialized"),
        ("require_xrefs", "XRefs not initialized"),
    ],
)
def test_session_require_raises_400_when_empty(method: str, word: str) -> None:
    with pytest.raises(HTTPException) as exc:
        getattr(Session(), method)()
    assert exc.value.status_code == 400
    assert word in exc.value.detail


def test_session_reset_closes_the_previous_loader() -> None:
    closed = []
    s = Session()
    s.loader = type("L", (), {"close": lambda self: closed.append(True)})()
    s.reset(loader=None, disasm=None, rop=None, xrefs=None, path=None, filename=None)
    assert closed == [True]
    assert s.loader is None and s.filename is None


def test_session_reset_restores_companions_to_an_empty_dict_not_none() -> None:
    s = Session()
    s.companions = {"bytecode": "/x"}
    s.reset(loader=None, disasm=None, rop=None, xrefs=None, path=None, filename=None)
    assert s.companions == {}


def test_session_reset_is_lock_guarded_against_concurrent_readers() -> None:
    s = Session()
    iterations = 100
    expected_pairs = {(None, None)}
    observed_pairs = []
    stop = threading.Event()

    def make_loader():
        return type("StubLoader", (), {"close": lambda self: None})()

    def resetter():
        for _ in range(iterations):
            loader, disasm = make_loader(), object()
            expected_pairs.add((loader, disasm))
            s.reset(loader=loader, disasm=disasm, rop=None, xrefs=None, path=None, filename=None)
        stop.set()

    def reader():
        while not stop.is_set():
            observed_pairs.append((s.loader, s.disasm))

    t_read = threading.Thread(target=reader)
    t_reset = threading.Thread(target=resetter)
    t_read.start()
    t_reset.start()
    t_reset.join()
    t_read.join()

    assert observed_pairs
    assert all(pair in expected_pairs for pair in observed_pairs)


def test_load_requires_path_or_file(app_client: TestClient) -> None:
    r = app_client.post("/api/load", data={})
    assert r.status_code == 400
    assert "Provide path or upload" in r.json()["detail"]


def test_load_missing_path_is_400(app_client: TestClient) -> None:
    r = app_client.post("/api/load", data={"path": "/no/such/binary"})
    assert r.status_code == 400
    assert "File not found" in r.json()["detail"]


def test_load_via_file_upload(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200
    assert r.json()["filename"] == "upload.bin"
    assert server._session.loader is not None


def test_loading_a_new_primary_clears_previously_loaded_companions(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    assert server._session.companions == {"bytecode": str(sample_path)}

    app_client.post("/api/load", data={"path": str(sample_path)})
    assert server._session.companions == {}


def test_uploaded_binary_is_staged_executable(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200
    assert os.access(server._session.path, os.X_OK)


def test_unload_clears_the_session(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert server._session.loader is not None

    r = app_client.post("/api/unload")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert server._session.loader is None

    r = app_client.get("/api/info")
    assert r.status_code == 400


def test_unload_with_nothing_loaded_is_a_no_op(app_client: TestClient) -> None:
    r = app_client.post("/api/unload")
    assert r.status_code == 200
    assert server._session.loader is None


def test_load_wraps_a_loader_failure_as_500(app_client: TestClient, monkeypatch, tmp_path) -> None:
    f = tmp_path / "x.bin"
    f.write_bytes(b"\x7fELF...")

    def boom(_path):
        raise RuntimeError("parse blew up")

    monkeypatch.setattr(server, "BinaryLoader", boom)
    r = app_client.post("/api/load", data={"path": str(f)})
    assert r.status_code == 500
    assert "Load failed" in r.json()["detail"]


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_load_without_capstone_keeps_the_400(app_client: TestClient, monkeypatch, sample_path) -> None:
    monkeypatch.setattr(server, "HAS_CAPSTONE", False)
    r = app_client.post("/api/load", data={"path": str(sample_path)})
    assert r.status_code == 400
    assert "capstone is required" in r.json()["detail"]


def test_favicon_is_svg(app_client: TestClient) -> None:
    r = app_client.get("/favicon.ico")
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/svg+xml"
    assert b"<svg" in r.content


def test_hex_search_empty_needle(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    body = app_client.get("/api/hex/search", params={"q": "", "kind": "hex"}).json()
    assert body["hits"] == [] and body["needle_len"] == 0


def test_hex_search_odd_length_hex_query_is_rejected(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/hex/search", params={"q": "abc", "kind": "hex"})
    assert r.status_code == 400
    assert "abc" in r.json()["detail"]


def test_hex_search_even_length_hex_query_is_unchanged(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/hex/search", params={"q": "abcd", "kind": "hex"})
    assert r.status_code == 200
    assert r.json()["needle_len"] == 2


def test_sections_entropy_failure_is_swallowed(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})

    def boom(_data):
        raise ValueError("entropy blew up")

    monkeypatch.setattr(server._session.loader, "compute_entropy", boom)
    secs = app_client.get("/api/sections").json()
    assert secs and all(s["entropy"] == 0.0 for s in secs)

    mm = app_client.get("/api/memory-map").json()
    assert all(s["entropy"] == 0.0 for s in mm["sections"])


def test_upload_staging_failure_falls_back_to_temp(app_client, monkeypatch, sample_path) -> None:
    import shutil as _shutil

    monkeypatch.setattr(_shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(OSError("no space")))
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("x.bin", fh, "application/octet-stream")})
    assert r.status_code == 200


def test_upload_traversal_filename_is_sanitized_to_temp_basename(app_client, sample_path) -> None:

    staged = tmpstore.root() / "triage_evil.bin"
    staged.unlink(missing_ok=True)
    try:
        with open(sample_path, "rb") as fh:
            r = app_client.post("/api/load", files={"file": ("../../../evil.bin", fh, "application/octet-stream")})
        assert r.status_code == 200
        assert staged.is_file()
    finally:
        if server._session.loader is not None:
            server._session.loader.close()
        staged.unlink(missing_ok=True)


def test_safe_staged_upload_path_neutralizes_shell_metacharacters() -> None:
    import re as _re

    dest = server._safe_staged_upload_path("poc'; touch pwned; echo '.elf")
    assert dest is not None
    basename = os.path.basename(dest)
    assert _re.fullmatch(r"[A-Za-z0-9._-]+", basename)


def test_safe_staged_upload_path_is_unchanged_for_a_normal_filename() -> None:

    assert server._safe_staged_upload_path("upload.bin") == os.path.join(tmpstore.root(), "triage_upload.bin")


def test_safe_staged_upload_path_resolves_a_traversal_name_inside_tempdir() -> None:
    from pathlib import Path

    dest = server._safe_staged_upload_path("../../../evil.bin")
    assert dest is not None
    tempdir = tmpstore.root().resolve()
    assert Path(dest).resolve().is_relative_to(tempdir)


def test_safe_staged_upload_path_rejects_a_bypassed_basename(monkeypatch) -> None:
    import os as _os

    escape = _os.sep.join([".."] * 3) + _os.sep + "evil.bin"
    monkeypatch.setattr(_os.path, "basename", lambda _p: escape)
    monkeypatch.setattr(server.re, "sub", lambda _pattern, _repl, s: s)
    assert server._safe_staged_upload_path("evil.bin") is None


def test_load_skips_staged_copy_when_helper_rejects_the_filename(app_client, monkeypatch, sample_path) -> None:
    monkeypatch.setattr(server, "_safe_staged_upload_path", lambda _filename, prefix="triage_": None)
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200
    assert server._session.loader is not None


def test_cors_origins_defaults_to_localhost_when_env_unset(monkeypatch) -> None:
    monkeypatch.delenv("TRIAGE_CORS_ORIGINS", raising=False)
    assert server._cors_origins() == server._DEFAULT_CORS_ORIGINS


def test_cors_origins_honors_the_env_override(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_CORS_ORIGINS", "https://a.example, https://b.example")
    assert server._cors_origins() == ["https://a.example", "https://b.example"]


def test_foreign_origin_mutation_is_rejected_with_no_side_effect(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert server._session.loader is not None

    r = app_client.post("/api/unload", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert server._session.loader is not None


def test_default_allowed_origin_mutation_still_works(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})

    r = app_client.post("/api/unload", headers={"Origin": "http://localhost:8888"})
    assert r.status_code == 200
    assert server._session.loader is None


def test_mutation_with_no_origin_header_is_unaffected(app_client: TestClient, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})

    r = app_client.post("/api/unload")
    assert r.status_code == 200
    assert server._session.loader is None


def test_wildcard_cors_origins_opt_in_allows_a_foreign_origin_mutation(
    app_client: TestClient, monkeypatch, sample_path
) -> None:
    monkeypatch.setenv("TRIAGE_CORS_ORIGINS", "*")
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})

    r = app_client.post("/api/unload", headers={"Origin": "https://evil.example"})
    assert r.status_code == 200
    assert server._session.loader is None


def test_api_libraries_flags_a_flag_shaped_needed_library(app_client: TestClient, crackme_path, monkeypatch) -> None:
    app_client.post("/api/load", data={"path": str(crackme_path)})
    monkeypatch.setattr(server._session.loader, "get_needed_libraries", lambda: ["libc.so.6", "flag{sneaky_dep}"])
    body = app_client.get("/api/libraries").json()
    assert body == [
        {"name": "libc.so.6", "flag_shaped": False},
        {"name": "flag{sneaky_dep}", "flag_shaped": True},
    ]


def test_autopwn_stream_rejects_a_request_with_no_origin_header(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/autopwn/stream")
    assert r.status_code == 403


def test_autopwn_stream_rejects_a_foreign_origin(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/autopwn/stream", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_autopwn_stream_still_works_from_an_allowed_origin(app_client: TestClient, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})

    def _boom(*a, **k):
        raise RuntimeError("stop early")

    monkeypatch.setattr("triage_web.autopwn.solve", _boom)
    with app_client.stream("GET", "/api/autopwn/stream", headers={"Origin": "http://localhost:8888"}) as r:
        assert r.status_code == 200


def test_autopwn_stream_accepts_a_same_origin_eventsource_without_origin(
    app_client: TestClient, monkeypatch, sample_path
) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})

    def _boom(*a, **k):
        raise RuntimeError("stop early")

    monkeypatch.setattr("triage_web.autopwn.solve", _boom)
    with app_client.stream("GET", "/api/autopwn/stream", headers={"Sec-Fetch-Site": "same-origin"}) as r:
        assert r.status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "none"},
        {"Sec-Fetch-Site": "same-origin", "Origin": "https://evil.example"},
    ],
)
def test_autopwn_stream_rejects_anything_but_a_same_origin_fetch(app_client: TestClient, sample_path, headers) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/autopwn/stream", headers=headers)
    assert r.status_code == 403


def test_origin_is_same_as_host_matches_a_loopback_netloc() -> None:
    assert server._origin_is_same_as_host("http://127.0.0.1:8899", "127.0.0.1:8899") is True
    assert server._origin_is_same_as_host("http://localhost:8899", "localhost:8899") is True
    assert server._origin_is_same_as_host("http://127.0.0.1:8899", "127.0.0.1:8888") is False
    assert server._origin_is_same_as_host("http://127.0.0.1:8899", None) is False


def test_origin_is_same_as_host_rejects_a_dns_rebound_non_loopback_hostname() -> None:
    # Origin and Host agree with each other (as they always do for a same-origin
    # fetch) but neither is a literal loopback name: a rebound attacker domain
    # must not be treated as same-origin just because the two headers match.
    assert server._origin_is_same_as_host("http://evil-dns.example:8899", "evil-dns.example:8899") is False


def test_mutation_from_a_loopback_origin_matching_the_request_host_is_allowed_on_any_port(
    app_client: TestClient, sample_path, monkeypatch
) -> None:
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,127.0.0.1")
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert server._session.loader is not None

    r = app_client.post(
        "/api/unload",
        headers={"Origin": "http://127.0.0.1:8899", "Host": "127.0.0.1:8899"},
    )
    assert r.status_code == 200
    assert server._session.loader is None


def test_mutation_from_a_dns_rebound_origin_matching_the_request_host_is_rejected(
    app_client: TestClient, sample_path, monkeypatch
) -> None:
    # Isolate the Origin/Host same-origin check: let the unrelated trusted-host
    # middleware pass this (real) hostname through so only the origin check decides.
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,evil-dns.example")
    with open(sample_path, "rb") as fh:
        app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})

    r = app_client.post(
        "/api/unload",
        headers={"Origin": "http://evil-dns.example", "Host": "evil-dns.example"},
    )
    assert r.status_code == 403
    assert server._session.loader is not None


def test_trusted_hosts_for_always_includes_loopback() -> None:
    assert set(server._trusted_hosts_for("127.0.0.1")) == {"127.0.0.1", "localhost", "::1"}


def test_trusted_hosts_for_adds_an_explicit_non_loopback_host() -> None:
    hosts = server._trusted_hosts_for("192.168.1.50")
    assert "192.168.1.50" in hosts
    assert {"127.0.0.1", "localhost", "::1"} <= set(hosts)


def test_trusted_hosts_defaults_to_loopback_when_env_unset(monkeypatch) -> None:
    monkeypatch.delenv("TRIAGE_TRUSTED_HOSTS", raising=False)
    assert set(server._trusted_hosts()) == server._LOOPBACK_HOSTNAMES


def test_trusted_hosts_honors_the_env_override(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "a.example, b.example")
    assert server._trusted_hosts() == ["a.example", "b.example"]


def test_request_with_an_untrusted_host_header_is_rejected(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "127.0.0.1")  # excludes TestClient's default Host: testserver
    r = app_client.get("/api/health")
    assert r.status_code == 400


def test_request_with_an_allowed_host_header_is_accepted(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver")
    r = app_client.get("/api/health")
    assert r.status_code == 200


def test_trusted_hosts_wildcard_disables_the_check(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "*")
    r = app_client.get("/api/health", headers={"Host": "anything.example"})
    assert r.status_code == 200


def test_main_sets_trusted_hosts_env_for_a_non_loopback_host_when_unset(monkeypatch) -> None:
    import uvicorn

    class _FakeServer:
        def __init__(self, config) -> None:
            self.config = config

        def run(self) -> None:
            pass

    monkeypatch.setattr(
        sys,
        "argv",
        ["triage-web", "--host", "192.168.1.50", "--i-understand-the-network-risk", "--port", "9123"],
    )
    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    monkeypatch.delenv("TRIAGE_TRUSTED_HOSTS", raising=False)

    server.main()

    assert os.environ["TRIAGE_TRUSTED_HOSTS"] == ",".join(server._trusted_hosts_for("192.168.1.50"))


def test_main_does_not_override_an_explicit_trusted_hosts_env(monkeypatch) -> None:
    import uvicorn

    class _FakeServer:
        def __init__(self, config) -> None:
            self.config = config

        def run(self) -> None:
            pass

    monkeypatch.setattr(sys, "argv", ["triage-web", "--port", "9123"])
    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "custom.example")

    server.main()

    assert os.environ["TRIAGE_TRUSTED_HOSTS"] == "custom.example"


def test_upload_under_the_limit_still_loads(app_client, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200


def test_upload_over_the_limit_is_rejected_with_413(app_client, monkeypatch, sample_path) -> None:
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 16)
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 413
    assert "16" in r.json()["detail"]


def test_exploit_techniques_maps_pe_imports(app_client, pe_path) -> None:
    app_client.post("/api/load", data={"path": str(pe_path)})
    body = app_client.get("/api/exploit-techniques").json()
    assert body["count"] == len(body["techniques"])
    assert all("technique" in t for t in body["techniques"])


def test_exploit_techniques_swallows_a_section_read_failure(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(
        server._session.loader,
        "get_sections",
        lambda: (_ for _ in ()).throw(RuntimeError("section table gone")),
    )
    body = app_client.get("/api/exploit-techniques").json()
    assert body["count"] == len(body["techniques"])


def test_exploit_techniques_nx_off_when_text_is_not_executable(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(server._session.loader, "get_sections", lambda: [{"name": ".text", "flags": 0x2}])
    techs = app_client.get("/api/exploit-techniques").json()["techniques"]
    t = next(x for x in techs if x["mitre_id"] == "T1059.006")
    assert t["nx_status"] == "disabled"


def test_entropy_result_is_cached_between_requests(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    first = app_client.get("/api/entropy").json()
    assert server._session.loader._entropy_cache is not None
    second = app_client.get("/api/entropy").json()
    assert first == second


def test_entropy_and_hex_search_operate_on_the_raw_buffer_directly(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})

    entropy = app_client.get("/api/entropy").json()
    assert entropy["total_bytes"] == len(server._session.loader._raw)

    hits = app_client.get("/api/hex/search", params={"q": "7f454c46", "kind": "hex"}).json()
    assert hits["needle_len"] == 4
    assert 0 in hits["hits"]
    assert hits["total"] == len(server._session.loader._raw)


def test_vuln_hints_skips_non_exploitation_imports(app_client, vuln_samples) -> None:
    app_client.post("/api/load", data={"path": str(vuln_samples["vuln_execstack"])})
    body = app_client.get("/api/vuln-hints").json()
    vf = {v["name"] for v in body["vulnerable_functions"]}
    assert "open" not in vf and "write" not in vf
    assert "strcpy" in vf


def test_vuln_hints_surfaces_crypto_tables_and_credentials(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    # Synthetic .rdata: exact AES S-box plus a credential-shaped string next to
    # auth vocabulary; the unbacked .bss proves the scan never raises end-to-end.
    blob = AES_SBOX + b"\x00" * 16 + b"auth client_key:3338\x00"
    sections = [
        {"name": ".rdata", "vaddr": 0x400000, "size": len(blob), "offset": 0},
        {"name": ".bss", "vaddr": 0x500000, "size": 0x100, "offset": -1},
    ]
    loader = server._session.loader
    monkeypatch.setattr(loader, "get_sections", lambda: sections)
    monkeypatch.setattr(loader, "_raw", blob)
    body = app_client.get("/api/vuln-hints").json()
    rows = body["static_findings"]
    kinds = {row["kind"] for row in rows}
    assert "crypto_table" in kinds
    assert "hardcoded_credential" in kinds
    sbox = next(r for r in rows if r["kind"] == "crypto_table")
    assert sbox["name"] == "AES S-box" and sbox["section"] == ".rdata"
    cred = next(r for r in rows if r["kind"] == "hardcoded_credential")
    assert cred["match"] == "client_key:3338"
    assert "client" in cred["keywords"]
    json.dumps(body)  # the whole response stays JSON-serializable


def _install_fake_capa(monkeypatch, tmp_path, *, get_rules=None) -> None:
    # The endpoint only orchestrates four capa calls, so the tests fake the
    # capa module surface (via sys.modules) and run identically on every dev
    # box and in CI: no dependence on flare-capa being installed.
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "rule.yml").write_text("rule:\n  meta:\n    name: x\n", encoding="utf-8")
    monkeypatch.setenv("TRIAGE_CAPA_RULES", str(rules_dir))
    fake_capa = types.ModuleType("capa")
    fake_loader = types.ModuleType("capa.loader")
    fake_main = types.ModuleType("capa.main")
    fake_rules = types.ModuleType("capa.rules")
    fake_cache = types.ModuleType("capa.rules.cache")
    fake_main.get_default_root = lambda: str(tmp_path / "caparoot")
    fake_main.get_default_signatures = lambda: []
    fake_loader.get_extractor = lambda *a, **k: object()
    if get_rules is not None:
        fake_rules.get_rules = get_rules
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


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_reports_missing_rules(app_client, monkeypatch, tmp_path, crackme_path) -> None:
    _install_fake_capa(monkeypatch, tmp_path)
    app_client.post("/api/load", data={"path": str(crackme_path)})
    monkeypatch.setattr(pathlib.Path, "is_dir", lambda self: False)
    r = app_client.post("/api/capa")
    assert r.status_code == 400
    assert "CAPA rules not found" in r.json()["detail"]


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_wraps_an_analysis_failure_as_500(app_client, monkeypatch, tmp_path, crackme_path) -> None:
    def boom(*_a, **_k):
        raise RuntimeError("vivisect exploded")

    _install_fake_capa(monkeypatch, tmp_path, get_rules=boom)
    app_client.post("/api/load", data={"path": str(crackme_path)})
    r = app_client.post("/api/capa")
    assert r.status_code == 500
    assert "CAPA analysis failed" in r.json()["detail"]


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_discards_the_result_when_unload_lands_mid_analysis(
    app_client, monkeypatch, tmp_path, crackme_path
) -> None:
    called = []

    def slow_capabilities(*_a, **_k):
        called.append("find_capabilities")
        server._session.reset()  # what POST /api/unload runs
        return {"matches": {"rule: x": []}}

    _install_fake_capa(monkeypatch, tmp_path, get_rules=lambda _paths: object())
    monkeypatch.setattr(sys.modules["capa.main"], "find_capabilities", slow_capabilities, raising=False)
    app_client.post("/api/load", data={"path": str(crackme_path)})
    r = app_client.post("/api/capa")
    assert r.status_code == 409
    assert "discarded" in r.json()["detail"]


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_phase_check_stops_before_the_expensive_call(app_client, monkeypatch, tmp_path, crackme_path) -> None:
    called = []

    def resetting_extractor(*_a, **_k):
        called.append("get_extractor")
        server._session.reset()  # unload lands between extractor build and analysis
        return object()

    _install_fake_capa(monkeypatch, tmp_path, get_rules=lambda _paths: object())
    monkeypatch.setattr(sys.modules["capa.loader"], "get_extractor", resetting_extractor)
    monkeypatch.setattr(
        sys.modules["capa.main"],
        "find_capabilities",
        lambda *a, **k: called.append("find_capabilities") or {"matches": {}},
        raising=False,
    )
    app_client.post("/api/load", data={"path": str(crackme_path)})
    r = app_client.post("/api/capa")
    assert r.status_code == 400
    assert "cancelled" in r.json()["detail"]
    assert "find_capabilities" not in called, "a cancelled run must not start the analysis"


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_stops_before_the_extractor_when_cancel_lands_during_signatures(
    app_client, monkeypatch, tmp_path, crackme_path
) -> None:
    called = []

    def resetting_signatures(*_a, **_k):
        called.append("get_default_signatures")
        server._session.reset()  # unload lands between signatures and extractor build
        return []

    def exploding_extractor(*_a, **_k):
        called.append("get_extractor")
        raise AssertionError("must not be reached")

    _install_fake_capa(monkeypatch, tmp_path, get_rules=lambda _paths: object())
    monkeypatch.setattr(sys.modules["capa.main"], "get_default_signatures", resetting_signatures, raising=False)
    monkeypatch.setattr(sys.modules["capa.loader"], "get_extractor", exploding_extractor)
    app_client.post("/api/load", data={"path": str(crackme_path)})
    r = app_client.post("/api/capa")
    assert r.status_code == 400
    assert "cancelled" in r.json()["detail"]
    assert "get_extractor" not in called, "a cancelled run must not start building the extractor"


def test_malformed_hex_vaddr_is_400_not_500(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/disasm", params={"vaddr": "not-hex"})
    assert r.status_code == 400
    assert "vaddr" in r.json()["detail"]


def test_malformed_hex_off_on_hex_window_is_400(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/hex", params={"off": "zz"})
    assert r.status_code == 400
    assert "off" in r.json()["detail"]


def test_out_of_range_min_len_does_not_500(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/strings", params={"min_len": -5})
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_unknown_solver_type_is_400_not_500(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get("/api/solver", params={"solver_type": "not_a_real_solver"})
    assert r.status_code == 400
    assert "not_a_real_solver" in r.json()["detail"]


def test_solver_execute_rejects_non_string_code(app_client) -> None:
    r = app_client.post("/api/solver/execute", json={"code": None})
    assert r.status_code == 400
    assert "code" in r.json()["detail"]


def test_solver_execute_runs_a_valid_string(app_client) -> None:
    r = app_client.post("/api/solver/execute", json={"code": ""})
    assert r.status_code == 200
    assert r.json()["stderr"] == "No code provided"


def test_api_solver_bakes_the_requested_target(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get(
        "/api/solver",
        params={"solver_type": "ret2libc", "target_host": "chal.example", "target_port": 31337},
    )
    assert r.status_code == 200
    code = r.json()["code"]
    assert "TARGET_HOST = 'chal.example'" in code
    assert "TARGET_PORT = 31337" in code


def test_api_solver_execute_forwards_the_target_to_execute_solver(app_client, monkeypatch) -> None:
    captured = {}

    def fake_execute(code: str, **kwargs):
        captured["code"] = code
        captured.update(kwargs)
        return {"stdout": "", "stderr": "", "returncode": 0}

    monkeypatch.setattr(server, "execute_solver", fake_execute)
    r = app_client.post("/api/solver/execute", json={"code": "print('x')", "target_host": "h", "target_port": 1234})
    assert r.status_code == 200
    assert captured == {"code": "print('x')", "host": "h", "port": 1234}


def test_api_solver_execute_rejects_a_non_string_target_host(app_client) -> None:
    r = app_client.post("/api/solver/execute", json={"code": "x", "target_host": 5})
    assert r.status_code == 400
    assert "target_host" in r.json()["detail"]


@pytest.mark.parametrize("bad_port", ["1234", True, 1.5])
def test_api_solver_execute_rejects_a_non_integer_target_port(app_client, bad_port) -> None:
    r = app_client.post("/api/solver/execute", json={"code": "x", "target_port": bad_port})
    assert r.status_code == 400
    assert "target_port" in r.json()["detail"]


def test_exploit_techniques_no_binary_still_returns_fallback(app_client) -> None:
    r = app_client.get("/api/exploit-techniques")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == len(body["techniques"])


def test_exploit_techniques_real_error_is_not_masked_as_fallback(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(
        server._session.loader,
        "get_imports",
        lambda: (_ for _ in ()).throw(RuntimeError("import table gone")),
    )
    with pytest.raises(RuntimeError):
        app_client.get("/api/exploit-techniques")


def test_successful_upload_removes_the_pre_copy_temp_file(app_client, monkeypatch, sample_path) -> None:
    seen = {}
    real_unlink = server.os.unlink

    def tracking_unlink(path, *a, **k):
        seen["unlinked"] = path
        return real_unlink(path, *a, **k)

    monkeypatch.setattr(server.os, "unlink", tracking_unlink)
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200
    assert "unlinked" in seen
    assert not os.path.exists(seen["unlinked"])


def test_upload_cleanup_survives_an_unlink_failure(app_client, monkeypatch, sample_path) -> None:

    def failing_unlink(path, *a, **k):
        raise OSError("permission denied")

    monkeypatch.setattr(server.os, "unlink", failing_unlink)
    with open(sample_path, "rb") as fh:
        r = app_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert r.status_code == 200


def test_get_overflow_sites_degrades_to_empty_list_without_disasm() -> None:
    assert Session().get_overflow_sites() == []


def test_known_calls_and_overflow_sites_are_cached_per_binary(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    session = server._session

    known_calls_first = session.get_known_calls()
    assert session.get_known_calls() is known_calls_first

    overflow_sites_first = session.get_overflow_sites()
    assert session.get_overflow_sites() is overflow_sites_first

    app_client.post("/api/load", data={"path": str(sample_path)})
    session = server._session
    assert session.get_known_calls() is not known_calls_first
    assert session.get_overflow_sites() is not overflow_sites_first


def test_disasm_functions_exposes_the_renamed_binary_wide_field(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    funcs = app_client.get("/api/disasm/functions").json()["functions"]
    assert funcs
    assert all("binary_has_vuln_calls" in f for f in funcs)
    assert all("is_vulnerable" not in f for f in funcs)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_confirm_non_loopback_host_allows_loopback_without_the_ack_flag(host: str) -> None:
    server._confirm_non_loopback_host(host, confirmed=False)


def test_confirm_non_loopback_host_allows_a_wide_host_when_acknowledged() -> None:
    server._confirm_non_loopback_host("0.0.0.0", confirmed=True)  # noqa: S104 - no SystemExit


def test_confirm_non_loopback_host_refuses_a_wide_host_without_the_ack_flag() -> None:
    with pytest.raises(SystemExit):
        server._confirm_non_loopback_host("0.0.0.0", confirmed=False)  # noqa: S104


_ROUTED_MODULES = ("pwn", "triton", "z3", "angr", "unicorn")


def _native(monkeypatch: pytest.MonkeyPatch, *, present: tuple[str, ...] = (), absent: tuple[str, ...] = ()) -> None:
    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name, *args, **kwargs):
        if name in present:
            return object()
        if name in absent:
            return None
        return real_find_spec(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)


def _engines(client: TestClient) -> dict[str, dict]:
    body = client.get("/api/status").json()
    engines = {}
    for e in body["engines"]:
        assert e["availability"] in {"native", "missing"}
        assert e["installed"] == (e["availability"] != "missing")
        engines[e["id"]] = e
    return engines


def test_api_status_reports_native_for_present_modules(app_client: TestClient, monkeypatch) -> None:
    _native(monkeypatch, present=_ROUTED_MODULES)
    engines = _engines(app_client)
    assert engines["pwntools"]["availability"] == "native"
    assert engines["triton"]["availability"] == "native"
    assert engines["angr"]["availability"] == "native" and "detail" not in engines["angr"]
    assert engines["z3"]["availability"] == "native" and "detail" not in engines["z3"]
    assert engines["unicorn"]["availability"] == "native" and "detail" not in engines["unicorn"]


def test_api_status_reports_missing_when_modules_are_absent(app_client: TestClient, monkeypatch) -> None:
    _native(monkeypatch, absent=_ROUTED_MODULES)
    engines = _engines(app_client)
    for eid in _ROUTED_MODULES:
        key = "pwntools" if eid == "pwn" else eid
        assert engines[key]["availability"] == "missing" and not engines[key]["installed"]
        assert "detail" not in engines[key]


def test_api_status_gdb_missing_row_carries_an_install_hint(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "missing")
    row = _engines(app_client)["gdb"]
    assert row["installed"] is False and row["availability"] == "missing"
    assert row["detail"] == "install gdb: sudo apt install gdb"


def test_api_status_gdb_native_row_has_no_detail(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")
    row = _engines(app_client)["gdb"]
    assert row["installed"] is True and row["availability"] == "native"
    assert "detail" not in row


def test_api_status_tshark_missing_row_carries_an_install_hint(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(server.pcap_tshark, "find_tool", lambda name: None)
    row = _engines(app_client)["tshark"]
    assert row["installed"] is False and row["availability"] == "missing"
    assert row["detail"] == "install tshark: sudo apt install tshark"


def test_api_status_editcap_missing_row_carries_an_install_hint(app_client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(server.pcap_tshark, "find_tool", lambda name: None)
    row = _engines(app_client)["editcap"]
    assert row["installed"] is False and row["availability"] == "missing"
    assert row["detail"] == "install editcap: sudo apt install wireshark-cli"


def test_every_status_engine_row_is_installable_or_a_declared_system_tool(app_client: TestClient) -> None:
    # Drift guard: a new /api/status row must either get an entry in
    # _INSTALLABLE_PACKAGES (Install button) or be declared a system tool
    # (apt hint). Otherwise it renders a bare Missing badge with no way out.
    from triage_web.server import _INSTALLABLE_PACKAGES

    system_tools = {"gdb", "tshark", "editcap"}
    for eid in _engines(app_client):
        assert eid in _INSTALLABLE_PACKAGES or eid in system_tools, eid


def test_api_status_reflects_a_newly_installed_module(app_client: TestClient, monkeypatch) -> None:
    _native(monkeypatch, absent=_ROUTED_MODULES)
    assert _engines(app_client)["triton"]["availability"] == "missing"

    _native(monkeypatch, present=_ROUTED_MODULES)
    assert _engines(app_client)["triton"]["availability"] == "native"


# 28-04: the 7z backend is runtime-optional behind HAS_PY7ZR, /api/status
# surfaces its availability so the workbench can show 7z support state.
def test_api_status_includes_the_py7zr_engine_row(app_client: TestClient) -> None:
    engines = _engines(app_client)
    row = engines["py7zr"]
    assert row["name"] == "py7zr"
    assert row["role"] == "7z archive support (optional)"
    assert isinstance(row["installed"], bool)
    assert row["installed"] is True  # dev env: py7zr is a dev-group dependency (28-04)


def test_api_status_reports_py7zr_missing_when_find_spec_fails(app_client: TestClient, monkeypatch) -> None:
    real_find_spec = importlib.util.find_spec

    def absent(name, *args, **kwargs):
        if name == "py7zr":
            return None
        return real_find_spec(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", absent)
    engines = _engines(app_client)
    row = engines["py7zr"]
    assert row["installed"] is False
    assert row["availability"] == "missing"  # never an error


def test_load_companion_requires_a_loaded_primary_binary(app_client: TestClient, sample_path) -> None:
    r = app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    assert r.status_code == 400
    assert "No binary loaded" in r.json()["detail"]


def test_load_companion_stores_a_valid_label_and_path(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    assert r.status_code == 200
    body = r.json()
    assert body["label"] == "bytecode"
    assert body["companions"] == {"bytecode": os.path.basename(str(sample_path))}
    assert server._session.companions == {"bytecode": str(sample_path)}
    assert server._session.loader is not None


def test_load_companion_rejects_an_invalid_label_before_any_file_io(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "../evil", "path": str(sample_path)})
    assert r.status_code == 400
    assert "Invalid companion label" in r.json()["detail"]
    assert server._session.companions == {}


def test_load_companion_requires_a_primary_binary_first(app_client: TestClient, sample_path) -> None:
    r = app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    assert r.status_code == 400


def test_load_companion_rejects_an_invalid_label(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "a b", "path": str(sample_path)})
    assert r.status_code == 400
    assert server._session.companions == {}


def test_load_companion_via_upload_and_path_both_work(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    with open(sample_path, "rb") as fh:
        r = app_client.post(
            "/api/load/companion",
            data={"label": "bytecode"},
            files={"file": ("bc.bin", fh, "application/octet-stream")},
        )
    assert r.status_code == 200
    assert "bytecode" in r.json()["companions"]

    r = app_client.post("/api/load/companion", data={"label": "libc", "path": str(sample_path)})
    assert r.status_code == 200
    assert set(r.json()["companions"]) == {"bytecode", "libc"}


def test_load_companion_over_the_size_limit_is_rejected_with_413(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 16)
    with open(sample_path, "rb") as fh:
        r = app_client.post(
            "/api/load/companion",
            data={"label": "bytecode"},
            files={"file": ("bc.bin", fh, "application/octet-stream")},
        )
    assert r.status_code == 413
    assert "16" in r.json()["detail"]


def test_load_companion_staging_failure_falls_back_to_temp(app_client, monkeypatch, sample_path) -> None:
    import shutil as _shutil

    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(_shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(OSError("no space")))
    with open(sample_path, "rb") as fh:
        r = app_client.post(
            "/api/load/companion",
            data={"label": "bytecode"},
            files={"file": ("bc.bin", fh, "application/octet-stream")},
        )
    assert r.status_code == 200


def test_load_companion_cleanup_survives_an_unlink_failure(app_client, monkeypatch, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})

    def failing_unlink(path, *a, **k):
        raise OSError("permission denied")

    monkeypatch.setattr(server.os, "unlink", failing_unlink)
    with open(sample_path, "rb") as fh:
        r = app_client.post(
            "/api/load/companion",
            data={"label": "bytecode"},
            files={"file": ("bc.bin", fh, "application/octet-stream")},
        )
    assert r.status_code == 200


def test_load_companion_skips_staged_copy_when_helper_rejects_the_filename(
    app_client, monkeypatch, sample_path
) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(server, "_safe_staged_upload_path", lambda _filename, prefix="triage_": None)
    with open(sample_path, "rb") as fh:
        r = app_client.post(
            "/api/load/companion",
            data={"label": "bytecode"},
            files={"file": ("bc.bin", fh, "application/octet-stream")},
        )
    assert r.status_code == 200
    assert "bytecode" in r.json()["companions"]


def test_load_companion_missing_path_is_400(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "bytecode", "path": "/no/such/file"})
    assert r.status_code == 400
    assert "File not found" in r.json()["detail"]


def test_load_companion_requires_path_or_file(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "bytecode"})
    assert r.status_code == 400
    assert "Provide path or upload" in r.json()["detail"]


def test_unload_companion_removes_one_label_leaving_others(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "libc", "path": str(sample_path)})

    r = app_client.post("/api/unload/companion", data={"label": "bytecode"})
    assert r.status_code == 200
    assert set(r.json()["companions"]) == {"libc"}


def test_unload_companion_with_no_label_clears_all(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "libc", "path": str(sample_path)})

    r = app_client.post("/api/unload/companion")
    assert r.status_code == 200
    assert r.json()["companions"] == {}


def _upload_companion(client: TestClient, sample_path, label: str, filename: str):
    with open(sample_path, "rb") as fh:
        return client.post(
            "/api/load/companion",
            data={"label": label},
            files={"file": (filename, fh, "application/octet-stream")},
        )


def test_companion_label_is_stored_lowercase_so_vm_matching_is_case_blind(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/load/companion", data={"label": "ByteCode", "path": str(sample_path)})
    assert r.json()["label"] == "bytecode"
    assert list(server._session.companions) == ["bytecode"]


def test_replacing_a_companion_label_discards_the_old_staged_file(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    _upload_companion(app_client, sample_path, "bytecode", "old_blob.bin")
    old = server._session.companions["bytecode"]
    assert os.path.exists(old)
    _upload_companion(app_client, sample_path, "bytecode", "new_blob.bin")
    new = server._session.companions["bytecode"]
    assert new != old
    assert not os.path.exists(old)
    assert os.path.exists(new)
    app_client.post("/api/unload/companion", data={"label": "bytecode"})
    assert not os.path.exists(new)


def test_discard_staged_companion_survives_an_unlink_failure(app_client, sample_path, monkeypatch) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    _upload_companion(app_client, sample_path, "bytecode", "stuck_blob.bin")
    staged = server._session.companions["bytecode"]

    def boom(_path):
        raise OSError("locked")

    monkeypatch.setattr(server.os, "unlink", boom)
    r = app_client.post("/api/unload/companion", data={"label": "bytecode"})
    assert r.status_code == 200
    monkeypatch.undo()
    os.unlink(staged)


def test_unloading_a_path_loaded_companion_never_deletes_the_users_file(app_client, tmp_path, sample_path) -> None:
    mine = tmp_path / "mine.bin"
    mine.write_bytes(b"keep")
    app_client.post("/api/load", data={"path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(mine)})
    app_client.post("/api/unload/companion")
    assert mine.exists()


def test_add_companion_after_unload_is_rejected_and_leaves_no_staged_file(app_client, sample_path, monkeypatch) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    real_add = server._session.add_companion

    def unload_then_add(label, path):
        server._session.reset()
        return real_add(label, path)

    monkeypatch.setattr(server._session, "add_companion", unload_then_add)
    r = _upload_companion(app_client, sample_path, "bytecode", "race_blob.bin")
    assert r.status_code == 400
    assert server._session.companions == {}
    staged = os.path.join(tmpstore.root(), "triage_bytecode_race_blob.bin")
    assert not os.path.exists(staged)


def test_unload_companion_tolerates_whitespace_and_case_in_the_label(app_client, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    r = app_client.post("/api/unload/companion", data={"label": "  Bytecode "})
    assert r.status_code == 200
    assert r.json()["companions"] == {}


def test_unload_companion_rejects_an_unknown_label(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/unload/companion", data={"label": "bytecode"})
    assert r.status_code == 404


def test_generate_solver_exposes_companions_as_a_dict_literal() -> None:
    code = solvers.generate_solver("angr_find_flag", "/x/target", "x86_64", 64, companions={"bytecode": "/x/bc.bin"})
    assert code.startswith("COMPANIONS = ")
    assert "'bytecode'" in code


def test_generate_solver_omits_companions_line_when_none_are_loaded() -> None:
    assert "COMPANIONS" not in solvers.generate_solver("angr_find_flag", "/x/target", "x86_64", 64, companions=None)
    assert "COMPANIONS" not in solvers.generate_solver("angr_find_flag", "/x/target", "x86_64", 64, companions={})


def test_api_solver_includes_companions_once_one_is_loaded(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    before = app_client.get("/api/solver", params={"solver_type": "angr_find_flag"}).json()
    assert "COMPANIONS" not in before["code"]

    app_client.post("/api/load/companion", data={"label": "bytecode", "path": str(sample_path)})
    after = app_client.get("/api/solver", params={"solver_type": "angr_find_flag"}).json()
    assert "COMPANIONS" in after["code"]


def test_api_autopwn_cancel_signals_the_in_flight_event(app_client: TestClient) -> None:
    server._session.autopwn_cancel = threading.Event()
    r = app_client.post("/api/autopwn/cancel")
    assert r.json() == {"cancelled": True}
    assert server._session.autopwn_cancel.is_set()


def test_api_autopwn_cancel_reports_false_when_nothing_is_running(app_client: TestClient) -> None:
    server._session.autopwn_cancel = None
    r = app_client.post("/api/autopwn/cancel")
    assert r.json() == {"cancelled": False, "reason": "no autopwn run in flight"}


def test_resolve_remote_returns_none_when_host_or_port_missing() -> None:
    assert server._resolve_remote(None, None) == (None, None)
    assert server._resolve_remote("example.com", None) == (None, None)
    assert server._resolve_remote(None, 1337) == (None, None)


def test_resolve_remote_rejects_an_unsafe_host(monkeypatch) -> None:
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_is_safe_host", lambda host: False)
    with pytest.raises(HTTPException) as exc:
        server._resolve_remote("10.0.0.5", 1337)
    assert exc.value.status_code == 400
    assert "10.0.0.5" in exc.value.detail


def test_resolve_remote_accepts_a_safe_host(monkeypatch) -> None:
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_is_safe_host", lambda host: True)
    assert server._resolve_remote("chall.ctf.it", "1337") == (("chall.ctf.it", 1337), None)


def runner_prefix() -> str:
    from triage_web.autopwn import runner

    return runner._NO_ASLR_PREFIX


def test_resolve_remote_local_wraps_a_stdio_binary_with_socat(autopwn_samples, monkeypatch) -> None:
    class FakeSession:
        path = str(autopwn_samples["ret2win"])
        companions: dict = {}

    monkeypatch.setattr(server, "_session", FakeSession())
    remote, server_cmd = server._resolve_remote("local", None)
    assert remote[0] == "127.0.0.1"
    assert "socat" in server_cmd
    assert 'SHELL:"exec ' + runner_prefix() in server_cmd


def test_resolve_remote_local_execs_a_self_listening_binary_directly(autopwn_samples, monkeypatch) -> None:
    class FakeSession:
        path = str(autopwn_samples["uaf_service"])
        companions: dict = {}

    monkeypatch.setattr(server, "_session", FakeSession())
    remote, server_cmd = server._resolve_remote("local", None)
    assert remote == ("127.0.0.1", 8765)
    assert "socat" not in server_cmd
    assert server_cmd.startswith("FLAG=")
    assert "uaf_service" in server_cmd


def test_resolve_remote_rejects_an_unknown_target_mode() -> None:
    with pytest.raises(HTTPException) as exc:
        server._resolve_remote("chall.ctf.it", 1337, target_mode="both")
    assert exc.value.status_code == 400
    assert "target_mode" in exc.value.detail


def test_resolve_remote_mode_remote_requires_host_and_port() -> None:
    with pytest.raises(HTTPException) as no_host:
        server._resolve_remote(None, 1337, target_mode="remote")
    assert no_host.value.status_code == 400
    assert "remote host" in no_host.value.detail
    with pytest.raises(HTTPException) as no_port:
        server._resolve_remote("chall.ctf.it", None, target_mode="remote")
    assert no_port.value.status_code == 400
    assert "remote port" in no_port.value.detail


def test_resolve_remote_mode_local_rejects_a_remote_host() -> None:
    with pytest.raises(HTTPException) as exc:
        server._resolve_remote("chall.ctf.it", 1337, target_mode="local")
    assert exc.value.status_code == 400
    assert "clear the remote host" in exc.value.detail


def test_resolve_remote_mode_remote_uses_the_remote_port(monkeypatch) -> None:
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_is_safe_host", lambda host: True)
    assert server._resolve_remote("chall.ctf.it", 1337, target_mode="remote") == (("chall.ctf.it", 1337), None)


def test_resolve_remote_mode_local_honors_the_requested_local_port(autopwn_samples, monkeypatch) -> None:
    class FakeSession:
        path = str(autopwn_samples["ret2win"])
        companions: dict = {}

    monkeypatch.setattr(server, "_session", FakeSession())
    remote, server_cmd = server._resolve_remote(None, None, target_mode="local", local_port=9999)
    assert remote == ("127.0.0.1", 9999)
    assert "TCP-LISTEN:9999" in server_cmd
    assert "FLAG=" in server_cmd


def test_resolve_remote_mode_local_routes_a_legacy_remote_port_by_mode(autopwn_samples, monkeypatch) -> None:
    class FakeSession:
        path = str(autopwn_samples["ret2win"])
        companions: dict = {}

    monkeypatch.setattr(server, "_session", FakeSession())
    remote, server_cmd = server._resolve_remote(None, 7777, target_mode="local")
    assert remote == ("127.0.0.1", 7777)
    assert "TCP-LISTEN:7777" in server_cmd


def test_api_autopwn_rejects_an_unsafe_remote_host(app_client: TestClient, sample_path, monkeypatch) -> None:
    from triage_web.autopwn import runner

    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(runner, "_is_safe_host", lambda host: False)
    r = app_client.post("/api/autopwn", params={"remote_host": "127.0.0.1", "remote_port": 1337})
    assert r.status_code == 400
    assert "not a connectable public host" in r.json()["detail"]


def test_api_autopwn_passes_the_resolved_remote_to_solve(app_client: TestClient, sample_path, monkeypatch) -> None:
    import triage_web.autopwn as autopwn_pkg
    from triage_web.autopwn import SolveResult, runner

    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(runner, "_is_safe_host", lambda host: True)

    captured = {}

    def fake_solve(path, **kwargs):
        captured.update(kwargs)
        return SolveResult(path=path, success=False, flag=None, strategy=None, seconds=0.0)

    monkeypatch.setattr(autopwn_pkg, "solve", fake_solve)
    r = app_client.post("/api/autopwn", params={"remote_host": "chall.ctf.it", "remote_port": 1337})
    assert r.status_code == 200
    assert captured["remote"] == ("chall.ctf.it", 1337)


def test_api_autopwn_mode_remote_without_a_host_is_a_400(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post("/api/autopwn", params={"target_mode": "remote", "remote_port": 1337})
    assert r.status_code == 400
    assert "remote host" in r.json()["detail"]


def test_api_autopwn_mode_local_with_a_remote_host_is_a_400(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.post(
        "/api/autopwn",
        params={"target_mode": "local", "remote_host": "chall.ctf.it", "remote_port": 1337},
    )
    assert r.status_code == 400
    assert "clear the remote host" in r.json()["detail"]


def test_api_autopwn_stream_mode_local_with_a_remote_host_is_a_400(app_client: TestClient, sample_path) -> None:
    app_client.post("/api/load", data={"path": str(sample_path)})
    r = app_client.get(
        "/api/autopwn/stream",
        params={"target_mode": "local", "remote_host": "chall.ctf.it", "remote_port": 1337},
        headers={"Sec-Fetch-Site": "same-origin"},
    )
    assert r.status_code == 400
    assert "clear the remote host" in r.json()["detail"]


def test_api_autopwn_mode_local_spins_the_sandbox_on_the_local_port(
    app_client: TestClient, autopwn_samples, monkeypatch
) -> None:
    import triage_web.autopwn as autopwn_pkg
    from triage_web.autopwn import SolveResult

    app_client.post("/api/load", data={"path": str(autopwn_samples["ret2win"])})
    captured = {}

    def fake_solve(path, **kwargs):
        captured.update(kwargs)
        return SolveResult(path=path, success=False, flag=None, strategy=None, seconds=0.0)

    monkeypatch.setattr(autopwn_pkg, "solve", fake_solve)
    r = app_client.post("/api/autopwn", params={"target_mode": "local", "local_port": 9999})
    assert r.status_code == 200
    assert captured["remote"] == ("127.0.0.1", 9999)
    assert "FLAG=" in captured["server_cmd"]


def test_api_autopwn_parses_args_and_stdin_into_solve(app_client: TestClient, sample_path, monkeypatch) -> None:
    import triage_web.autopwn as autopwn_pkg
    from triage_web.autopwn import SolveResult

    app_client.post("/api/load", data={"path": str(sample_path)})
    captured = {}

    def fake_solve(path, **kwargs):
        captured.update(kwargs)
        return SolveResult(path=path, success=False, flag=None, strategy=None, seconds=0.0)

    monkeypatch.setattr(autopwn_pkg, "solve", fake_solve)
    r = app_client.post(
        "/api/autopwn",
        params={"args": "--seed 42 --mode 'a b'", "stdin": "AAAA\n"},
    )
    assert r.status_code == 200
    assert captured["args"] == ("--seed", "42", "--mode", "a b")
    assert captured["stdin"] == "AAAA\n"


def test_api_autopwn_defaults_args_and_stdin_to_empty(app_client: TestClient, sample_path, monkeypatch) -> None:
    import triage_web.autopwn as autopwn_pkg
    from triage_web.autopwn import SolveResult

    app_client.post("/api/load", data={"path": str(sample_path)})
    captured = {}

    def fake_solve(path, **kwargs):
        captured.update(kwargs)
        return SolveResult(path=path, success=False, flag=None, strategy=None, seconds=0.0)

    monkeypatch.setattr(autopwn_pkg, "solve", fake_solve)
    r = app_client.post("/api/autopwn", params={})
    assert r.status_code == 200
    assert captured["args"] == ()
    assert captured["stdin"] == ""


def test_api_autopwn_omits_remote_when_no_host_is_given(app_client: TestClient, sample_path, monkeypatch) -> None:
    import triage_web.autopwn as autopwn_pkg
    from triage_web.autopwn import SolveResult

    app_client.post("/api/load", data={"path": str(sample_path)})

    captured = {}

    def fake_solve(path, **kwargs):
        captured.update(kwargs)
        return SolveResult(path=path, success=False, flag=None, strategy=None, seconds=0.0)

    monkeypatch.setattr(autopwn_pkg, "solve", fake_solve)
    r = app_client.post("/api/autopwn", params={})
    assert r.status_code == 200
    assert captured["remote"] is None


def test_api_autopwn_stream_rejects_an_unsafe_remote_host(app_client: TestClient, sample_path, monkeypatch) -> None:
    from triage_web.autopwn import runner

    app_client.post("/api/load", data={"path": str(sample_path)})
    monkeypatch.setattr(runner, "_is_safe_host", lambda host: False)
    r = app_client.get(
        "/api/autopwn/stream",
        params={"remote_host": "127.0.0.1", "remote_port": 1337},
        headers={"Origin": "http://localhost:8888"},
    )
    assert r.status_code == 400
    assert "not a connectable public host" in r.json()["detail"]
