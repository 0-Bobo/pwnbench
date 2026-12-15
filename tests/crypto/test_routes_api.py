"""Crypto HTTP routes end-to-end: paste/upload flows, staged caps, tracer e2e."""

from __future__ import annotations

import io
import os
import shutil
from pathlib import Path

import pytest
from _crypto_helpers import _TINY_HANDOUT, _make_rsa_small_e
from fastapi.testclient import TestClient

from triage_web import crypto, server, tmpstore


def test_analyze_route_paste_only_200_with_rsa_led_plan(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": _TINY_HANDOUT})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert len(body["crypto_id"]) == 32
    assert body["plans"][0]["name"] == "rsa_small_e"  # the plan leads with it
    small = next(row for row in body["results"] if row["strategy"] == "rsa_small_e")
    assert small["ok"] is True
    assert small["flag"] == "\x08"  # c = 512 = 8^3 -> m = 8 -> b"\x08" (latin-1 lossless)
    assert small["params"] == {"m": 8, "i": 0}
    assert small["confidence"] == "shape-only"  # no pattern supplied
    assert body["classification"]["families"] == ["rsa"]
    assert body["classification"]["signals"]
    assert body["classification"]["ignored"] == []
    assert body["has_sympy"] is True
    assert "filename" not in body  # the paste path carries no filename
    # The registry holds the full analysis for the re-fetch route.
    assert crypto.get_result(body["crypto_id"])["plans"] == body["plans"]


def test_analyze_route_file_only_200_with_filename(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post(
        "/api/crypto/analyze",
        files={"file": ("crypto_case.txt", io.BytesIO(_TINY_HANDOUT.encode()), "text/plain")},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["filename"] == "crypto_case.txt"
    assert body["plans"][0]["name"] == "rsa_small_e"
    # The staged upload file was read and removed in the same request
    # (crypto keeps no staged file: there is no Extract route).
    tempdir = str(tmpstore.root())
    assert not list(Path(tempdir).glob("triage_crypto_case*"))


def test_analyze_route_rejects_both_supplied_with_a_distinct_detail(
    app_client: TestClient,
) -> None:
    r = app_client.post(
        "/api/crypto/analyze",
        data={"text": _TINY_HANDOUT},
        files={"file": ("handout.txt", io.BytesIO(_TINY_HANDOUT.encode()), "text/plain")},
    )
    assert r.status_code == 400
    assert "both supplied" in r.json()["detail"]


def test_analyze_route_rejects_neither_supplied_with_a_distinct_detail(
    app_client: TestClient,
) -> None:
    r = app_client.post("/api/crypto/analyze", data={})
    assert r.status_code == 400
    assert "neither supplied" in r.json()["detail"]


def test_analyze_route_413_on_oversized_upload(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 16)
    r = app_client.post(
        "/api/crypto/analyze",
        files={"file": ("big.txt", io.BytesIO(b"A" * 64), "text/plain")},
    )
    assert r.status_code == 413


def test_analyze_route_400_on_oversized_paste(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MAX_INPUT_BYTES", 8)
    r = app_client.post("/api/crypto/analyze", data={"text": _TINY_HANDOUT})
    assert r.status_code == 400
    assert "8-byte cap" in r.json()["detail"]


def test_analyze_route_400_on_oversized_upload_via_the_staged_read_cap(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The tighter crypto input cap applies AFTER staging on the staged
    # read: 400 (not the 413 upload cap), and the staged file is gone.
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MAX_INPUT_BYTES", 8)
    r = app_client.post(
        "/api/crypto/analyze",
        files={"file": ("crypto_case.txt", io.BytesIO(_TINY_HANDOUT.encode()), "text/plain")},
    )
    assert r.status_code == 400
    assert "8-byte cap" in r.json()["detail"]
    tempdir = str(tmpstore.root())
    assert not list(Path(tempdir).glob("triage_crypto_case*"))


def test_analyze_route_survives_a_hostile_flag_pattern(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    wrap_text, _expected = _make_rsa_small_e(wrap=True)
    r = app_client.post("/api/crypto/analyze", data={"text": wrap_text, "flag_pattern": "^[$"})
    assert r.status_code == 200  # never a 500
    body = r.json()
    assert body["results"]
    assert all(row["confidence"] == "shape-only" for row in body["results"])
    # Grading never suppresses: the row set is unchanged vs the no-pattern run.
    r2 = app_client.post("/api/crypto/analyze", data={"text": wrap_text})
    assert r2.status_code == 200
    assert [row["strategy"] for row in body["results"]] == [row["strategy"] for row in r2.json()["results"]]


def test_result_route_returns_the_stored_analysis_and_404s_unknown_ids(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": _TINY_HANDOUT})
    assert r.status_code == 200
    crypto_id = r.json()["crypto_id"]
    r2 = app_client.get(f"/api/crypto/result/{crypto_id}")
    assert r2.status_code == 200
    refetched = r2.json()
    assert refetched["crypto_id"] == crypto_id
    # Identical analysis dict: classification/plans/results/has_sympy all match.
    for key in ("classification", "plans", "results", "has_sympy"):
        assert refetched[key] == r.json()[key]
    r3 = app_client.get("/api/crypto/result/nonexistent")
    assert r3.status_code == 404
    assert "registry" in r3.json()["detail"]


def test_result_route_has_no_filesystem_meaning(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    # Path-traversal-shaped ids are just unknown registry keys, 404, and
    # no file is ever touched (the anti-pattern is structurally
    # absent: the id never leaves the dict lookup).
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    for hostile_id in ("../../etc/passwd", "..\\..\\windows\\win.ini", "a/b/c"):
        r = app_client.get(f"/api/crypto/result/{hostile_id}")
        assert r.status_code == 404


def test_loading_a_binary_does_not_clear_the_crypto_registry(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, autopwn_samples: dict
) -> None:
    # The registry-not-session split:
    # a POST /api/load round-trip must NOT clear _CRYPTO_RESULTS.
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": _TINY_HANDOUT})
    assert r.status_code == 200
    crypto_id = r.json()["crypto_id"]
    elf_path = autopwn_samples["ret2win"]
    with open(elf_path, "rb") as fh:
        r2 = app_client.post("/api/load", files={"file": ("run.elf", fh, "application/octet-stream")})
    assert r2.status_code == 200
    r3 = app_client.get(f"/api/crypto/result/{crypto_id}")
    assert r3.status_code == 200
    assert r3.json()["plans"][0]["name"] == "rsa_small_e"


def test_preexisting_crypto_detector_route_still_serves(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pre-existing GET /api/crypto binary crypto-constant detector
    # (server.py:1303) coexists with the new sub-paths: with no binary
    # loaded it answers its own 400, distinct from the new routes.
    r = app_client.get("/api/crypto")
    assert r.status_code == 400  # "No binary loaded", its own contract
    assert "binary" in r.json()["detail"].lower()


# ---------------------------------------------------------------------------
# The staged-upload fallback branches, mirrored from the pcap route suite
# ---------------------------------------------------------------------------


def _upload_tiny(app_client: TestClient):
    return app_client.post(
        "/api/crypto/analyze",
        files={"file": ("crypto_case.txt", io.BytesIO(_TINY_HANDOUT.encode()), "text/plain")},
    )


def test_analyze_route_uses_the_temp_path_when_the_staged_copy_fails(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_copy2(src, dst, **kwargs):
        raise OSError("copy failed")

    monkeypatch.setattr(shutil, "copy2", failing_copy2)
    r = _upload_tiny(app_client)  # still 200: the analysis reads the temp path
    assert r.status_code == 200
    assert r.json()["filename"] == "crypto_case.txt"


def test_analyze_route_survives_staging_cleanup_failures(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pre-copy unlink AND the final staged-read unlink both fail for
    # .txt targets: the route still answers 200 (both OSErrors are
    # log-and-continue branches).
    real_unlink = os.unlink

    def failing_unlink(path, *args, **kwargs):
        if str(path).endswith(".txt"):
            raise OSError("unlink failed")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", failing_unlink)
    r = _upload_tiny(app_client)
    assert r.status_code == 200
    assert r.json()["plans"][0]["name"] == "rsa_small_e"
    monkeypatch.undo()  # release the unlink guard before cleaning up
    leftover = tmpstore.root() / "triage_crypto_case.txt"
    if leftover.exists():
        leftover.unlink()


def test_analyze_route_uses_the_temp_path_for_an_unstageable_filename(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_safe_staged_upload_path", lambda _name, **kwargs: None)
    r = _upload_tiny(app_client)  # still 200: the temp path carries the upload
    assert r.status_code == 200
    assert r.json()["filename"] == "crypto_case.txt"


# ---------------------------------------------------------------------------
# The tracer end-to-end proof + the coverage
# contract re-verification
# ---------------------------------------------------------------------------


def test_tracer_end_to_end_rsa_small_e_classify_plan_run_grade_refetch(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, rsa_wrap: dict
) -> None:
    """The tracer story: paste an inline-built RSA small-e handout → ranked
    plan → recovered m + verified flag → re-fetchable result."""
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post(
        "/api/crypto/analyze",
        data={"text": rsa_wrap["text"], "flag_pattern": "^flag\\{[a-z0-9_]+\\}$"},
    )
    assert r.status_code == 200
    body = r.json()
    crypto_id = body["crypto_id"]
    assert len(crypto_id) == 32
    # A wrap fixture is honestly Wiener-shaped (large N makes e=3 pass the
    # e < N^(1/4)/3 precondition), so the plan's parenthetical applies: the
    # RSA family leads, and no classical fallback row appears.
    names = [p["name"] for p in body["plans"]]
    assert names[0] == "wiener"
    assert names[1] == "rsa_small_e"
    assert not any(n in ("xor_single", "caesar") for n in names)
    # The recovered row: ok, byte-exact m, the planted flag, oracle-verified.
    small = next(row for row in body["results"] if row["strategy"] == "rsa_small_e")
    assert small["ok"] is True
    assert small["params"]["m"] == str(rsa_wrap["m"])
    assert small["flag"] == rsa_wrap["plaintext"]
    assert small["confidence"] == "verified"
    # has_sympy is present and boolean (True in this venv; the HAS_SYMPY=False
    # degradation tests live in test_lattice.py/test_lattice_attacks.py).
    assert isinstance(body["has_sympy"], bool)
    assert body["has_sympy"] is True
    # Re-fetch: the identical analysis dict comes back from the registry.
    refetched = app_client.get(f"/api/crypto/result/{crypto_id}")
    assert refetched.status_code == 200
    for key in ("classification", "plans", "results", "has_sympy"):
        assert refetched.json()[key] == body[key]
    # Last-analyze-wins: repeating the analyze mints a fresh id and BOTH
    # ids stay independently fetchable.
    r2 = app_client.post(
        "/api/crypto/analyze",
        data={"text": rsa_wrap["text"], "flag_pattern": "^flag\\{[a-z0-9_]+\\}$"},
    )
    assert r2.status_code == 200
    crypto_id2 = r2.json()["crypto_id"]
    assert crypto_id2 != crypto_id
    for cid in (crypto_id, crypto_id2):
        assert app_client.get(f"/api/crypto/result/{cid}").status_code == 200
