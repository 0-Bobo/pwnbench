"""Crypto plan routing and analyze-route plan selection for RSA/classical handouts."""

from __future__ import annotations

import io

import pytest
from _crypto_helpers import _make_fermat_target, _make_rsa_common_modulus, _make_vigenere, _make_xor_repeating
from fastapi.testclient import TestClient

from triage_web import crypto

# ---------------------------------------------------------------------------
# Classification integration (CRYPTO-01 for the classical
# family): signal -> rank -> run -> grade through the real route; the
# cross-group ordering (RSA family above classical) holds with the new
# rows added; the fallback pair executes as real strategy runs.
# ---------------------------------------------------------------------------


_RSA_NAMES = ("rsa_small_e", "common_modulus", "hastad_broadcast", "wiener")


def test_analyze_route_ranks_vigenere_first_and_recovers_the_key_verified(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    text, key, plaintext = _make_vigenere()
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": text, "flag_pattern": plaintext})
    assert r.status_code == 200
    body = r.json()
    names = [p["name"] for p in body["plans"]]
    assert names[0] == "vigenere"
    assert all(n not in _RSA_NAMES for n in names)  # no N/e/c signals, no RSA rows
    row = next(row for row in body["results"] if row["strategy"] == "vigenere")
    assert row["ok"] is True
    assert row["params"] == {"key": key, "keylen": len(key)}
    assert row["flag"] == plaintext
    assert row["confidence"] == "verified"
    # Grading never suppresses: the same paste without a pattern keeps the
    # identical row set with shape-only confidence.
    r2 = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r2.status_code == 200
    body2 = r2.json()
    assert [p["name"] for p in body2["plans"]] == names
    assert [(row["strategy"], row["ok"], row["params"]) for row in body2["results"]] == [
        (row["strategy"], row["ok"], row["params"]) for row in body["results"]
    ]
    row2 = next(row for row in body2["results"] if row["strategy"] == "vigenere")
    assert row2["confidence"] == "shape-only"


def test_analyze_route_ranks_xor_repeating_first_on_uploaded_periodic_bytes(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw, plaintext, _key = _make_xor_repeating(klen=7)
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post(
        "/api/crypto/analyze",
        files={"file": ("periodic.bin", io.BytesIO(raw), "application/octet-stream")},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["plans"][0]["name"] == "xor_repeating"
    row = next(row for row in body["results"] if row["strategy"] == "xor_repeating")
    assert row["ok"] is True
    assert row["params"]["keylen"] == 7  # the primitive period through the route too
    assert row["flag"] == plaintext
    assert "lattice" not in body["classification"]["families"]
    assert "prng" not in body["classification"]["families"]


def test_analyze_route_keeps_the_rsa_family_above_the_classical_rows(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, rsa_wrap: dict
) -> None:
    # The cross-group ranking from 31-01's table holds with the classical
    # rows added: an RSA handout still ranks the RSA family first and the
    # classical rows do not appear at all (its 19 letters and printable
    # bytes stay under the classical gates).
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": rsa_wrap["text"]})
    assert r.status_code == 200
    names = [p["name"] for p in r.json()["plans"]]
    assert names[0] == "wiener"
    assert "rsa_small_e" in names[:2]
    assert all(n not in ("caesar", "xor_single", "vigenere", "xor_repeating") for n in names)


def test_analyze_route_no_signal_input_executes_the_fallback_pair_as_real_rows(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A no-signal input plans the cheap fallback pair, and since 31-02
    # both names are registered, run_plans executes them as two honest
    # strategy runs (real results or honest refusals, never
    # 'not registered').
    text = "qwertyuiopasdfghjklzxcvbnm" * 3
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r.status_code == 200
    body = r.json()
    assert [(p["name"], p["score"]) for p in body["plans"]] == [
        ("xor_single", 30),
        ("caesar", 25),
    ]
    by_name = {row["strategy"]: row for row in body["results"]}
    assert set(by_name) == {"xor_single", "caesar"}
    for row in body["results"]:
        assert "not registered" not in row["detail"]
    assert by_name["xor_single"]["ok"] is False
    assert by_name["xor_single"]["flag"] is None
    assert by_name["caesar"]["ok"] is False
    assert "no shift decrypts to English-scored text" in by_name["caesar"]["detail"]


def test_analyze_route_ranks_common_modulus_first_and_recovers_m_verified(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The RSA-family classification integration proof (the 31-02 pattern):
    # two same-N handouts pasted through the real route rank common_modulus
    # 88 first, recover m byte-exact through the signed-egcd attack, and
    # grade verified under a flags pattern, row set identical without.
    text, expected = _make_rsa_common_modulus()
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": text, "flag_pattern": "^flag\\{[a-z0-9_]+\\}$"})
    assert r.status_code == 200
    body = r.json()
    assert body["plans"][0]["name"] == "common_modulus"
    assert body["plans"][0]["score"] == 88
    row = next(row for row in body["results"] if row["strategy"] == "common_modulus")
    assert row["ok"] is True
    assert row["params"]["m"] == str(expected["m"])
    assert row["flag"] == expected["plaintext"]
    assert row["confidence"] == "verified"
    r2 = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r2.status_code == 200
    body2 = r2.json()
    assert [p["name"] for p in body2["plans"]] == [p["name"] for p in body["plans"]]
    row2 = next(row for row in body2["results"] if row["strategy"] == "common_modulus")
    assert row2["confidence"] == "shape-only"
    assert (row2["ok"], row2["detail"], row2["params"]) == (row["ok"], row["detail"], row["params"])


def test_analyze_route_factor_target_reports_its_method(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A factor handout pasted through the route ranks factor_small and the
    # recovered params name the method that won, the recovered-parameters
    # display is honest about which rung factored the modulus.
    text, expected = _make_fermat_target()
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    r = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r.status_code == 200
    body = r.json()
    assert body["plans"][0]["name"] == "factor_small"
    row = next(row for row in body["results"] if row["strategy"] == "factor_small")
    assert row["ok"] is True
    assert row["params"]["method"] == "fermat"
    assert row["params"]["p"] * row["params"]["q"] == expected["n"]
