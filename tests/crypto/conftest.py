"""RSA handout fixtures (module-scoped) plus session/client fixtures for crypto routes."""

from __future__ import annotations

import pytest
from _crypto_helpers import _make_rsa_small_e
from fastapi.testclient import TestClient

from triage_web import server


@pytest.fixture(scope="module")
def rsa_no_wrap() -> dict:
    _text, expected = _make_rsa_small_e(wrap=False)
    expected["text"] = _text
    return expected


@pytest.fixture(scope="module")
def rsa_wrap() -> dict:
    _text, expected = _make_rsa_small_e(wrap=True)
    expected["text"] = _text
    return expected


@pytest.fixture(autouse=True)
def _fresh_session(monkeypatch: pytest.MonkeyPatch) -> None:
    # Session hermeticity (the test_server_unit shape): the module-global
    # Session carries loaded binaries across tests, every test here gets
    # a fresh one so route behavior (and the detector test) never sees a
    # foreign loader.
    s = server.Session()
    monkeypatch.setattr(server, "_session", s)
    yield
    if s.loader is not None:
        s.loader.close()


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)
