"""Per-test session reset and FastAPI TestClient fixture for the pcap package."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from triage_web import server

# ---------------------------------------------------------------------------
# Route seam: mirror of tests/test_server_unit.py upload patterns
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _fresh_session(monkeypatch: pytest.MonkeyPatch):
    s = server.Session()
    monkeypatch.setattr(server, "_session", s)
    yield
    if s.loader is not None:
        s.loader.close()


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)
