"""Autouse guards for the autopwn package: block real CWE DB network and stub evidence persistence."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_real_cwe_network(monkeypatch, tmp_path):
    from triage_web.autopwn import cwe_db

    def _blocked(url, timeout):
        raise OSError("network disabled in tests")

    monkeypatch.setattr(cwe_db, "_get_json", _blocked)
    monkeypatch.setattr(cwe_db, "_cache_path", lambda: tmp_path / "cwe_cache.json")
