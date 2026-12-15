from __future__ import annotations

import json
import time
import urllib.request

from triage_web.autopwn import cwe_db


def test_save_cache_survives_an_unwritable_path(tmp_path, monkeypatch) -> None:
    blocked = tmp_path / "blocked.json"
    monkeypatch.setattr(
        cwe_db.Path,
        "write_text",
        lambda self, data, encoding=None: (_ for _ in ()).throw(OSError(13, "no")),
    )
    cwe_db._save_cache(blocked, {"entries": {}})
    assert not blocked.exists()


def test_get_json_reads_the_api_body(monkeypatch) -> None:
    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"Weaknesses": []}).encode()

    seen = {}

    def fake_urlopen(url, timeout):
        seen["url"] = url
        seen["timeout"] = timeout
        return FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    body = cwe_db._get_json("https://example.test/x", 3.5)
    assert body == {"Weaknesses": []}
    assert seen["url"] == "https://example.test/x"
    assert seen["timeout"] == 3.5


def test_lookup_falls_back_to_a_stale_entry_when_offline(tmp_path) -> None:
    path = tmp_path / "cwe.json"
    stale = {"ts": 0.0, "data": {"ID": "79", "Name": "XSS", "Description": "d"}}
    path.write_text(json.dumps({"entries": {"CWE-79": stale}}), encoding="utf-8")
    got = cwe_db.lookup("CWE-79", ttl_days=1.0, allow_network=False, cache_path=path)
    assert got is not None and got.id == "79" and got.name == "XSS"


def test_lookup_returns_none_without_an_entry_or_network(tmp_path) -> None:
    path = tmp_path / "empty.json"
    assert cwe_db.lookup("CWE-000", allow_network=False, cache_path=path) is None


def test_cache_path_honours_the_env_var(tmp_path, monkeypatch) -> None:
    env_path = tmp_path / "env-cache.json"
    monkeypatch.setenv("TRIAGE_CWE_CACHE", str(env_path))
    assert cwe_db._cache_path() == env_path


def test_lookup_serves_a_fresh_cached_entry(tmp_path) -> None:
    path = tmp_path / "fresh.json"
    fresh = {"ts": time.time(), "data": {"ID": "120", "Name": "BOF", "Description": "overflow"}}
    path.write_text(json.dumps({"entries": {"CWE-120": fresh}}), encoding="utf-8")
    got = cwe_db.lookup("CWE-120", cache_path=path)
    assert got is not None and got.id == "120"


def test_lookup_fetches_and_caches_from_the_network(tmp_path, monkeypatch) -> None:
    path = tmp_path / "net.json"
    body = {
        "Weaknesses": [
            {
                "ID": "89",
                "Name": "SQLi",
                "Description": "inject",
                "PotentialMitigations": [{"Description": "use params"}],
            }
        ]
    }
    monkeypatch.setattr(cwe_db, "_get_json", lambda url, timeout: body)
    got = cwe_db.lookup("CWE-89", cache_path=path)
    assert got is not None and got.id == "89" and got.mitigations == ("use params",)
    cached = json.loads(path.read_text(encoding="utf-8"))
    assert "CWE-89" in cached["entries"]


def test_lookup_ignores_a_failing_network(tmp_path, monkeypatch) -> None:
    path = tmp_path / "fail.json"

    def boom(url, timeout):
        raise OSError("down")

    monkeypatch.setattr(cwe_db, "_get_json", boom)
    assert cwe_db.lookup("CWE-1", cache_path=path) is None
