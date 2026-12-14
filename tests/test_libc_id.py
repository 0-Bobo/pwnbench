import json
import time
import urllib.request
from pathlib import Path

from triage_web.autopwn import libc_id as L


class _FakeResp:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_cache_path_honours_env(monkeypatch, tmp_path):
    monkeypatch.setenv("TRIAGE_LIBC_CACHE", str(tmp_path / "custom.json"))
    assert L._cache_path() == tmp_path / "custom.json"


def test_cache_path_defaults_to_home(monkeypatch):
    monkeypatch.delenv("TRIAGE_LIBC_CACHE", raising=False)
    assert L._cache_path() == Path.home() / ".triage" / "libc_cache.json"


def test_load_cache_missing_file_yields_empty_skeleton(tmp_path):
    assert L._load_cache(tmp_path / "absent.json") == {"signatures": {}, "builds": {}}


def test_load_cache_garbage_file_yields_empty_skeleton(tmp_path):
    p = tmp_path / "cache.json"
    p.write_text("<not json>", encoding="utf-8")
    assert L._load_cache(p) == {"signatures": {}, "builds": {}}


def test_load_cache_keeps_existing_sections(tmp_path):
    p = tmp_path / "cache.json"
    p.write_text(json.dumps({"signatures": {"sig": {"ids": ["g"]}}}), encoding="utf-8")
    data = L._load_cache(p)
    assert data["signatures"] == {"sig": {"ids": ["g"]}}
    assert data["builds"] == {}


def test_save_cache_roundtrip(tmp_path):
    p = tmp_path / "sub" / "cache.json"
    L._save_cache(p, {"signatures": {"s": 1}})
    assert json.loads(p.read_text(encoding="utf-8")) == {"signatures": {"s": 1}}


def test_save_cache_swallows_oserror(tmp_path):
    L._save_cache(tmp_path / ("n" * 300), {"signatures": {}})
    assert L._load_cache(tmp_path / ("n" * 300)) == {"signatures": {}, "builds": {}}


def test_offset3_masks_low_twelve_bits():
    assert L._offset3(0xF7A00123) == "123"
    assert L._offset3(0x0) == "000"


def test_signature_is_sorted_name_offset_pairs():
    assert L._signature({"puts": 0xF7A00123, "gets": 0xF7B00456}) == "gets:456,puts:123"


def test_stale_compares_age_against_ttl():
    assert L._stale(time.time() - 8 * 86400, 7.0) is True
    assert L._stale(time.time(), 7.0) is False


def test_post_json_posts_json_body_and_decodes_response(monkeypatch):
    seen = {}

    def fake_urlopen(req, timeout):
        seen["url"] = req.full_url
        seen["body"] = json.loads(req.data.decode())
        seen["method"] = req.get_method()
        seen["timeout"] = timeout
        return _FakeResp(b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    assert L._post_json("https://example.test/api", {"symbols": {"puts": "123"}}, 5.0) == {"ok": True}
    assert seen["url"] == "https://example.test/api"
    assert seen["body"] == {"symbols": {"puts": "123"}}
    assert seen["method"] == "POST"
    assert seen["timeout"] == 5.0


def test_identify_rejects_empty_leaks(tmp_path):
    assert L.identify({}, cache_path=tmp_path / "c.json") is None


def test_identify_offline_without_cache_returns_none(tmp_path):
    assert L.identify({"puts": 0xF7A00123}, allow_network=False, cache_path=tmp_path / "c.json") is None


def test_identify_offline_ambiguous_signature_lists_candidates(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(
        json.dumps({"signatures": {"puts:123": {"ids": ["glibc-a", "glibc-b"], "ts": time.time()}}, "builds": {}}),
        encoding="utf-8",
    )
    match = L.identify({"puts": 0xF7A00123}, allow_network=False, cache_path=p)
    assert match is not None
    assert match.ambiguous
    assert match.id is None
    assert match.candidates == ("glibc-a", "glibc-b")


def test_identify_offline_hit_uses_cached_build(tmp_path):
    p = tmp_path / "c.json"
    now = time.time()
    p.write_text(
        json.dumps(
            {
                "signatures": {"puts:123": {"ids": ["glibc-a"], "ts": now}},
                "builds": {
                    "glibc-a": {
                        "symbols": {"puts": 0x123, "system": 0x50, "execve": 0x9, "str_bin_sh": 0x1A},
                        "download_url": "https://files.test/glibc-a.so",
                        "ts": now,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    match = L.identify({"puts": 0xF7A00123}, allow_network=False, cache_path=p)
    assert match is not None
    assert match.id == "glibc-a"
    assert match.symbols["puts"] == 0x123
    assert match.download_url == "https://files.test/glibc-a.so"
    assert match.candidates == ("glibc-a",)


def test_identify_offline_without_build_reports_id_only(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(
        json.dumps({"signatures": {"puts:123": {"ids": ["glibc-a"], "ts": time.time()}}, "builds": {}}),
        encoding="utf-8",
    )
    match = L.identify({"puts": 0xF7A00123}, allow_network=False, cache_path=p)
    assert match is not None
    assert match.id == "glibc-a"
    assert match.symbols == {}
    assert match.download_url is None


def test_identify_network_find_then_libc_details(tmp_path, monkeypatch):
    calls = []

    def fake_post(url, body, timeout):
        calls.append(url)
        if url == L._FIND_URL:
            assert body == {"symbols": {"puts": "123"}}
            return [{"id": "glibc-b"}, {"id": "glibc-b"}, {"id": None}]
        assert url == f"{L._LIBC_URL}/glibc-b"
        assert sorted(body["symbols"]) == ["execve", "puts", "str_bin_sh", "system"]
        return {"symbols": {"puts": "123", "system": "50"}, "download_url": "https://files.test/b.so"}

    monkeypatch.setattr(L, "_post_json", fake_post)
    match = L.identify({"puts": 0xF7A00123}, cache_path=tmp_path / "c.json")
    assert match is not None
    assert match.id == "glibc-b"
    assert match.symbols == {"puts": 0x123, "system": 0x50}
    assert match.download_url == "https://files.test/b.so"
    assert calls == [L._FIND_URL, f"{L._LIBC_URL}/glibc-b"]
    saved = json.loads((tmp_path / "c.json").read_text(encoding="utf-8"))
    assert saved["signatures"]["puts:123"]["ids"] == ["glibc-b"]
    assert saved["builds"]["glibc-b"]["download_url"] == "https://files.test/b.so"


def test_identify_network_find_failure_falls_back_to_cache(tmp_path, monkeypatch):
    p = tmp_path / "c.json"
    p.write_text(
        json.dumps({"signatures": {"puts:123": {"ids": ["glibc-a"], "ts": time.time()}}, "builds": {}}),
        encoding="utf-8",
    )

    def boom(url, body, timeout):
        raise OSError("libc.rip unreachable")

    monkeypatch.setattr(L, "_post_json", boom)
    match = L.identify({"puts": 0xF7A00123}, cache_path=p)
    assert match is not None
    assert match.id == "glibc-a"
    assert match.symbols == {}


def test_identify_network_offline_without_any_data_returns_none(tmp_path, monkeypatch):
    def boom(url, body, timeout):
        raise OSError("libc.rip unreachable")

    monkeypatch.setattr(L, "_post_json", boom)
    assert L.identify({"puts": 0xF7A00123}, cache_path=tmp_path / "c.json") is None


def test_identify_stale_signature_refreshes_over_network(tmp_path, monkeypatch):
    p = tmp_path / "c.json"
    p.write_text(
        json.dumps({"signatures": {"puts:123": {"ids": ["glibc-old"], "ts": 0.0}}, "builds": {}}),
        encoding="utf-8",
    )

    def fake_post(url, body, timeout):
        assert url == L._FIND_URL
        return [{"id": "glibc-new"}]

    monkeypatch.setattr(L, "_post_json", fake_post)
    match = L.identify({"puts": 0xF7A00123}, ttl_days=7.0, cache_path=p)
    assert match is not None
    assert match.id == "glibc-new"
    saved = json.loads(p.read_text(encoding="utf-8"))
    assert saved["signatures"]["puts:123"]["ids"] == ["glibc-new"]


def test_identify_stale_build_refreshes_symbols(tmp_path, monkeypatch):
    p = tmp_path / "c.json"
    p.write_text(
        json.dumps(
            {
                "signatures": {"puts:123": {"ids": ["glibc-a"], "ts": time.time()}},
                "builds": {"glibc-a": {"symbols": {}, "download_url": None, "ts": 0.0}},
            }
        ),
        encoding="utf-8",
    )

    def fake_post(url, body, timeout):
        assert url == f"{L._LIBC_URL}/glibc-a"
        return {"symbols": {"system": "50"}, "download_url": "https://files.test/a.so"}

    monkeypatch.setattr(L, "_post_json", fake_post)
    match = L.identify({"puts": 0xF7A00123}, want_symbols=("system",), cache_path=p)
    assert match is not None
    assert match.symbols == {"system": 0x50}
    assert match.download_url == "https://files.test/a.so"
    saved = json.loads(p.read_text(encoding="utf-8"))
    assert saved["builds"]["glibc-a"]["ts"] > 0
