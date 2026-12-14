"""Writeup rendering and CWE DB lookup/caching."""

from __future__ import annotations


def test_generate_writeup_renders_a_successful_script_based_solve():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/ret2win",
        "success": True,
        "flag": "flag{ret2win}",
        "strategy": "ret2win",
        "seconds": 1.4,
        "proof": "from pwn import *\np = process('./ret2win')\np.sendline(b'A' * 40)\n",
        "attempts": [
            {"strategy": "ret2win", "ok": True, "detail": "win=win@0x401176", "flag": "flag{ret2win}"},
        ],
        "notes": "",
        "recon": {
            "arch": "x86_64",
            "bits": 64,
            "format": "ELF",
            "protections": {"nx": "enabled", "pie": "disabled"},
            "plans": [{"name": "ret2win", "score": 80, "why": "win-style function + overflow sink"}],
        },
    }
    md = generate_writeup(result)
    assert md.startswith("# ret2win: autopwn writeup\n")
    assert "`flag{ret2win}`" in md
    assert "Winning strategy: `ret2win`" in md
    assert "x86_64 64-bit ELF" in md
    assert "nx enabled" in md
    assert "win-style function + overflow sink" in md
    assert "```python" in md and "p.sendline" in md
    assert "| 1 | ret2win | ✓ flag |" in md
    assert "Vulnerability class: stack buffer overflow (ret2win)" in md


def test_generate_writeup_omits_vuln_class_for_an_unknown_strategy():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/mystery",
        "success": True,
        "flag": "flag{x}",
        "strategy": "some_future_strategy",
        "seconds": 0.1,
        "proof": "",
        "attempts": [],
        "recon": {},
    }
    md = generate_writeup(result)
    assert "Vulnerability class" not in md


def test_generate_writeup_appends_real_cwe_data_when_available(monkeypatch):
    from triage_web.autopwn import cwe_db
    from triage_web.autopwn.writeup import generate_writeup

    def _fake_get_json(url, timeout):
        assert url.endswith("/416")
        return {
            "Weaknesses": [
                {
                    "ID": "416",
                    "Name": "Use After Free",
                    "Description": "desc",
                    "PotentialMitigations": [{"Description": "Clear the pointer after free()."}],
                }
            ]
        }

    monkeypatch.setattr(cwe_db, "_get_json", _fake_get_json)
    result = {
        "path": "/ctf/samples/uaf_service",
        "success": True,
        "flag": "flag{uaf}",
        "strategy": "uaf",
        "seconds": 0.5,
        "proof": "",
        "attempts": [],
        "recon": {"plans": [{"name": "uaf", "why": "dangling callback"}]},
    }
    md = generate_writeup(result)
    assert "CWE-416: Use After Free" in md
    assert "Clear the pointer after free()." in md


def test_generate_writeup_falls_back_to_static_text_when_cwe_lookup_fails():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/uaf_service",
        "success": True,
        "flag": "flag{uaf}",
        "strategy": "uaf",
        "seconds": 0.5,
        "proof": "",
        "attempts": [],
        "recon": {"plans": [{"name": "uaf", "why": "dangling callback"}]},
    }
    md = generate_writeup(result)
    assert "Vulnerability class: use-after-free (dangling callback)" in md
    assert "CWE-416" not in md


def test_cwe_db_lookup_caches_and_reuses_within_ttl(tmp_path, monkeypatch):
    from triage_web.autopwn import cwe_db

    calls = []

    def _fake_get_json(url, timeout):
        calls.append(url)
        return {"Weaknesses": [{"ID": "121", "Name": "Stack-based Buffer Overflow", "Description": "d"}]}

    monkeypatch.setattr(cwe_db, "_get_json", _fake_get_json)
    cache_path = tmp_path / "cwe.json"

    first = cwe_db.lookup("121", cache_path=cache_path)
    second = cwe_db.lookup("121", cache_path=cache_path)
    assert first.name == second.name == "Stack-based Buffer Overflow"
    assert len(calls) == 1


def test_cwe_db_lookup_refreshes_once_the_cache_is_stale(tmp_path, monkeypatch):
    from triage_web.autopwn import cwe_db

    calls = []

    def _fake_get_json(url, timeout):
        calls.append(url)
        return {"Weaknesses": [{"ID": "134", "Name": "Format String", "Description": "d"}]}

    monkeypatch.setattr(cwe_db, "_get_json", _fake_get_json)
    cache_path = tmp_path / "cwe.json"
    cwe_db.lookup("134", cache_path=cache_path)
    assert len(calls) == 1

    monkeypatch.setattr(cwe_db, "_stale", lambda ts, ttl_days: True)
    cwe_db.lookup("134", cache_path=cache_path)
    assert len(calls) == 2


def test_cwe_db_lookup_falls_back_to_stale_cache_when_offline(tmp_path, monkeypatch):
    from triage_web.autopwn import cwe_db

    def _ok(url, timeout):
        return {"Weaknesses": [{"ID": "798", "Name": "Hard-coded Credentials", "Description": "d"}]}

    monkeypatch.setattr(cwe_db, "_get_json", _ok)
    cache_path = tmp_path / "cwe.json"
    cwe_db.lookup("798", cache_path=cache_path)

    def _offline(url, timeout):
        raise OSError("offline")

    monkeypatch.setattr(cwe_db, "_get_json", _offline)
    monkeypatch.setattr(cwe_db, "_stale", lambda ts, ttl_days: True)
    result = cwe_db.lookup("798", cache_path=cache_path)
    assert result.name == "Hard-coded Credentials"


def test_cwe_db_lookup_returns_none_without_network_or_cache(tmp_path):
    from triage_web.autopwn import cwe_db

    assert cwe_db.lookup("999", cache_path=tmp_path / "cwe.json", allow_network=False) is None


def test_generate_writeup_explains_how_the_flag_was_found_without_a_script():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/keygate",
        "success": True,
        "flag": "flag{keygate}",
        "strategy": "keygen",
        "seconds": 0.3,
        "proof": "key='deadbeef' -> win @ 0x401176",
        "attempts": [],
        "recon": {},
    }
    md = generate_writeup(result)
    assert "## Evidence" in md
    assert "## Exploit" not in md
    assert "```python" not in md
    assert "key='deadbeef'" in md


def test_generate_writeup_describes_the_decoded_image_for_smc():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/packed",
        "success": True,
        "flag": "flag{unwrapped}",
        "strategy": "smc",
        "seconds": 0.5,
        "proof": "/ctf/triage_smc_abcdef.elf",
        "attempts": [],
        "recon": {},
    }
    md = generate_writeup(result)
    assert "## Decoded image" in md
    assert "## Exploit" not in md
    assert "statically decoded" in md
    assert "/ctf/triage_smc_abcdef.elf" in md


def test_generate_writeup_renders_a_no_flag_run():
    from triage_web.autopwn.writeup import generate_writeup

    result = {
        "path": "/ctf/samples/unsolved",
        "success": False,
        "flag": None,
        "strategy": None,
        "seconds": 12.0,
        "proof": "",
        "attempts": [{"strategy": "angr", "ok": False, "detail": "no success state reached", "flag": None}],
        "notes": "angr: no success state reached",
        "recon": {},
    }
    md = generate_writeup(result)
    assert "Solved: no" in md
    assert "`flag{" not in md
    assert "## Exploit" not in md
    assert "| 1 | angr | ✗ no flag |" in md
    assert "angr: no success state reached" in md


def test_default_writeup_path_sits_next_to_the_target():
    from triage_web.autopwn.writeup import default_writeup_path

    p = default_writeup_path({"path": "/ctf/samples/ret2win"})
    assert p.name == "ret2win-writeup.md"
    assert p.parent.name == "samples"
