from __future__ import annotations

from pathlib import Path

from triage_web.autopwn.strat_static_strings import solve_static_strings


def _bin(tmp_path: Path, data: bytes) -> str:
    p = tmp_path / "t.bin"
    p.write_bytes(data)
    return str(p)


def test_recovers_plain_flag_string(tmp_path: Path) -> None:
    path = _bin(tmp_path, b"ELFdummy\x00 Executing open(FLAG})...\x00flag{e25b8bdf}\x00")
    r = solve_static_strings(path)
    assert r.ok
    assert r.flag == "flag{e25b8bdf}"
    assert r.candidates == ["flag{e25b8bdf}"]


def test_prefers_hex_content_over_decoy(tmp_path: Path) -> None:
    data = b"flag{THisIsNotYourFlag:)}\x00later\x00flag{0f32826c}\x00"
    r = solve_static_strings(_bin(tmp_path, data))
    assert r.ok
    assert r.flag == "flag{0f32826c}"
    assert r.candidates == ["flag{THisIsNotYourFlag:)}", "flag{0f32826c}"]


def test_single_candidate_is_used_verbatim(tmp_path: Path) -> None:
    r = solve_static_strings(_bin(tmp_path, b"junk flag{not-hex-at-all} end"))
    assert r.ok
    assert r.flag == "flag{not-hex-at-all}"


def test_no_flag(tmp_path: Path) -> None:
    r = solve_static_strings(_bin(tmp_path, b"nothing to see here"))
    assert not r.ok
    assert r.flag is None
    assert r.candidates == []


def test_custom_pattern_without_braces_ranks_and_solves(tmp_path: Path) -> None:
    # Regression: _rank used to call .index("{") on brace-less candidates
    # matched by a custom flag pattern and crashed with ValueError.
    data = b"device\x00mediterranea-2026-client-v1:3338\x00/api/v1/catalog\x00"
    r = solve_static_strings(_bin(tmp_path, data), flag_pattern=r"[a-z0-9-]+:[0-9]{2,6}")
    assert r.ok
    assert r.flag == "mediterranea-2026-client-v1:3338"


def test_custom_flag_pattern(tmp_path: Path) -> None:
    r = solve_static_strings(_bin(tmp_path, b"CTF{abc123} flag{ignored}"), flag_pattern=r"CTF\{[^}]+\}")
    assert r.ok
    assert r.flag == "CTF{abc123}"


def test_recovers_flag_from_dword_array(tmp_path: Path) -> None:
    flag = b"flag{unu53d_v4r5_4r3_5711_c0mp1l3d}"
    data = b"\x00" * 0x20 + b"".join(bytes([c, 0, 0, 0]) for c in flag)
    r = solve_static_strings(_bin(tmp_path, data))
    assert r.ok
    assert r.flag == flag.decode()
    assert "word array" in r.reason


def test_recovers_flag_from_qword_array(tmp_path: Path) -> None:
    flag = b"flag{w0rd_4rr4y}"
    data = b"".join(bytes([c]) + b"\x00" * 7 for c in flag)
    r = solve_static_strings(_bin(tmp_path, data))
    assert r.ok
    assert r.flag == flag.decode()


def test_short_word_run_is_ignored(tmp_path: Path) -> None:
    data = b"".join(bytes([c, 0, 0, 0]) for c in b"flag{xy}")
    r = solve_static_strings(_bin(tmp_path, data))
    assert not r.ok
    assert r.candidates == []
