"""Phase 42: crypto-table recognition tests (AES S-box / T-tables / credentials).

All fixtures are synthetic byte blobs: the well-known AES constants and
structurally-valid T-table words are generated from triage_web.knowledge, so
no binaries are shipped here. The samples/ sweep asserts zero false positives.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from triage_web import analysis
from triage_web.knowledge import (
    AES_INV_SBOX,
    AES_SBOX,
    CREDENTIAL_PATTERN,
    VALID_TTABLE_WORDS,
    gf_mul,
)
from triage_web.loader import BinaryLoader

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

VADDR = 0x400000


class _FakeLoader:
    def __init__(self, sections=(), raw=b""):
        self._sections = list(sections)
        self._raw = raw

    def get_sections(self):
        return self._sections


def _rdata(raw: bytes, vaddr: int = VADDR) -> list[dict]:
    return [{"name": ".rdata", "vaddr": vaddr, "size": len(raw), "offset": 0}]


def _te_word(s: int) -> bytes:
    # canonical Te0 LE byte order: [3s, s, s, 2s]
    return bytes((gf_mul(s, 3), s, s, gf_mul(s, 2)))


def _te_table(shift: int) -> bytes:
    # a distinct, structurally valid 1KB Te0-style table
    return b"".join(_te_word(AES_SBOX[(x ^ shift) & 0xFF]) for x in range(256))


# --- generated AES constants are exact ---------------------------------------


def test_analysis_aes_tables_generated_are_exact() -> None:
    assert AES_SBOX[:16].hex() == "637c777bf26b6fc53001672bfed7ab76"
    assert AES_INV_SBOX[:16].hex() == "52096ad53036a538bf40a39e81f3d7fb"
    assert sorted(AES_SBOX) == list(range(256))  # bijection
    assert all(AES_SBOX[AES_INV_SBOX[i]] == i for i in range(256))


def test_analysis_ttable_word_set_holds_canonical_entries() -> None:
    # Te0[0] and Td0[0] in little-endian byte order
    assert bytes((0xA5, 0x63, 0x63, 0xC6)) in VALID_TTABLE_WORDS
    assert bytes((0x51, 0xF4, 0xA7, 0x50)) in VALID_TTABLE_WORDS
    assert bytes((0x00, 0x00, 0x00, 0x00)) in VALID_TTABLE_WORDS
    assert bytes((0x01, 0x02, 0x03, 0x04)) not in VALID_TTABLE_WORDS


# --- S-box / inverse S-box detection -----------------------------------------


def test_analysis_finds_sbox_constants() -> None:
    blob = b"\x11" * 0x100 + AES_SBOX + b"\x22" * 0x10 + AES_INV_SBOX
    rows = analysis.find_crypto_tables(_FakeLoader(_rdata(blob), blob))
    sbox_rows = [r for r in rows if r["name"] == "AES S-box"]
    inv_rows = [r for r in rows if r["name"] == "AES inverse S-box"]
    assert len(sbox_rows) == 1 and len(inv_rows) == 1
    assert sbox_rows[0]["title"] == "AES S-box at 0x400100"
    assert inv_rows[0]["title"] == "AES inverse S-box at 0x400210"
    for row in rows:
        assert row["kind"] == "crypto_table"
        assert row["severity"] == "LOW"
        assert row["section"] == ".rdata"


def test_analysis_caps_sbox_rows() -> None:
    blob = AES_SBOX * 9  # 9 adjacent copies
    rows = analysis.find_crypto_tables(_FakeLoader(_rdata(blob), blob))
    assert len([r for r in rows if r["name"] == "AES S-box"]) == 8


# --- white-box threshold ------------------------------------------------------


def test_analysis_whitebox_threshold_9_tables_is_plain_family() -> None:
    blob = b"\x90" * 16 + b"".join(_te_table(i) for i in range(9))
    rows = analysis.find_crypto_tables(_FakeLoader(_rdata(blob), blob))
    assert [r["kind"] for r in rows] == ["ttable_family"]
    row = rows[0]
    assert row["title"] == "AES T-table family: 9 tables at 0x400010"
    assert row["severity"] == "LOW" and row["table_count"] == 9


def test_analysis_whitebox_threshold_11_tables_is_whitebox() -> None:
    blob = b"\x90" * 16 + b"".join(_te_table(i) for i in range(11))
    rows = analysis.find_crypto_tables(_FakeLoader(_rdata(blob), blob))
    assert [r["kind"] for r in rows] == ["whitebox_aes"]
    row = rows[0]
    assert row["title"] == "white-box AES candidate: 11 round tables at 0x400010"
    assert row["severity"] == "HIGH" and row["table_count"] == 11
    assert "SideChannelMarvels/Phoenix" in row["detail"]
    assert "SideChannelMarvels/Dust" in row["detail"]


def test_analysis_rejects_zero_padding_tables() -> None:
    # the all-zero word is a valid T-table word; distinctness must reject padding
    blob = b"\x00" * 8192
    assert analysis.find_crypto_tables(_FakeLoader(_rdata(blob), blob)) == []


# --- honest degradation -------------------------------------------------------


def test_analysis_no_data_sections_yields_no_rows() -> None:
    text = {"name": ".text", "vaddr": VADDR, "size": 0x100, "offset": 0}
    blob = b"\x90" * 4 + b"".join(_te_table(i) for i in range(12))
    ldr = _FakeLoader([text], blob)
    assert analysis.find_crypto_tables(ldr) == []
    assert analysis.find_hardcoded_credentials(ldr) == []


def test_analysis_skips_unbacked_or_empty_sections() -> None:
    blob = AES_SBOX
    for sec in (
        {"name": ".data", "vaddr": VADDR, "size": 0x100, "offset": -1},  # no file backing
        {"name": ".bss", "vaddr": VADDR, "size": 0, "offset": 0},
    ):
        assert analysis.find_crypto_tables(_FakeLoader([sec], blob)) == []


# --- hardcoded credentials ----------------------------------------------------


def test_analysis_credential_pattern_variants() -> None:
    assert CREDENTIAL_PATTERN.search(b"mediterranea-2026-client-v1:3338")
    assert CREDENTIAL_PATTERN.search(b"Device_ID-7:8080").group(1) == b"Device_ID-7:8080"
    assert CREDENTIAL_PATTERN.search(b"abc:123") is None  # too few digits
    assert CREDENTIAL_PATTERN.search(b"abc:12345678") is None  # longer digit run
    assert CREDENTIAL_PATTERN.search(b"https://localhost:8080/x") is None  # URL host
    assert CREDENTIAL_PATTERN.search(b"https://api.example.com:8443/v1/") is None


def test_analysis_finds_hardcoded_credential_with_adjacency() -> None:
    blob = b"mediterranea-2026-client-v1:3338\x00\x00licensetostream\x00login failed\x00"
    rows = analysis.find_hardcoded_credentials(_FakeLoader(_rdata(blob), blob))
    assert len(rows) == 1
    row = rows[0]
    assert row["kind"] == "hardcoded_credential"
    assert row["severity"] == "HIGH"
    assert row["match"] == "mediterranea-2026-client-v1:3338"
    assert row["address"] == "0x400000"
    assert set(row["keywords"]) == {"client", "license", "login"}
    assert "mediterranea-2026-client-v1:3338" in row["title"]


def test_analysis_credential_requires_adjacency() -> None:
    blob = b"appcred-00:1234\x00nothing relevant around here\x00"
    assert analysis.find_hardcoded_credentials(_FakeLoader(_rdata(blob), blob)) == []


def test_analysis_credential_url_and_version_stay_quiet() -> None:
    blob = b"auth\x00https://api.example.com:8443/v1/\x00token\x00build 1.2.333 release\x00license check\x00"
    assert analysis.find_hardcoded_credentials(_FakeLoader(_rdata(blob), blob)) == []


def test_analysis_credentials_ranked_by_keyword_count() -> None:
    blob = b"appcred-00:1234\x00login\x00token\x00" + b"\x00" * 200 + b"appcred-01:5678\x00token\x00"
    rows = analysis.find_hardcoded_credentials(_FakeLoader(_rdata(blob), blob))
    assert [r["match"] for r in rows] == ["appcred-00:1234", "appcred-01:5678"]
    assert rows[0]["rank"] == 2 and rows[1]["rank"] == 1


def test_analysis_credentials_capped() -> None:
    units = [b"appcred-%02d:1234\x00token\x00" % i for i in range(70)]
    blob = b"".join(units)
    rows = analysis.find_hardcoded_credentials(_FakeLoader(_rdata(blob), blob))
    assert len(rows) == analysis._MAX_CREDENTIALS
    assert all(r["keywords"] == ["token"] for r in rows)


# --- zero false positives over the sample corpus ------------------------------


@pytest.mark.parametrize(
    "name",
    sorted(p.name for p in SAMPLES.iterdir() if p.is_file()),
)
def test_analysis_zero_false_positives_on_samples(name: str) -> None:
    path = SAMPLES / name
    try:
        ldr = BinaryLoader(str(path))
    except Exception:
        pytest.skip(f"{name} is not a loadable binary")
    try:
        assert analysis.find_crypto_tables(ldr) == []
        assert analysis.find_hardcoded_credentials(ldr) == []
    finally:
        ldr.close()
