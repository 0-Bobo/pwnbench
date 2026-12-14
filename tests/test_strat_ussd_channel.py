"""Phase 53 SS7 USSD covert-channel strategy tests (strat_ussd_channel).

Fixtures follow the tests/test_archives.py §R5 convention: everything is built
inline (no committed binary fixtures). The SS7 builder writes a real
Ethernet/IPv4/SCTP/M3UA/MTP3/TCAP stack so extract_ussd_events exercises its
actual chunk/TLV/BER walks, and the DEX builder writes real uleb128+MUTF-8
string data (NUL as C0 80) so the table gate compares exact pool bytes.

Sections: builders (mutf8/dex/zip/ss7/pcap) → cipher primitives → GSM 03.38 →
BER walk → USSD field gate → protocol parse → dex_pool MUTF-8 → table gate →
score pairing → honest failures → synthetic end-to-end → run glue → registry
wiring → real-pack integration (skipif missing).
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
from pathlib import Path

import pytest

from triage_web.autopwn import registry
from triage_web.autopwn import strat_ussd_channel as strat
from triage_web.autopwn.attempt import Attempt
from triage_web.autopwn.dex_pool import dex_strings
from triage_web.autopwn.registry import RunCtx, StaticView
from triage_web.pcap_codecs import gsm7_pack

# ---------------------------------------------------------------------------
# Builders: minimal real binary structure, built inline (§R5 convention)
# ---------------------------------------------------------------------------


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mutf8(text: str) -> bytes:
    out = bytearray()
    for ch in text:
        cp = ord(ch)
        if cp == 0:
            out += b"\xc0\x80"  # MUTF-8 NUL
        elif cp < 0x80:
            out.append(cp)
        elif cp < 0x800:
            out.append(0xC0 | (cp >> 6))
            out.append(0x80 | (cp & 0x3F))
        elif cp < 0x10000:
            out.append(0xE0 | (cp >> 12))
            out.append(0x80 | ((cp >> 6) & 0x3F))
            out.append(0x80 | (cp & 0x3F))
        else:
            cp -= 0x10000
            for unit in (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)):
                out.append(0xE0 | (unit >> 12))
                out.append(0x80 | ((unit >> 6) & 0x3F))
                out.append(0x80 | (unit & 0x3F))
    return bytes(out)


def _dex_bytes(strings: list[str]) -> bytes:
    """Minimal but real DEX: header with string_ids table + string_data blob."""
    blob = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(0x70 + 4 * len(strings) + len(blob))
        blob += _uleb(len(s.encode("utf-16-le")) // 2) + _mutf8(s) + b"\x00"
    data = bytearray(b"dex\n035\x00" + b"\x00" * (0x70 - 8))
    data += b"".join(struct.pack("<I", off) for off in offsets)
    data += blob
    struct.pack_into("<I", data, 0x20, len(data))  # file size
    struct.pack_into("<I", data, 0x38, len(strings))  # string_ids_size
    struct.pack_into("<I", data, 0x3C, 0x70)  # string_ids_off
    return bytes(data)


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _tcap_ussd(ussd_gsm7: bytes) -> bytes:
    """TCAP SEQUENCE wrapping { dcs OCTET STRING(0x0f), string OCTET STRING }."""
    inner = b"\x04\x01\x0f" + bytes([0x04, len(ussd_gsm7)]) + ussd_gsm7
    return b"\x62" + bytes([len(inner)]) + inner


def _m3ua(mtp3: bytes) -> bytes:
    param = b"\x02\x10" + struct.pack(">H", 4 + len(mtp3) + 8) + b"\x00" * 8 + mtp3
    if len(param) % 4:
        param += b"\x00" * (4 - len(param) % 4)
    msg = bytes([1, 0, 1, 1]) + struct.pack(">I", 8 + len(param)) + param
    return msg


def _sctp_packet(src: str, m3ua_msg: bytes) -> bytes:
    src_bytes = bytes(int(x) for x in src.split("."))
    ip = (
        b"\x45\x00"
        + struct.pack(">H", 20 + 12 + 16 + len(m3ua_msg))
        + b"\x00\x01\x00\x00\x40\x84\x00\x00"
        + src_bytes
        + bytes([10, 42, 12, 22])
    )
    sctp = struct.pack(">HHII", 2905, 2905, 0, 0)  # ports, vtag, checksum
    chunk_len = 16 + len(m3ua_msg)
    sctp += bytes([0, 3]) + struct.pack(">H", chunk_len) + struct.pack(">IHHI", 0, 0, 0, 0)
    sctp += m3ua_msg
    return b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip + sctp


def _pcap_bytes(pkts: list[tuple[float, bytes]]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, pkt in pkts:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(pkt), len(pkt)) + pkt
    return bytes(out)


def _ussd_pcap(frames: list[tuple[float, str, str]]) -> bytes:
    """[(ts, src_ip, ussd_text)] -> pcap with SCTP/M3UA MAP USSD frames."""

    def _frame(ts: float, ip: str, text: str) -> tuple[float, bytes]:
        mtp3 = b"\x03\x00\x00\x00\x00" + b"\x09\x0a" + _tcap_ussd(gsm7_pack(text))
        return (ts, _sctp_packet(ip, _m3ua(mtp3)))

    return _pcap_bytes([_frame(ts, ip, text) for ts, ip, text in frames])


def _quiet_pcap() -> bytes:
    """One UDP packet: no SCTP, so no USSD events."""
    ip = (
        b"\x45\x00"
        + struct.pack(">H", 20 + 9)
        + b"\x00\x01\x00\x00\x40\x11\x00\x00"
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    pkt = b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip + b"\x30\x39\x30\x3a\x00\x09\x00\x00"
    return _pcap_bytes([(1.0, pkt)])


def _view(path: str = "", companions: dict[str, str] | None = None) -> StaticView:
    return StaticView(
        path=path,
        fmt="Unknown",
        arch="",
        bits=0,
        imports=frozenset(),
        func_names=frozenset(),
        strings_lc="",
        wins=(),
        smc_reason=None,
        companions=companions or {},
    )


def _apk_zip(dex: bytes) -> bytes:
    return _zip_bytes({"AndroidManifest.xml": b"\x03\x00", "classes.dex": dex})


# ---------------------------------------------------------------------------
# Cipher primitives (ported reference solver)
# ---------------------------------------------------------------------------


def test_table_shape():
    assert len(strat.TABLE) == 10
    assert all(len(r) == 10 for r in strat.TABLE)


def test_cipher_encrypt_decrypt_inverse():
    digits = "9876012345" * 3
    key = "1241806955"
    assert strat.decrypt(strat.encrypt(digits, key), key) == digits


def test_table_roundtrip_printable_cells():
    checked = 0
    for row in strat.TABLE:
        for ch in row:
            if ch == "\x00":
                continue
            assert strat.decode_pairs(strat.encode_char(ch)) == ch
            checked += 1
    assert checked == 100 - 4  # 96 real cells, 4 NUL fillers


def test_text_score_penalizes_nul():
    assert strat.text_score("ciao 42") > strat.text_score("ciao\x0042")


# ---------------------------------------------------------------------------
# GSM 03.38 + BER + USSD field gate
# ---------------------------------------------------------------------------


def test_gsm7_roundtrip_via_pcap_codecs():
    text = "Salute *147*1*1357924680# {~[}]^"
    assert strat.gsm7_text(gsm7_pack(text)) == text


def test_rec_fields_short_long_and_multipart_tags():
    fields = strat.rec_fields(b"\x30\x05\x04\x03abc")
    assert fields == [(0x04, b"abc")]
    # long-form length (0x82 = 2 length bytes) parses on a normal tag;
    # indeterminate length (0x80) is skipped without crashing
    payload = b"r" * 200
    assert strat.rec_fields(b"\x04\x82\x00\xc8" + payload) == [(0x04, payload)]
    # indeterminate length (0x80) degrades to an empty leaf (harmless downstream)
    assert strat.rec_fields(b"\x04\x80" + b"\xff" * 5) == [(0x04, b"")]


def test_ussd_from_fields_gate():
    assert strat.ussd_from_fields([(0x04, b"\x0f"), (0x04, b"\x31\x9f")]) == b"\x31\x9f"
    assert strat.ussd_from_fields([(0x04, b"\x15"), (0x04, b"\x31\x9f")]) is None  # wrong DCS
    assert strat.ussd_from_fields([(0x04, b"\x0f")]) is None  # no string field
    assert strat.ussd_from_fields([(0x04, b"\x0f"), (0x04, b"\x31")]) is None  # string too short


# ---------------------------------------------------------------------------
# Protocol parse
# ---------------------------------------------------------------------------


def test_parse_protocol_frames():
    events = [
        (1.0, 1, "10.42.11.21", "*147*1*1357924680#"),
        (2.0, 2, "10.42.11.21", "*147*2*42*1*2*0123456789#"),
        (3.0, 3, "10.42.99.99", "*147*2*7*1*1*55555#"),  # unknown IP -> literal
        (4.0, 4, "10.42.11.21", "hello world"),  # not protocol
    ]
    rekeys, data = strat.parse_protocol(events)
    assert rekeys["SIM-A"] == [(1.0, 1, "1357924680")]
    assert data["SIM-A"] == [(2.0, 2, "42", 1, 2, "0123456789")]
    assert data["10.42.99.99"] == [(3.0, 3, "7", 1, 1, "55555")]


# ---------------------------------------------------------------------------
# dex_pool MUTF-8 + table gate
# ---------------------------------------------------------------------------


def test_dex_strings_exact_mutf8():
    want = ["Lfoo/bar;", strat.TABLE[1], "h\u00e9llo\u20ac", "\U0001f600"]
    got = dex_strings(_dex_bytes(want))
    assert got == want  # NUL cell survives (C0 80), astral char via surrogate pair


def test_dex_strings_rejects_non_dex():
    with pytest.raises(ValueError):
        dex_strings(b"PK\x03\x04" + b"\x00" * 64)


def test_table_verified_gate():
    assert strat.table_verified(list(strat.TABLE))
    assert strat.table_verified([*strat.TABLE, "currentKey", "getInteger"])  # extras fine
    assert not strat.table_verified(list(strat.TABLE)[:9])  # a row missing
    rows = list(strat.TABLE)
    rows[3] = rows[3][:5] + "X" + rows[3][6:]  # one cell flipped
    assert not strat.table_verified(rows)


# ---------------------------------------------------------------------------
# Score pairing (plan gate)
# ---------------------------------------------------------------------------


def test_plan_score_pairs_pcap_with_apk(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    apk = tmp_path / "whispers.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(list(strat.TABLE))))

    v = _view(str(pcap), {"apk": str(apk)})
    scored = strat.plan_score(v)
    assert scored is not None
    score, why = scored
    assert score == 44
    assert "USSD" in why and "whispers.apk" in why

    # reverse direction: APK target, pcap companion
    v2 = _view(str(apk), {"pcap": str(pcap)})
    assert strat.plan_score(v2) is not None


def test_plan_score_requires_the_pair(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    elf = tmp_path / "chall.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 8)
    assert strat.plan_score(_view(str(pcap))) is None  # pcap alone
    assert strat.plan_score(_view(str(elf), {"data": str(elf)})) is None  # no pair
    assert strat.plan_score(_view(str(elf), {"pcap": str(pcap)})) is None  # no DEX side


# ---------------------------------------------------------------------------
# Honest failures
# ---------------------------------------------------------------------------


def test_run_fails_without_pair():
    att = strat.run_ussd_channel(RunCtx(path="whatever.bin", flag_pattern=None, remaining=10.0))
    assert isinstance(att, Attempt) and not att.ok
    assert "pcap plus an APK/DEX" in att.detail


def test_run_fails_honestly_on_foreign_dex(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(_ussd_pcap([(1.0, "10.42.11.21", "*147*1*1357924680#")]))
    apk = tmp_path / "foreign.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(["Lfoo/bar;", "short", "another str"])))
    att = strat.run_ussd_channel(
        RunCtx(path=str(pcap), flag_pattern=None, remaining=10.0, companions={"apk": str(apk)})
    )
    assert not att.ok
    assert "Polybius table rows not found" in att.detail


def test_run_fails_honestly_on_quiet_pcap(tmp_path: Path):
    pcap = tmp_path / "quiet.pcap"
    pcap.write_bytes(_quiet_pcap())
    apk = tmp_path / "whispers.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(list(strat.TABLE))))
    att = strat.run_ussd_channel(
        RunCtx(path=str(pcap), flag_pattern=None, remaining=10.0, companions={"apk": str(apk)})
    )
    assert not att.ok
    assert "no MAP USSD frames" in att.detail


def test_read_dex_bytes_sentinels(tmp_path: Path):
    dex = _dex_bytes(list(strat.TABLE))
    apk = tmp_path / "a.apk"
    apk.write_bytes(_zip_bytes({"AndroidManifest.xml": b"\x03", "classes2.dex": dex}))
    got, src = strat.read_dex_bytes(str(apk))
    assert got == dex and src == "classes2.dex"

    no_dex = tmp_path / "plain.zip"
    no_dex.write_bytes(_zip_bytes({"readme.txt": b"hi"}))
    got, src = strat.read_dex_bytes(str(no_dex))
    assert got is None and "no classes*.dex" in src


# ---------------------------------------------------------------------------
# Synthetic end-to-end (no pack artifacts needed)
# ---------------------------------------------------------------------------

_SYNTH_KEY = "1357924680"
_SYNTH_FLAG = "SMDCC{synthetic_t3st}"


def _synth_capture() -> bytes:
    plaintext = f"Codice 42: {_SYNTH_FLAG}"
    payload = strat.encrypt("".join(strat.encode_char(c) for c in plaintext), _SYNTH_KEY)
    return _ussd_pcap(
        [
            (1.0, "10.42.11.21", f"*147*1*{_SYNTH_KEY}#"),
            (2.0, "10.42.11.21", f"*147*2*7*1*1*{payload}#"),
        ]
    )


def test_synthetic_end_to_end(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(_synth_capture())
    apk = tmp_path / "whispers.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(list(strat.TABLE))))

    r = strat.solve_ussd_channel(str(pcap), str(apk))
    assert r.ok, r.reason
    assert r.flag == _SYNTH_FLAG
    assert r.roundtrip is True
    assert r.events == 2
    assert r.keys == [_SYNTH_KEY]
    assert any(_SYNTH_FLAG in t for _, _, _, t in r.messages)


# ---------------------------------------------------------------------------
# run glue + registry wiring
# ---------------------------------------------------------------------------


def test_run_glue_success_via_ctx(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(_synth_capture())
    apk = tmp_path / "whispers.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(list(strat.TABLE))))

    # target = APK, companion = pcap (reverse direction) to exercise both sides
    att = strat.run_ussd_channel(
        RunCtx(path=str(apk), flag_pattern=None, remaining=30.0, companions={"pcap": str(pcap)})
    )
    assert att.ok and att.flag == _SYNTH_FLAG
    assert att.confidence == "solved"
    assert att.strategy == "ussd_channel"


def test_registry_appends_ussd_channel_last():
    names = [s.name for s in registry.STRATEGIES]
    assert names[-7] == "ussd_channel"  # appended before the Phase 56 tail, heap/pivot discipline
    assert names[-8] == "triton_concolic"
    assert names[-6] == "gs_vm"  # Phase 54 trails it
    assert names[-5] == "meda" and names[-4] == "medisplay"  # Phase 56 trail that
    assert names[-3] == "fmt_write" and names[-2] == "one_gadget" and names[-1] == "partial_overwrite"


def test_registry_shims_wire_module(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(_synth_capture())
    apk = tmp_path / "whispers.apk"
    apk.write_bytes(_apk_zip(_dex_bytes(list(strat.TABLE))))

    score = registry._score_ussd_channel(_view(str(pcap), {"apk": str(apk)}))
    assert score is not None and score[0] == 44
    att = registry._run_ussd_channel(
        RunCtx(path=str(pcap), flag_pattern=None, remaining=30.0, companions={"apk": str(apk)})
    )
    assert att.ok and att.flag == _SYNTH_FLAG


# ---------------------------------------------------------------------------
# Real-pack integration (skipped when the challenge pack is absent)
# ---------------------------------------------------------------------------

_PACK_DIR = Path(
    os.environ.get(
        "WHISPERS_PACK_DIR",
        r"C:\Users\root\Desktop\smd_cc_challenge_pack\smd-cc-pack\challenges\whispers",
    )
)
_PACK_FLAG = "SMDCC{ev3ryth1ng_c4n_b3_4_c0mm_a7df8999}"

_pack_ready = (_PACK_DIR / "capture.pcap").exists() and (_PACK_DIR / "whispers.apk").exists()


@pytest.mark.skipif(not _pack_ready, reason="whispers challenge pack not present")
def test_real_pack_integration():
    r = strat.solve_ussd_channel(str(_PACK_DIR / "capture.pcap"), str(_PACK_DIR / "whispers.apk"))
    assert r.ok, r.reason
    assert r.flag == _PACK_FLAG
    assert r.roundtrip is True
    assert any(_PACK_FLAG in t for _, _, _, t in r.messages)
