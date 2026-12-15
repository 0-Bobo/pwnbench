"""Phase 39 (v1.6) tests: SCTP dissection/reassembly, codec plugins, and the
structural fallback (triage_web.pcap_codecs + the pcap.py scan layer).

Fixtures are synthesized in-test byte-by-byte (the test_pcap.py rule: no
committed binary fixtures). SCTP DATA chunks follow RFC 4960 §3.3.1 (type 0,
16-byte chunk+DATA header, 4-byte padded lengths); the MAP USSD/BCD
parameter shapes and the GSM 03.38 7-bit packing follow the SMD whispers
challenge; the structural fixtures follow the M3UA layout the signature
names (RFC 4666 §8.2). Protocol facts live in the dissectors/codecs, not
here: these tests pin the surface contracts."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from _pcap_helpers import eth_frame, ipv4_packet, make_pcap, tcp_segment, udp_segment

from triage_web import pcap, pcap_codecs

# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def sctp_data_chunk(tsn: int, sid: int, ssn: int, ppid: int, payload: bytes) -> bytes:
    """RFC 4960 §3.3.1 DATA chunk: type 0 + flags + length (incl. header),
    TSN/SID/SSN/PPID, payload: chunk length padded to a 4-byte boundary."""
    length = 16 + len(payload)
    chunk = struct.pack(">BBH", 0, 0x3, length) + struct.pack(">IHHI", tsn, sid, ssn, ppid) + payload
    return chunk + b"\x00" * (-len(chunk) % 4)


def sctp_packet(sport: int, dport: int, chunks: list[bytes], vtag: int = 0x5157) -> bytes:
    """RFC 4960 §3.1 common header: ports + verification tag + checksum."""
    return struct.pack(">HHII", sport, dport, vtag, 0) + b"".join(chunks)


def sctp_frame(sport: int, dport: int, chunks: list[bytes], src: str = "10.0.0.9", dst: str = "10.0.0.10") -> bytes:
    return eth_frame(0x0800, ipv4_packet(132, sctp_packet(sport, dport, chunks), src, dst))


def ussd_blob(text: str) -> bytes:
    """MAP USSD argument shape from the writeup: SEQUENCE wrapper, DCS
    octet-string (04 01 0f), USSD-String octet-string of packed septets."""
    packed = pcap_codecs.gsm7_pack(text)
    body = b"\x04\x01\x0f\x04" + bytes([len(packed)]) + packed
    return b"\x30" + bytes([len(body)]) + body


def bcd_address(raw: bytes) -> bytes:
    """MAP address parameter: BER-style tag 0x80 + short-form length + raw."""
    return b"\x80" + bytes([len(raw)]) + raw


def m3ua_like(tag: int, value: bytes) -> bytes:
    """RFC 4666 §8 TLV: u16BE tag + u16BE length INCLUDING the 4-byte header,
    padded to 4."""
    tlv = struct.pack(">HH", tag, 4 + len(value)) + value
    return tlv + b"\x00" * (-len(tlv) % 4)


def m3ua_message(fields: list[tuple[int, bytes]]) -> bytes:
    """M3UA common header (version 1, reserved, class 1 type 1) + message
    length + TLVs starting at byte 8, the layout the signature names."""
    body = b"".join(m3ua_like(tag, value) for tag, value in fields)
    return b"\x01\x00\x01\x01" + struct.pack(">I", 8 + len(body)) + body


def _capture(frames: list[bytes]) -> tuple[pcap.Capture, list]:
    capture = pcap.read_capture(make_pcap([(i, 0, frame) for i, frame in enumerate(frames)]))
    return capture, pcap.build_streams(capture)


# ---------------------------------------------------------------------------
# GSM 03.38 7-bit packing (pcap_codecs)
# ---------------------------------------------------------------------------


def test_gsm7_round_trip_over_alphabet_sample() -> None:
    text = "@\u00a3$0123456789: _?!abcXYZ"
    assert pcap_codecs.gsm7_unpack(pcap_codecs.gsm7_pack(text)) == text


def test_gsm7_pack_known_two_septet_vector() -> None:
    # 'a'=0x61 'b'=0x62: contiguous packing puts 0x61 | (0x62 << 7) into
    # octets 0x61, 0x31: the writeup's bit-walk, pinned by hand.
    assert pcap_codecs.gsm7_pack("ab") == b"\x61\x31"
    assert pcap_codecs.gsm7_unpack(b"\x61\x31") == "ab"


def test_gsm7_extension_table_round_trip() -> None:
    # Every char here lives behind the 0x1B escape slot, omitting the slot
    # shifts later chars by one (the writeup's §6 pitfall).
    text = "a{b}c^d~e[f]g\\h|i"
    assert pcap_codecs.gsm7_unpack(pcap_codecs.gsm7_pack(text)) == text


def test_gsm7_pack_rejects_off_alphabet_text() -> None:
    with pytest.raises(ValueError):
        pcap_codecs.gsm7_pack("`")  # grave accent is not in the 03.38 alphabet


def test_gsm7_unpack_of_empty_is_empty() -> None:
    assert pcap_codecs.gsm7_unpack(b"") == ""


# ---------------------------------------------------------------------------
# BCD semi-octet decode (pcap_codecs)
# ---------------------------------------------------------------------------


def test_bcd_decode_international_msisdn() -> None:
    # Italian SIM shape from the writeup: type octet 0x91 (TON international,
    # which earns the +) + nibble-swapped digit pairs, 0xF as final filler.
    # The type octet carries no digits.
    assert pcap_codecs.bcd_decode(b"\x91\x93\x16\x51\xf2") == "+3961152"


def test_bcd_decode_national_digits_without_plus() -> None:
    assert pcap_codecs.bcd_decode(b"\x81\x10\x32\x54\xf6") == "0123456"


def test_bcd_decode_rejects_mid_string_filler_and_empty() -> None:
    assert pcap_codecs.bcd_decode(b"\x91\x12\xf3\x45") is None  # filler not final
    assert pcap_codecs.bcd_decode(b"") is None


# ---------------------------------------------------------------------------
# XOR crib derivation (pcap_codecs)
# ---------------------------------------------------------------------------


def test_xor_crib_recovers_single_byte_key() -> None:
    cipher = bytes(byte ^ 0x5A for byte in b"flag{x0r_crib}")
    assert b"\x5a" in pcap_codecs.xor_crib_keys(cipher, b"flag{", 0)


def test_xor_crib_recovers_repeating_key() -> None:
    key = b"\x01\x02\x03"
    plain = b"flag{repeat_me}"
    cipher = bytes(byte ^ key[i % 3] for i, byte in enumerate(plain))
    assert key in pcap_codecs.xor_crib_keys(cipher, b"flag{", 0)


def test_xor_crib_wrong_offset_only_yields_full_crib_key() -> None:
    # No consistent short key explains these bytes against the crib; the
    # trivial full-crib-length key always derives (the scan's printable-tail
    # gate is what rejects it downstream).
    keys = pcap_codecs.xor_crib_keys(b"\x00\x01\x02\x03\x04", b"flag{", 0)
    assert keys
    assert all(len(key) == 5 for key in keys)


def test_crib_from_pattern_extracts_prefix_from_flag_formats() -> None:
    assert pcap_codecs.crib_from_pattern(rb"^SMDCC\{(.*?)\}$") == "SMDCC{"
    assert pcap_codecs.crib_from_pattern(pcap.compile_flag_format("SMDCC{...}")) == "SMDCC{"
    assert pcap_codecs.crib_from_pattern(None) is None


def test_crib_from_pattern_rejects_empty_prefix() -> None:
    assert pcap_codecs.crib_from_pattern(rb"^\{.*\}$") is None


# ---------------------------------------------------------------------------
# Structural analyzer units (pcap_codecs)
# ---------------------------------------------------------------------------


def test_byte_entropy_bounds() -> None:
    assert pcap_codecs.byte_entropy(b"") == 0.0
    assert pcap_codecs.byte_entropy(b"\x00" * 64) == 0.0
    assert pcap_codecs.byte_entropy(bytes(range(256)) * 4) == pytest.approx(8.0, abs=0.01)


def test_common_prefix_runs_and_caps() -> None:
    messages = [b"\xaa\xbb\xcc\xdd" + bytes([i]) * 4 for i in range(4)]
    assert pcap_codecs.common_prefix(messages) == b"\xaa\xbb\xcc\xdd"
    assert pcap_codecs.common_prefix(messages, cap=2) == b"\xaa\xbb"
    assert pcap_codecs.common_prefix([b"\xaa", b"\xbb"]) == b""


def test_walk_tlv_parses_m3ua_scheme_from_byte_eight() -> None:
    message = m3ua_message([(0x0210, b"\x11" * 20), (0x0201, b"\x22" * 8)])
    walked = pcap_codecs.walk_tlv(message, pcap_codecs.TLV_SCHEMES[0], 8)
    assert walked is not None
    assert walked["fields"] == 2
    assert walked["ratio"] == pytest.approx(1.0)
    assert b"\x02\x10" in walked["tags"]


def test_walk_tlv_fails_closed_on_lying_length() -> None:
    message = struct.pack(">HH", 0x0210, 999) + b"\x11" * 4
    assert pcap_codecs.walk_tlv(message, pcap_codecs.TLV_SCHEMES[0], 0) is None


def test_structural_profile_matches_m3ua_signature() -> None:
    messages = [m3ua_message([(0x0210, b"\x11" * 20), (0x0201, b"\x22" * 8)]) for _ in range(3)]
    messages.append(m3ua_message([(0x0210, b"\x33" * 12), (0x0201, b"\x44" * 16)]))
    profile = pcap_codecs.structural_profile([messages, messages[::-1]])
    assert profile is not None
    assert profile["signature"] == "M3UA"
    assert profile["directions"] == 2
    assert profile["median_len"] == len(messages[0])
    assert "M3UA (signature matched)" in pcap_codecs.structural_value(profile)


def test_structural_profile_below_floors_is_none() -> None:
    assert pcap_codecs.structural_profile([[b"\x01\x00\x01\x01\x00\x00"]]) is None
    short = [b"\x01\x00\x01\x01" + b"\x00" * 12] * 3  # 3 messages < floor of 4
    assert pcap_codecs.structural_profile([short]) is None


def test_structural_profile_labels_unidentified_as_inference() -> None:
    messages = [b"\xde\xad\xbe\xef" + bytes([i]) + b"payload" * 3 for i in range(6)]
    profile = pcap_codecs.structural_profile([messages])
    assert profile is not None
    assert profile["signature"] is None
    value = pcap_codecs.structural_value(profile)
    assert "protocol not identified" in value
    assert "inferred structure only" in value


def test_m3ua_prefix_without_tlv_stays_unidentified() -> None:
    # The common-header prefix alone is not identity, the signature needs
    # the matched TLV scheme AND the Protocol Data tag behind it.
    messages = [b"\x01\x00\x01\x01\x00\x00\x00\x10" + b"\xab" * 8 for _ in range(5)]
    profile = pcap_codecs.structural_profile([messages])
    assert profile is not None
    assert profile["signature"] is None


# ---------------------------------------------------------------------------
# SCTP dissection + reassembly (pcap.py)
# ---------------------------------------------------------------------------


def test_sctp_dissection_parses_common_header_and_chunks() -> None:
    chunk = sctp_data_chunk(9, 3, 1, 38, b"body")
    lying = b"\x40\x00\x00\x00"  # non-DATA chunk whose length is under its header
    frame = eth_frame(0x0800, ipv4_packet(132, sctp_packet(2905, 2905, [chunk, lying])))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    d = pcap.dissect_packet(capture.packets[0], 1)
    assert d is not None
    assert d["l4"] == "sctp"
    assert (d["sport"], d["dport"]) == (2905, 2905)
    assert d["payload"] == b"body"  # the walk stops at the lying length
    assert d["sctp"] == {"chunks": 1, "tsn": 9, "sids": [3], "ppids": [38]}


def test_sctp_short_header_is_unparsed_never_raising() -> None:
    frame = eth_frame(0x0800, ipv4_packet(132, b"\x00" * 8))
    capture = pcap.read_capture(make_pcap([(1, 0, frame)]))
    assert pcap.dissect_packet(capture.packets[0], 1) is None
    assert capture.stats["by_protocol"] == {"unparsed": 1}


def test_sctp_counts_in_by_protocol() -> None:
    _capture_obj, rows = _capture([sctp_frame(2905, 2905, [sctp_data_chunk(0, 0, 0, 0, b"x" * 20)])])
    assert _capture_obj.stats["by_protocol"] == {"sctp": 1}
    assert len(rows) == 1
    assert rows[0]["proto"] == "sctp"


def test_sctp_stream_reassembles_data_chunks_in_packet_order() -> None:
    frames = [
        sctp_frame(2905, 2905, [sctp_data_chunk(0, 5, 0, 38, b"AAAA"), sctp_data_chunk(1, 5, 1, 38, b"BBBB")]),
        sctp_frame(2905, 2905, [sctp_data_chunk(2, 5, 2, 38, b"CCCC")]),
    ]
    capture, rows = _capture(frames)
    assert len(rows) == 1
    assert rows[0]["proto"] == "sctp"
    assert rows[0]["packets"] == 2
    entry = capture.stats["_stream_material"][0]
    assert entry["data"] == b"AAAABBBBCCCC"
    assert entry["sctp"] == {"chunks": 3, "sids": [5], "ppids": [38]}


def test_sctp_stream_feeds_existing_plaintext_findings() -> None:
    frames = [sctp_frame(9000, 9000, [sctp_data_chunk(0, 1, 0, 0, b"flag{sctp_t00}")])]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    plain = [f for f in findings if f["strategy"] == "plaintext"]
    assert [f["value"] for f in plain] == ["flag{sctp_t00}"]
    assert plain[0]["confidence"] == "shape-only"


# ---------------------------------------------------------------------------
# Codec scans over streams (pcap.py run_strategies)
# ---------------------------------------------------------------------------


def test_codec_gsm7_decodes_ussd_parameter_and_rescans() -> None:
    frames = [
        eth_frame(
            0x0800, ipv4_packet(17, udp_segment(2905, 2905, b"\x10\x00\x00\x00" + ussd_blob("flag{g5m7_r1ck_r0ll}")))
        )
    ]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    hits = [f for f in findings if f["strategy"] == "codec_gsm7"]
    assert [f["value"] for f in hits] == ["flag{g5m7_r1ck_r0ll}"]
    assert hits[0]["confidence"] == "shape-only"
    assert "decoded_from" in hits[0]
    graded, _objects = pcap.run_strategies(capture, rows, "^flag\\{.*\\}$")
    assert next(f for f in graded if f["strategy"] == "codec_gsm7")["confidence"] == "verified"


def test_codec_gsm7_ignores_lying_length_byte() -> None:
    packed = pcap_codecs.gsm7_pack("flag{g5m7_r1ck_r0ll}")
    blob = b"\x30\x05\x04\x01\x0f\x04\xff" + packed  # length byte 255: past the buffer
    frames = [eth_frame(0x0800, ipv4_packet(17, udp_segment(2905, 2905, blob)))]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    assert [f for f in findings if f["strategy"] == "codec_gsm7"] == []


def test_codec_bcd_decodes_long_msisdn() -> None:
    raw = b"\x91\x93\x16\x51\x43\x86\x24\x70\xf2"  # +39... 15 digits, filler last
    frames = [eth_frame(0x0800, ipv4_packet(17, udp_segment(2905, 2905, b"\x00" + bcd_address(raw))))]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    hits = [f for f in findings if f["strategy"] == "codec_bcd"]
    assert [f["value"] for f in hits] == ["+396115346842072"]


def test_codec_bcd_ignores_short_digit_strings() -> None:
    frames = [eth_frame(0x0800, ipv4_packet(17, udp_segment(2905, 2905, bcd_address(b"\x91\x93\x16\x51\xf2"))))]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    assert [f for f in findings if f["strategy"] == "codec_bcd"] == []


def test_codec_xor_crib_recovers_single_byte_xor_flag() -> None:
    flag = b"flag{x0r_crib}"
    cipher = bytes(byte ^ 0x5A for byte in flag)
    frames = [eth_frame(0x0800, ipv4_packet(6, tcp_segment(9000, 9000, 0, cipher)))]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    assert [f for f in findings if f["strategy"] == "plaintext"] == []  # ciphertext stays unread
    hits = [f for f in findings if f["strategy"] == "codec_xor_crib"]
    assert [f["value"] for f in hits] == [flag.decode()]
    assert "key 5a" in hits[0]["detail"]
    graded, _objects = pcap.run_strategies(capture, rows, "^flag\\{.*\\}$")
    assert next(f for f in graded if f["strategy"] == "codec_xor_crib")["confidence"] == "verified"


def test_codec_xor_crib_uses_configured_flag_prefix_as_crib() -> None:
    text = "SMDCC{cr1bb3d}"
    key = b"\x21\x45"
    cipher = bytes(byte ^ key[i % 2] for i, byte in enumerate(text.encode()))
    frames = [eth_frame(0x0800, ipv4_packet(6, tcp_segment(9000, 9000, 0, cipher)))]
    capture, rows = _capture(frames)
    pattern = pcap.compile_flag_format("SMDCC{...}")
    with pcap.flag_shape(pattern):
        findings, _objects = pcap.run_strategies(capture, rows, "^SMDCC\\{.*\\}$")
    hits = [f for f in findings if f["strategy"] == "codec_xor_crib"]
    assert [f["value"] for f in hits] == [text]
    assert "SMDCC{" in hits[0]["detail"]


# ---------------------------------------------------------------------------
# Structural fallback over unknown-IP-proto traffic (pcap.py run_strategies)
# ---------------------------------------------------------------------------


def test_structural_fallback_surfaces_m3ua_like_group() -> None:
    messages = [m3ua_message([(0x0210, b"\x11" * 20), (0x0201, b"\x22" * 8)]) for _ in range(2)]
    messages += [m3ua_message([(0x0210, b"\x33" * 12), (0x0201, b"\x44" * 16)]) for _ in range(2)]
    frames = []
    for i, message in enumerate(messages):
        src, dst = ("10.0.0.1", "10.0.0.2") if i % 2 == 0 else ("10.0.0.2", "10.0.0.1")
        frames.append(eth_frame(0x0800, ipv4_packet(99, message, src=src, dst=dst)))
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    hits = [f for f in findings if f["strategy"] == "structural"]
    assert len(hits) == 1
    assert "M3UA (signature matched)" in hits[0]["value"]
    assert "2 direction(s)" in hits[0]["value"]
    assert hits[0]["confidence"] == "shape-only"
    assert hits[0]["location"] == {"packet": 0}


def test_structural_fallback_labels_unidentified_traffic_as_inference() -> None:
    messages = [b"\xde\xad\xbe\xef" + bytes([i]) + b"payload-payload" * 2 for i in range(5)]
    frames = [eth_frame(0x0800, ipv4_packet(99, message, src="10.9.0.1", dst="10.9.0.2")) for message in messages]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    hits = [f for f in findings if f["strategy"] == "structural"]
    assert len(hits) == 1
    assert "protocol not identified" in hits[0]["value"]


def test_structural_fallback_stays_quiet_below_detection_floors() -> None:
    frames = [
        eth_frame(0x0800, ipv4_packet(99, b"\x01\x00\x01\x01" + b"\x00" * 4))
        for _ in range(2)  # 2 messages < the 4-message floor
    ]
    capture, rows = _capture(frames)
    findings, _objects = pcap.run_strategies(capture, rows, None)
    assert [f for f in findings if f["strategy"] == "structural"] == []


# ---------------------------------------------------------------------------
# Whispers-shaped end to end: SCTP DATA carrying a GSM7-packed flag
# ---------------------------------------------------------------------------


def test_whispers_end_to_end_sctp_gsm7_flag_surfaces_and_grades() -> None:
    text = "SMDCC{wh1sp3rs_1n_th3_w1r3}"
    blob = ussd_blob(text) + bcd_address(b"\x91\x93\x16\x51\x43\x86\x24\x70\xf2")
    frames = [sctp_frame(2905, 2905, [sctp_data_chunk(7, 1, 0, 38, blob)])]
    capture, rows = _capture(frames)
    assert capture.stats["by_protocol"] == {"sctp": 1}
    assert capture.stats["_stream_material"][0]["sctp"] == {"chunks": 1, "sids": [1], "ppids": [38]}
    pattern = pcap.compile_flag_format("SMDCC{...}")
    with pcap.flag_shape(pattern):
        findings, _objects = pcap.run_strategies(capture, rows, "^SMDCC\\{.*\\}$")
    assert rows[0]["proto"] == "sctp"
    gsm7 = [f for f in findings if f["strategy"] == "codec_gsm7"]
    assert [f["value"] for f in gsm7] == [text]
    assert gsm7[0]["confidence"] == "verified"
    assert "decoded_from" in gsm7[0]
    bcd = [f for f in findings if f["strategy"] == "codec_bcd"]
    assert [f["value"] for f in bcd] == ["+396115346842072"]


# ---------------------------------------------------------------------------
# Module hygiene: pcap_codecs is pure stdlib and never imports pcap
# ---------------------------------------------------------------------------


def test_pcap_codecs_is_stdlib_only_and_imports_downward_only() -> None:
    source = Path(pcap_codecs.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "fastapi",
        "scapy",
        "dpkt",
        "pyshark",
        "tshark",
        "subprocess",
        "eval(",
        "exec(",
        "triage_web.pcap",
        "from triage_web",
        "import triage_web",
    ):
        assert forbidden not in source


# ---------------------------------------------------------------------------
# BUG (SMD whispers baseline): codec_xor_crib false positives - the crib
# "derives" a key from the flag prefix itself, and re-applying it yields the
# crib plus latin-1 junk. The old 0.9 latin-1 tail-ratio gate passed that junk
# because ord(c) >= 160 counts as printable. The decoded flag body between the
# braces must be pure printable ASCII (0x20-0x7e).
# ---------------------------------------------------------------------------


def test_codec_xor_crib_rejects_crib_artifact_bodies_with_non_ascii_bytes() -> None:
    # Real false positive (temp/smd_baseline BASELINE_REPORT.md): key
    # 524d4542437b is payload[0:6] ^ "SMDCC{" where the payload bytes are
    # 01 00 01 01 00 00 (TCAP stream). Re-applying that key decodes
    # "SMDCC{" + NUL/latin-1 junk, yet the old gate recorded a finding.
    key = bytes.fromhex("524d4542437b")
    junk = b"AB\xc1\x00\xf8CD\xcc" + b"x" * 40  # 48B tail: 47/48 latin-1-printable
    window = b"SMDCC{" + junk + b"}"
    payload = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(window))
    assert payload[:6] == b"\x01\x00\x01\x01\x00\x00"  # the real stream's bytes
    frames = [eth_frame(0x0800, ipv4_packet(6, tcp_segment(9000, 9000, 0, payload)))]
    capture, rows = _capture(frames)
    pattern = pcap.compile_flag_format("SMDCC{...}")
    with pcap.flag_shape(pattern):
        findings, _objects = pcap.run_strategies(capture, rows, "^SMDCC\\{.*\\}$")
    assert [f for f in findings if f["strategy"] == "codec_xor_crib"] == []


def test_codec_xor_crib_still_verifies_genuine_repeating_xor_flag() -> None:
    text = "SMDCC{r3p3at_x0r_k3y}"
    key = b"\x52\x4d\x45"
    cipher = bytes(byte ^ key[i % 3] for i, byte in enumerate(text.encode()))
    frames = [eth_frame(0x0800, ipv4_packet(6, tcp_segment(9000, 9000, 0, cipher)))]
    capture, rows = _capture(frames)
    pattern = pcap.compile_flag_format("SMDCC{...}")
    with pcap.flag_shape(pattern):
        findings, _objects = pcap.run_strategies(capture, rows, "^SMDCC\\{.*\\}$")
    hits = [f for f in findings if f["strategy"] == "codec_xor_crib"]
    genuine = [f for f in hits if f["value"] == text]
    assert genuine, f"true repeating-XOR flag must still verify, got {[f['value'] for f in hits]}"
    assert "key 524d45" in genuine[0]["detail"]


def test_bcd_decode_rejects_a_non_digit_low_nibble() -> None:
    assert pcap_codecs.bcd_decode(b"\x91\x9a\x16") is None


def test_bcd_decode_rejects_a_non_digit_high_nibble() -> None:
    assert pcap_codecs.bcd_decode(b"\x91\xa3\xf2") is None


def test_bcd_decode_without_filler_takes_every_pair() -> None:
    assert pcap_codecs.bcd_decode(b"\x91\x93\x16") == "+3961"


def test_bcd_decode_of_a_type_octet_alone_is_none() -> None:
    assert pcap_codecs.bcd_decode(b"\x91") is None


def test_crib_from_pattern_needs_a_bracket_escape() -> None:
    assert pcap_codecs.crib_from_pattern(b"^flag$") is None
    assert pcap_codecs.crib_from_pattern(b"SMDCC\\{...\\}") == "SMDCC{"


def test_xor_crib_keys_with_an_impossible_window_is_empty() -> None:
    assert pcap_codecs.xor_crib_keys(b"flag", b"SMDCC{", -1) == []
    assert pcap_codecs.xor_crib_keys(b"abc", b"SMDCC{", 5) == []


def test_xor_crib_keys_stops_before_lengths_the_span_cannot_pin() -> None:
    # One known byte pins only key length 1; longer lengths need more crib.
    assert pcap_codecs.xor_crib_keys(b"\x00", b"flag{", 0) == [b"f"]


def test_walk_tlv_needs_at_least_one_full_header() -> None:
    scheme = pcap_codecs.TLV_SCHEMES[0]
    assert pcap_codecs.walk_tlv(b"\x02", scheme, 0) is None


def test_find_tlv_scheme_bails_out_on_an_empty_sample() -> None:
    assert pcap_codecs.find_tlv_scheme([b""]) is None


# ---------------------------------------------------------------------------
# pcap codec gates: the honesty continue/break paths, driven directly
# ---------------------------------------------------------------------------


def test_printable_ratio_of_empty_text_is_zero() -> None:
    assert pcap._printable_ratio("") == 0.0


def test_printable_ascii_body_rejects_shapes_without_a_body_span() -> None:
    assert pcap._printable_ascii_body(b"no braces here") is False
    assert pcap._printable_ascii_body(b"}reversed{") is False


def test_gsm7_gate_at_the_end_of_the_buffer_is_skipped() -> None:
    # Discriminator with the USSD length byte chopped off.
    assert pcap.scan_codecs([{"data": b"\x04\x01\x0f\x04"}]) == []


def test_gsm7_window_of_pure_escapes_decodes_to_nothing() -> None:
    # Septet stream [0x1B, 0x00] repeated: every escape consumes a septet
    # that is not in the extension table, so the decode is empty and the
    # honesty gate drops the window instead of inventing a row.
    septets = [0x1B, 0x00] * 4
    out = bytearray()
    accumulator = 0
    bits = 0
    for septet in septets:
        accumulator |= septet << bits
        bits += 7
        while bits >= 8:
            out.append(accumulator & 0xFF)
            accumulator >>= 8
            bits -= 8
    data = b"\x04\x01\x0f\x04" + bytes([len(out)]) + bytes(out)
    assert pcap_codecs.gsm7_unpack(bytes(out)) == ""
    assert pcap.scan_codecs([{"data": data}]) == []


def test_bcd_rows_stop_at_the_cap() -> None:
    body = b"\x21\x43\x65\x87\x09"  # digits 1,2,3,4,5,6,7,8,9,0
    data = b"".join(b"\x80\x07\x91" + body + bytes([0x10 + i]) for i in range(9))
    rows = [f for f in pcap.scan_codecs([{"data": data}]) if f["strategy"] == "codec_bcd"]
    assert len(rows) == pcap._CODEC_BCD_ROWS


def test_bcd_gate_claiming_more_bytes_than_remain_is_skipped() -> None:
    data = b"\x80\x12\x91\x21\x43"
    assert pcap.scan_codecs([{"data": data}]) == []


def _structural_pair(src: str, dst: str, messages: int) -> list[bytes]:
    payload = bytes(range(20))
    return [eth_frame(0x0800, ipv4_packet(99, payload, src=src, dst=dst)) for _ in range(messages)]


def test_structural_groups_stop_at_the_group_cap() -> None:
    frames = []
    for i in range(pcap._STRUCT_MAX_GROUPS + 1):
        frames.extend(_structural_pair(f"10.{i // 250}.{i % 250 + 1}", "10.9.0.1", 4))
    capture = pcap.read_capture(make_pcap([(0, i, frame) for i, frame in enumerate(frames)]))
    rows = pcap.scan_structural(capture)
    assert len(rows) == pcap._STRUCT_MAX_GROUPS


def test_structural_group_messages_stop_at_the_message_cap() -> None:
    frames = _structural_pair("10.0.0.1", "10.0.0.2", pcap._STRUCT_MAX_MESSAGES + 1)
    capture = pcap.read_capture(make_pcap([(0, i, frame) for i, frame in enumerate(frames)]))
    rows = pcap.scan_structural(capture)
    assert len(rows) == 1
    assert f"{pcap._STRUCT_MAX_MESSAGES} messages" in rows[0]["detail"]
