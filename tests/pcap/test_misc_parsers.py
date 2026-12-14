"""Misc parsers: conversations, XOR streams, logins, frame printer."""

from __future__ import annotations

import pytest
from _pcap_helpers import _findings_for, eth_frame, ipv4_packet

from triage_web import pcap
from triage_web.pcap import Packet


def _conversation(messages: list[tuple[str, bytes]]) -> list[bytes]:
    from test_pcap_tls import tcp_segment

    sequence = {"client": 1, "server": 1}
    frames = []
    for sender, payload in messages:
        client = sender == "client"
        segment = tcp_segment(40500 if client else 9001, 9001 if client else 40500, sequence[sender], payload)
        source, target = ("10.0.0.1", "10.0.0.2") if client else ("10.0.0.2", "10.0.0.1")
        frames.append(eth_frame(0x0800, ipv4_packet(6, segment, src=source, dst=target)))
        sequence[sender] += len(payload)
    return frames


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[i % len(key)] for i, byte in enumerate(data))


def _login(reply: bytes, challenge: bytes, secret: bytes) -> list[bytes]:
    return _conversation(
        [
            ("server", b"Welcome, encrypt this with your key:\n\n" + challenge + b"\n\n"),
            ("client", reply + b"\n"),
            ("server", b"Welcome agent, switching to your key:\n\n"),
            ("server", secret + b"\nEnd of transmission\n"),
        ]
    )


def test_xor_key_leaked_by_a_challenge_reply_decrypts_later_messages() -> None:
    key = bytes.fromhex("9a41c7e30b6d2f85")
    challenge = bytes.fromhex("11fe8043d2ac775b")
    secret = _xor(b"The mission is approved.\n\nflag{kn0wn_pl41nt3xt}\n", key)
    found = [f for f in _findings_for(_login(_xor(challenge, key), challenge, secret)) if f["strategy"] == "xor_reply"]
    assert [f["value"] for f in found] == ["flag{kn0wn_pl41nt3xt}"]
    assert found[0]["location"] == {"stream": 0, "packet": 3}
    assert key.hex() in found[0]["detail"]


def test_echoed_challenge_and_plain_text_replies_give_no_xor_finding() -> None:
    challenge = bytes.fromhex("11fe8043d2ac775b")
    echoed = _login(challenge, challenge, b"flag{already_plain}")
    texted = _login(b"password", challenge, b"nothing here")
    for frames in (echoed, texted):
        assert not [f for f in _findings_for(frames) if f["strategy"] == "xor_reply"]


def _pkt(index: int, data: bytes) -> Packet:
    return Packet(index=index, ts=0.0, incl_len=len(data), orig_len=len(data), truncated=False, data=data)


def test_ftp_sentences_marks_directory_listings() -> None:
    sessions = [
        {
            "transfers": [{"verb": "LIST", "status": "ok", "name": "dir", "bytes": 12}],
            "user": "anon",
            "control": 1,
            "client": "10.0.0.1",
            "server": "10.0.0.2",
        }
    ]
    lines = pcap._ftp_sentences(sessions)
    assert "listed a directory" in lines[0]


def test_segment_layout_stops_when_the_stream_cap_is_reached() -> None:
    segments = [
        {"seq": 0, "payload": b"AAAA", "pkt": 1, "ts": 1.0, "syn": False},
        {"seq": 1, "payload": b"BBBB", "pkt": 2, "ts": 2.0, "syn": False},
    ]
    layout = pcap._segment_layout(segments, 4)
    assert len(layout) == 1 and layout[0][2] == 1


def test_header_bytes_scanner_skips_non_printable_columns() -> None:
    word = b"flag{\x01}"
    pkts = [_pkt(i, bytes([word[i]]) + b"\x00" * 20) for i in range(len(word))]
    assert pcap.scan_header_bytes(pkts) == []


def test_xor_reply_scanner_skips_unprintable_flag_shaped_plain() -> None:
    plain = b"flag{\x01}" + b"\x00" * 3
    question = b"\x11" * 8
    reply = b"\x00" * 8
    key = bytes(a ^ b for a, b in zip(question, reply, strict=True))
    cipher = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    entry = {
        "l4": "tcp",
        "data": question + reply + cipher,
        "dirs": [
            {"layout": [(0, 8, 1), (16, 8, 3)]},
            {"layout": [(8, 8, 2)]},
        ],
    }
    assert pcap.scan_xor_reply([entry]) == []


def test_arp_metadata_chain_filters() -> None:
    odd = [{"oper": 1, "ip": "1.2.3.4", "mac": "abc", "pkt": 1}]
    assert pcap.scan_arp_metadata(odd) == ([], [])
    short = [{"oper": 1, "ip": "1.2.3.4", "mac": "aa", "pkt": 1} for _ in range(4)]
    assert pcap.scan_arp_metadata(short) == ([], [])
    good = "41414141" * 4
    records = [{"oper": 1, "ip": "1.2.3.4", "mac": good[i : i + 4], "pkt": 3} for i in range(0, 16, 4)]
    rows, carved = pcap.scan_arp_metadata(records)
    assert rows and carved == []


def test_arp_metadata_skips_non_printable_blob_and_bad_base64() -> None:
    zz = "00" * 8
    records = [{"oper": 1, "ip": "1.2.3.4", "mac": zz[i : i + 2], "pkt": 3} for i in range(0, 8, 2)]
    rows, carved = pcap.scan_arp_metadata(records)
    assert not carved
    assert not any("printable payload" in r.get("detail", "") for r in rows)
    bad64 = "2f2f2f2f" * 4
    recs = [{"oper": 1, "ip": "5.6.7.8", "mac": bad64[i : i + 4], "pkt": 3} for i in range(0, 16, 4)]
    rows, carved = pcap.scan_arp_metadata(recs)
    assert not carved
    mostly = "4100" * 8
    recs2 = [{"oper": 1, "ip": "9.9.9.9", "mac": mostly[i : i + 2], "pkt": 3} for i in range(0, 16, 2)]
    rows, carved = pcap.scan_arp_metadata(recs2)
    assert not any("printable payload" in r.get("detail", "") for r in rows)
    bad64 = "41" * 18
    recs3 = [{"oper": 1, "ip": "7.7.7.7", "mac": bad64[i : i + 2], "pkt": 3} for i in range(0, 18, 2)]
    rows, carved = pcap.scan_arp_metadata(recs3)
    assert not carved


def test_redis_state_summary_is_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    from test_pcap_redis import OK, cmd, run, session

    monkeypatch.setattr(pcap, "_MAX_REDIS_STATE_CHARS", 8)
    key = "user"
    steps = [
        (1.0, cmd("SET", key, "a" * 40), OK),
        (1.1, cmd("SET", "role", "admin"), OK),
    ]
    findings, _capture = run(session(steps))
    rows = [f for f in findings if f["strategy"] == "redis_state"]
    assert rows and "..." in rows[0]["value"]


def test_compile_flag_format_rejects_an_invalid_shape() -> None:
    with pytest.raises(ValueError, match="flag format must look like"):
        pcap.compile_flag_format("not a shape!!")
