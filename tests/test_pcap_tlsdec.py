from __future__ import annotations

import hashlib
import hmac
import logging
import os
import struct
from pathlib import Path

import pytest
from _pcap_helpers import make_pcap
from fastapi.testclient import TestClient
from test_pcap_tls import (
    _u16,
    alpn_ext,
    client_hello_message,
    handshake,
    record,
    server_hello_message,
    server_versions_ext,
    sni_ext,
    tcp_flow,
    versions_ext,
)

from triage_web import pcap, pcap_files, pcap_tls, pcap_tlsdec, server

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

CLIENT_RANDOM = bytes(range(1, 33))
SERVER_RANDOM = bytes(range(101, 133))
FLAG = "flag{tls_decrypted_ok}"
REQUEST = f"GET /secret HTTP/1.1\r\nHost: olicyber.it\r\nX-Flag: {FLAG}\r\n\r\n".encode()
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"


def hkdf_label(secret: bytes, label: str, length: int, digest) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(algorithm=digest(), length=length, info=info).derive(secret)


def hello(random: bytes, cipher_ids: list[int], tls13: bool = True) -> bytes:
    extensions = [sni_ext("olicyber.it"), alpn_ext(["http/1.1"])]
    if tls13:
        extensions.append(versions_ext([0x0304, 0x0303]))
    body = bytearray(client_hello_message(cipher_ids, extensions))
    body[6:38] = random
    return bytes(body)


def server_hello(random: bytes, cipher: int, tls13: bool = True) -> bytes:
    extensions = [server_versions_ext(0x0304)] if tls13 else []
    body = bytearray(server_hello_message(cipher, extensions))
    body[6:38] = random
    return bytes(body)


def keylog_line(label: str, random: bytes, secret: bytes) -> str:
    return f"{label} {random.hex()} {secret.hex()}"


def seal13(key: bytes, iv: bytes, seq: int, inner_type: int, data: bytes, chacha: bool = False) -> bytes:
    inner = data + bytes([inner_type])
    header = b"\x17\x03\x03" + _u16(len(inner) + 16)
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big"), strict=True))
    aead = ChaCha20Poly1305(key) if chacha else AESGCM(key)
    return header + aead.encrypt(nonce, inner, header)


class Tls13:
    def __init__(self, cipher: int = 0x1301, client_random: bytes = CLIENT_RANDOM, include_handshake: bool = True):
        self.cipher = cipher
        self.client_random = client_random
        self.digest, self.size, self.chacha = {
            0x1301: (hashes.SHA256, 16, False),
            0x1302: (hashes.SHA384, 32, False),
            0x1303: (hashes.SHA256, 32, True),
        }[cipher]
        width = self.digest.digest_size
        self.secrets = {
            name: bytes([i + 1]) * width
            for i, name in enumerate(
                [
                    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                    "CLIENT_TRAFFIC_SECRET_0",
                    "SERVER_TRAFFIC_SECRET_0",
                    "EXPORTER_SECRET",
                ]
            )
        }
        self.include_handshake = include_handshake

    def keys(self, name: str) -> tuple[bytes, bytes]:
        secret = self.secrets[name]
        return hkdf_label(secret, "key", self.size, self.digest), hkdf_label(secret, "iv", 12, self.digest)

    def keylog(self, drop: tuple[str, ...] = ()) -> str:
        lines = []
        for name, secret in self.secrets.items():
            if name in drop or (not self.include_handshake and "HANDSHAKE" in name):
                continue
            lines.append(keylog_line(name, self.client_random, secret))
        return "\n".join(lines) + "\n"

    def flows(
        self,
        client_app: list[bytes] | None = None,
        server_app: list[bytes] | None = None,
        tamper_server: int | None = None,
    ) -> tuple[bytes, bytes]:
        client_app = [REQUEST] if client_app is None else client_app
        server_app = [RESPONSE] if server_app is None else server_app
        chk, civ = self.keys("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
        shk, siv = self.keys("SERVER_HANDSHAKE_TRAFFIC_SECRET")
        cak, caiv = self.keys("CLIENT_TRAFFIC_SECRET_0")
        sak, saiv = self.keys("SERVER_TRAFFIC_SECRET_0")
        finished = handshake(20, b"\x00" * self.digest.digest_size)
        client = record(22, hello(self.client_random, [self.cipher]), 0x0301) + record(20, b"\x01")
        client += seal13(chk, civ, 0, 22, finished, self.chacha)
        for seq, data in enumerate(client_app):
            client += seal13(cak, caiv, seq, 23, data, self.chacha)
        server = record(22, server_hello(SERVER_RANDOM, self.cipher)) + record(20, b"\x01")
        server += seal13(shk, siv, 0, 22, handshake(8, b"\x00\x00"), self.chacha)
        server += seal13(shk, siv, 1, 22, finished, self.chacha)
        server += seal13(sak, saiv, 0, 22, handshake(4, b"\x00" * 12), self.chacha)
        for seq, data in enumerate(server_app, start=1):
            sealed = seal13(sak, saiv, seq, 23, data, self.chacha)
            if tamper_server == seq:
                sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
            server += sealed
        return client, server


def pipeline(
    client: bytes, server: bytes, keylog: str | None, pattern: str | None = None
) -> tuple[pcap.Capture, list[dict], dict, list[dict]]:
    frames = tcp_flow(client, server)
    capture = pcap.read_capture(make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    summary = pcap_tlsdec.decrypt_streams(capture, streams, keylog)
    findings, _objects = pcap.run_strategies(capture, streams, pattern)
    return capture, streams, summary, findings


def plain_values(findings: list[dict]) -> list[str]:
    return [f["value"] for f in findings if f["strategy"] == "plaintext"]


def test_expand_label_matches_the_rfc_8448_vector() -> None:
    secret = bytes.fromhex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    assert pcap_tlsdec.expand_label(secret, "key", b"", 16, "sha256").hex() == "3fce516009c21727d0f2e4e86ee403bc"
    assert pcap_tlsdec.expand_label(secret, "iv", b"", 12, "sha256").hex() == "5d313eb2671276ee13000b30"


def test_parse_keylog_groups_by_client_random_and_ignores_junk() -> None:
    text = "\n".join(
        [
            "# comment",
            keylog_line("CLIENT_RANDOM", CLIENT_RANDOM, b"\x07" * 48),
            keylog_line("SERVER_TRAFFIC_SECRET_0", CLIENT_RANDOM, b"\x09" * 32),
            "NOT_A_LABEL " + "aa" * 32 + " " + "bb" * 8,
            "CLIENT_RANDOM zz 12",
            "CLIENT_RANDOM " + "aa" * 32,
            "",
        ]
    )
    parsed = pcap_tlsdec.parse_keylog(text)
    assert set(parsed) == {CLIENT_RANDOM.hex()}
    assert set(parsed[CLIENT_RANDOM.hex()]) == {"CLIENT_RANDOM", "SERVER_TRAFFIC_SECRET_0"}


def test_parse_keylog_caps_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tlsdec, "MAX_KEYLOG_LINES", 3)
    text = "\n".join(keylog_line("CLIENT_RANDOM", bytes([i]) * 32, b"\x01" * 48) for i in range(10))
    assert len(pcap_tlsdec.parse_keylog(text)) == 3


@pytest.mark.parametrize("cipher", [0x1301, 0x1302, 0x1303])
def test_tls13_decrypts_both_directions_for_every_suite(cipher: int) -> None:
    session = Tls13(cipher)
    client, server = session.flows()
    capture, streams, summary, findings = pipeline(client, server, session.keylog())
    assert summary["decrypted"] == 1 and summary["matched"] == 1
    assert FLAG in plain_values(findings)
    material = capture.stats["_stream_material"][0]
    assert material["tls_class"] is False and material["decrypted"]["records"] >= 2
    assert material["data"].startswith(REQUEST) and RESPONSE in material["data"]
    assert streams[0]["decrypted"] is True and streams[0]["bytes"] == len(material["data"])
    assert summary["streams"][0]["version"] == "TLS 1.3"


def test_tls13_application_secrets_alone_are_enough() -> None:
    session = Tls13(include_handshake=False)
    client, server = session.flows()
    _capture, _streams, summary, findings = pipeline(client, server, session.keylog())
    assert summary["decrypted"] == 1 and FLAG in plain_values(findings)


def test_tls13_client_only_keys_decrypt_one_direction() -> None:
    session = Tls13()
    client, server = session.flows()
    capture, _streams, summary, findings = pipeline(
        client, server, session.keylog(drop=("SERVER_TRAFFIC_SECRET_0", "SERVER_HANDSHAKE_TRAFFIC_SECRET"))
    )
    material = capture.stats["_stream_material"][0]
    assert FLAG in plain_values(findings)
    assert RESPONSE not in material["data"]
    assert "server" in summary["streams"][0]["note"]


def test_wrong_key_log_reports_no_matching_keys() -> None:
    session = Tls13()
    client, server = session.flows()
    other = Tls13(client_random=b"\xee" * 32).keylog()
    capture, streams, summary, findings = pipeline(client, server, other)
    assert summary["decrypted"] == 0 and summary["matched"] == 0
    assert "no matching keys" in summary["note"]
    assert capture.stats["_stream_material"][0]["tls_class"] is True
    assert not streams[0].get("decrypted")
    assert FLAG not in plain_values(findings)


def test_garbage_key_log_is_a_note_not_an_error() -> None:
    session = Tls13()
    client, server = session.flows()
    _capture, _streams, summary, _findings = pipeline(client, server, "this is not a key log\n\x00\xff")
    assert summary["decrypted"] == 0 and "no matching keys" in summary["note"]


def test_matching_secret_with_wrong_value_fails_closed() -> None:
    session = Tls13()
    client, server = session.flows()
    bad = "\n".join(keylog_line(label, CLIENT_RANDOM, b"\x55" * 32) for label in session.secrets)
    _capture, _streams, summary, findings = pipeline(client, server, bad)
    assert summary["decrypted"] == 0 and summary["matched"] == 1
    assert "could not be decrypted" in summary["streams"][0]["note"]
    assert FLAG not in plain_values(findings)


def test_tampered_record_stops_that_direction_only() -> None:
    session = Tls13()
    client, server = session.flows(server_app=[b"first part", b"second part"], tamper_server=2)
    capture, _streams, _summary, _findings = pipeline(client, server, session.keylog())
    data = capture.stats["_stream_material"][0]["data"]
    assert b"first part" in data and b"second part" not in data
    assert REQUEST in data


def test_no_keylog_leaves_everything_encrypted() -> None:
    session = Tls13()
    client, server = session.flows()
    capture, _streams, summary, findings = pipeline(client, server, None)
    assert summary["lines"] == 0 and summary["decrypted"] == 0
    assert capture.stats["_stream_material"][0]["tls_class"] is True
    assert FLAG not in plain_values(findings)


def test_missing_cryptography_degrades_with_a_clear_note(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tlsdec, "HAS_CRYPTOGRAPHY", False)
    session = Tls13()
    client, server = session.flows()
    _capture, _streams, summary, _findings = pipeline(client, server, session.keylog())
    assert summary["available"] is False and summary["decrypted"] == 0
    assert "cryptography" in summary["note"]


def test_record_cap_bounds_decryption(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tlsdec, "MAX_DECRYPT_RECORDS", 4)
    session = Tls13()
    client, server = session.flows(client_app=[b"a" * 10 for _ in range(30)])
    _capture, _streams, summary, _findings = pipeline(client, server, session.keylog())
    assert summary["streams"][0]["records"] <= 4
    assert "limit" in summary["streams"][0]["note"]


def test_tls_records_view_still_walks_the_ciphertext() -> None:
    from triage_web import pcap_tls

    session = Tls13()
    client, server = session.flows()
    capture, streams, _summary, _findings = pipeline(client, server, session.keylog())
    summary = pcap_tls.analyze_tls(capture, streams)
    assert summary["streams"][0]["sni"] == "olicyber.it" and summary["streams"][0]["appdata_records"] >= 2
    row = summary["streams"][0]
    assert row["cipher"] == "TLS_AES_128_GCM_SHA256"


def prf(secret: bytes, label: bytes, seed: bytes, length: int, name: str) -> bytes:
    seed = label + seed
    out = b""
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, name).digest()
        out += hmac.new(secret, a + seed, name).digest()
    return out[:length]


class Tls12:
    def __init__(self, cipher: int, master: bytes = b"\x42" * 48):
        self.cipher = cipher
        self.master = master
        self.name = "sha384" if cipher in (0xC030, 0xC02C, 0xC028) else "sha256"
        self.kind = {
            0xC02F: "gcm128",
            0xC02B: "gcm128",
            0xC030: "gcm256",
            0xCCA8: "chacha",
            0xC013: "cbc-sha1",
            0xC027: "cbc-sha256",
        }[cipher]

    def block(self) -> dict[str, bytes]:
        seed = SERVER_RANDOM + CLIENT_RANDOM
        if self.kind.startswith("gcm"):
            width = 16 if self.kind == "gcm128" else 32
            raw = prf(self.master, b"key expansion", seed, 2 * width + 8, self.name)
            return {
                "ck": raw[:width],
                "sk": raw[width : 2 * width],
                "civ": raw[2 * width : 2 * width + 4],
                "siv": raw[2 * width + 4 :],
            }
        if self.kind == "chacha":
            raw = prf(self.master, b"key expansion", seed, 128, self.name)
            return {"ck": raw[:32], "sk": raw[32:64], "civ": raw[64:76], "siv": raw[76:88]}
        mac = 20 if self.kind == "cbc-sha1" else 32
        raw = prf(self.master, b"key expansion", seed, 2 * mac + 64, self.name)
        return {
            "cmac": raw[:mac],
            "smac": raw[mac : 2 * mac],
            "ck": raw[2 * mac : 2 * mac + 16],
            "sk": raw[2 * mac + 16 : 2 * mac + 32],
        }

    def seal(self, who: str, seq: int, ctype: int, data: bytes) -> bytes:
        keys = self.block()
        key, salt = keys[who + "k"], keys.get(who + "iv", b"")
        aad = struct.pack(">Q", seq) + bytes([ctype]) + b"\x03\x03" + _u16(len(data))
        if self.kind.startswith("gcm"):
            explicit = struct.pack(">Q", seq)
            body = AESGCM(key).encrypt(salt + explicit, data, aad)
            return record(ctype, explicit + body)
        if self.kind == "chacha":
            nonce = bytes(a ^ b for a, b in zip(salt, seq.to_bytes(12, "big"), strict=True))
            return record(ctype, ChaCha20Poly1305(key).encrypt(nonce, data, aad))
        digest = hashlib.sha1 if self.kind == "cbc-sha1" else hashlib.sha256
        mac = hmac.new(keys[who + "mac"], aad + data, digest).digest()
        plain = data + mac
        pad = 16 - (len(plain) + 1) % 16
        plain += bytes([pad]) * (pad + 1)
        iv = bytes([seq + 1]) * 16
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return record(ctype, iv + encryptor.update(plain) + encryptor.finalize())

    def flows(self) -> tuple[bytes, bytes]:
        finished = handshake(20, b"\x00" * 12)
        client = record(22, hello(CLIENT_RANDOM, [self.cipher], tls13=False), 0x0301) + record(20, b"\x01")
        client += self.seal("c", 0, 22, finished) + self.seal("c", 1, 23, REQUEST)
        server = record(22, server_hello(SERVER_RANDOM, self.cipher, tls13=False)) + record(20, b"\x01")
        server += self.seal("s", 0, 22, finished) + self.seal("s", 1, 23, RESPONSE)
        return client, server

    def keylog(self) -> str:
        return keylog_line("CLIENT_RANDOM", CLIENT_RANDOM, self.master) + "\n"


@pytest.mark.parametrize("cipher", [0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC027])
def test_tls12_suites_decrypt(cipher: int) -> None:
    session = Tls12(cipher)
    client, server = session.flows()
    capture, _streams, summary, findings = pipeline(client, server, session.keylog())
    assert summary["decrypted"] == 1 and summary["streams"][0]["version"] == "TLS 1.2"
    assert FLAG in plain_values(findings)
    assert RESPONSE in capture.stats["_stream_material"][0]["data"]


def test_tls12_wrong_master_secret_fails_closed() -> None:
    session = Tls12(0xC02F)
    client, server = session.flows()
    _capture, _streams, summary, _findings = pipeline(client, server, Tls12(0xC02F, master=b"\x01" * 48).keylog())
    assert summary["decrypted"] == 0 and summary["matched"] == 1


def test_decrypted_http_feeds_files_and_summary() -> None:
    session = Tls13()
    client, server = session.flows()
    capture, streams, _summary, _findings = pipeline(client, server, session.keylog())
    rows = pcap_files.build_files(capture, streams)
    assert any(row["source"] == "http_body" and row["size"] == 5 for row in rows)
    text = " ".join(pcap.build_summary(capture, streams))
    assert "decrypted" in text and "olicyber.it" in text


def test_decrypted_stream_follows_in_order_with_packets() -> None:
    from triage_web import pcap_filter

    session = Tls13()
    client, server = session.flows()
    capture, streams, _summary, _findings = pipeline(client, server, session.keylog())
    pcap_filter.index_capture(capture, streams)
    followed = pcap_filter.follow_stream(capture, 1)
    assert followed is not None and followed["bytes"] == capture.stats["_stream_material"][0]["bytes"]
    assert any(FLAG in segment["text"] for segment in followed["segments"])


def test_decrypted_request_packets_answer_http_and_tcp_contains_filters() -> None:
    from triage_web import pcap_filter

    session = Tls13()
    client, server = session.flows()
    capture, streams, _summary, _findings = pipeline(client, server, session.keylog())
    pcap_filter.index_capture(capture, streams)
    by_host = pcap_filter.query_packets(capture, 'http.host == "olicyber.it"', 0, 50)
    assert by_host["matched"] == 1 and by_host["rows"][0]["proto"] == "http"
    assert pcap_filter.query_packets(capture, 'tcp contains "X-Flag"', 0, 50)["matched"] == 1
    assert pcap_filter.query_packets(capture, 'frame contains "X-Flag"', 0, 50)["matched"] == 0


def analyze_route(client: TestClient, payload: bytes, **form: str) -> dict:
    response = client.post(
        "/api/pcap/analyze", files={"file": ("t.pcap", payload, "application/octet-stream")}, data=form
    )
    assert response.status_code == 200, response.text
    return response.json()


def capture_bytes(client_bytes: bytes, server_bytes: bytes) -> bytes:
    return make_pcap([(1000 + i, 0, f) for i, f in enumerate(tcp_flow(client_bytes, server_bytes))])


def test_analyze_route_accepts_a_key_log_and_hides_the_secrets(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    session = Tls13()
    client, server = session.flows()
    caplog.set_level(logging.DEBUG)
    http = TestClient(server_app())
    body = analyze_route(http, capture_bytes(client, server), keylog=session.keylog())
    assert body["tls_keys"]["decrypted"] == 1 and body["streams"][0]["decrypted"] is True
    assert any(f["strategy"] == "plaintext" and f["value"] == FLAG for f in body["findings"])
    for secret in session.secrets.values():
        assert secret.hex() not in http.get("/api/pcap/stream/" + body["capture_id"] + "/0").text
        assert secret.hex() not in str(body)
        assert secret.hex() not in caplog.text


def server_app():
    return server.app


def test_keylog_route_reanalyzes_the_stored_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    session = Tls13()
    client, server_bytes = session.flows()
    http = TestClient(server.app)
    first = analyze_route(http, capture_bytes(client, server_bytes))
    assert first["tls_keys"]["decrypted"] == 0 and not any(f["value"] == FLAG for f in first["findings"])
    second = http.post(f"/api/pcap/keylog/{first['capture_id']}", data={"keylog": session.keylog()})
    assert second.status_code == 200
    body = second.json()
    assert body["capture_id"] == first["capture_id"]
    assert body["tls_keys"]["decrypted"] == 1
    assert any(f["value"] == FLAG for f in body["findings"])
    stream = http.get(f"/api/pcap/stream/{body['capture_id']}/0").json()
    assert FLAG in str(stream)
    third = http.post(f"/api/pcap/keylog/{first['capture_id']}", data={"keylog": "junk"})
    assert third.json()["tls_keys"]["decrypted"] == 1


def test_keylog_route_unknown_capture_and_oversize(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    http = TestClient(server.app)
    assert http.post("/api/pcap/keylog/nope", data={"keylog": "x"}).status_code == 404
    session = Tls13()
    first = analyze_route(http, capture_bytes(*session.flows()))
    monkeypatch.setattr(server, "_MAX_KEYLOG_BYTES", 10)
    big = http.post(f"/api/pcap/keylog/{first['capture_id']}", data={"keylog": "x" * 100})
    assert big.status_code == 413


def test_keylog_input_survives_to_the_second_analysis_of_the_same_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    session = Tls13()
    http = TestClient(server.app)
    first = analyze_route(http, capture_bytes(*session.flows()), keylog=session.keylog())
    again = http.post(f"/api/pcap/keylog/{first['capture_id']}", data={"keylog": ""}).json()
    assert again["tls_keys"]["decrypted"] == 1


def test_index_keylog_input_is_wired_and_escaped() -> None:
    text = TestClient(server.app).get("/").text
    for element_id in ("pcap-keylog-text", "pcap-keylog-file", "pcap-keylog-status", "pcap-keylog-apply"):
        assert f'id="{element_id}"' in text
    assert "/api/pcap/keylog/" in text
    start = text.index("function renderPcapKeylogStatus(")
    body = text[start : text.index("function ", start + 10)]
    assert "textContent" in body and "innerHTML" not in body
    assert "decrypted" in text[text.index("function pcapTlsBadge(") : text.index("function pcapSummaryHtml(")]


@pytest.mark.skipif(
    not (os.environ.get("TRIAGE_REAL_TLS_PCAP") and os.environ.get("TRIAGE_REAL_TLS_KEYS")),
    reason="set TRIAGE_REAL_TLS_PCAP and TRIAGE_REAL_TLS_KEYS to local files",
)
def test_real_capture_with_key_log() -> None:
    capture = pcap.read_capture(Path(os.environ["TRIAGE_REAL_TLS_PCAP"]).read_bytes())
    streams = pcap.build_streams(capture)
    keys = Path(os.environ["TRIAGE_REAL_TLS_KEYS"]).read_text()
    summary = pcap_tlsdec.decrypt_streams(capture, streams, keys)
    assert summary["decrypted"] >= 1
    findings, _objects = pcap.run_strategies(capture, streams, None)
    assert any(f["strategy"] == "plaintext" and "flag{" in f["value"] for f in findings)


def stream_entry(client: bytes, server: bytes) -> dict:
    return {
        "data": client + server,
        "dirs": [
            {"start": 0, "length": len(client), "layout": [(0, len(client), 1, 1.0)]},
            {"start": len(client), "length": len(server), "layout": [(len(client), len(server), 2, 2.0)]},
        ],
    }


def test_walk_stops_on_bad_record_head_and_truncation() -> None:
    assert pcap_tlsdec._walk(b"\x99\x03\x03\x00\x01") == []
    assert pcap_tlsdec._walk(b"\x16\x03\x03\x00\x10" + b"ab") == []


def test_first_handshake_guards_against_oversize_and_overrun() -> None:
    big = [(0, 22, b"\x16\x03\x03\xff\xff", b"\x00" * (pcap_tls.MAX_HANDSHAKE_BYTES + 1))]
    assert pcap_tlsdec._first_handshake(big, 1) is None
    overrun = [(0, 22, b"\x16\x03\x03\x00\x00", b"\x01\xff\xff\xff")]
    assert pcap_tlsdec._first_handshake(overrun, 1) is None


def test_open13_rejects_empty_inner_payload() -> None:
    keys = (b"\x01" * 16, b"\x02" * 12)
    header = b"\x17\x03\x03\x00\x11"
    nonce = pcap_tlsdec._xor_nonce(keys[1], 0)
    payload = AESGCM(keys[0]).encrypt(nonce, b"\x00", header)
    assert pcap_tlsdec._open13(keys, False, 0, header, payload) is None


def test_decrypt13_alert_missing_app_secret_and_clean_finish_paths() -> None:
    suite = 0x1301
    digest, key_len, _chacha = pcap_tlsdec._SUITES_13[suite]
    secret = b"\x07" * 32
    app_key = pcap_tlsdec.expand_label(secret, "key", b"", key_len, digest)
    app_iv = pcap_tlsdec.expand_label(secret, "iv", b"", 12, digest)
    hs_key = pcap_tlsdec.expand_label(b"\x08" * 32, "key", b"", key_len, digest)
    hs_iv = pcap_tlsdec.expand_label(b"\x08" * 32, "iv", b"", 12, digest)
    finished = handshake(20, b"\x00" * 32)
    sealed = seal13(app_key, app_iv, 0, 21, b"\x01\x00")
    chunks, note = pcap_tlsdec._decrypt13(
        [(0, 23, sealed[:5], sealed[5:])],
        {"CLIENT_TRAFFIC_SECRET_0": secret},
        suite,
        True,
        pcap_tlsdec._Budget(),
    )
    assert chunks == [] and note is None
    first = seal13(hs_key, hs_iv, 0, 22, finished)
    second = seal13(hs_key, hs_iv, 1, 23, b"data")
    chunks, note = pcap_tlsdec._decrypt13(
        [(0, 23, first[:5], first[5:]), (len(first), 23, second[:5], second[5:])],
        {"CLIENT_HANDSHAKE_TRAFFIC_SECRET": b"\x08" * 32},
        suite,
        True,
        pcap_tlsdec._Budget(),
    )
    assert chunks == [] and note == "the key log has no application traffic secret for this direction"
    app_data = seal13(app_key, app_iv, 0, 23, b"GET /")
    app_alert = seal13(app_key, app_iv, 1, 21, b"\x01\x00")
    chunks, note = pcap_tlsdec._decrypt13(
        [
            (0, 23, first[:5], first[5:]),
            (len(first), 23, app_data[:5], app_data[5:]),
            (len(first) + len(app_data), 23, app_alert[:5], app_alert[5:]),
        ],
        {"CLIENT_HANDSHAKE_TRAFFIC_SECRET": b"\x08" * 32, "CLIENT_TRAFFIC_SECRET_0": secret},
        suite,
        True,
        pcap_tlsdec._Budget(),
    )
    assert len(chunks) == 1 and note is None


def test_open12_short_payloads_and_bad_padding_fail_closed() -> None:
    master = b"\x42" * 48
    cr = bytes(range(1, 33))
    sr = bytes(range(101, 133))
    header = b"\x17\x03\x03\x00\x10"
    block = pcap_tlsdec._key_block_12(master, cr, sr, 0xC02F)
    assert pcap_tlsdec._open12(block, 0xC02F, "client", 0, header, b"\x00" * 10) is None
    block = pcap_tlsdec._key_block_12(master, cr, sr, 0xCCA8)
    assert pcap_tlsdec._open12(block, 0xCCA8, "client", 0, header, b"\x00" * 8) is None
    block = pcap_tlsdec._key_block_12(master, cr, sr, 0xC013)
    assert pcap_tlsdec._open12(block, 0xC013, "client", 0, header, b"\x00" * 17) is None
    encryptor = Cipher(algorithms.AES(block["client_key"]), modes.CBC(b"\x00" * 16)).encryptor()
    payload = b"\x00" * 16 + encryptor.update(b"\x00" * 16) + encryptor.finalize()
    assert pcap_tlsdec._open12(block, 0xC013, "client", 0, header, payload) is None


def test_decrypt12_budget_and_alert_break() -> None:
    session = Tls12(0xC013)
    block = pcap_tlsdec._key_block_12(session.master, CLIENT_RANDOM, SERVER_RANDOM, 0xC013)
    budget = pcap_tlsdec._Budget()
    budget.left = 0
    records = [(0, 20, b"\x14\x03\x03\x00\x01", b"\x01"), (1, 23, b"\x17\x03\x03\x00\x10", b"\x00" * 26)]
    chunks, note = pcap_tlsdec._decrypt12(records, block, 0xC013, True, budget)
    assert chunks == [] and note == "record limit reached"
    sealed = session.seal("c", 0, 21, b"\x01\x00")
    records = [(0, 20, b"\x14\x03\x03\x00\x01", b"\x01"), (1, 21, sealed[:5], sealed[5:])]
    chunks, note = pcap_tlsdec._decrypt12(records, block, 0xC013, True, pcap_tlsdec._Budget())
    assert chunks == [] and note is None


def test_decrypt_stream_notes_for_partial_or_unsupported_streams() -> None:
    keys = pcap_tlsdec.parse_keylog(keylog_line("CLIENT_RANDOM", CLIENT_RANDOM, b"\x07" * 48))
    budget = pcap_tlsdec._Budget()
    result = pcap_tlsdec._decrypt_stream(stream_entry(record(23, b"A" * 10), record(23, b"B" * 10)), keys, budget)
    assert result["note"] == "no ClientHello and ServerHello in this stream"
    malformed = stream_entry(
        record(22, handshake(1, b"\x03\x03" + b"\x01" * 10)),
        record(22, server_hello(SERVER_RANDOM, 0x1301)),
    )
    result = pcap_tlsdec._decrypt_stream(malformed, keys, budget)
    assert result["note"] == "malformed hello"
    hrr = stream_entry(
        record(22, hello(CLIENT_RANDOM, [0x1301])),
        record(22, server_hello(pcap_tlsdec._HRR_RANDOM, 0x1301)),
    )
    result = pcap_tlsdec._decrypt_stream(hrr, keys, budget)
    assert result["matched"] is True
    assert result["note"] == "HelloRetryRequest streams are not supported"
    unsupported13 = stream_entry(
        record(22, hello(CLIENT_RANDOM, [0x13FF])),
        record(22, server_hello(SERVER_RANDOM, 0x13FF)),
    )
    result = pcap_tlsdec._decrypt_stream(unsupported13, keys, budget)
    assert result["matched"] is True and "unsupported cipher suite" in result["note"]
    unsupported12 = stream_entry(
        record(22, hello(CLIENT_RANDOM, [0xFFFF], tls13=False)),
        record(22, server_hello(SERVER_RANDOM, 0xFFFF, tls13=False)),
    )
    result = pcap_tlsdec._decrypt_stream(unsupported12, keys, budget)
    assert result["matched"] is True and "unsupported cipher suite" in result["note"]
    no_master = stream_entry(
        record(22, hello(CLIENT_RANDOM, [0xC02F], tls13=False)),
        record(22, server_hello(SERVER_RANDOM, 0xC02F, tls13=False)),
    )
    tls12_keys = pcap_tlsdec.parse_keylog(keylog_line("CLIENT_HANDSHAKE_TRAFFIC_SECRET", CLIENT_RANDOM, b"\x07" * 32))
    result = pcap_tlsdec._decrypt_stream(no_master, tls12_keys, budget)
    assert result["matched"] is True
    assert result["note"] == "the key log has no CLIENT_RANDOM line for this TLS 1.2 stream"


def test_decrypt_streams_skips_non_tls_entries() -> None:
    frames = tcp_flow(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", dport=8080)
    capture = pcap.read_capture(make_pcap([(1000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    summary = pcap_tlsdec.decrypt_streams(capture, streams, keylog_line("CLIENT_RANDOM", CLIENT_RANDOM, b"\x07" * 48))
    assert summary["decrypted"] == 0 and summary["matched"] == 0 and summary["streams"] == []
