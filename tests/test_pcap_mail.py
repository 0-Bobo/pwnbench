from __future__ import annotations

import base64
import hashlib
import io
import zipfile

import pytest
from _pcap_helpers import make_pcap
from fastapi.testclient import TestClient
from test_pcap_tls import record, tcp_flow

from triage_web import pcap, pcap_files, pcap_mail, server

BOUNDARY = "XXBOUNDARYXX"


def make_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("note.txt", "hello from the attachment\n" * 20)
    return buf.getvalue()


def wrap64(data: bytes, width: int = 72) -> str:
    text = base64.b64encode(data).decode()
    return "\r\n".join(text[i : i + width] for i in range(0, len(text), width))


def mime_message(
    attachment: bytes,
    name: str = "secret.zip",
    body: str = "Hello,\r\nthe archive password: PERRY\r\nBye\r\n",
    encoded_body: str | None = None,
) -> bytes:
    text_headers = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 7bit\r\n"
    if encoded_body is not None:
        text_headers = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n"
        body = encoded_body
    return (
        "From: IT <it@corp.test>\r\nTo: Agent <agent@corp.test>\r\nSubject: New credentials\r\n"
        "MIME-Version: 1.0\r\n"
        f'Content-Type: multipart/mixed; boundary="{BOUNDARY}"\r\n\r\n'
        "This is a multi-part message in MIME format.\r\n"
        f"--{BOUNDARY}\r\n{text_headers}\r\n{body}\r\n"
        f"--{BOUNDARY}\r\n"
        f'Content-Type: application/zip; name="{name}"\r\n'
        f'Content-Disposition: attachment; filename="{name}"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n"
        f"{wrap64(attachment)}\r\n"
        f"--{BOUNDARY}--\r\n"
    ).encode()


def smtp_frames(message: bytes, dport: int = 25) -> list[bytes]:
    stuffed = message.replace(b"\r\n.", b"\r\n..")
    client = (
        b"EHLO box\r\nMAIL FROM:<it@corp.test>\r\nRCPT TO:<agent@corp.test>\r\nDATA\r\n"
        + stuffed
        + b"\r\n.\r\nQUIT\r\n"
    )
    server_side = b"220 mx ESMTP\r\n250 ok\r\n354 go\r\n250 queued\r\n221 bye\r\n"
    return tcp_flow(client, server_side, dport=dport, chunk=300)


def pop3_frames(message: bytes) -> list[bytes]:
    client = b"USER a\r\nPASS b\r\nRETR 1\r\nQUIT\r\n"
    stuffed = message.replace(b"\r\n.", b"\r\n..")
    server_side = b"+OK ready\r\n+OK\r\n+OK\r\n+OK 123 octets\r\n" + stuffed + b"\r\n.\r\n+OK bye\r\n"
    return tcp_flow(client, server_side, dport=110, chunk=300)


def imap_frames(message: bytes) -> list[bytes]:
    client = b"a1 LOGIN u p\r\na2 SELECT INBOX\r\na3 FETCH 1 (BODY[])\r\na4 LOGOUT\r\n"
    server_side = (
        b"* OK IMAP ready\r\na1 OK logged in\r\n* 1 EXISTS\r\na2 OK selected\r\n"
        + f"* 1 FETCH (BODY[] {{{len(message)}}}\r\n".encode()
        + message
        + b")\r\na3 OK fetched\r\na4 OK bye\r\n"
    )
    return tcp_flow(client, server_side, dport=143, chunk=300)


def analyze(frames: list[bytes]) -> tuple[pcap.Capture, list[dict], list[dict]]:
    capture = pcap.read_capture(make_pcap([(2000 + i, 0, f) for i, f in enumerate(frames)]))
    streams = pcap.build_streams(capture)
    pcap.run_strategies(capture, streams, None)
    findings = pcap_mail.analyze_mail(capture, streams)
    files = pcap_files.build_files(capture, streams)
    return capture, findings, files


def mail_files(files: list[dict]) -> list[dict]:
    return [f for f in files if f["source"] == "mail"]


@pytest.mark.parametrize("builder", [smtp_frames, pop3_frames, imap_frames])
def test_attachment_and_body_are_extracted_for_each_protocol(builder) -> None:
    attachment = make_zip()
    capture, findings, files = analyze(builder(mime_message(attachment)))
    rows = mail_files(files)
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "secret.zip"
    assert row["kind"] == "zip"
    assert row["size"] == len(attachment)
    assert row["sha256"] == hashlib.sha256(attachment).hexdigest()
    assert row["encoding"] == "base64"
    assert row["stream"] == 0 and row["packet"] is not None and row["offset"] is not None
    assert "New credentials" in row["note"]
    _, data = pcap_files.get_file(capture, row["id"])
    assert data == attachment
    bodies = [f for f in findings if f["strategy"] == "mail_body"]
    assert len(bodies) == 1
    assert "password: PERRY" in bodies[0]["value"]
    assert "Subject: New credentials" in bodies[0]["detail"]
    assert bodies[0]["location"]["stream"] == 0
    assert bodies[0]["confidence"] == "shape-only"


def test_unvalidated_zip_magic_still_gets_the_zip_kind() -> None:
    odd = b"PK" + bytes([3, 4, 0x33, 3, 1, 0, 0x63, 0]) + bytes(range(60))
    _, _, files = analyze(smtp_frames(mime_message(odd)))
    row = mail_files(files)[0]
    assert row["kind"] == "zip" and row["validated"] is False


def test_dot_stuffed_smtp_body_is_unstuffed() -> None:
    message = mime_message(make_zip(), body="line one\r\n.starts with a dot\r\npassword: DOTTY\r\n")
    _, findings, _ = analyze(smtp_frames(message))
    assert ".starts with a dot" in findings[0]["value"]
    assert "..starts" not in findings[0]["value"]
    assert "password: DOTTY" in findings[0]["value"]


def test_quoted_printable_body_is_decoded() -> None:
    message = mime_message(make_zip(), encoded_body="Caff=C3=A8 password: =50ERRY=\r\n continues\r\n")
    _, findings, _ = analyze(smtp_frames(message))
    assert "Caffè password: PERRY continues" in findings[0]["value"].replace("\r", "").replace("\n", "")


def test_single_part_message_with_a_base64_body_is_an_attachment() -> None:
    payload = b"\x00\x01binary payload\xff" * 5
    message = (
        "From: a@b\r\nSubject: blob\r\nContent-Type: application/octet-stream; name=blob.bin\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n" + wrap64(payload) + "\r\n"
    ).encode()
    capture, findings, files = analyze(smtp_frames(message))
    row = mail_files(files)[0]
    assert row["name"] == "blob.bin"
    assert pcap_files.get_file(capture, row["id"])[1] == payload
    assert not [f for f in findings if f["strategy"] == "mail_body"]


def test_plain_text_only_message_yields_a_body_finding_and_no_file() -> None:
    message = b"From: a@b\r\nSubject: hi\r\n\r\nthe pwd: hunter2\r\n"
    _, findings, files = analyze(smtp_frames(message))
    assert mail_files(files) == []
    assert "pwd: hunter2" in findings[0]["value"]


def test_rfc2231_and_encoded_filenames_are_sanitised() -> None:
    message = mime_message(make_zip(), name="..\\..\\evil name.zip")
    _, _, files = analyze(smtp_frames(message))
    name = mail_files(files)[0]["name"]
    assert name == "evil_name.zip"
    star = (
        "Subject: s\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
        "Content-Type: application/zip\r\n"
        "Content-Disposition: attachment; filename*=UTF-8''my%20file.zip\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n" + wrap64(make_zip()) + "\r\n--B--\r\n"
    ).encode()
    _, _, files = analyze(smtp_frames(star))
    assert mail_files(files)[0]["name"] == "my_file.zip"


def test_two_messages_on_one_connection() -> None:
    first = mime_message(make_zip(), name="a.zip")
    second = mime_message(make_zip() + b"x", name="b.zip")
    client = b"EHLO x\r\nDATA\r\n" + first + b"\r\n.\r\nDATA\r\n" + second + b"\r\n.\r\nQUIT\r\n"
    _, findings, files = analyze(tcp_flow(client, b"220 hi\r\n", dport=25, chunk=400))
    assert sorted(f["name"] for f in mail_files(files)) == ["a.zip", "b.zip"]
    assert len([f for f in findings if f["strategy"] == "mail_body"]) == 2


def test_port_is_not_required_when_the_content_looks_like_smtp() -> None:
    _, _, files = analyze(smtp_frames(mime_message(make_zip()), dport=2626))
    assert len(mail_files(files)) == 1


def test_non_mail_stream_on_port_25_is_ignored() -> None:
    _, findings, files = analyze(tcp_flow(b"\x00\x01random bytes", b"\x02", dport=25))
    assert findings == [] and mail_files(files) == []


def test_tls_streams_are_never_parsed() -> None:
    hello = record(22, b"\x01\x00\x00\x04\x03\x03\x00\x00")
    _, findings, files = analyze(tcp_flow(hello + mime_message(make_zip()), hello, dport=25))
    assert findings == [] and mail_files(files) == []


def test_malformed_mime_never_raises() -> None:
    cases = [
        b"Content-Type: multipart/mixed\r\n\r\nno boundary here\r\n",
        b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n!!!notb64\r\n--B--\r\n",
        b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nnever closed",
        b"\r\n\r\n\r\n",
        b"Content-Type: " + b"x" * 70000 + b"\r\n\r\nbody",
    ]
    for case in cases:
        analyze(smtp_frames(case))


def test_nested_multipart_depth_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    inner = mime_message(make_zip(), name="deep.zip")
    message = inner
    for level in range(8):
        b = f"L{level}"
        message = (
            f'Content-Type: multipart/mixed; boundary="{b}"\r\n\r\n--{b}\r\n'.encode()
            + b"Content-Type: message/rfc822\r\n\r\n"
            + message
            + f"\r\n--{b}--\r\n".encode()
        )
    _, _, files = analyze(smtp_frames(message))
    assert mail_files(files) == []
    monkeypatch.setattr(pcap_mail, "MAX_DEPTH", 20)
    _, _, files = analyze(smtp_frames(message))
    assert [f["name"] for f in mail_files(files)] == ["deep.zip"]


def test_part_count_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_PARTS", 3)
    parts = "".join(
        f"--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=p{i}.bin\r\n"
        f"Content-Transfer-Encoding: base64\r\n\r\n{base64.b64encode(bytes([i + 1]) * 9).decode()}\r\n"
        for i in range(10)
    )
    message = ("Subject: many\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + parts + "--B--\r\n").encode()
    _, _, files = analyze(smtp_frames(message))
    assert len(mail_files(files)) == 3


def test_decoded_part_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_PART_BYTES", 100)
    _, findings, files = analyze(smtp_frames(mime_message(make_zip())))
    assert mail_files(files) == []
    assert any("exceeds" in (f.get("detail") or "") + f["value"] for f in findings)


def test_message_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_MESSAGE_BYTES", 200)
    _, _, files = analyze(smtp_frames(mime_message(make_zip())))
    assert mail_files(files) == []


def test_message_count_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_MESSAGES", 1)
    client = b"DATA\r\nSubject: a\r\n\r\nbody a\r\n.\r\nDATA\r\nSubject: b\r\n\r\nbody b\r\n.\r\n"
    _, findings, _ = analyze(tcp_flow(client, b"220 hi\r\n", dport=25))
    assert len([f for f in findings if f["strategy"] == "mail_body"]) == 1


def test_imap_literal_larger_than_the_cap_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_MESSAGE_BYTES", 50)
    _, _, files = analyze(imap_frames(mime_message(make_zip())))
    assert mail_files(files) == []


def test_mail_rows_keep_http_ranking_and_do_not_break_dedupe() -> None:
    attachment = make_zip()
    frames = smtp_frames(mime_message(attachment)) + tcp_flow(b"x" + attachment, b"", dport=9007, sport=50000)
    _, _, files = analyze(frames)
    sha = hashlib.sha256(attachment).hexdigest()
    sources = {(f["source"], f["stream"]) for f in files if f["sha256"] == sha}
    assert ("mail", 0) in sources


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


def test_analyze_route_surfaces_mail_files_findings_and_download(client: TestClient) -> None:
    attachment = make_zip()
    data = make_pcap([(3000 + i, 0, f) for i, f in enumerate(smtp_frames(mime_message(attachment)))])
    resp = client.post("/api/pcap/analyze", files={"file": ("m.pcap", data, "application/octet-stream")})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    row = next(f for f in body["files"] if f["source"] == "mail")
    assert row["name"] == "secret.zip"
    dl = client.get(f"/api/pcap/file/{body['capture_id']}/{row['id']}")
    assert dl.content == attachment
    assert dl.headers["content-disposition"].startswith('attachment; filename="secret.zip"')
    finding = next(f for f in body["findings"] if f["strategy"] == "mail_body")
    assert "password: PERRY" in finding["value"]
    assert "data" not in row


def test_header_folding_bare_lf_and_encoded_words() -> None:
    message = b"Subject: =?utf-8?B?Y2Fmw6g=?=\nTo: a@b,\n   c@d\nContent-Type: text/plain\n\nplain body\n"
    _, findings, _ = analyze(smtp_frames(message))
    assert "Subject: cafè" in findings[0]["detail"]
    assert "To: a@b, c@d" in findings[0]["detail"]
    assert findings[0]["value"] == "plain body"
    bare = b"\nbody only after a blank first line\n"
    _, findings, _ = analyze(smtp_frames(bare))
    assert "body only" in findings[0]["value"]
    _, findings, _ = analyze(smtp_frames(b"Subject: =?nosuch?q?hi?=\r\n\r\nbody\r\n"))
    assert "=?nosuch?q?hi?=" in findings[0]["detail"]


def test_unknown_charsets_and_bad_base64_lengths_are_tolerated() -> None:
    message = (
        "Subject: s\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
        "--B\r\nContent-Type: text/plain; charset=nosuch\r\n\r\ncaf\xe9 text\r\n"
        "--B\r\nContent-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename*=nosuch''odd.bin\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nQUJDR\r\n--B--\r\n"
    ).encode("latin-1")
    capture, findings, files = analyze(smtp_frames(message))
    assert "text" in findings[0]["value"]
    row = mail_files(files)[0]
    assert row["name"] == "odd.bin"
    assert pcap_files.get_file(capture, row["id"])[1] == b"ABC"


def test_html_only_body_is_reduced_to_text() -> None:
    message = b"Subject: h\r\nContent-Type: text/html\r\n\r\n<p>password:&nbsp;<b>HTMLPASS</b></p>\r\n"
    _, findings, _ = analyze(smtp_frames(message))
    assert "HTMLPASS" in findings[0]["value"] and "<b>" not in findings[0]["value"]


def test_nested_part_cap_and_unclosed_data(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_PARTS", 3)
    leaf = (
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=f{n}.bin\r\n\r\ndata{n}\r\n"
    )

    def inner(tag: str, a: int, b: int) -> str:
        return (
            f"--O\r\nContent-Type: multipart/mixed; boundary={tag}\r\n\r\n--{tag}\r\n{leaf.format(n=a)}"
            f"--{tag}\r\n{leaf.format(n=b)}--{tag}--\r\n"
        )

    message = (
        "Subject: n\r\nContent-Type: multipart/mixed; boundary=O\r\n\r\n"
        + inner("I1", 1, 2)
        + inner("I2", 3, 4)
        + "--O--\r\n"
    ).encode()
    _, findings, files = analyze(smtp_frames(message))
    assert len(mail_files(files)) == 3
    assert any("more than 3 parts" in f["value"] for f in findings)
    _, findings, _ = analyze(tcp_flow(b"DATA\r\nSubject: cut\r\n\r\nunterminated body\r\n", b"220 hi\r\n", dport=25))
    assert "unterminated body" in findings[0]["value"]


def test_part_size_precheck_and_cross_stream_message_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_mail, "MAX_PART_BYTES", 10)
    _, findings, files = analyze(smtp_frames(mime_message(make_zip())))
    assert mail_files(files) == []
    assert any("exceeds 10 bytes" in f["value"] for f in findings)
    monkeypatch.setattr(pcap_mail, "MAX_PART_BYTES", pcap_files.MAX_DECODED_BYTES)
    monkeypatch.setattr(pcap_mail, "MAX_MESSAGES", 1)
    one = tcp_flow(b"DATA\r\nSubject: a\r\n\r\nfirst\r\n.\r\n", b"220 x\r\n", dport=25, sport=40001)
    two = tcp_flow(b"DATA\r\nSubject: b\r\n\r\nsecond\r\n.\r\n", b"220 x\r\n", dport=25, sport=40002)
    _, findings, _ = analyze(one + two)
    assert len([f for f in findings if f["strategy"] == "mail_body"]) == 1
