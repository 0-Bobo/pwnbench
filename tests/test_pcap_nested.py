from __future__ import annotations

import gzip
import io
import tarfile
import zipfile

import pytest

from triage_web import pcap_files, pcap_nested


class _FakeCapture:
    pass


@pytest.fixture()
def capture_with(monkeypatch: pytest.MonkeyPatch):
    rows: dict[int, bytes] = {}

    def _install(extra: dict[int, bytes]) -> _FakeCapture:
        rows.update(extra)
        monkeypatch.setattr(pcap_files, "get_file", lambda capture, file_id: ("f", rows[file_id]))
        return _FakeCapture()

    return _install


def _gz(blob: bytes) -> bytes:
    return gzip.compress(blob)


def _tar_entry(name: str, blob: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name)
        info.size = len(blob)
        tf.addfile(info, io.BytesIO(blob))
    return buf.getvalue()


def _zip_blob(members: dict[str, bytes], encrypted: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, blob in members.items():
            zf.writestr(name, blob)
    return buf.getvalue()


def test_gz_tar_flagtxt_is_found_like_nw_intro08(capture_with) -> None:
    flag = b"flag{Byt35_Ex7rAct10n_1s_3a5y!}\n"
    capture = capture_with({7: _gz(_tar_entry("flag.txt", flag))})
    body = {"files": [{"id": 7, "kind": "gz", "name": "nw-intro08.pcap.gz", "stream": 1, "packet": 4}]}
    found = pcap_nested.scan_nested(capture, body, None)
    assert flag.strip().decode() in [f["value"] for f in found]
    row = next(f for f in found if f["value"].startswith("flag{") and "flag.txt" in f["location"]["member"])
    assert row["strategy"] == "nested"
    assert row["location"]["file"] == 7
    assert "flag.txt" in row["location"]["member"]


def test_zip_members_are_scanned_and_verified(capture_with) -> None:
    capture = capture_with({3: _zip_blob({"a.txt": b"nothing here\n", "b.txt": b"flag{z1p_n3st3d}\n"})})
    body = {"files": [{"id": 3, "kind": "zip", "name": "x.zip", "stream": 2, "packet": 9}]}
    found = pcap_nested.scan_nested(capture, body, "flag\\{[a-z0-9_]{4,}\\}")
    row = next(f for f in found if f["value"] == "flag{z1p_n3st3d}")
    assert row["confidence"] == "verified"
    assert "b.txt" in row["location"]["member"]


def test_garbage_and_depth_do_not_crash(capture_with) -> None:
    capture = capture_with({5: b"\x1f\x8bnot really gzip at all" + b"\x00" * 40})
    body = {"files": [{"id": 5, "kind": "gz", "name": "bad.gz", "stream": 0, "packet": 0}]}
    assert pcap_nested.scan_nested(capture, body, None) == []
    flag = b"flag{d33p_n3st}\n"
    inner = _gz(_tar_entry("a", _gz(flag)))
    blob = _gz(_tar_entry("b", inner))
    capture2 = capture_with({6: blob})
    body2 = {"files": [{"id": 6, "kind": "gz", "name": "deep.gz", "stream": 0, "packet": 0}]}
    values = [f["value"] for f in pcap_nested.scan_nested(capture2, body2, None)]
    assert "flag{d33p_n3st}" in values


def test_plain_gz_flag_is_found_directly(capture_with) -> None:
    capture = capture_with({9: _gz(b"the answer is flag{gzz1p_r0ck5} ok\n")})
    body = {"files": [{"id": 9, "kind": "gz", "name": "a.gz", "stream": 3, "packet": 2}]}
    values = [f["value"] for f in pcap_nested.scan_nested(capture, body, None)]
    assert "flag{gzz1p_r0ck5}" in values


def test_tar_members_skip_non_file_entries() -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("docs/")
        info.type = tarfile.DIRTYPE
        tf.addfile(info)
        payload = tarfile.TarInfo("docs/flag.txt")
        payload.size = 5
        tf.addfile(payload, io.BytesIO(b"flag\n"))
    assert pcap_nested._tar_members(buf.getvalue()) == [("docs/flag.txt", b"flag\n")]


def test_tar_members_of_non_tar_bytes_is_empty() -> None:
    assert pcap_nested._tar_members(b"this is not a tar archive at all....") == []


def test_walk_with_an_unknown_kind_has_no_opener() -> None:
    assert pcap_nested._walk("nope", b"whatever", "", [1024], [0]) == []


def test_walk_stops_spending_budget_once_it_is_exhausted() -> None:
    blob = _zip_blob({"a.txt": b"A" * 50, "b.txt": b"B" * 50, "c.txt": b"C" * 50})
    rows = pcap_nested._walk("zip", blob, "", [80], [0])
    assert [name for name, _blob, _kind in rows] == ["/a.txt", "/b.txt"]


def test_walk_beyond_max_depth_leaves_the_innermost_layer_unopened(capture_with) -> None:
    blob = b"flag{t00_d33p}\n"
    for _ in range(pcap_nested.MAX_DEPTH + 2):
        blob = _gz(blob)
    capture = capture_with({11: blob})
    body = {"files": [{"id": 11, "kind": "gz", "name": "abyss.gz", "stream": 0, "packet": 0}]}
    assert pcap_nested.scan_nested(capture, body, None) == []


def test_a_bad_flag_pattern_degrades_to_shape_only_confidence(capture_with) -> None:
    capture = capture_with({12: _gz(b"flag{bad_re_gate}\n")})
    body = {"files": [{"id": 12, "kind": "gz", "name": "x.gz", "stream": 1, "packet": 2}]}
    found = pcap_nested.scan_nested(capture, body, "[unclosed")
    assert [f["value"] for f in found] == ["flag{bad_re_gate}"]
    assert [f["confidence"] for f in found] == ["shape-only"]
