"""Unit tests for triage_web/archives.py (plan 28-01).

Fixture building follows 28-RESEARCH.md §R5: every archive fixture is built
inline (no committed binary fixtures): `_make_zip` mirrors the
scripts/test_fetch_openecsc_corpus.py:437 helper, hostile/odd inputs are
crafted with plain stdlib writers, and cap tests monkeypatch the module consts
small (the tests/test_server_unit.py:474-479 `_MAX_UPLOAD_BYTES` precedent).

Sections: fixture helpers → detect_kind matrix → detect_kind_path →
inspect_archive zip suite → caps suite → 7z-absent suite → corrupt/not-archive
suite → registry suite → module-hygiene suite → route seam (mirror of
tests/test_server_unit.py upload patterns) → 28-02 member-name/link security
set → 28-02 tar family + streams → 28-02 depth-3 recursion → 28-02 extract +
staged extraction → 28-02 extract route seam → 28-03 inspect drill-down →
28-02 security-attack suite (the 14-case list, with a case → test map in its
section docstring) → 28-04 7z suite (py7zr-backed listing/extract parity:
happy paths, hostile-name stubs proving our verdicts run before any py7zr
call, flag-false install-hint degradation, caps).
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import shutil
import tarfile
import tempfile
import zipfile
from pathlib import Path

import py7zr
import pytest
from fastapi.testclient import TestClient

from triage_web import archives, server

ELF_MAGIC_PAYLOAD = b"\x7fELF" + b"\x00" * 64
TEXT_PAYLOAD = b"plain text note\n"
NUL_PAYLOAD = b"\x00\x01\x02binary-ish blob"


# ---------------------------------------------------------------------------
# Fixture helpers (28-RESEARCH.md §R5: all built inline into tmp_path)
# ---------------------------------------------------------------------------


def _zip_bytes(entries: dict[str, bytes], **zip_kwargs) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", **zip_kwargs) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_zip(path: Path, entries: dict[str, bytes], **zip_kwargs) -> None:
    path.write_bytes(_zip_bytes(entries, **zip_kwargs))


def _tar_bytes(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name="payload.bin")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _make_v7_tar(path: Path) -> None:
    """Hand-built pre-POSIX (v7) tar: no ustar magic at offset 257, valid chksum.

    This is the header shape detect_kind's head scan cannot classify, only the
    tarfile.is_tarfile fallback in detect_kind_path settles it.
    """
    buf = bytearray(512)
    name = b"payload.bin"
    buf[0 : len(name)] = name
    buf[100:108] = b"0000644\x00"  # mode
    buf[108:116] = b"0000000\x00"  # uid
    buf[116:124] = b"0000000\x00"  # gid
    buf[124:136] = b"00000000007\x00"  # size (7 bytes of payload)
    buf[136:148] = b"00000000000\x00"  # mtime
    buf[148:156] = b"        "  # chksum placeholder (8 spaces)
    buf[156:157] = b"0"  # typeflag: regular file
    chksum = sum(buf)
    buf[148:156] = f"{chksum:06o}\x00 ".encode()
    payload = b"payload"
    with open(path, "wb") as fh:
        fh.write(bytes(buf))
        fh.write(payload.ljust(512, b"\x00"))
        fh.write(b"\x00" * 1024)


# ---------------------------------------------------------------------------
# detect_kind: the nine-return magic matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (b"PK\x03\x04" + b"\x14\x00\x00\x00" + b"\x00" * 296, "zip"),
        (tarfile.TarInfo("member.txt").tobuf()[:262], "tar"),
        (b"\x1f\x8b\x08\x00" + b"\x00" * 298, "gz"),
        (b"\xfd7zXZ\x00" + b"\x00" * 296, "xz"),
        (b"BZh9" + b"\x00" * 298, "bz2"),
        (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 296, "7z"),
        (b"\x7fELF\x02\x01\x01" + b"\x00" * 297, "elf"),
        (b"MZ" + b"\x00" * 310, "pe"),
        (b"hello world", "unknown"),
    ],
)
def test_detect_kind_matrix(head: bytes, expected: str) -> None:
    assert archives.detect_kind(head) == expected


def test_detect_kind_checks_archive_magics_before_executable_magics() -> None:
    # A tar whose first member name starts with "MZ" must classify as tar:
    # an archive is never misread as binary payload (D-01 ordering rule).
    head = b"MZ" + b"\x00" * 255 + b"ustar"
    assert len(head) == 262
    assert head[257:262] == b"ustar"
    assert archives.detect_kind(head) == "tar"


# ---------------------------------------------------------------------------
# detect_kind_path: shared reader, head scan, v7-tar fallback
# ---------------------------------------------------------------------------


def test_detect_kind_path_elf_goes_through_the_shared_autopwn_reader(tmp_path: Path) -> None:
    p = tmp_path / "run.elf"
    p.write_bytes(ELF_MAGIC_PAYLOAD)
    assert archives.detect_kind_path(p) == "elf"


def test_detect_kind_path_zip(tmp_path: Path) -> None:
    p = tmp_path / "handout.zip"
    _make_zip(p, {"x.txt": b"hi"})
    assert archives.detect_kind_path(p) == "zip"


def test_detect_kind_path_real_tar_has_ustar_at_257(tmp_path: Path) -> None:
    p = tmp_path / "handout.tar"
    p.write_bytes(_tar_bytes(b"payload"))
    assert archives.detect_kind_path(p) == "tar"


def test_detect_kind_path_settles_a_v7_tar_via_the_is_tarfile_fallback(tmp_path: Path) -> None:
    p = tmp_path / "v7.tar"
    _make_v7_tar(p)
    assert archives.detect_kind(p.read_bytes()[:262]) == "unknown"  # head scan alone cannot
    assert archives.detect_kind_path(p) == "tar"


# ---------------------------------------------------------------------------
# inspect_archive: read-only zip listing (happy path, fields, totals)
# ---------------------------------------------------------------------------


def test_inspect_archive_lists_zip_members_with_magic_kinds_and_no_writes(tmp_path: Path) -> None:
    inner = _zip_bytes({"inner.txt": b"hi"})
    entries = {
        "src/": b"",
        "src/run.elf": ELF_MAGIC_PAYLOAD,
        "notes.txt": TEXT_PAYLOAD,
        "blob.dat": NUL_PAYLOAD,
        "nested.zip": inner,
    }
    zip_path = tmp_path / "members.zip"
    _make_zip(zip_path, entries)

    before = sorted(p.name for p in tmp_path.iterdir())
    tree = archives.inspect_archive(zip_path)
    after = sorted(p.name for p in tmp_path.iterdir())

    # Non-write proof: listing the archive created nothing on disk.
    assert before == after == ["members.zip"]
    assert Path(tree.archive_path).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())

    assert tree.filename == "members.zip"
    assert tree.kind == "zip"
    assert len(tree.members) == len(entries) == 5

    by_path = {m.path: m for m in tree.members}
    assert set(by_path) == {name.rstrip("/") for name in entries}

    elf = by_path["src/run.elf"]
    assert elf.kind == "elf"
    assert elf.is_binary is True
    assert elf.is_dir is False
    assert elf.nested is False
    assert elf.size == len(ELF_MAGIC_PAYLOAD)
    assert elf.depth == 0
    assert elf.refused is False
    assert elf.refuse_reason is None
    assert elf.children == []

    text = by_path["notes.txt"]
    assert text.kind not in ("elf", "pe")
    assert text.is_binary is False
    assert text.size == len(TEXT_PAYLOAD)

    blob = by_path["blob.dat"]
    assert blob.kind == "unknown"
    assert blob.is_binary is True  # NUL byte in the magic peek

    nested = by_path["nested.zip"]
    assert nested.kind == "zip"
    assert nested.nested is True  # one of the six archive kinds
    assert nested.size == len(inner)
    assert [c.path for c in nested.children] == ["inner.txt"]  # D-05 recursion is live and read-only
    assert nested.children[0].depth == 1
    assert nested.children[0].kind == "unknown"
    assert nested.children[0].children == []

    src = by_path["src"]
    assert src.is_dir is True
    assert src.kind == "dir"
    assert src.size == 0
    assert src.path == "src"  # trailing "/" normalized away
    assert src.is_binary is False

    assert tree.totals == {
        "members": 5,
        "files": 4,
        "dirs": 1,
        "bytes": len(ELF_MAGIC_PAYLOAD) + len(TEXT_PAYLOAD) + len(NUL_PAYLOAD) + len(inner),
        "refused": 0,
    }


def test_inspect_archive_passes_depth_through_to_members(tmp_path: Path) -> None:
    zip_path = tmp_path / "nested_level.zip"
    _make_zip(zip_path, {"a.txt": b"abc"})
    tree = archives.inspect_archive(zip_path, depth=2)
    assert all(m.depth == 2 for m in tree.members)


# ---------------------------------------------------------------------------
# Caps: MAX_MEMBERS / MAX_MEMBER_PATH_LEN / MAX_TOTAL_BYTES (declared sizes)
# ---------------------------------------------------------------------------


def test_member_count_over_the_cap_is_refused(tmp_path: Path) -> None:
    zip_path = tmp_path / "blowup.zip"
    entries = {f"m{i:04d}.bin": b"x" for i in range(5000)}
    _make_zip(zip_path, entries)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(zip_path)
    message = str(exc.value)
    assert "MAX_MEMBERS" in message
    assert "5000" in message


def test_member_path_over_the_cap_is_refused(tmp_path: Path) -> None:
    zip_path = tmp_path / "longname.zip"
    _make_zip(zip_path, {("a" * 513) + ".txt": b"x"})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(zip_path)
    assert "MAX_MEMBER_PATH_LEN" in str(exc.value)


def test_declared_total_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_TOTAL_BYTES", 10)
    zip_path = tmp_path / "bomb.zip"
    _make_zip(zip_path, {"a.txt": b"123456789", "b.txt": b"01"})  # declared 11 > 10
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(zip_path)
    assert "MAX_TOTAL_BYTES" in str(exc.value)


def test_declared_sizes_do_not_have_to_be_trusted_at_write_time(tmp_path: Path) -> None:
    # Inspect is listing + peeks only: nothing is ever decompressed or written,
    # so a lying declared size cannot cause any I/O here (28-02 enforces caps
    # again during extraction's copy loop).
    zip_path = tmp_path / "liar.zip"
    _make_zip(zip_path, {"liar.txt": b"tiny"})
    tree = archives.inspect_archive(zip_path)
    assert tree.members[0].size == 4
    assert tree.totals["bytes"] == 4


# ---------------------------------------------------------------------------
# 7z present-in-magic but absent-in-venv
# ---------------------------------------------------------------------------


def test_7z_without_py7zr_is_refused_with_the_install_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "HAS_PY7ZR", False)
    p = tmp_path / "handout.7z"
    p.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "pip install py7zr" in str(exc.value)


# ---------------------------------------------------------------------------
# Corrupt containers and non-archives
# ---------------------------------------------------------------------------


def test_corrupt_zip_bytes_raise_unsafe_archive_error(tmp_path: Path) -> None:
    p = tmp_path / "corrupt.zip"
    p.write_bytes(b"PK\x03\x04" + b"\xff" * 64)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "unreadable" in str(exc.value)


def test_plain_text_is_not_an_archive(tmp_path: Path) -> None:
    p = tmp_path / "notes.txt"
    p.write_bytes(b"just some text\n")
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "not an archive" in str(exc.value)


# ---------------------------------------------------------------------------
# Registry: uuid ids, last-inspect-wins (A-28-1)
# ---------------------------------------------------------------------------


def _tree(filename: str = "a.zip") -> archives.ArchiveTree:
    return archives.ArchiveTree(filename=filename, kind="zip", archive_path=f"staged/{filename}", members=[], totals={})


def test_register_archive_returns_a_32_hex_id_and_get_returns_the_same_tree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(archives, "_ARCHIVES", {})
    tree = _tree()
    archive_id = archives.register_archive(tree)
    assert len(archive_id) == 32
    assert all(c in "0123456789abcdef" for c in archive_id)
    assert archives.get_archive(archive_id) is tree


def test_register_archive_twice_yields_distinct_ids_and_last_one_wins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(archives, "_ARCHIVES", {})
    first, second = _tree("one.zip"), _tree("two.zip")
    id1 = archives.register_archive(first)
    id2 = archives.register_archive(second)
    assert id1 != id2
    assert archives.get_archive(id2) is second


def test_get_archive_with_an_unknown_id_raises_key_error_named_by_the_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(archives, "_ARCHIVES", {})
    with pytest.raises(KeyError) as exc:
        archives.get_archive("nonexistent")
    assert exc.value.args[0] == "nonexistent"


# ---------------------------------------------------------------------------
# Module hygiene: dependency direction (no scripts/ import, no FastAPI)
# ---------------------------------------------------------------------------


def test_archives_module_imports_nothing_from_scripts_or_fastapi() -> None:
    source = Path(archives.__file__).read_text(encoding="utf-8")
    assert "from scripts" not in source
    assert "import scripts" not in source
    assert "fastapi" not in source.lower()


# ---------------------------------------------------------------------------
# Route seam: mirror of tests/test_server_unit.py upload patterns
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _fresh_session(monkeypatch: pytest.MonkeyPatch):
    s = server.Session()
    monkeypatch.setattr(server, "_session", s)
    yield
    if s.loader is not None:
        s.loader.close()


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


def test_inspect_route_returns_the_member_tree_for_a_zip(app_client: TestClient) -> None:
    payload = _zip_bytes({"src/": b"", "src/run.elf": ELF_MAGIC_PAYLOAD, "notes.txt": TEXT_PAYLOAD})
    r = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert len(body["archive_id"]) == 32
    assert body["filename"] == "handout.zip"
    assert body["kind"] == "zip"

    staged = Path(body["staged_path"])
    assert staged.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert staged.exists()  # the staged archive is a real file on disk

    # The registry points at the same real staged path.
    tree = archives.get_archive(body["archive_id"])
    assert tree.archive_path == body["staged_path"]
    assert Path(tree.archive_path).exists()

    members = {m["path"]: m for m in body["members"]}
    assert members["src/run.elf"]["kind"] == "elf"
    assert members["src/run.elf"]["size"] == len(ELF_MAGIC_PAYLOAD)
    assert members["src/run.elf"]["is_binary"] is True
    assert members["src/run.elf"]["is_dir"] is False
    assert members["notes.txt"]["kind"] == "unknown"
    assert members["notes.txt"]["is_binary"] is False
    assert members["notes.txt"]["size"] == len(TEXT_PAYLOAD)
    assert members["src"]["is_dir"] is True
    assert members["src"]["kind"] == "dir"
    assert members["src"]["path"] == "src"
    assert body["totals"] == {
        "members": 3,
        "files": 2,
        "dirs": 1,
        "bytes": len(ELF_MAGIC_PAYLOAD) + len(TEXT_PAYLOAD),
        "refused": 0,
    }


def test_inspect_route_falls_through_with_the_staged_path_for_non_archives(
    app_client: TestClient,
) -> None:
    r = app_client.post("/api/archive/inspect", files={"file": ("notes.txt", b"just some text\n", "text/plain")})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "not-archive"
    assert body["staged_path"]
    assert body["filename"] == "notes.txt"
    assert Path(body["staged_path"]).exists()


def test_inspect_route_enforces_the_upload_cap_with_413(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 16)
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("big.zip", b"PK\x03\x04" + b"\x00" * 64, "application/zip")},
    )
    assert r.status_code == 413
    assert "16" in r.json()["detail"]


def test_inspect_route_maps_a_corrupt_container_to_400(app_client: TestClient) -> None:
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("corrupt.zip", b"PK\x03\x04" + b"\xff" * 64, "application/zip")},
    )
    assert r.status_code == 400
    assert "unreadable" in r.json()["detail"]


def test_inspect_route_maps_the_7z_absent_dependency_to_400_naming_py7zr(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(archives, "HAS_PY7ZR", False)
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("handout.7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64, "application/octet-stream")},
    )
    assert r.status_code == 400
    assert "py7zr" in r.json()["detail"]


def test_inspect_route_inherits_the_foreign_origin_middleware(app_client: TestClient) -> None:
    # D-03: the new POST sits inside the existing session/request-boundary
    # hardening: the route-agnostic middleware rejects foreign mutations.
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("handout.zip", b"PK\x03\x04", "application/zip")},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "Cross-origin request rejected"


# ---------------------------------------------------------------------------
# 28-02 Task 1: _check_member_name: the four safe_extract_zip checks + cap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reason_part"),
    [
        ("/abs.txt", "absolute"),
        ("\\abs.txt", "absolute"),
        ("C:/abs.txt", "drive"),
        ("..\\evil.txt", "traversal"),
        ("../evil.txt", "traversal"),
        ("a/../b.txt", "traversal"),
        ("a" * 513, "MAX_MEMBER_PATH_LEN"),
    ],
)
def test_check_member_name_refuses_each_hostile_shape(name: str, reason_part: str) -> None:
    reason = archives._check_member_name(name)
    assert reason is not None
    assert reason_part in reason


@pytest.mark.parametrize("name", ["ok.txt", "src/run.elf", "src\\run.elf", "plain.name.txt"])
def test_check_member_name_passes_safe_names(name: str) -> None:
    assert archives._check_member_name(name) is None


def test_zip_member_is_link_mode_matrix() -> None:
    sym = zipfile.ZipInfo("l")
    sym.external_attr = 0o120777 << 16
    sym.create_system = 3
    hard = zipfile.ZipInfo("h")
    hard.external_attr = 0o220000 << 16  # hardlink/link variant fmt
    hard.create_system = 3
    dos = zipfile.ZipInfo("d")  # mode-0 external_attr: DOS-created regular
    reg = zipfile.ZipInfo("r")
    reg.external_attr = 0o100644 << 16
    assert archives._zip_member_is_link(sym) is True
    assert archives._zip_member_is_link(hard) is True
    assert archives._zip_member_is_link(dos) is False
    assert archives._zip_member_is_link(reg) is False


# ---------------------------------------------------------------------------
# 28-02 Task 1: zip traversal + link members refused in the tree
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_name",
    ["../evil.txt", "/abs.txt", "\\abs.txt", "C:/abs.txt", "..\\evil.txt"],
)
def test_traversal_zip_members_are_refused_and_listed(tmp_path: Path, bad_name: str) -> None:
    zip_path = tmp_path / "hostile.zip"
    _make_zip(zip_path, {bad_name: b"payload", "ok.txt": TEXT_PAYLOAD})
    tree = archives.inspect_archive(zip_path)
    # zipfile normalizes os.sep ("\\") to "/" in stored names, so the raw
    # backslash shapes arrive with a normalized name, the refusal must hold
    # either way (the raw shapes are pinned directly by the
    # _check_member_name matrix above).
    stored = next(m for m in tree.members if m.path in (bad_name, bad_name.replace("\\", "/")))
    assert stored.refused is True
    assert stored.refuse_reason is not None
    assert stored.children == []  # refused members never descend
    assert stored.size == len(b"payload")  # refused members keep their listing
    assert next(m for m in tree.members if m.path == "ok.txt").refused is False
    assert tree.totals["refused"] == 1


def _zip_bytes_with_link(link_name: str, fmt_mode: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("target.txt", b"link-target-content")
        info = zipfile.ZipInfo(link_name)
        info.external_attr = fmt_mode << 16
        info.create_system = 3
        zf.writestr(info, b"link-target-content")
    return buf.getvalue()


@pytest.mark.parametrize(
    ("fmt_mode", "reason"),
    [(0o120777, "symlink member refused"), (0o020000, "non-regular member refused")],
)
def test_zip_link_members_are_refused_with_tree_honesty(tmp_path: Path, fmt_mode: int, reason: str) -> None:
    # 0o020000 stands in for the hardlink/link variants: only 16 bits of mode
    # fit the zip's 4-byte external_attr field, and any non-regular fmt beyond
    # symlink lands on the same "non-regular member refused" verdict.
    zip_path = tmp_path / "linked.zip"
    zip_path.write_bytes(_zip_bytes_with_link("link", fmt_mode))
    tree = archives.inspect_archive(zip_path)
    link = next(m for m in tree.members if m.path == "link")
    assert link.refused is True
    assert link.refuse_reason == reason
    assert link.size == len(b"link-target-content")  # the target bytes are still listed
    assert link.children == []
    assert tree.totals["refused"] == 1


# ---------------------------------------------------------------------------
# 28-02 Task 1: the tar family (tar / tar.gz / tar.bz2 / tar.xz)
# ---------------------------------------------------------------------------

_TAR_MODE_SUFFIX = {"w": ".tar", "w:gz": ".tar.gz", "w:bz2": ".tar.bz2", "w:xz": ".tar.xz"}


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
def test_tar_family_inspects_members(tmp_path: Path, mode: str) -> None:
    p = tmp_path / f"handout{_TAR_MODE_SUFFIX[mode]}"
    with tarfile.open(p, mode) as tf:
        for name, data in (("run.elf", ELF_MAGIC_PAYLOAD), ("notes.txt", TEXT_PAYLOAD)):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    tree = archives.inspect_archive(p)
    assert tree.kind == "tar"  # compressed tars settle to tar via the fallback probe
    by_path = {m.path: m for m in tree.members}
    assert by_path["run.elf"].kind == "elf"
    assert by_path["run.elf"].is_binary is True
    assert by_path["notes.txt"].kind == "unknown"
    assert by_path["notes.txt"].is_binary is False
    assert tree.totals == {
        "members": 2,
        "files": 2,
        "dirs": 0,
        "bytes": len(ELF_MAGIC_PAYLOAD) + len(TEXT_PAYLOAD),
        "refused": 0,
    }


def test_tar_inspect_lists_directory_members(tmp_path: Path) -> None:
    p = tmp_path / "withdir.tar"
    with tarfile.open(p, "w") as tf:
        d = tarfile.TarInfo(name="src")
        d.type = tarfile.DIRTYPE
        tf.addfile(d)
        info = tarfile.TarInfo(name="src/run.elf")
        info.size = len(ELF_MAGIC_PAYLOAD)
        tf.addfile(info, io.BytesIO(ELF_MAGIC_PAYLOAD))
    tree = archives.inspect_archive(p)
    by_path = {m.path: m for m in tree.members}
    assert by_path["src"].is_dir is True
    assert by_path["src"].kind == "dir"
    assert by_path["src"].size == 0
    assert by_path["src/run.elf"].kind == "elf"
    assert tree.totals["dirs"] == 1


def test_tar_link_and_device_members_are_refused(tmp_path: Path) -> None:
    p = tmp_path / "hostile.tar"
    with tarfile.open(p, "w") as tf:
        sym = tarfile.TarInfo(name="sym")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
        lnk = tarfile.TarInfo(name="lnk")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "target.txt"
        tf.addfile(lnk)
        dev = tarfile.TarInfo(name="dev")
        dev.type = tarfile.CHRTYPE
        dev.devmajor = 1
        dev.devminor = 3
        tf.addfile(dev)
        ok = tarfile.TarInfo(name="target.txt")
        ok.size = len(b"data")
        tf.addfile(ok, io.BytesIO(b"data"))
    tree = archives.inspect_archive(p)
    reasons = {m.path: m.refuse_reason for m in tree.members}
    assert reasons["sym"] == "symlink member refused"
    assert reasons["lnk"] == "hardlink member refused"
    assert reasons["dev"] == "device/fifo member refused"
    assert reasons["target.txt"] is None
    assert tree.totals["refused"] == 3


def test_tar_traversal_member_is_refused_in_the_pre_scan(tmp_path: Path) -> None:
    p = tmp_path / "hostile.tar"
    with tarfile.open(p, "w") as tf:
        info = tarfile.TarInfo(name="../evil.txt")
        info.size = len(b"payload")
        tf.addfile(info, io.BytesIO(b"payload"))
    tree = archives.inspect_archive(p)
    bad = tree.members[0]
    assert bad.refused is True
    assert "traversal" in bad.refuse_reason
    assert tree.totals["refused"] == 1


def test_tar_declared_total_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_TOTAL_BYTES", 10)
    p = tmp_path / "bomb.tar"
    with tarfile.open(p, "w") as tf:
        for name, data in (("a.txt", b"123456789"), ("b.txt", b"01")):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_TOTAL_BYTES" in str(exc.value)


def test_tar_member_count_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBERS", 2)
    p = tmp_path / "blowup.tar"
    with tarfile.open(p, "w") as tf:
        for i in range(3):
            info = tarfile.TarInfo(name=f"m{i}.txt")
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_MEMBERS" in str(exc.value)


def test_fake_tar_head_is_wrapped_as_an_unreadable_container(tmp_path: Path) -> None:
    # A head with ustar at offset 257 classifies as tar without any real tar
    # structure behind it: tarfile.open raises ReadError, wrapped below.
    p = tmp_path / "fake.tar"
    p.write_bytes(b"\x00" * 257 + b"ustar" + b"\xff" * 64)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "unreadable tar container" in str(exc.value)


# ---------------------------------------------------------------------------
# 28-02 Task 1: gz/bz2/xz streams: one synthetic member, capped decompression
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "compress"),
    [("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)],
)
def test_stream_formats_list_one_synthetic_member(tmp_path: Path, kind: str, compress) -> None:
    p = tmp_path / f"chall.{kind}"
    p.write_bytes(compress(ELF_MAGIC_PAYLOAD))
    tree = archives.inspect_archive(p)
    assert tree.kind == kind
    assert len(tree.members) == 1
    member = tree.members[0]
    assert member.path == "chall"  # basename minus suffix (research Open Question 4)
    assert member.kind == "elf"  # payload classified by magic after capped decompress
    assert member.is_binary is True
    assert member.nested is False  # stream payloads are never descended
    assert member.children == []
    assert member.size == len(ELF_MAGIC_PAYLOAD)
    assert tree.totals == {
        "members": 1,
        "files": 1,
        "dirs": 0,
        "bytes": len(ELF_MAGIC_PAYLOAD),
        "refused": 0,
    }


def test_gzd_zip_stream_shows_zip_kind_without_descending(tmp_path: Path) -> None:
    p = tmp_path / "wrapped.gz"
    p.write_bytes(gzip.compress(_zip_bytes({"inner.txt": b"hi"})))
    tree = archives.inspect_archive(p)
    member = tree.members[0]
    assert member.kind == "zip"  # the peek sees the decompressed zip magic...
    assert member.nested is False  # ...but stream payloads are not descended (documented)
    assert member.children == []


def test_stream_decompression_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 1024)
    p = tmp_path / "bomb.gz"
    p.write_bytes(gzip.compress(b"\x00" * (64 * 1024)))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_MEMBER_BYTES" in str(exc.value)


@pytest.mark.parametrize(
    ("kind", "magic"),
    [("gz", b"\x1f\x8b"), ("bz2", b"BZh9"), ("xz", b"\xfd7zXZ\x00")],
)
def test_corrupt_streams_are_wrapped_as_unsafe(tmp_path: Path, kind: str, magic: bytes) -> None:
    p = tmp_path / f"corrupt.{kind}"
    p.write_bytes(magic + b"\xff" * 64)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert f"unreadable {kind} stream" in str(exc.value)


# ---------------------------------------------------------------------------
# 28-02 Task 1: depth-3 recursion (D-05): children, depth cap, visited set
# ---------------------------------------------------------------------------


def test_zip_in_zip_recursion_populates_children_read_only(tmp_path: Path) -> None:
    inner = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    _make_zip(tmp_path / "outer.zip", {"inner.zip": inner, "note.txt": TEXT_PAYLOAD})
    before = sorted(p.name for p in tmp_path.iterdir())
    tree = archives.inspect_archive(tmp_path / "outer.zip")
    after = sorted(p.name for p in tmp_path.iterdir())
    assert before == after  # recursion is read-only, nested bytes stay in memory
    nested = next(m for m in tree.members if m.path == "inner.zip")
    assert nested.nested is True
    assert [c.path for c in nested.children] == ["run.elf"]
    assert nested.children[0].kind == "elf"
    assert nested.children[0].depth == 1
    assert nested.children[0].children == []


def test_tar_member_inside_a_zip_recurses_via_the_bytes_entry(tmp_path: Path) -> None:
    _make_zip(tmp_path / "outer.zip", {"pkg.tar": _tar_bytes(ELF_MAGIC_PAYLOAD)})
    tree = archives.inspect_archive(tmp_path / "outer.zip")
    pkg = tree.members[0]
    assert pkg.kind == "tar"  # the 262-byte peek sees ustar at offset 257
    assert [c.path for c in pkg.children] == ["payload.bin"]
    assert pkg.children[0].depth == 1


def test_zip_member_inside_a_tar_recurses(tmp_path: Path) -> None:
    p = tmp_path / "outer.tar"
    with tarfile.open(p, "w") as tf:
        inner = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
        info = tarfile.TarInfo(name="inner.zip")
        info.size = len(inner)
        tf.addfile(info, io.BytesIO(inner))
    tree = archives.inspect_archive(p)
    nested = tree.members[0]
    assert nested.kind == "zip"
    assert nested.nested is True
    assert [c.path for c in nested.children] == ["run.elf"]
    assert nested.children[0].depth == 1


def test_depth_four_chain_stops_at_depth_three(tmp_path: Path) -> None:
    l3 = _zip_bytes({"l4.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})})
    l2 = _zip_bytes({"l3.zip": l3})
    l1 = _zip_bytes({"l2.zip": l2})
    _make_zip(tmp_path / "root.zip", {"l1.zip": l1})
    tree = archives.inspect_archive(tmp_path / "root.zip")
    level1 = tree.members[0].children[0]  # l2.zip at depth 1
    level2 = level1.children[0]  # l3.zip at depth 2
    level3 = level2.children[0]  # l4.zip at depth 3
    assert [m.depth for m in (tree.members[0], level1, level2, level3)] == [0, 1, 2, 3]
    assert level3.path == "l4.zip"
    assert level3.children == []  # the 4th level is listed but never descended


def test_self_referential_chain_terminates_without_recursion_error(tmp_path: Path) -> None:
    # a→b→a→b…: five hand-built alternating levels; the depth cap (not the
    # fixture running out of archive) ends the descent.
    l5 = _zip_bytes({"a.zip": ELF_MAGIC_PAYLOAD})  # bottom payload is no archive
    l4 = _zip_bytes({"b.zip": l5})
    l3 = _zip_bytes({"a.zip": l4})
    l2 = _zip_bytes({"b.zip": l3})
    l1 = _zip_bytes({"a.zip": l2})
    _make_zip(tmp_path / "b.zip", {"a.zip": l1})
    tree = archives.inspect_archive(tmp_path / "b.zip")
    depth0 = tree.members[0]
    depth1 = depth0.children[0]
    depth2 = depth1.children[0]
    depth3 = depth2.children[0]
    assert depth3.path == "a.zip"
    assert depth3.children == []  # the depth cap ends the cycle


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_duplicate_member_chains_descend_only_once(tmp_path: Path) -> None:
    inner = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("n.zip", inner)
        zf.writestr("n.zip", inner)  # duplicate entry name (build warning ignored above)
    (tmp_path / "dup.zip").write_bytes(buf.getvalue())
    tree = archives.inspect_archive(tmp_path / "dup.zip")
    first, second = tree.members[0], tree.members[1]
    assert first.path == second.path == "n.zip"
    assert [c.path for c in first.children] == ["run.elf"]
    assert second.children == []  # the visited chain-key blocks the second descent


def test_oversized_nested_archive_is_refused_without_descending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    _make_zip(tmp_path / "outer.zip", {"inner.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})})
    tree = archives.inspect_archive(tmp_path / "outer.zip")
    nested = tree.members[0]
    assert nested.refused is True
    assert "MAX_MEMBER_BYTES" in nested.refuse_reason
    assert nested.children == []


def test_corrupt_nested_archive_marks_the_member_refused(tmp_path: Path) -> None:
    _make_zip(tmp_path / "outer.zip", {"broken.zip": b"PK\x03\x04" + b"\xff" * 64})
    tree = archives.inspect_archive(tmp_path / "outer.zip")
    nested = tree.members[0]
    assert nested.refused is True
    assert "unreadable zip container" in nested.refuse_reason
    assert nested.children == []


def test_nested_7z_member_is_refused_with_the_install_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # flag-false state (py7zr absent): a nested 7z member inside a zip is
    # refused in the tree with the install hint. With py7zr present the same
    # member recurses live: see the 28-04 7z suite below.
    monkeypatch.setattr(archives, "HAS_PY7ZR", False)
    _make_zip(tmp_path / "outer.zip", {"handout.7z": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64})
    tree = archives.inspect_archive(tmp_path / "outer.zip")
    nested = tree.members[0]
    assert nested.refused is True
    assert "py7zr" in nested.refuse_reason


def test_bytes_entry_rejects_non_archive_bytes() -> None:
    # The nested-recursion entry is also a direct API: non-archive bytes get
    # the same explicit error instead of an opaque failure downstream.
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(b"definitely not an archive")
    assert "not an archive" in str(exc.value)


def test_7z_garbage_head_is_wrapped_as_an_unreadable_container(tmp_path: Path) -> None:
    # flag-true state (py7zr installed, the dev default since 28-04): a magic
    # head with no valid 7z structure behind it surfaces as the standard
    # unreadable-container error, not a 500.
    p = tmp_path / "handout.7z"
    p.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "unreadable 7z container" in str(exc.value)


# ---------------------------------------------------------------------------
# 28-02 Task 2: staged extraction: extract_member / extract_to_staged (D-02)
# ---------------------------------------------------------------------------


def test_extract_member_stages_a_zip_elf_member_byte_identical(tmp_path: Path) -> None:
    zip_path = tmp_path / "handout.zip"
    _make_zip(zip_path, {"run.elf": ELF_MAGIC_PAYLOAD})
    staged = Path(archives.extract_member(zip_path, "run.elf", tmp_path))
    assert staged.exists()
    assert staged.read_bytes() == ELF_MAGIC_PAYLOAD
    assert staged.name.startswith("triage_member_")
    assert staged.resolve().is_relative_to(tmp_path.resolve())


def test_extract_member_stages_a_tar_gz_member(tmp_path: Path) -> None:
    p = tmp_path / "pkg.tar.gz"
    with tarfile.open(p, "w:gz") as tf:
        info = tarfile.TarInfo(name="run.elf")
        info.size = len(ELF_MAGIC_PAYLOAD)
        tf.addfile(info, io.BytesIO(ELF_MAGIC_PAYLOAD))
    staged = Path(archives.extract_member(p, "run.elf", tmp_path))
    assert staged.read_bytes() == ELF_MAGIC_PAYLOAD


def test_extract_member_stages_a_gz_stream_member(tmp_path: Path) -> None:
    p = tmp_path / "chall.gz"
    p.write_bytes(gzip.compress(ELF_MAGIC_PAYLOAD))
    staged = Path(archives.extract_member(p, "chall", tmp_path))
    assert staged.read_bytes() == ELF_MAGIC_PAYLOAD


def test_extract_member_rechecks_the_name_regardless_of_the_inspect_verdict(tmp_path: Path) -> None:
    # extract never trusts the inspect-time verdict: the raw member name is
    # re-checked first, before any archive is even opened.
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(tmp_path / "whatever.zip", "../evil.txt", tmp_path)
    assert "traversal" in str(exc.value)


def test_extract_member_containment_double_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "_staged_member_name", lambda _name: "../escape")
    zip_path = tmp_path / "handout.zip"
    _make_zip(zip_path, {"run.elf": ELF_MAGIC_PAYLOAD})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(zip_path, "run.elf", tmp_path)
    assert "escapes the destination" in str(exc.value)
    assert not (tmp_path.parent / "escape").exists()


def test_extract_member_unknown_zip_member_is_refused(tmp_path: Path) -> None:
    zip_path = tmp_path / "handout.zip"
    _make_zip(zip_path, {"run.elf": ELF_MAGIC_PAYLOAD})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(zip_path, "nope.bin", tmp_path)
    assert "member not found" in str(exc.value)


def test_extract_member_unknown_tar_member_is_refused(tmp_path: Path) -> None:
    p = tmp_path / "pkg.tar"
    p.write_bytes(_tar_bytes(ELF_MAGIC_PAYLOAD))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "nope.bin", tmp_path)
    assert "member not found" in str(exc.value)


@pytest.mark.parametrize("container", ["zip", "tar"])
def test_extract_member_rejects_directory_members(tmp_path: Path, container: str) -> None:
    if container == "zip":
        p = tmp_path / "withdir.zip"
        _make_zip(p, {"src/": b"", "src/x.txt": b"x"})
        member = "src/"
    else:
        p = tmp_path / "withdir.tar"
        with tarfile.open(p, "w") as tf:
            d = tarfile.TarInfo(name="src")
            d.type = tarfile.DIRTYPE
            tf.addfile(d)
        member = "src"
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, member, tmp_path)
    assert "directory members cannot be extracted" in str(exc.value)


def test_extract_member_rejects_non_archives(tmp_path: Path) -> None:
    p = tmp_path / "notes.txt"
    p.write_bytes(b"just some text\n")
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "x.txt", tmp_path)
    assert "cannot be extracted" in str(exc.value)


def test_7z_extract_without_py7zr_degrades_to_the_install_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # flag-false state (py7zr absent): extracting from a REAL 7z fixture
    # degrades to the pinned install hint, never a 500 (mirrors /api/capa).
    monkeypatch.setattr(archives, "HAS_PY7ZR", False)
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "pip install py7zr" in str(exc.value)


def test_same_basename_members_stage_as_two_distinct_files(tmp_path: Path) -> None:
    zip_path = tmp_path / "collide.zip"
    _make_zip(zip_path, {"a/x.txt": b"AAA", "b/x.txt": b"BBB"})
    one = archives.extract_member(zip_path, "a/x.txt", tmp_path)
    two = archives.extract_member(zip_path, "b/x.txt", tmp_path)
    assert one != two  # collision-safe unique naming
    assert Path(one).read_bytes() == b"AAA"
    assert Path(two).read_bytes() == b"BBB"
    assert Path(one).name.endswith("_x.txt")
    assert Path(two).name.endswith("_x.txt")


def test_extract_member_enforces_the_cap_during_the_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 64)
    zip_path = tmp_path / "big.zip"
    _make_zip(zip_path, {"bomb.bin": b"\x00" * (8 * 1024)})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(zip_path, "bomb.bin", tmp_path)
    assert "MAX_MEMBER_BYTES" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))  # no partial file left behind


def test_a_lying_header_cannot_outwrite_the_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 64)
    zip_path = tmp_path / "liar.zip"
    _make_zip(zip_path, {"liar.txt": b"tiny"})

    def lying_open(self, info, *args, **kwargs):
        return io.BytesIO(b"\x00" * 4096)  # 4 KB behind a 4-byte declared size

    monkeypatch.setattr(zipfile.ZipFile, "open", lying_open)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(zip_path, "liar.txt", tmp_path)
    assert "MAX_MEMBER_BYTES" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))


def test_extract_member_refuses_an_oversized_declared_tar_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    p = tmp_path / "pkg.tar"
    with tarfile.open(p, "w") as tf:
        info = tarfile.TarInfo(name="run.elf")
        info.size = 64
        tf.addfile(info, io.BytesIO(b"\x00" * 64))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "declared size" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))
    assert not list(tmp_path.glob("tmp*"))  # the mkdtemp never even happened


def test_extract_member_post_extract_size_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    p = tmp_path / "pkg.tar"
    with tarfile.open(p, "w") as tf:
        info = tarfile.TarInfo(name="run.elf")
        info.size = 8
        tf.addfile(info, io.BytesIO(ELF_MAGIC_PAYLOAD[:8]))

    def lying_getsize(_path, *args, **kwargs):
        return 1 << 20

    monkeypatch.setattr(os.path, "getsize", lying_getsize)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "extracted size exceeds" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))


def test_tar_filter_error_is_wrapped_as_unsafe_archive_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The FilterError → UnsafeArchiveError wrap lives ONLY on the pinned tar
    # extract call (tf.extract with filter="data"); no production or test path
    # runs extractall, so the branch is covered via the monkeypatched call site.
    p = tmp_path / "pkg.tar"
    p.write_bytes(_tar_bytes(ELF_MAGIC_PAYLOAD))

    def refusing_extract(self, member, path="", **kwargs):
        raise tarfile.FilterError("absolute link outside destination")

    monkeypatch.setattr(tarfile.TarFile, "extract", refusing_extract)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "payload.bin", tmp_path)
    assert "refused unsafe member" in str(exc.value)
    assert "absolute link outside destination" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))  # the move never happened


def test_extract_refuses_zip_link_members_before_any_write(tmp_path: Path) -> None:
    zip_path = tmp_path / "linked.zip"
    zip_path.write_bytes(_zip_bytes_with_link("link", 0o120777))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_to_staged(zip_path, "link")
    assert "symlink member refused" in str(exc.value)


@pytest.mark.parametrize("member", ["sym", "lnk", "dev"])
def test_extract_refuses_tar_link_and_device_members_before_any_write(tmp_path: Path, member: str) -> None:
    p = tmp_path / "hostile.tar"
    with tarfile.open(p, "w") as tf:
        sym = tarfile.TarInfo(name="sym")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
        lnk = tarfile.TarInfo(name="lnk")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "target.txt"
        tf.addfile(lnk)
        dev = tarfile.TarInfo(name="dev")
        dev.type = tarfile.CHRTYPE
        dev.devmajor = 1
        dev.devminor = 3
        tf.addfile(dev)
    expected = {
        "sym": "symlink member refused",
        "lnk": "hardlink member refused",
        "dev": "device/fifo member refused",
    }
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_to_staged(p, member)
    assert expected[member] in str(exc.value)


def test_extract_rejects_a_mismatched_stream_member_name(tmp_path: Path) -> None:
    p = tmp_path / "chall.gz"
    p.write_bytes(gzip.compress(ELF_MAGIC_PAYLOAD))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "other", tmp_path)
    assert "member not found" in str(exc.value)


def test_staged_extract_output_is_contained_and_prefixed(tmp_path: Path) -> None:
    zip_path = tmp_path / "handout.zip"
    _make_zip(zip_path, {"src/run.elf": ELF_MAGIC_PAYLOAD})
    staged = Path(archives.extract_to_staged(zip_path, "src/run.elf"))
    assert staged.name.startswith("triage_member_")
    assert staged.name.endswith("_run.elf")  # basename sanitized, subpath dropped
    assert staged.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert staged.exists()


def test_staged_extract_file_is_mode_0o700(tmp_path: Path) -> None:
    zip_path = tmp_path / "handout.zip"
    _make_zip(zip_path, {"run.elf": ELF_MAGIC_PAYLOAD})
    staged = Path(archives.extract_member(zip_path, "run.elf", tmp_path))
    assert (staged.stat().st_mode & 0o777) == 0o700


# ---------------------------------------------------------------------------
# 28-02 Task 2: extract route seam (POST /api/archive/extract)
# ---------------------------------------------------------------------------


def _inspected_zip(app_client: TestClient, entries: dict[str, bytes]) -> str:
    payload = _zip_bytes(entries)
    r = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r.status_code == 200
    return r.json()["archive_id"]


def test_extract_route_stages_an_elf_member_for_the_load_pipeline(app_client: TestClient) -> None:
    archive_id = _inspected_zip(app_client, {"run.elf": ELF_MAGIC_PAYLOAD})
    r = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "run.elf"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["kind"] == "elf"
    staged = Path(body["path"])
    assert staged.exists()
    assert staged.name.startswith("triage_member_")
    assert staged.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert staged.read_bytes() == ELF_MAGIC_PAYLOAD
    assert body["filename"] == staged.name


def test_extract_route_maps_an_unknown_archive_id_to_404(app_client: TestClient) -> None:
    r = app_client.post("/api/archive/extract", data={"archive_id": "nonexistent", "member": "run.elf"})
    assert r.status_code == 404
    assert r.json()["detail"] == "Unknown archive_id"


def test_extract_route_maps_an_unknown_member_to_404(app_client: TestClient) -> None:
    archive_id = _inspected_zip(app_client, {"run.elf": ELF_MAGIC_PAYLOAD})
    r = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "nope.bin"})
    assert r.status_code == 404
    assert r.json()["detail"] == "Unknown member"


@pytest.mark.parametrize(
    "bad_name",
    ["../evil.txt", "/abs.txt", "\\abs.txt", "C:/abs.txt", "..\\evil.txt"],
)
def test_extract_route_refuses_a_traversal_member_without_staging(app_client: TestClient, bad_name: str) -> None:
    archive_id = _inspected_zip(app_client, {bad_name: b"payload", "ok.txt": TEXT_PAYLOAD})
    tree = archives.get_archive(archive_id)
    stored = next(m.path for m in tree.members if m.path in (bad_name, bad_name.replace("\\", "/")) and m.refused)
    r = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": stored})
    assert r.status_code == 400
    assert r.json()["detail"]  # the tree's refusal reason rides the 400
    tempdir = Path(tempfile.gettempdir())
    assert not any(tempdir.rglob("evil.txt"))  # corpus-test non-write assertion pattern
    assert not any(tempdir.rglob("abs.txt"))


def test_extract_route_refuses_a_symlink_member_with_the_tree_reason(app_client: TestClient) -> None:
    payload = _zip_bytes_with_link("link", 0o120777)
    r = app_client.post("/api/archive/inspect", files={"file": ("linked.zip", payload, "application/zip")})
    assert r.status_code == 200
    archive_id = r.json()["archive_id"]
    r2 = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "link"})
    assert r2.status_code == 400
    assert r2.json()["detail"] == "symlink member refused"


def test_extract_route_rejects_a_dir_member(app_client: TestClient) -> None:
    archive_id = _inspected_zip(app_client, {"src/": b"", "src/run.elf": ELF_MAGIC_PAYLOAD})
    r = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "src"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Directory members cannot be extracted"


def test_extract_route_inherits_the_foreign_origin_middleware(app_client: TestClient) -> None:
    r = app_client.post(
        "/api/archive/extract",
        data={"archive_id": "x", "member": "y"},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# 28-03 Task 1: inspect drill-down (POST /api/archive/inspect accepts Form
# archive_id+member): a recorded nested-archive member is extracted to a
# staged file and re-inspected as its own registered archive, seeded with the
# accumulated depth (member.depth + 1), so chained browsing honors D-05 per
# hop with no global server state.
# ---------------------------------------------------------------------------


def test_drill_down_inspects_the_inner_archive_with_parent_and_depth_provenance(
    app_client: TestClient,
) -> None:
    outer_id = _inspected_zip(app_client, {"inner.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})})
    r = app_client.post("/api/archive/inspect", data={"archive_id": outer_id, "member": "inner.zip"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["archive_id"] != outer_id
    assert [m["path"] for m in body["members"]] == ["run.elf"]  # the INNER archive's members
    assert body["parent"] == outer_id
    assert body["depth"] == 1  # the first drill seeds member.depth 0 + 1
    assert body["members"][0]["depth"] == 1
    assert body["kind"] == "zip"
    # the staged inner archive is registered, its own rows are extractable in turn
    r2 = app_client.post("/api/archive/extract", data={"archive_id": body["archive_id"], "member": "run.elf"})
    assert r2.status_code == 200
    assert r2.json()["kind"] == "elf"


def test_drill_down_maps_an_unknown_archive_id_and_member_to_404(app_client: TestClient) -> None:
    outer_id = _inspected_zip(app_client, {"inner.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})})
    r = app_client.post("/api/archive/inspect", data={"archive_id": "nonexistent", "member": "inner.zip"})
    assert r.status_code == 404
    assert r.json()["detail"] == "Unknown archive_id"
    r2 = app_client.post("/api/archive/inspect", data={"archive_id": outer_id, "member": "nope.zip"})
    assert r2.status_code == 404
    assert r2.json()["detail"] == "Unknown member"


def test_drill_down_requires_either_an_upload_or_archive_id_with_member(app_client: TestClient) -> None:
    r = app_client.post("/api/archive/inspect", data={})
    assert r.status_code == 400
    assert "archive_id+member" in r.json()["detail"]


def test_drill_down_rejects_a_non_archive_member(app_client: TestClient) -> None:
    outer_id = _inspected_zip(
        app_client,
        {"notes.txt": TEXT_PAYLOAD, "inner.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})},
    )
    r = app_client.post("/api/archive/inspect", data={"archive_id": outer_id, "member": "notes.txt"})
    assert r.status_code == 400
    assert "not a nested archive" in r.json()["detail"]


def test_drill_down_rejects_a_refused_member_with_its_tree_reason(app_client: TestClient) -> None:
    outer_id = _inspected_zip(
        app_client,
        {
            "../evil.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD}),
            "ok.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD}),
        },
    )
    r = app_client.post("/api/archive/inspect", data={"archive_id": outer_id, "member": "../evil.zip"})
    assert r.status_code == 400
    assert r.json()["detail"] == "parent-directory traversal member path refused"


def test_drill_down_depth_accumulates_and_cannot_exceed_the_cap(app_client: TestClient) -> None:
    # 5-deep chain a(uploaded)→b→c→d→e: the outermost tree already records the
    # innermost archive member e at depth 3, and chained drills accumulate:
    # the cap fires on the FIRST hop past depth 3 for any chain, not just
    # within one tree.
    e = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    d = _zip_bytes({"e.zip": e})
    c = _zip_bytes({"d.zip": d})
    b = _zip_bytes({"c.zip": c})
    outer_id = _inspected_zip(app_client, {"b.zip": b})
    tree = archives.get_archive(outer_id)
    level1 = tree.members[0]  # b.zip at depth 0
    level2 = level1.children[0]  # c.zip at depth 1
    level3 = level2.children[0]  # d.zip at depth 2
    level4 = level3.children[0]  # e.zip at depth 3 (never descended)
    assert [m.depth for m in (level1, level2, level3, level4)] == [0, 1, 2, 3]
    assert level4.path == "e.zip"
    assert level4.children == []
    current_id, member = outer_id, "b.zip"
    for expected_depth, expected_member in ((1, "c.zip"), (2, "d.zip"), (3, "e.zip")):
        r = app_client.post("/api/archive/inspect", data={"archive_id": current_id, "member": member})
        assert r.status_code == 200
        body = r.json()
        assert body["depth"] == expected_depth  # the re-inspect is SEEDED, never re-stamped at 0
        assert body["members"][0]["path"] == expected_member
        assert body["members"][0]["depth"] == expected_depth
        current_id, member = body["archive_id"], expected_member
    # drilling e.zip (recorded at depth 3) makes member.depth + 1 = 4 > cap → 400 naming it
    r = app_client.post("/api/archive/inspect", data={"archive_id": current_id, "member": member})
    assert r.status_code == 400
    assert "MAX_ARCHIVE_DEPTH" in r.json()["detail"]


# ---------------------------------------------------------------------------
# 28-02 Task 3: the 14-case security-attack suite (28-VALIDATION.md security
# sampling table) + the ARCH-02 extract→/api/load round-trip.
#
# Case number → test map (1:1 with the table; several cases assert at both
# the inspect and the extract trust boundary):
#   1.  traversal zip members (5 shapes): test_traversal_zip_members_are_refused_and_listed
#       (inspect marking) + test_extract_route_refuses_a_traversal_member_without_staging
#       (route 400 + the not-any-rglob non-write assertion)
#   2.  tar traversal member: test_tar_traversal_member_is_refused_in_the_pre_scan
#       + test_tar_filter_error_is_wrapped_as_unsafe_archive_error (the pinned
#       filter="data" backstop wrap, monkeypatched call site: no extractall anywhere)
#   3.  zip symlink + hardlink: test_zip_link_members_are_refused_with_tree_honesty
#       + test_extract_refuses_zip_link_members_before_any_write
#       + test_extract_route_refuses_a_symlink_member_with_the_tree_reason
#   4.  tar outside-link + device members: test_tar_link_and_device_members_are_refused
#       + test_extract_refuses_tar_link_and_device_members_before_any_write
#   5.  declared-size bomb: test_declared_size_bomb_is_capped_at_extract (below)
#   6.  total-size bomb: test_total_size_bomb_over_many_members_is_refused (below)
#       + test_declared_total_over_the_cap_is_refused (28-01, two-member shape)
#   7.  gz stream bomb: test_gz_stream_bomb_is_refused_by_the_streaming_cap (below)
#       + test_stream_decompression_is_capped (the direct streaming abort)
#   8.  member-count bomb: test_member_count_over_the_cap_is_refused (28-01,
#       5,000-member fixture) + test_tar_member_count_over_the_cap_is_refused
#   9.  depth-4 + cycle fixtures: test_depth_four_chain_stops_at_depth_three
#       + test_self_referential_chain_terminates_without_recursion_error
#       + test_duplicate_member_chains_descend_only_once (visited chain-key)
#   10. refused-member extract attempt: test_extract_route_refuses_a_traversal_member_without_staging
#       + test_extract_route_refuses_a_symlink_member_with_the_tree_reason
#       + test_extract_route_rejects_a_dir_member
#   11. unknown archive_id / unknown member: test_extract_route_maps_an_unknown_archive_id_to_404
#       + test_extract_route_maps_an_unknown_member_to_404
#   12. non-archive upload to inspect: test_inspect_route_falls_through_with_the_staged_path_for_non_archives (28-01)
#   13. over-_MAX_UPLOAD_BYTES upload: test_inspect_route_enforces_the_upload_cap_with_413 (28-01)
#   14. extract output containment: test_staged_extract_output_is_contained_and_prefixed
#       + test_staged_extract_file_is_mode_0o700 (POSIX-guarded)
#
# /api/load diff guard: api_load (server.py:423-476) is untouched by this
# phase: the plan-level verify greps the git diff for deleted lines inside
# api_load / _safe_staged_upload_path / _MAX_UPLOAD_BYTES and requires CLEAN.
# ---------------------------------------------------------------------------


def test_declared_size_bomb_is_capped_at_extract(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    # 64 MB of NULs @ compresslevel 9 → ~65 KB on disk (research-verified), so
    # the fixture builds fast while the declared (and streamed) size stays huge.
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 1024)
    payload = _zip_bytes({"bomb": b"\x00" * (64 << 20)}, compresslevel=9)
    r1 = app_client.post("/api/archive/inspect", files={"file": ("bomb.zip", payload, "application/zip")})
    assert r1.status_code == 200  # inspect lists the declared size; the per-member cap is an extract-time guard
    archive_id = r1.json()["archive_id"]
    r2 = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "bomb"})
    assert r2.status_code == 400
    assert "MAX_MEMBER_BYTES" in r2.json()["detail"]


def test_total_size_bomb_over_many_members_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The the_wilderness shape: many members summing over the total cap.
    monkeypatch.setattr(archives, "MAX_TOTAL_BYTES", 1000)
    zip_path = tmp_path / "many.zip"
    _make_zip(zip_path, {f"m{i:03d}.bin": b"x" * 100 for i in range(200)})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(zip_path)
    assert "MAX_TOTAL_BYTES" in str(exc.value)


def test_gz_stream_bomb_is_refused_by_the_streaming_cap(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A gz stream has no member table, the streaming cap IS the bomb guard.
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 1024)
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("bomb.gz", gzip.compress(b"\x00" * (4 << 20)), "application/gzip")},
    )
    assert r.status_code == 400
    assert "MAX_MEMBER_BYTES" in r.json()["detail"]


def test_extracted_member_loads_through_the_existing_load_pipeline(
    app_client: TestClient, autopwn_samples: dict[str, Path]
) -> None:
    """ARCH-02 acceptance: an ELF zipped as a fixture uploads → inspects →
    extracts → loads through the existing POST /api/load path-form with ZERO
    changes to api_load: the member feeds the existing recon/autopwn pipeline
    unchanged."""
    elf_path = autopwn_samples["ret2win"]
    payload = _zip_bytes({"run.elf": elf_path.read_bytes()})
    r1 = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r1.status_code == 200
    archive_id = r1.json()["archive_id"]
    r2 = app_client.post("/api/archive/extract", data={"archive_id": archive_id, "member": "run.elf"})
    assert r2.status_code == 200
    staged = r2.json()["path"]
    assert Path(staged).exists()
    r3 = app_client.post("/api/load", data={"path": staged})
    assert r3.status_code == 200
    body = r3.json()
    assert body["status"] == "ok"
    assert body["info"]["format"] == "ELF"  # loader.FMT_ELF: the member reached BinaryLoader
    assert server._session.loader is not None


# ---------------------------------------------------------------------------
# 28-04: the 7z suite: py7zr-backed listing/extract parity with zip/tar.
#
# py7zr 1.1.4 facts pinned by experiments against the installed package
# (A-28-4/A-28-5 resolution, recorded in 28-04-SUMMARY.md):
#   - FileInfo fields are filename / compressed / uncompressed / archivable /
#     is_directory / is_file / is_symlink / creationtime / crc32.
#   - The 0.x read() API is GONE in 1.x: members are read through the
#     in-memory WriterFactory sink (extract(targets=[...], factory=...)),
#     which is what archives.py's capped sink uses.
#   - extract() creates parent directories itself; the 0.x
#     parent-dirs-in-targets requirement is gone.
#   - extract() on unknown targets silently no-ops, existence is checked
#     against getnames() first, and the post-extract is_file check backstops.
# Hostile-name fixtures use stubbed FileInfo rows (py7zr's writer refuses
# hostile arcnames at fixture-build time, A-28-5): the stubs record every
# py7zr operation so the tests can prove OUR pre-checks fire BEFORE any
# py7zr extract/reset call.
# ---------------------------------------------------------------------------

SEVENZ_MAGIC_HEAD = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64


def _make_7z(path: Path, entries: dict[str, bytes], dirs: tuple[str, ...] = ()) -> None:
    """Build a 7z fixture with the py7zr writer (dev dependency). Real
    directory entries need an on-disk directory (writestr cannot produce
    is_directory FileInfos); the scratch tree is removed afterwards."""
    scratch = path.parent / "_7zsrc"
    scratch.mkdir(exist_ok=True)
    with py7zr.SevenZipFile(path, "w") as sz:
        for name in dirs:
            d = scratch / name.replace("/", "_")
            d.mkdir(exist_ok=True)
            sz.write(d, arcname=name)
        for name, data in entries.items():
            sz.writestr(data, name)
    shutil.rmtree(scratch, ignore_errors=True)


def _fi(
    name: str,
    uncompressed: int = 0,
    is_directory: bool = False,
    is_symlink: bool = False,
) -> py7zr.FileInfo:
    """One FileInfo row for the stubbed listings (A-28-5)."""
    return py7zr.FileInfo(
        filename=name,
        compressed=None,
        uncompressed=uncompressed,
        archivable=True,
        is_directory=is_directory,
        is_file=not is_directory and not is_symlink,
        is_symlink=is_symlink,
        creationtime=None,
        crc32=None,
    )


class _StubSevenZip:
    """Minimal SevenZipFile stand-in for the pre-check-ordering proofs:
    list/getnames/getinfo come from the given FileInfo rows and every py7zr
    mutating call is recorded so tests can assert our verdicts fire BEFORE
    any py7zr extract/reset call."""

    def __init__(self, source: object = None, rows: tuple = ()):
        self.rows = list(rows)
        self.calls: list = []

    def __enter__(self) -> _StubSevenZip:
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def needs_password(self) -> bool:
        return False

    def list(self) -> list:
        return list(self.rows)

    def getnames(self) -> list[str]:
        return [r.filename for r in self.rows]

    def getinfo(self, name: str):
        return next(r for r in self.rows if r.filename == name)

    def reset(self) -> None:
        self.calls.append("reset")

    def extract(self, path=None, targets=None, recursive=False, factory=None) -> None:
        self.calls.append(("extract", targets))


class _FailingExtractStub(_StubSevenZip):
    """Stub whose extract() raises the way py7zr does on corrupt member data."""

    def extract(self, path=None, targets=None, recursive=False, factory=None) -> None:
        self.calls.append(("extract", targets))
        raise py7zr.DecompressionError("boom")


# ---------------------------------------------------------------------------
# 28-04: happy inspect: member tree with types/sizes, real dir entries,
# nested-archive children, read-only listing
# ---------------------------------------------------------------------------


def test_7z_inspect_lists_members_with_kinds_sizes_dirs_and_nested_children(tmp_path: Path) -> None:
    inner = _zip_bytes({"inner.txt": b"hi"})
    p = tmp_path / "handout.7z"
    _make_7z(
        p,
        {"src/deep/run.elf": ELF_MAGIC_PAYLOAD, "notes.txt": TEXT_PAYLOAD, "nested.zip": inner},
        dirs=("src", "src/deep"),
    )

    before = sorted(x.name for x in tmp_path.iterdir())
    tree = archives.inspect_archive(p)
    after = sorted(x.name for x in tmp_path.iterdir())

    assert before == after  # listing writes NOTHING, member reads go through the in-memory sink
    assert tree.filename == "handout.7z"
    assert tree.kind == "7z"
    by_path = {m.path: m for m in tree.members}
    assert set(by_path) == {"src", "src/deep", "src/deep/run.elf", "notes.txt", "nested.zip"}

    elf = by_path["src/deep/run.elf"]
    assert elf.kind == "elf"
    assert elf.is_binary is True
    assert elf.is_dir is False
    assert elf.nested is False
    assert elf.size == len(ELF_MAGIC_PAYLOAD)
    assert elf.depth == 0
    assert elf.refused is False
    assert elf.refuse_reason is None
    assert elf.children == []

    text = by_path["notes.txt"]
    assert text.kind == "unknown"
    assert text.is_binary is False
    assert text.size == len(TEXT_PAYLOAD)

    nested = by_path["nested.zip"]
    assert nested.kind == "zip"
    assert nested.nested is True
    assert nested.size == len(inner)
    assert [c.path for c in nested.children] == ["inner.txt"]  # D-05 recursion is live through py7zr
    assert nested.children[0].depth == 1

    src = by_path["src"]
    assert src.is_dir is True
    assert src.kind == "dir"
    assert src.size == 0
    assert src.is_binary is False
    assert by_path["src/deep"].is_dir is True

    assert tree.totals == {
        "members": 5,
        "files": 3,
        "dirs": 2,
        "bytes": len(ELF_MAGIC_PAYLOAD) + len(TEXT_PAYLOAD) + len(inner),
        "refused": 0,
    }


def test_7z_in_7z_recursion_lists_the_inner_archive(tmp_path: Path) -> None:
    inner_path = tmp_path / "inner.7z"
    _make_7z(inner_path, {"run.elf": ELF_MAGIC_PAYLOAD})
    outer = tmp_path / "outer.7z"
    _make_7z(outer, {"inner.7z": inner_path.read_bytes()})
    tree = archives.inspect_archive(outer)
    nested = tree.members[0]
    assert nested.kind == "7z"
    assert nested.nested is True
    assert [c.path for c in nested.children] == ["run.elf"]
    assert nested.children[0].depth == 1
    assert nested.children[0].kind == "elf"


def test_7z_recursion_stops_at_the_depth_cap(tmp_path: Path) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"nested.zip": _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})})
    tree = archives.inspect_archive(p, depth=3)
    member = tree.members[0]
    assert member.depth == 3
    assert member.nested is True
    assert member.children == []  # the 4th level is listed but never descended


# ---------------------------------------------------------------------------
# 28-04: happy extract: staged, byte-identical, mkdtemp-isolated
# ---------------------------------------------------------------------------


def test_7z_extract_stages_a_deep_member_byte_identical(tmp_path: Path) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"src/deep/run.elf": ELF_MAGIC_PAYLOAD}, dirs=("src", "src/deep"))
    staged = Path(archives.extract_member(p, "src/deep/run.elf", tmp_path))
    assert staged.read_bytes() == ELF_MAGIC_PAYLOAD
    assert staged.name.startswith("triage_member_")
    assert staged.name.endswith("_run.elf")  # basename sanitized, subpath dropped
    assert staged.resolve().is_relative_to(tmp_path.resolve())
    # the extraction mkdtemp is gone and no parent-directory tree leaked out of it
    assert sorted(x.name for x in tmp_path.iterdir()) == ["handout.7z", staged.name]


def test_staged_7z_extract_file_is_mode_0o700(tmp_path: Path) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD})
    staged = Path(archives.extract_member(p, "run.elf", tmp_path))
    assert (staged.stat().st_mode & 0o777) == 0o700


def test_7z_route_round_trip_inspects_and_extracts(app_client: TestClient, tmp_path: Path) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD, "notes.txt": TEXT_PAYLOAD}, dirs=("src",))
    r1 = app_client.post(
        "/api/archive/inspect",
        files={"file": ("handout.7z", p.read_bytes(), "application/x-7z-compressed")},
    )
    assert r1.status_code == 200
    body = r1.json()
    assert body["status"] == "ok"
    assert body["kind"] == "7z"
    assert body["filename"] == "handout.7z"
    members = {m["path"]: m for m in body["members"]}
    assert members["run.elf"]["kind"] == "elf"
    assert members["run.elf"]["size"] == len(ELF_MAGIC_PAYLOAD)
    assert members["src"]["is_dir"] is True
    assert body["totals"]["files"] == 2
    r2 = app_client.post("/api/archive/extract", data={"archive_id": body["archive_id"], "member": "run.elf"})
    assert r2.status_code == 200
    extract_body = r2.json()
    assert extract_body["kind"] == "elf"
    assert Path(extract_body["path"]).read_bytes() == ELF_MAGIC_PAYLOAD


# ---------------------------------------------------------------------------
# 28-04: hostile-name / symlink stubs: our verdicts fire BEFORE any py7zr
# call (A-28-5), and refused members are never read
# ---------------------------------------------------------------------------


def test_7z_inspect_refuses_a_hostile_name_before_any_py7zr_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _StubSevenZip(rows=(_fi("../evil.txt", uncompressed=7),))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "hostile.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    tree = archives.inspect_archive(p)
    m = tree.members[0]
    assert m.refused is True
    assert "traversal" in m.refuse_reason
    assert m.kind == "other"  # refused members are never read, no kind detection
    assert m.children == []
    assert m.size == 7  # the listing keeps the declared size
    assert stub.calls == []  # no reset, no extract, our verdict ran first
    assert tree.totals["refused"] == 1


def test_7z_inspect_refuses_symlink_members_before_any_py7zr_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _StubSevenZip(rows=(_fi("link", uncompressed=11, is_symlink=True),))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "linked.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    tree = archives.inspect_archive(p)
    m = tree.members[0]
    assert m.refused is True
    assert m.refuse_reason == "symlink member refused"
    assert m.children == []
    assert stub.calls == []


def test_7z_extract_refuses_hostile_and_symlink_members_before_any_py7zr_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _StubSevenZip(rows=(_fi("../evil.txt", uncompressed=7), _fi("link", uncompressed=5, is_symlink=True)))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "hostile.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "../evil.txt", tmp_path)
    assert "traversal" in str(exc.value)
    with pytest.raises(archives.UnsafeArchiveError) as exc2:
        archives.extract_member(p, "link", tmp_path)
    assert "symlink member refused" in str(exc2.value)
    assert stub.calls == []  # extract() was never invoked for either name


def test_7z_password_protected_archives_are_refused_for_inspect_and_extract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _StubSevenZip(rows=(_fi("run.elf", uncompressed=68),))
    stub.needs_password = lambda: True
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "secret.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "password-protected" in str(exc.value)
    with pytest.raises(archives.UnsafeArchiveError) as exc2:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "password-protected" in str(exc2.value)
    assert stub.calls == []  # refused before any extract/reset


# ---------------------------------------------------------------------------
# 28-04: flag-false degradation: the pinned install hint (mirrors /api/capa)
# ---------------------------------------------------------------------------


def test_7z_inspect_without_py7zr_degrades_to_the_install_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "HAS_PY7ZR", False)
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD})  # a REAL 7z fixture
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "pip install py7zr" in str(exc.value)


# ---------------------------------------------------------------------------
# 28-04: caps on the 7z listing, and member-read failure honesty
# ---------------------------------------------------------------------------


def test_7z_member_count_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBERS", 2)
    p = tmp_path / "blowup.7z"
    _make_7z(p, {f"m{i}.txt": b"x" for i in range(3)})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_MEMBERS" in str(exc.value)
    assert "3" in str(exc.value)


def test_7z_member_path_over_the_cap_is_refused(tmp_path: Path) -> None:
    p = tmp_path / "longname.7z"
    _make_7z(p, {("a" * 513) + ".txt": b"x"})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_MEMBER_PATH_LEN" in str(exc.value)


def test_7z_declared_total_over_the_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_TOTAL_BYTES", 10)
    p = tmp_path / "bomb.7z"
    _make_7z(p, {"a.txt": b"123456789", "b.txt": b"01"})  # declared 11 > 10
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.inspect_archive(p)
    assert "MAX_TOTAL_BYTES" in str(exc.value)


def test_7z_member_read_over_the_cap_marks_the_member_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # py7zr 1.x decompresses the members it must classify, the capped sink
    # aborts a member past MAX_MEMBER_BYTES, and the listing marks THAT member
    # refused instead of failing the whole tree.
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    p = tmp_path / "bomb.7z"
    _make_7z(p, {"bomb": b"\x00" * 64, "small.txt": TEXT_PAYLOAD})
    tree = archives.inspect_archive(p)
    by_path = {m.path: m for m in tree.members}
    bomb = by_path["bomb"]
    assert bomb.refused is True
    assert "MAX_MEMBER_BYTES" in bomb.refuse_reason
    assert bomb.kind == "other"
    assert bomb.children == []
    small = by_path["small.txt"]
    assert small.refused is False  # the listing survives the member-level abort
    assert tree.totals["refused"] == 1


def test_7z_member_read_failure_marks_the_member_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub = _FailingExtractStub(rows=(_fi("broken.txt", uncompressed=4),))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "broken.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    tree = archives.inspect_archive(p)
    m = tree.members[0]
    assert m.refused is True
    assert "unreadable 7z member" in m.refuse_reason
    assert "boom" in m.refuse_reason


def test_7z_member_read_of_an_unknown_target_raises_member_not_found(tmp_path: Path) -> None:
    # py7zr 1.1.4's extractor silently no-ops on unknown targets, the missing
    # buffer is the honest "member not found" signal (direct unit test of the
    # backstop branch; the listing routes only pass listed names).
    p = tmp_path / "handout.7z"
    _make_7z(p, {"a.txt": b"data"})
    with py7zr.SevenZipFile(p) as sz:
        with pytest.raises(archives.UnsafeArchiveError) as exc:
            archives._read_7z_member(sz, "nope.txt")
    assert "member not found in archive" in str(exc.value)


# ---------------------------------------------------------------------------
# 28-04: extract failure paths: unknown member, dir member, declared/post
# size caps, containment double-check, py7zr failure wraps, silent no-op
# ---------------------------------------------------------------------------


def test_7z_extract_unknown_member_is_refused(tmp_path: Path) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "nope.bin", tmp_path)
    assert "member not found in archive" in str(exc.value)


def test_7z_extract_wraps_a_corrupt_container(tmp_path: Path) -> None:
    # garbage behind the 7z magic head: the container-open Bad7zFile wrap is
    # shared shape with the listing side, never a 500.
    p = tmp_path / "corrupt.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "unreadable 7z container" in str(exc.value)


def test_7z_extract_rejects_directory_members(tmp_path: Path) -> None:
    p = tmp_path / "withdir.7z"
    _make_7z(p, {"src/x.txt": b"x"}, dirs=("src",))
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "src", tmp_path)
    assert "directory members cannot be extracted" in str(exc.value)


def test_7z_extract_refuses_an_oversized_declared_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    p = tmp_path / "big.7z"
    _make_7z(p, {"bomb.bin": b"\x00" * 64})
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "bomb.bin", tmp_path)
    assert "declared size 64 exceeds the MAX_MEMBER_BYTES cap (16)" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))


def test_7z_extract_post_extract_size_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBER_BYTES", 16)
    p = tmp_path / "liar.7z"
    _make_7z(p, {"liar.txt": b"\x00" * 8})  # declared 8: passes the pre-check

    def lying_getsize(_path, *args, **kwargs):
        return 1 << 20

    monkeypatch.setattr(os.path, "getsize", lying_getsize)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "liar.txt", tmp_path)
    assert "extracted size exceeds" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))


def test_7z_extract_containment_double_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "handout.7z"
    _make_7z(p, {"run.elf": ELF_MAGIC_PAYLOAD})
    monkeypatch.setattr(archives, "_7z_extracted_path", lambda d, _n: d.parent / "escape")
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "escapes the extraction temp directory" in str(exc.value)
    assert not (tmp_path / "escape").exists()
    assert not list(tmp_path.glob("triage_member_*"))
    assert not list(tmp_path.glob("tmp*"))  # the mkdtemp never persisted anything


def test_7z_extract_wraps_a_py7zr_extract_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub = _FailingExtractStub(rows=(_fi("run.elf", uncompressed=68),))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "broken.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "unreadable 7z member" in str(exc.value)
    assert "boom" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))
    assert not list(tmp_path.glob("tmp*"))  # the mkdtemp is removed in the finally


def test_7z_extract_detects_a_silent_py7zr_no_op(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # py7zr 1.1.4 silently writes nothing for targets it does not recognize:
    # the post-extract is_file check backstops the getnames pre-check.
    stub = _StubSevenZip(rows=(_fi("run.elf", uncompressed=68),))
    monkeypatch.setattr(py7zr, "SevenZipFile", lambda source: stub)
    p = tmp_path / "handout.7z"
    p.write_bytes(SEVENZ_MAGIC_HEAD)
    with pytest.raises(archives.UnsafeArchiveError) as exc:
        archives.extract_member(p, "run.elf", tmp_path)
    assert "member not found in archive" in str(exc.value)
    assert not list(tmp_path.glob("triage_member_*"))


# ---------------------------------------------------------------------------
# Coverage fix-up (28 verify): the three route fallback/branch paths the
# scoped gate missed: staging-fallback logs, drill-down UnsafeArchiveError,
# and the re-inspect non-archive 400.
# ---------------------------------------------------------------------------


def test_inspect_route_staging_fallback_logs_and_uses_temp_path(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # copy2 failing must fall through to the temp path (log line + no crash).
    payload = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    monkeypatch.setattr("shutil.copy2", lambda src, dst: (_ for _ in ()).throw(OSError("disk full")))
    with caplog.at_level("DEBUG"):
        r = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "could not stage archive upload" in caplog.text


def test_inspect_route_rejected_filename_falls_back_to_temp_path(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    payload = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    monkeypatch.setattr(server, "_safe_staged_upload_path", lambda filename, prefix="triage_": None)
    with caplog.at_level("DEBUG"):
        r = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "rejected unsafe staged-upload filename" in caplog.text


def test_inspect_route_stage_then_unlink_failure_is_logged(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # copy2 succeeds (the staged copy exists), so the success branch's cleanup
    # unlink is what fails: its log line is the covered fallback.
    payload = _zip_bytes({"run.elf": ELF_MAGIC_PAYLOAD})
    real_unlink = server.os.unlink

    def fail_once_unlink(p):
        server.os.unlink = real_unlink
        raise OSError("unlink raced")

    monkeypatch.setattr(server.os, "unlink", fail_once_unlink)
    with caplog.at_level("DEBUG"):
        r = app_client.post("/api/archive/inspect", files={"file": ("handout.zip", payload, "application/zip")})
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "could not remove temp file" in caplog.text


def test_extract_drill_down_wraps_an_unsafe_extract_as_400(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _zip_bytes({"inner.zip": _zip_bytes({"deep/run.elf": ELF_MAGIC_PAYLOAD})})
    inspect = app_client.post("/api/archive/inspect", files={"file": ("outer.zip", payload, "application/zip")}).json()
    archive_id = inspect["archive_id"]
    monkeypatch.setattr(
        server.archives,
        "extract_to_staged",
        lambda archive_path, member: (_ for _ in ()).throw(
            server.archives.UnsafeArchiveError("member escapes the extraction temp directory")
        ),
    )
    r = app_client.post(
        "/api/archive/inspect",
        data={"archive_id": archive_id, "member": "inner.zip"},
    )
    assert r.status_code == 400
    assert "member escapes the extraction temp directory" in r.json()["detail"]


def test_drill_down_reinspect_of_a_non_archive_member_is_400(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    # The member PASSES the declared kind check (zip) but extracts to a plain
    # text file: detect_kind_path on the staged path says non-archive and the
    # re-inspect must 400 rather than silently continuing.
    payload = _zip_bytes({"inner.zip": b"just some text\n"})
    inspect = app_client.post("/api/archive/inspect", files={"file": ("outer.zip", payload, "application/zip")}).json()
    archive_id = inspect["archive_id"]
    r = app_client.post("/api/archive/inspect", data={"archive_id": archive_id, "member": "inner.zip"})
    assert r.status_code == 400
    assert "not a nested archive" in r.json()["detail"]


def test_drill_down_reinspect_mismatch_between_declared_and_staged_kind_is_400(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    # The member is a real nested zip at inspect time, but the staged copy
    # detects as a non-archive (e.g. the file changed under us): the
    # re-inspect must 400 instead of building a tree from a non-archive.
    payload = _zip_bytes({"inner.zip": _zip_bytes({"deep/run.elf": ELF_MAGIC_PAYLOAD})})
    inspect = app_client.post("/api/archive/inspect", files={"file": ("outer.zip", payload, "application/zip")}).json()
    archive_id = inspect["archive_id"]
    staged = tmp_path / "staged_inner.zip"
    staged.write_bytes(b"just some text" + chr(10).encode())  # a real file that detects non-archive
    monkeypatch.setattr(server.archives, "extract_to_staged", lambda archive_path, member: str(staged))
    monkeypatch.setattr(server.archives, "detect_kind_path", lambda target: "txt")
    r = app_client.post("/api/archive/inspect", data={"archive_id": archive_id, "member": "inner.zip"})
    assert r.status_code == 400
    assert "not a nested archive" in r.json()["detail"]
