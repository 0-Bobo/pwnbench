"""Unit tests for triage_web/apk.py + the APK row in triage_web/archives.py (Phase 44).

Fixture building follows the tests/test_archives.py §R5 convention: everything
is built inline (no committed binary fixtures). The minimal AXML blob and the
minimal DEX are hand-built here: the binary encoders below write just enough
real structure (~100 bytes) that the parsers exercise their actual chunk/table
walks, and we control the string pool contents (the SMD "whispers" shape: the
cipher table lives in the DEX const-string pool).

Sections: uleb/pool/element/dex builders → apk.looks_like_apk matrix →
AXML parse suite (fields, dedupe, unknown chunks, hostile sizes, caps,
truncation) → DEX parse suite (pool/classes/methods, corruption, uleb edges,
caps) → detect_kind Android member kinds → archives integration (APK row,
manifest fields, member kinds, plain-zip/manifest-only regressions, multi-dex
order, corrupt-dex degradation, extract parity, nested APK) → module hygiene.
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import apk, archives, server, tmpstore

_ANDROID_NS_IDX = 13


# ---------------------------------------------------------------------------
# Builders: minimal real binary structure, built inline (§R5 convention)
# ---------------------------------------------------------------------------


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pool_chunk(strings: list[str]) -> bytes:
    """RES_STRING_POOL_TYPE chunk, UTF-16 flavour (flags=0): u16 unit count
    prefix per entry, offsets relative to stringsStart."""
    blob = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(blob))
        blob += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    strings_start = 28 + 4 * len(strings)
    return (
        struct.pack("<HHI5I", 0x0001, 28, strings_start + len(blob), len(strings), 0, 0, strings_start, 0)
        + struct.pack(f"<{len(offsets)}I", *offsets)
        + bytes(blob)
    )


def _resmap_chunk(ids: list[int]) -> bytes:
    return struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ids)) + struct.pack(f"<{len(ids)}I", *ids)


def _start_element(name_idx: int, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
    """RES_XML_START_ELEMENT_TYPE: 16-byte node header + 20-byte attrExt +
    attrCount 20-byte records (ns, name, rawValue, typed{size,res0,type,data})."""
    body = b"".join(
        struct.pack("<IIIHBBI", ns & 0xFFFFFFFF, aname & 0xFFFFFFFF, raw & 0xFFFFFFFF, 8, 0, dtype, dval)
        for ns, aname, raw, dtype, dval in attrs
    )
    return (
        struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102,
            36,
            36 + len(body),
            1,
            0xFFFFFFFF,
            0xFFFFFFFF,
            name_idx,
            20,
            20,
            len(attrs),
            0,
            0,
            0,
        )
        + body
    )


def _end_element(name_idx: int) -> bytes:
    return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx)


def _filler_chunk(chunk_type: int = 0x7FFF) -> bytes:
    return struct.pack("<HHI", chunk_type, 16, 16) + b"\x00" * 8


def _axml_bytes(strings: list[str], resmap: list[int], chunks: list[bytes]) -> bytes:
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _manifest_strings() -> list[str]:
    return [
        "manifest",  # 0
        "package",  # 1
        "com.ctf.whispers",  # 2
        "versionName",  # 3
        "1.3.3.7",  # 4
        "uses-permission",  # 5
        "name",  # 6
        "android.permission.CALL_PHONE",  # 7
        "activity",  # 8
        "com.ctf.whispers.MainActivity",  # 9
        "intent-filter",  # 10
        "action",  # 11
        "android.intent.action.MAIN",  # 12
        "http://schemas.android.com/apk/res/android",  # 13
    ]


def _manifest_resmap(strings: list[str] | None = None) -> list[int]:
    ids = [0] * (len(strings) if strings is not None else 14)
    ids[3] = 0x0101021C  # android:versionName
    ids[6] = 0x01010003  # android:name
    return ids


def _manifest_elements() -> list[bytes]:
    ns = _ANDROID_NS_IDX
    return [
        _start_element(0, [(-1, 1, 2, 3, 2), (ns, 3, 4, 3, 4)]),  # manifest package= versionName=
        _start_element(5, [(ns, 6, 7, 3, 7)]),  # uses-permission android:name=CALL_PHONE
        _end_element(5),
        _start_element(8, [(ns, 6, 9, 3, 9)]),  # activity android:name=MainActivity
        _start_element(10, []),  # intent-filter
        _start_element(11, [(ns, 6, 12, 3, 12)]),  # action android:name=...MAIN
        _end_element(11),
        _end_element(10),
        _end_element(8),
        _end_element(0),
    ]


def _standard_manifest() -> bytes:
    strings = _manifest_strings()
    resmap = _manifest_resmap()
    return _axml_bytes(strings, resmap, [_pool_chunk(strings), _resmap_chunk(resmap), *_manifest_elements()])


def _dex_bytes(
    class_entries: list[tuple[str, int, int, int, int]],
    extra_strings: tuple[str, ...] = (),
    version: bytes = b"035",
) -> bytes:
    """Hand-built minimal DEX: string pool = extra strings + class
    descriptors; type_ids/class_defs per entry; each class_data blob holds
    the four uleb128 counters (static_fields, instance_fields, direct,
    virtual). No method bytecode: the parser never reads any either."""
    strings = list(extra_strings)
    types: list[str] = []
    for desc, *_ in class_entries:
        if desc not in types:
            types.append(desc)
    strings.extend(types)  # descriptors enter the pool once, after the extras
    header = bytearray(112)
    header[0:8] = b"dex\n" + version + b"\x00"
    struct.pack_into("<I", header, 40, 0x12345678)  # endian tag
    string_ids_off = 112
    string_data_off = string_ids_off + 4 * len(strings)
    blob = bytearray()
    offsets = []
    for s in strings:
        offsets.append(string_data_off + len(blob))
        blob += _uleb128(len(s)) + s.encode("utf-8") + b"\x00"
    type_ids_off = string_data_off + len(blob)
    class_defs_off = type_ids_off + 4 * len(types)
    class_data_off = class_defs_off + 32 * len(class_entries)
    class_data = bytearray()
    data_offsets = []
    for _desc, sf, inf, dm, vm in class_entries:
        data_offsets.append(class_data_off + len(class_data))
        class_data += _uleb128(sf) + _uleb128(inf) + _uleb128(dm) + _uleb128(vm)
    struct.pack_into("<II", header, 56, len(strings), string_ids_off)
    struct.pack_into("<II", header, 64, len(types), type_ids_off)
    struct.pack_into("<II", header, 96, len(class_entries), class_defs_off)
    struct.pack_into("<I", header, 32, class_data_off + len(class_data))  # file_size
    no_index = 0xFFFFFFFF
    out = bytes(header) + struct.pack(f"<{len(strings)}I", *offsets) + bytes(blob)
    out += struct.pack(f"<{len(types)}I", *(strings.index(d) for d in types))
    out += b"".join(
        struct.pack("<8I", types.index(desc), 0, no_index, 0, no_index, 0, off, 0)
        for (desc, *_), off in zip(class_entries, data_offsets, strict=True)
    )
    return out + bytes(class_data)


def _whispers_dex(extra: tuple[str, ...] = ("flag{pool-1}", "whispers-table")) -> bytes:
    return _dex_bytes([("Lcom/ctf/A;", 0, 0, 2, 1), ("Lcom/ctf/B;", 0, 0, 0, 0)], extra_strings=extra)


def _standard_apk_entries() -> dict[str, bytes]:
    return {
        "AndroidManifest.xml": _standard_manifest(),
        "classes.dex": _whispers_dex(),
        "res/values/strings.xml": b"<resources/>",
        "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
    }


# ---------------------------------------------------------------------------
# apk.looks_like_apk: member-sentinel rule
# ---------------------------------------------------------------------------


def test_looks_like_apk_matrix() -> None:
    assert apk.looks_like_apk(["AndroidManifest.xml", "classes.dex"])
    assert apk.looks_like_apk(["AndroidManifest.xml", "classes2.dex"])
    assert apk.looks_like_apk(["AndroidManifest.xml", "classes10.dex"])
    assert apk.looks_like_apk(["META-INF/x", "AndroidManifest.xml", "classes.dex"])
    assert not apk.looks_like_apk(["AndroidManifest.xml"])  # no dex → not an APK
    assert not apk.looks_like_apk(["classes.dex"])  # no manifest → not an APK
    assert not apk.looks_like_apk(["androidmanifest.xml", "classes.dex"])  # sentinel is case-sensitive
    assert not apk.looks_like_apk([])


# ---------------------------------------------------------------------------
# AXML parse suite
# ---------------------------------------------------------------------------


def test_parse_manifest_extracts_fields() -> None:
    info = apk.parse_manifest(_standard_manifest())
    assert info.package == "com.ctf.whispers"
    assert info.version_name == "1.3.3.7"
    assert info.main_activity == "com.ctf.whispers.MainActivity"
    assert info.permissions == ["android.permission.CALL_PHONE"]
    assert info.error is None


def test_parse_manifest_dedupes_permissions() -> None:
    strings = _manifest_strings()
    resmap = _manifest_resmap()
    elements = [
        _start_element(0, [(-1, 1, 2, 3, 2)]),
        _start_element(5, [(_ANDROID_NS_IDX, 6, 7, 3, 7)]),
        _end_element(5),
        _start_element(5, [(_ANDROID_NS_IDX, 6, 7, 3, 7)]),
        _end_element(5),
        _end_element(0),
    ]
    blob = _axml_bytes(strings, resmap, [_pool_chunk(strings), _resmap_chunk(resmap), *elements])
    info = apk.parse_manifest(blob)
    assert info.permissions == ["android.permission.CALL_PHONE"]


def test_parse_manifest_skips_unknown_chunk_types() -> None:
    strings = _manifest_strings()
    resmap = _manifest_resmap()
    blob = _axml_bytes(
        strings,
        resmap,
        [
            _pool_chunk(strings),
            _resmap_chunk(resmap),
            _filler_chunk(0x0100),
            _filler_chunk(),
            *_manifest_elements(),
        ],
    )
    info = apk.parse_manifest(blob)
    assert info.package == "com.ctf.whispers"
    assert info.main_activity == "com.ctf.whispers.MainActivity"


def test_parse_manifest_declared_total_clamped_to_buffer() -> None:
    blob = bytearray(_standard_manifest())
    struct.pack_into("<I", blob, 4, 0x7FFFFFFF)  # absurd declared total
    info = apk.parse_manifest(bytes(blob))
    assert info.package == "com.ctf.whispers"  # walk stayed inside the real buffer


def test_parse_manifest_lying_chunk_size_degrades_without_raising() -> None:
    strings = _manifest_strings()
    pool = _pool_chunk(strings)
    evil = struct.pack("<HHI", 0x0180, 8, 0x7FFFFFF0) + struct.pack("<2I", 0x01010003, 0x0101021C)
    blob = _axml_bytes(strings, [], [pool, evil, *_manifest_elements()])
    info = apk.parse_manifest(blob)  # must not raise or loop
    assert info.package is None  # garbage resource map poisons attr names → honest miss


def test_parse_manifest_rejects_garbage_without_raising() -> None:
    for blob in (b"", b"\x03\x00", b"\x03\x00\x08\x00", b"PK\x03\x04junkjunk", bytes(64)):
        info = apk.parse_manifest(blob)
        assert info.error is not None
        assert info.package is None


def test_parse_manifest_permission_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "MAX_MANIFEST_PERMISSIONS", 1)
    strings = [*_manifest_strings(), "android.permission.SEND_SMS"]
    resmap = _manifest_resmap(strings)
    elements = [
        _start_element(0, [(-1, 1, 2, 3, 2)]),
        _start_element(5, [(_ANDROID_NS_IDX, 6, 7, 3, 7)]),
        _end_element(5),
        _start_element(5, [(_ANDROID_NS_IDX, 6, 14, 3, 14)]),
        _end_element(5),
        _end_element(0),
    ]
    blob = _axml_bytes(strings, resmap, [_pool_chunk(strings), _resmap_chunk(resmap), *elements])
    info = apk.parse_manifest(blob)
    assert info.permissions == ["android.permission.CALL_PHONE"]
    assert info.error is not None and "permission cap" in info.error


def test_parse_manifest_string_pool_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "MAX_AXML_STRINGS", 2)
    info = apk.parse_manifest(_standard_manifest())
    assert info.error is not None and "string pool capped" in info.error
    assert info.permissions == []


def test_parse_manifest_chunk_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "MAX_AXML_CHUNKS", 3)
    info = apk.parse_manifest(_standard_manifest())
    assert info.error is not None and "chunk cap" in info.error
    assert info.package == "com.ctf.whispers"  # budget allowed the manifest element through
    assert info.main_activity is None  # intent-filter/action chunks beyond the budget


def test_parse_manifest_truncated_pool_degrades() -> None:
    strings = _manifest_strings()
    resmap = _manifest_resmap()
    pool = _pool_chunk(strings)
    cut = bytearray(pool[:40])
    struct.pack_into("<I", cut, 4, len(cut))  # header self-consistent with the cut
    blob = _axml_bytes(strings, resmap, [bytes(cut), _resmap_chunk(resmap), *_manifest_elements()])
    info = apk.parse_manifest(blob)  # offset table claims entries past the chunk end
    assert info.error is not None and "truncated" in info.error


# ---------------------------------------------------------------------------
# DEX parse suite
# ---------------------------------------------------------------------------


def test_parse_dex_pool_classes_methods() -> None:
    dex = apk.parse_dex(_whispers_dex())
    assert dex.version == "035"
    assert dex.string_count == 4
    assert dex.strings == ["flag{pool-1}", "whispers-table", "Lcom/ctf/A;", "Lcom/ctf/B;"]
    assert dex.strings_truncated is False
    assert dex.type_count == 2
    assert dex.class_count == 2
    assert dex.classes == ["Lcom/ctf/A;", "Lcom/ctf/B;"]
    assert dex.method_counts == {"Lcom/ctf/A;": 3, "Lcom/ctf/B;": 0}
    assert dex.methods_truncated is False
    assert dex.error is None


def test_parse_dex_other_version_magic() -> None:
    dex = apk.parse_dex(_dex_bytes([("Lx/Y;", 0, 0, 0, 0)], version=b"039"))
    assert dex.version == "039"
    assert dex.classes == ["Lx/Y;"]


def test_parse_dex_bad_magic() -> None:
    dex = apk.parse_dex(b"ELF-fake-not-dex" + bytes(200))
    assert dex.error == "bad DEX magic (not a dex file)"
    assert dex.strings == []


def test_parse_dex_bad_endian_tag() -> None:
    blob = bytearray(_whispers_dex())
    struct.pack_into("<I", blob, 40, 0xDEADBEEF)
    dex = apk.parse_dex(bytes(blob))
    assert dex.error is not None and "endian tag" in dex.error


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"dex\n035\x00",  # magic only, no header
        b"not a dex at all" + bytes(200),  # plausible size, wrong magic
        _whispers_dex()[:100],  # cut inside the 112-byte header
    ],
)
def test_parse_dex_corruption_degrades(blob: bytes) -> None:
    dex = apk.parse_dex(blob)
    assert dex.error is not None
    assert dex.strings == []


def test_parse_dex_truncated_string_data() -> None:
    dex_bytes = _whispers_dex()
    cut = 112 + 4 * 4  # keep header + string_ids table, drop every string_data_item
    dex = apk.parse_dex(dex_bytes[:cut])
    assert dex.error is not None and "unreadable" in dex.error
    assert dex.strings == ["", "", "", ""]
    assert dex.classes == []  # descriptors unreachable → honest skip
    assert dex.methods_truncated is True


def test_uleb128_reader_edges() -> None:
    assert apk._read_uleb128(_uleb128(0), 0) == (0, 1)
    assert apk._read_uleb128(_uleb128(127), 0) == (127, 1)
    assert apk._read_uleb128(_uleb128(128), 0) == (128, 2)
    assert apk._read_uleb128(_uleb128(0xFFFFFF), 0) == (0xFFFFFF, 4)
    assert apk._read_uleb128(b"\x80", 0) is None  # continuation then EOF
    assert apk._read_uleb128(b"\x80" * 6, 0) is None  # overlong: >5 bytes
    assert apk._read_uleb128(b"", 0) is None


def test_dex_string_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "MAX_STRINGS", 2)
    dex = apk.parse_dex(_whispers_dex())
    assert dex.strings == ["flag{pool-1}", "whispers-table"]
    assert dex.strings_truncated is True
    assert dex.classes == []  # descriptors live beyond the capped pool
    assert dex.methods_truncated is True
    assert dex.error is not None and "skipped" in dex.error


def test_dex_class_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "MAX_CLASSES", 1)
    dex = apk.parse_dex(_whispers_dex())
    assert dex.classes == ["Lcom/ctf/A;"]
    assert dex.classes_truncated is True
    assert dex.method_counts == {"Lcom/ctf/A;": 3}
    assert dex.methods_truncated is True


# ---------------------------------------------------------------------------
# detect_kind Android member kinds
# ---------------------------------------------------------------------------


def test_detect_kind_android_member_kinds() -> None:
    assert archives.detect_kind(b"dex\n035\x00" + bytes(4)) == "dex"
    assert archives.detect_kind(_standard_manifest()[:262]) == "axml"
    assert archives.detect_kind(bytes(262)) == "unknown"


# ---------------------------------------------------------------------------
# archives integration: the APK row in the member tree
# ---------------------------------------------------------------------------


def test_inspect_archive_surfaces_apk_row(tmp_path: Path) -> None:
    path = tmp_path / "whispers.apk"
    path.write_bytes(_zip_bytes(_standard_apk_entries()))
    tree = archives.inspect_archive(path)
    assert tree.kind == "apk"
    info = tree.apk
    assert info is not None
    assert info.package == "com.ctf.whispers"
    assert info.version_name == "1.3.3.7"
    assert info.main_activity == "com.ctf.whispers.MainActivity"
    assert info.permissions == ["android.permission.CALL_PHONE"]
    assert info.manifest_error is None
    assert [d.name for d in info.dexes] == ["classes.dex"]
    assert "flag{pool-1}" in info.dexes[0].strings
    assert info.dexes[0].classes == ["Lcom/ctf/A;", "Lcom/ctf/B;"]
    assert info.dexes[0].method_counts == {"Lcom/ctf/A;": 3, "Lcom/ctf/B;": 0}
    kinds = {m.path: m.kind for m in tree.members}
    assert kinds["AndroidManifest.xml"] == "axml"
    assert kinds["classes.dex"] == "dex"


def test_manifest_only_and_dex_only_zips_stay_zip(tmp_path: Path) -> None:
    path = tmp_path / "manifest_only.zip"
    path.write_bytes(_zip_bytes({"AndroidManifest.xml": _standard_manifest(), "res/x.xml": b"<x/>"}))
    tree = archives.inspect_archive(path)
    assert tree.kind == "zip"
    assert tree.apk is None

    path2 = tmp_path / "dex_only.zip"
    path2.write_bytes(_zip_bytes({"classes.dex": _whispers_dex()}))
    tree2 = archives.inspect_archive(path2)
    assert tree2.kind == "zip"
    assert tree2.apk is None


def test_multi_dex_numeric_order(tmp_path: Path) -> None:
    entries = {
        "AndroidManifest.xml": _standard_manifest(),
        "classes10.dex": _dex_bytes([("Llate/C;", 0, 0, 1, 0)], extra_strings=("late",)),
        "classes2.dex": _dex_bytes([("Lmid/B;", 0, 0, 0, 0)], extra_strings=("mid",)),
        "classes.dex": _whispers_dex(),  # inserted last: proves sort, not zip order
    }
    path = tmp_path / "multi.apk"
    path.write_bytes(_zip_bytes(entries))
    tree = archives.inspect_archive(path)
    assert tree.kind == "apk"
    assert tree.apk is not None
    assert [d.name for d in tree.apk.dexes] == ["classes.dex", "classes2.dex", "classes10.dex"]
    assert "mid" in tree.apk.dexes[1].strings
    assert "late" in tree.apk.dexes[2].strings


def test_corrupt_dex_in_apk_degrades(tmp_path: Path) -> None:
    entries = {"AndroidManifest.xml": _standard_manifest(), "classes.dex": bytes(300)}
    path = tmp_path / "broken.apk"
    path.write_bytes(_zip_bytes(entries))
    tree = archives.inspect_archive(path)  # must not raise
    assert tree.kind == "apk"
    assert tree.apk is not None
    assert tree.apk.dexes[0].error == "bad DEX magic (not a dex file)"
    assert tree.apk.dexes[0].strings == []


def test_extract_member_still_works_on_apk(tmp_path: Path) -> None:
    path = tmp_path / "app.apk"
    path.write_bytes(_zip_bytes(_standard_apk_entries()))
    dest = tmp_path / "out"
    dest.mkdir()
    staged = Path(archives.extract_member(path, "classes.dex", dest))
    assert staged.is_file()
    assert staged.read_bytes() == _whispers_dex()


def test_nested_apk_inside_zip(tmp_path: Path) -> None:
    inner = _zip_bytes(_standard_apk_entries())
    path = tmp_path / "outer.zip"
    path.write_bytes(_zip_bytes({"payload.apk": inner}))
    tree = archives.inspect_archive(path)
    assert tree.kind == "zip"
    member = tree.members[0]
    assert member.nested is True
    child_kinds = {c.path: c.kind for c in member.children}
    assert child_kinds["AndroidManifest.xml"] == "axml"
    assert child_kinds["classes.dex"] == "dex"


# ---------------------------------------------------------------------------
# Module hygiene: the one-way dependency (archives imports apk, never back)
# ---------------------------------------------------------------------------


def test_apk_module_has_no_archives_dependency() -> None:
    src = Path(apk.__file__).read_text(encoding="utf-8")
    offenders = [
        line for line in src.splitlines() if line.strip().startswith(("import ", "from ")) and "archives" in line
    ]
    assert offenders == []


# ---------------------------------------------------------------------------
# Server wiring: /api/archive/inspect serializes the tree.apk enrichment
# ---------------------------------------------------------------------------


@pytest.fixture
def _clean_tmpstore(monkeypatch, tmp_path):
    tmpstore.cleanup()
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    yield
    tmpstore.cleanup()


def test_archive_inspect_serializes_apk_enrichment(_clean_tmpstore) -> None:
    r = TestClient(server.app).post(
        "/api/archive/inspect",
        files={"file": ("app.apk", _zip_bytes(_standard_apk_entries()), "application/zip")},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["kind"] == "apk"
    info = body["apk"]
    assert info["package"] == "com.ctf.whispers"
    assert info["version_name"] == "1.3.3.7"
    assert info["main_activity"] == "com.ctf.whispers.MainActivity"
    assert info["permissions"] == ["android.permission.CALL_PHONE"]
    assert info["manifest_error"] is None
    assert [d["name"] for d in info["dexes"]] == ["classes.dex"]
    assert "flag{pool-1}" in info["dexes"][0]["strings"]
    assert info["dexes"][0]["classes"] == ["Lcom/ctf/A;", "Lcom/ctf/B;"]
    assert info["dexes"][0]["method_counts"] == {"Lcom/ctf/A;": 3, "Lcom/ctf/B;": 0}
    assert isinstance(info["notes"], list)
    json.dumps(body)  # the whole payload stays JSON-serializable


def test_archive_inspect_reports_apk_null_for_non_apk_archives(_clean_tmpstore) -> None:
    client = TestClient(server.app)
    plain = client.post(
        "/api/archive/inspect",
        files={"file": ("handout.zip", _zip_bytes({"a.txt": b"hi"}), "application/zip")},
    )
    assert plain.status_code == 200
    assert plain.json()["kind"] == "zip"
    assert plain.json()["apk"] is None

    manifest_only = client.post(
        "/api/archive/inspect",
        files={"file": ("m.zip", _zip_bytes({"AndroidManifest.xml": _standard_manifest()}), "application/zip")},
    )
    assert manifest_only.status_code == 200
    assert manifest_only.json()["kind"] == "zip"
    assert manifest_only.json()["apk"] is None


def _deflated_zip_bytes(entries: dict[str, bytes]) -> bytes:
    # zipfile's ZipExtFile reads compressed input in 4096-byte chunks
    # (MIN_READ_SIZE), so a small STORED member is fully consumed. CRC and
    # all: even by the 262-byte listing peek. DEFLATE keeps the torn tail
    # out of the peek's decompressed window on every CPython version.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _corrupt_member_tail(blob: bytes, member: str, back: int = 5) -> bytes:
    """Flip one byte near the end of a member's compressed data: the 262-byte
    inspect peek still decompresses, but a full member read walks into the
    broken stream and dies on the CRC check, the torn-member scenario."""
    data = bytearray(blob)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        info = zf.getinfo(member)
        data_start = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
    data[data_start + info.compress_size - back] ^= 0xFF
    return bytes(data)


def test_manifest_torn_mid_member_degrades_to_an_error_row(tmp_path: Path) -> None:
    # The listing only peeks 262 bytes per member, so the tree still builds;
    # the full manifest read fails, and the APK row notes the failure instead
    # of crashing (exercises archives.read_apk_member's degrade path). The
    # member is DEFLATE-compressed and padded to compress well past 4096
    # input bytes, so the peek's single input chunk never reaches the torn
    # stream tail; the padding bytes themselves are never parsed.
    padding = b"".join(hashlib.md5(bytes([i % 256]), usedforsecurity=False).digest() for i in range(384))
    manifest = _standard_manifest() + padding
    entries = {**_standard_apk_entries(), "AndroidManifest.xml": manifest}
    path = tmp_path / "torn.apk"
    path.write_bytes(_corrupt_member_tail(_deflated_zip_bytes(entries), "AndroidManifest.xml"))
    tree = archives.inspect_archive(path)
    assert tree.kind == "apk"
    assert tree.apk is not None
    assert tree.apk.manifest_error == "AndroidManifest.xml unreadable (member open failed)"
    assert [d.name for d in tree.apk.dexes] == ["classes.dex"]


# ---------------------------------------------------------------------------
# build_apk_info: the capped-reader glue contract
# ---------------------------------------------------------------------------


def test_build_apk_info_notes_an_unreadable_manifest() -> None:
    info = apk.build_apk_info(lambda _name: None, ["AndroidManifest.xml", "classes.dex"])
    assert info.manifest_error == "AndroidManifest.xml unreadable (member open failed)"


def test_build_apk_info_refuses_an_oversized_manifest() -> None:
    big = b"\x03\x00\x08\x00" + b"\x00" * apk.MAX_PARSE_BYTES
    info = apk.build_apk_info(lambda _name: big, ["AndroidManifest.xml"])
    assert info.manifest_error == (
        f"AndroidManifest.xml exceeds the parse cap ({apk.MAX_PARSE_BYTES} bytes) - not parsed"
    )


def test_build_apk_info_notes_an_unreadable_dex_member() -> None:
    info = apk.build_apk_info(lambda name: None if name.endswith(".dex") else b"", ["classes.dex"])
    assert [d.error for d in info.dexes] == ["member unreadable (open failed)"]


def test_build_apk_info_size_caps_an_oversized_dex() -> None:
    big = b"dex\n" + b"\x00" * apk.MAX_PARSE_BYTES
    info = apk.build_apk_info(lambda _name: big, ["classes.dex"])
    dex = info.dexes[0]
    assert dex.size == len(big)
    assert dex.size_capped is True
    assert dex.error == f"member exceeds the parse cap ({apk.MAX_PARSE_BYTES} bytes) - not parsed"
    assert dex.strings == []


def test_build_apk_info_without_dex_members_notes_the_gap() -> None:
    info = apk.build_apk_info(lambda _name: b"", ["AndroidManifest.xml", "res/x.xml"])
    assert info.dexes == []
    assert "no DEX member parsed - string pool/class dump unavailable" in info.notes


# ---------------------------------------------------------------------------
# Hostile-input edges: pool codec, string-pool chunk, element records, attr
# typed values, AXML walk guards, DEX table corruption (Phase 44 residual
# branches: all reachable with fabricated bytes, no environment needed)
# ---------------------------------------------------------------------------


def test_pool_len_high_bit_prefix_parses_and_rejects_truncation() -> None:
    # u16 length with the high bit set is aapt's u16+u16 pair encoding for
    # long strings; a pair torn off at the buffer end degrades to None.
    assert apk._decode_pool_len(b"\x80\x80\x34\x12", 0, 4) == (0x0080_0000 | 0x1234, 4)
    assert apk._decode_pool_len(b"\x80\x80", 0, 2) == (None, 0)


def test_decode_pool_string_utf8_flavour_and_truncated_prefix() -> None:
    body = struct.pack("<H", 2) + struct.pack("<H", 2) + b"hi"
    assert apk._decode_pool_string(body, 0, len(body), utf8=True) == "hi"
    assert apk._decode_pool_string(b"\x80\x80", 0, 2, utf8=True) is None


def test_string_pool_rejects_missing_or_wrong_type_chunk() -> None:
    assert apk._parse_string_pool(b"\x00" * 10, 0, 10, 8) == ([], False, "string pool chunk missing/malformed")
    wrong_type = struct.pack("<HHI", 0x0002, 28, 28) + b"\x00" * 20
    assert apk._parse_string_pool(wrong_type, 0, len(wrong_type), 8) == (
        [],
        False,
        "string pool chunk missing/malformed",
    )


def test_string_pool_rejects_implausible_header_size() -> None:
    blob = struct.pack("<HHI5I", 0x0001, 20, 100, 1, 0, 0, 28, 0) + b"\x00" * 20
    assert apk._parse_string_pool(blob, 0, len(blob), 8) == ([], False, "string pool headerSize implausible")


def test_string_pool_rejects_an_out_of_range_string_offset() -> None:
    blob = struct.pack("<HHI5I", 0x0001, 28, 100, 1, 0, 0, 32, 0) + struct.pack("<I", 500) + b"\x00" * 20
    strings, hit_cap, error = apk._parse_string_pool(blob, 0, len(blob), 8)
    assert strings == []
    assert hit_cap is False
    assert error == "string offset 0 out of range"


def test_start_element_record_edges() -> None:
    # chunk body truncated below the 36-byte node header
    assert apk._parse_start_element(b"\x00" * 20, 0, 20) == (
        apk._NO_INDEX,
        [],
        "start element chunk truncated",
    )
    # attrExt declares an implausible attribute record size
    blob = b"\x00" * 20 + struct.pack("<I", 7) + struct.pack("<HHH", 20, 16, 0) + b"\x00" * 8
    assert apk._parse_start_element(blob, 0, len(blob)) == (7, [], "attribute record size implausible")
    # attribute table runs past the buffer after one full record
    record = struct.pack("<IIIHBBI", 0, 1, 2, 8, 0, 3, 4)
    blob = (
        b"\x00" * 20
        + struct.pack("<I", 9)  # name_idx at +20
        + struct.pack("<HHH", 20, 20, 2)  # attrStart/attrSize/attrCount at +24
        + b"\x00" * 6  # rest of the 36-byte node header
        + record
    )
    name_idx, attrs, error = apk._parse_start_element(blob, 0, len(blob))
    assert name_idx == 9
    assert len(attrs) == 1
    assert error == "attribute table truncated"


def test_end_element_truncated() -> None:
    assert apk._parse_end_element(b"\x00" * 20, 0, 20) == (apk._NO_INDEX, "end element chunk truncated")


def test_attr_value_typed_fallbacks() -> None:
    no_raw = apk._NO_INDEX
    assert apk._attr_value([], no_raw, apk._TYPE_INT_BOOLEAN, 1) == "true"
    assert apk._attr_value([], no_raw, apk._TYPE_INT_BOOLEAN, 0) == "false"
    assert apk._attr_value([], no_raw, apk._TYPE_INT_DEC, 42) == "42"
    assert apk._attr_value([], no_raw, apk._TYPE_INT_HEX, 0x123456) == "0x00123456"
    assert apk._attr_value([], no_raw, 0x2A, 0) is None  # unknown dataType stays honest (None)


def test_manifest_rejects_implausible_declared_total() -> None:
    info = apk.parse_manifest(struct.pack("<HH", 0x0003, 8) + struct.pack("<I", 4))
    assert info.error == "AXML declared total implausible"


def test_manifest_stops_on_implausible_chunk_size() -> None:
    blob = struct.pack("<HHI", 0x0003, 8, 8 + 8) + struct.pack("<HHI", 0x0100, 8, 4)
    info = apk.parse_manifest(blob)
    assert info.error == "AXML chunk size implausible (anti-livelock stop)"


def test_manifest_notes_truncated_start_and_end_element_chunks() -> None:
    # element chunk headers at the buffer tail: the walk enters the chunk,
    # the sub-parser rejects the truncated body, the error is noted and the
    # walk moves on instead of crashing.
    start_tail = struct.pack("<HHI", 0x0102, 36, 8)
    info = apk.parse_manifest(_axml_bytes([], [], [_pool_chunk(["manifest"]), start_tail]))
    assert info.error == "start element chunk truncated"
    end_tail = struct.pack("<HHI", 0x0103, 16, 8)
    info = apk.parse_manifest(_axml_bytes([], [], [_pool_chunk(["manifest"]), end_tail]))
    assert info.error == "end element chunk truncated"


def test_read_dex_string_rejects_truncated_uleb_and_missing_nul() -> None:
    assert apk._read_dex_string(b"\x80", 0) is None  # uleb continuation runs off the buffer
    assert apk._read_dex_string(b"\x03abc", 0) is None  # no NUL terminator before the buffer end


def test_class_declared_method_count_zero_and_truncated_counters() -> None:
    assert apk._class_declared_method_count(b"\x01\x01\x01\x01", 0) == 0  # class_data_off == 0 is legal
    assert apk._class_declared_method_count(b"\x01\x80", 1) is None  # counter uleb torn mid-buffer


def _patch_header(dex_blob: bytes, offset: int, *values: int) -> bytes:
    out = bytearray(dex_blob)
    struct.pack_into(f"<{len(values)}I", out, offset, *values)
    return bytes(out)


def test_dex_notes_a_truncated_string_ids_table() -> None:
    dex_blob = _whispers_dex()
    dex = apk.parse_dex(_patch_header(dex_blob, 56, 1, len(dex_blob)))  # string_ids_off past the buffer
    assert dex.error == "string_ids table truncated"
    assert dex.strings == []


def test_dex_skips_classes_whose_type_index_exceeds_the_type_pool() -> None:
    dex = apk.parse_dex(_patch_header(_whispers_dex(), 64, 0, 0))  # type_ids_size = 0
    assert dex.classes == []
    assert dex.error == "2 class descriptors skipped (beyond capped/truncated string pool)"


def test_dex_skips_classes_whose_type_ids_table_runs_past_the_buffer() -> None:
    dex_blob = _whispers_dex()
    dex = apk.parse_dex(_patch_header(dex_blob, 64, 2, len(dex_blob) + 16))  # type_ids_off past the buffer
    assert dex.classes == []
    assert "2 class descriptors skipped" in dex.error


def test_dex_marks_methods_truncated_when_class_data_is_torn() -> None:
    blob = bytearray(_whispers_dex())
    class_defs_off = struct.unpack_from("<I", blob, 100)[0]
    struct.pack_into("<I", blob, class_defs_off + 32 + 24, len(blob) - 1)  # class B -> torn class_data
    blob[-1] = 0x80  # uleb continuation byte with nothing after it
    dex = apk.parse_dex(bytes(blob))
    assert dex.method_counts == {"Lcom/ctf/A;": 3}
    assert dex.methods_truncated is True
