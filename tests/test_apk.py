"""APK content parsing: manifest deep fields, DEX class list, signing
presence, and the /api/apk/info + archive inspect wiring.

Every binary fixture is built inline (zipfile + struct), no committed blobs:
the AXML/dex builders below are the same minimal-real-structure shapes as
tests/test_apk_dex.py, extended with the fields this lane covers (versionCode,
uses-sdk, exported, service/receiver components, APK Signing Block footer).
"""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import apk, archives, server, tmpstore

_ANDROID_NS_IDX = 12


# ---------------------------------------------------------------------------
# Builders: minimal real binary structure, built inline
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
    """RES_STRING_POOL_TYPE chunk, UTF-16 flavour (flags=0)."""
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


def _axml_bytes(chunks: list[bytes]) -> bytes:
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


# Manifest string pool layout the element builder below indexes into.
_MANIFEST_STRINGS = [
    "manifest",  # 0
    "package",  # 1
    "com.test.app",  # 2
    "versionName",  # 3
    "1.2.3",  # 4
    "uses-permission",  # 5
    "name",  # 6
    "android.permission.CAMERA",  # 7
    "activity",  # 8
    "com.test.app.MainActivity",  # 9
    "intent-filter",  # 10
    "action",  # 11
    "android.intent.action.MAIN",  # 12
    "uses-sdk",  # 13
    "minSdkVersion",  # 14
    "targetSdkVersion",  # 15
    "versionCode",  # 16
    "exported",  # 17
    "service",  # 18
    "com.test.app.Svc",  # 19
    "receiver",  # 20
    "com.test.app.Rcv",  # 21
    "android.permission.RECEIVE_BOOT_COMPLETED",  # 22
    "http://schemas.android.com/apk/res/android",  # 23 (android ns)
]
_NS = 23


def _manifest_resmap() -> list[int]:
    ids = [0] * len(_MANIFEST_STRINGS)
    ids[3] = 0x0101021C  # android:versionName
    ids[6] = 0x01010003  # android:name
    ids[14] = 0x0101020C  # android:minSdkVersion
    ids[15] = 0x01010270  # android:targetSdkVersion
    ids[16] = 0x0101021B  # android:versionCode
    ids[17] = 0x01010010  # android:exported
    return ids


def _manifest_elements() -> list[bytes]:
    ns = _NS
    return [
        # manifest package= versionName= versionCode=7 (typed INT_DEC, no raw)
        _start_element(0, [(-1, 1, 2, 3, 2), (ns, 3, 4, 3, 4), (ns, 16, -1, 0x10, 7)]),
        _start_element(13, [(ns, 14, -1, 0x10, 21), (ns, 15, -1, 0x10, 33)]),  # uses-sdk
        _end_element(13),
        _start_element(5, [(ns, 6, 7, 3, 7)]),  # CAMERA
        _end_element(5),
        _start_element(5, [(ns, 6, 22, 3, 22)]),  # RECEIVE_BOOT_COMPLETED
        _end_element(5),
        _start_element(8, [(ns, 6, 9, 3, 9), (ns, 17, -1, 0x12, 1)]),  # exported=true
        _start_element(10, []),
        _start_element(11, [(ns, 6, 12, 3, 12)]),  # action MAIN
        _end_element(11),
        _end_element(10),
        _end_element(8),
        _start_element(18, [(ns, 6, 19, 3, 19)]),  # service, exported absent
        _end_element(18),
        _start_element(20, [(ns, 6, 21, 3, 21), (ns, 17, -1, 0x12, 0)]),  # exported=false
        _end_element(20),
        _end_element(0),
    ]


def _apk_manifest() -> bytes:
    return _axml_bytes([_pool_chunk(_MANIFEST_STRINGS), _resmap_chunk(_manifest_resmap()), *_manifest_elements()])


def _dex_bytes(class_entries: list[tuple[str, int, int, int, int]]) -> bytes:
    """Hand-built minimal DEX: string pool of class descriptors, type_ids and
    class_defs per entry, class_data blobs with the four uleb128 counters."""
    strings: list[str] = []
    types: list[str] = []
    for desc, *_ in class_entries:
        if desc not in types:
            types.append(desc)
    strings.extend(types)
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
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


def _apk_entries(manifest: bytes | None = None) -> dict[str, bytes]:
    dex = _dex_bytes([("Lcom/test/A;", 0, 0, 2, 1), ("Lcom/test/B;", 0, 0, 0, 0)])
    entries = {"AndroidManifest.xml": _apk_manifest() if manifest is None else manifest, "classes.dex": dex}
    return entries


def _sig_pair(pair_id: int, payload: bytes = b"\x00" * 4) -> bytes:
    """One id-value pair: u64 length (including this field) + u32 id + value."""
    body = struct.pack("<I", pair_id) + payload
    return struct.pack("<Q", 8 + len(body)) + body


def _fake_signed_file(pairs: list[bytes], include_block: bool = True) -> tuple[bytes, int]:
    """Bytes laid out as [signing block][central directory stub][EOCD] with the
    real block shape ([u64 size][pairs][u64 size][16B magic]); returns the blob
    and the central directory offset the EOCD names."""
    body = b"".join(pairs)
    block = b""
    if include_block:
        size = len(body) + 24  # the size value excludes the first size field
        block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + apk._APK_SIG_BLOCK_MAGIC
    cd_offset = len(block)
    eocd = b"PK\x05\x06" + b"\x00" * 12 + struct.pack("<I", cd_offset) + struct.pack("<H", 0)
    return block + b"\xaa" * 8 + eocd, cd_offset


def _read_span_for(blob: bytes):
    def read_span(offset: int, length: int) -> bytes:
        return blob[offset : offset + length]

    return read_span


def _splice_sig_block(zip_bytes: bytes, pairs: list[bytes]) -> bytes:
    """Insert a real APK Signing Block between a zip's data and its central
    directory (patching the EOCD's cd_offset): the result stays a valid zip,
    so the inspect route reads it through the real raw-file span reader."""
    eocd_pos = zip_bytes.rfind(b"PK\x05\x06")
    (cd_offset,) = struct.unpack_from("<I", zip_bytes, eocd_pos + 16)
    body = b"".join(pairs)
    size = len(body) + 24  # the size value excludes the first size field
    block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + apk._APK_SIG_BLOCK_MAGIC
    patched = bytearray(zip_bytes[:cd_offset] + block + zip_bytes[cd_offset:])
    struct.pack_into("<I", patched, len(patched) - 22 + 16, cd_offset + len(block))
    return bytes(patched)


@pytest.fixture
def _clean_tmpstore(monkeypatch, tmp_path):
    tmpstore.cleanup()
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    yield
    tmpstore.cleanup()


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def test_looks_like_apk_needs_both_sentinels() -> None:
    names = ["AndroidManifest.xml", "classes.dex", "res/icon.png"]
    assert apk.looks_like_apk(names) is True
    assert apk.looks_like_apk(["AndroidManifest.xml"]) is False
    assert apk.looks_like_apk(["classes.dex"]) is False
    assert apk.looks_like_apk(["META-INF/MANIFEST.MF", "src/Main.java"]) is False


def test_looks_like_apk_matches_classesN_sentinels() -> None:
    assert apk.looks_like_apk(["AndroidManifest.xml", "classes2.dex"]) is True


# ---------------------------------------------------------------------------
# Manifest extraction
# ---------------------------------------------------------------------------


def test_manifest_parses_version_sdk_permissions_and_components() -> None:
    info = apk.parse_manifest(_apk_manifest())
    assert info.package == "com.test.app"
    assert info.version_name == "1.2.3"
    assert info.version_code == "7"
    assert info.min_sdk == "21"
    assert info.target_sdk == "33"
    assert info.main_activity == "com.test.app.MainActivity"
    assert info.permissions == ["android.permission.CAMERA", "android.permission.RECEIVE_BOOT_COMPLETED"]
    assert info.error is None
    assert [(c.type, c.name, c.exported) for c in info.components] == [
        ("activity", "com.test.app.MainActivity", "true"),
        ("service", "com.test.app.Svc", None),
        ("receiver", "com.test.app.Rcv", "false"),
    ]


# ---------------------------------------------------------------------------
# DEX class list
# ---------------------------------------------------------------------------


def test_dex_counts_and_class_names() -> None:
    dex = apk.parse_dex(_dex_bytes([("Lcom/test/A;", 0, 0, 2, 1), ("Lcom/test/B;", 0, 0, 0, 0)]), "classes.dex")
    assert dex.version == "035"
    assert dex.class_count == 2
    assert dex.classes == ["Lcom/test/A;", "Lcom/test/B;"]
    assert dex.method_counts == {"Lcom/test/A;": 3, "Lcom/test/B;": 0}
    assert dex.error is None


# ---------------------------------------------------------------------------
# Signing presence
# ---------------------------------------------------------------------------


def test_v1_schemes_reads_meta_inf_signature_files() -> None:
    names = [
        "META-INF/MANIFEST.MF",
        "META-INF/CERT.SF",
        "META-INF/CERT.RSA",
        "META-INF/KEY.DSA",
        "META-INF/KEY.EC",
        "res/icon.png",
    ]
    assert apk._v1_schemes(names) == ["RSA", "DSA", "EC"]
    assert apk._v1_schemes(["classes.dex"]) == []


def test_detect_signing_block_reports_v2() -> None:
    blob, cd_offset = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V2)])
    v2, v3, note = apk.detect_signing_block(_read_span_for(blob), len(blob))
    assert (v2, v3, note) == (True, False, None)
    assert cd_offset > 0  # sanity: the fake layout really placed a block


def test_detect_signing_block_reports_v3() -> None:
    blob, _ = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V3)])
    assert apk.detect_signing_block(_read_span_for(blob), len(blob)) == (False, True, None)


def test_detect_signing_block_reports_both_schemes() -> None:
    blob, _ = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V2), _sig_pair(apk._APK_SIG_SCHEME_V3)])
    assert apk.detect_signing_block(_read_span_for(blob), len(blob)) == (True, True, None)


def test_detect_signing_block_unsigned_when_no_block() -> None:
    blob, _ = _fake_signed_file([], include_block=False)
    assert apk.detect_signing_block(_read_span_for(blob), len(blob)) == (False, False, None)


def test_detect_signing_block_implausible_size_degrades_honestly() -> None:
    # Magic present but the size field is nonsense: note, never a crash.
    broken = b"\x00" * 8 + apk._APK_SIG_BLOCK_MAGIC
    cd_offset = len(broken)
    eocd = b"PK\x05\x06" + b"\x00" * 12 + struct.pack("<I", cd_offset) + struct.pack("<H", 0)
    file_bytes = broken + b"\xaa" * 8 + eocd
    v2, v3, note = apk.detect_signing_block(_read_span_for(file_bytes), len(file_bytes))
    assert (v2, v3) == (False, False)
    assert note is not None and "implausible" in note


def test_manifest_uses_sdk_skips_attributes_that_resolve_to_none() -> None:
    # a uses-sdk attribute with no raw string and an unknown value type resolves
    # to None: it must be skipped without poisoning the sdk fields around it
    ns = _NS
    elements = [
        _start_element(0, [(-1, 1, 2, 3, 2)]),
        _start_element(13, [(ns, 14, -1, 0x00, 21), (ns, 15, -1, 0x10, 33)]),  # minSdk unresolvable
        _end_element(13),
        _end_element(0),
    ]
    info = apk.parse_manifest(
        _axml_bytes([_pool_chunk(_MANIFEST_STRINGS), _resmap_chunk(_manifest_resmap()), *elements])
    )
    assert info.min_sdk is None
    assert info.target_sdk == "33"


def test_manifest_component_cap_degrades_to_an_error_note(monkeypatch) -> None:
    ns = _NS
    monkeypatch.setattr(apk, "MAX_MANIFEST_COMPONENTS", 2)
    services = []
    for _ in range(3):
        services.append(_start_element(18, [(ns, 6, 19, 3, 19)]))
        services.append(_end_element(18))
    elements = [_start_element(0, [(-1, 1, 2, 3, 2)]), *services, _end_element(0)]
    info = apk.parse_manifest(
        _axml_bytes([_pool_chunk(_MANIFEST_STRINGS), _resmap_chunk(_manifest_resmap()), *elements])
    )
    assert len(info.components) == 2
    assert "component cap (2) reached" in (info.error or "")


def test_detect_signing_block_on_empty_file_reports_nothing() -> None:
    assert apk.detect_signing_block(lambda _o, _l: b"", 0) == (False, False, None)


def test_detect_signing_block_degrades_on_short_eocd_read() -> None:
    blob, _ = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V2)])

    def short_read(offset: int, length: int) -> bytes:
        return blob[offset : offset + length - 1]  # every read comes back one byte short

    assert apk.detect_signing_block(short_read, len(blob)) == (
        False,
        False,
        "short read locating the EOCD - v2/v3 unknown",
    )


def test_detect_signing_block_degrades_when_no_eocd_magic() -> None:
    assert apk.detect_signing_block(lambda _o, _l: b"\x00" * 512, 512) == (
        False,
        False,
        "EOCD not found - v2/v3 unknown",
    )


def test_detect_signing_block_degrades_on_unreadable_body() -> None:
    pairs = _sig_pair(apk._APK_SIG_SCHEME_V2)
    blob, cd_offset = _fake_signed_file([pairs])
    block_size = len(pairs) + 24  # the footer's u64 size excludes the first size field
    body_span = (cd_offset - block_size, block_size - apk._SIGNING_FOOTER_LEN)

    def read_span(offset: int, length: int) -> bytes:
        chunk = blob[offset : offset + length]
        if (offset, length) == body_span:
            return chunk[:-1]  # only the body read comes back short
        return chunk

    assert apk.detect_signing_block(read_span, len(blob)) == (
        False,
        False,
        "signing block body unreadable - schemes unknown",
    )


def test_detect_signing_block_truncated_pair_table_degrades_honestly() -> None:
    bad_pair = struct.pack("<Q", 0xFFFF) + struct.pack("<I", apk._APK_SIG_SCHEME_V3)
    blob, _ = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V2), bad_pair])
    v2, v3, note = apk.detect_signing_block(_read_span_for(blob), len(blob))
    assert (v2, v3) == (True, False)  # the valid v2 pair was read before the truncation
    assert note is not None and "truncated" in note


# ---------------------------------------------------------------------------
# build_apk_info glue
# ---------------------------------------------------------------------------


def test_build_apk_info_glues_manifest_dex_and_signing() -> None:
    entries = _apk_entries()
    blob, _ = _fake_signed_file([_sig_pair(apk._APK_SIG_SCHEME_V2)])
    names = ["AndroidManifest.xml", "classes.dex", "META-INF/CERT.RSA"]
    info = apk.build_apk_info(
        lambda name: entries.get(name),
        names,
        _read_span_for(blob),
        len(blob),
    )
    assert info.package == "com.test.app"
    assert info.version_code == "7"
    assert info.min_sdk == "21"
    assert info.target_sdk == "33"
    assert info.manifest_error is None
    assert [d.name for d in info.dexes] == ["classes.dex"]
    assert info.dexes[0].class_count == 2
    assert info.sign_v1 == ["RSA"]
    assert info.sign_v2 is True and info.sign_v3 is False
    assert info.sign_note is None


def test_build_apk_info_skips_v2v3_without_a_span_reader() -> None:
    entries = _apk_entries()
    names = ["AndroidManifest.xml", "classes.dex"]
    info = apk.build_apk_info(lambda name: entries.get(name), names)
    assert info.sign_v1 == []
    assert info.sign_v2 is False and info.sign_v3 is False
    assert info.sign_note is None  # skipped, not guessed


def test_build_apk_info_notes_an_unreadable_manifest() -> None:
    info = apk.build_apk_info(lambda name: None, ["AndroidManifest.xml", "classes.dex"])
    assert info.manifest_error is not None
    assert "AndroidManifest.xml" in info.manifest_error


# ---------------------------------------------------------------------------
# Endpoint wiring
# ---------------------------------------------------------------------------


def _inspect(app_client: TestClient, filename: str, payload: bytes) -> dict:
    r = app_client.post("/api/archive/inspect", files={"file": (filename, payload, "application/zip")})
    assert r.status_code == 200
    return r.json()


def test_apk_inspect_carries_enrichment_and_compression_fields(_clean_tmpstore, app_client: TestClient) -> None:
    entries = _apk_entries()
    body = _inspect(app_client, "app.apk", _zip_bytes(entries))
    assert body["kind"] == "apk"
    info = body["apk"]
    assert info["package"] == "com.test.app"
    assert info["version_code"] == "7"
    assert info["min_sdk"] == "21"
    assert info["target_sdk"] == "33"
    assert [(c["type"], c["name"], c["exported"]) for c in info["components"]] == [
        ("activity", "com.test.app.MainActivity", "true"),
        ("service", "com.test.app.Svc", None),
        ("receiver", "com.test.app.Rcv", "false"),
    ]
    assert info["dexes"][0]["classes"] == ["Lcom/test/A;", "Lcom/test/B;"]
    assert info["sign_v1"] == []
    assert info["sign_v2"] is False and info["sign_v3"] is False
    members = {m["path"]: m for m in body["members"]}
    assert members["classes.dex"]["compressed_size"] == len(entries["classes.dex"])
    assert members["classes.dex"]["compress_type"] == "stored"


def test_plain_zip_degrades_to_the_zip_view(_clean_tmpstore, app_client: TestClient) -> None:
    payload = _zip_bytes({"notes.txt": b"hello\n", "run.elf": b"\x7fELF" + b"\x00" * 8})
    body = _inspect(app_client, "handout.zip", payload)
    assert body["kind"] == "zip"
    assert body["apk"] is None
    members = {m["path"]: m for m in body["members"]}
    assert members["notes.txt"]["compress_type"] == "stored"
    assert members["notes.txt"]["compressed_size"] == len(b"hello\n")


def test_apk_info_endpoint_returns_the_enrichment(_clean_tmpstore, app_client: TestClient) -> None:
    body = _inspect(app_client, "app.apk", _zip_bytes(_apk_entries()))
    r = app_client.post("/api/apk/info", data={"archive_id": body["archive_id"]})
    assert r.status_code == 200
    out = r.json()
    assert out["status"] == "ok"
    assert out["archive_id"] == body["archive_id"]
    # The registry names trees after the staged file (same contract the
    # extract route's basename uses), not the client-supplied upload name.
    assert out["filename"] == Path(body["staged_path"]).name
    assert out["apk"]["package"] == "com.test.app"
    assert out["apk"]["main_activity"] == "com.test.app.MainActivity"


def test_apk_info_endpoint_maps_a_plain_zip_to_400(_clean_tmpstore, app_client: TestClient) -> None:
    body = _inspect(app_client, "handout.zip", _zip_bytes({"notes.txt": b"plain\n"}))
    r = app_client.post("/api/apk/info", data={"archive_id": body["archive_id"]})
    assert r.status_code == 400
    assert "not an APK" in r.json()["detail"]
    assert "kind: zip" in r.json()["detail"]


def test_apk_info_endpoint_unknown_id_is_404(_clean_tmpstore, app_client: TestClient) -> None:
    r = app_client.post("/api/apk/info", data={"archive_id": "0" * 32})
    assert r.status_code == 404
    assert r.json()["detail"] == "Unknown archive_id"


def test_apk_info_endpoint_maps_a_corrupt_zip_to_400(_clean_tmpstore, app_client: TestClient) -> None:
    r = app_client.post(
        "/api/archive/inspect",
        files={"file": ("corrupt.zip", b"PK\x03\x04" + b"\xff" * 64, "application/zip")},
    )
    assert r.status_code == 400


def test_v2_signed_apk_reports_v2_through_the_inspect_route(_clean_tmpstore, app_client: TestClient) -> None:
    raw = _splice_sig_block(_zip_bytes(_apk_entries()), [_sig_pair(apk._APK_SIG_SCHEME_V2)])
    body = _inspect(app_client, "signed.apk", raw)
    assert body["kind"] == "apk"  # the spliced block keeps the zip valid
    assert body["apk"]["sign_v1"] == []
    assert body["apk"]["sign_v2"] is True
    assert body["apk"]["sign_v3"] is False


def test_inspect_registry_carries_the_apk_tree(_clean_tmpstore, app_client: TestClient) -> None:
    body = _inspect(app_client, "app.apk", _zip_bytes(_apk_entries()))
    tree = archives.get_archive(body["archive_id"])
    assert tree.kind == "apk"
    assert tree.apk is not None
    assert isinstance(tree.apk, apk.ApkInfo)
    assert Path(tree.archive_path).exists()
