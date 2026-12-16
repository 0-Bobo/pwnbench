"""Minimal APK/DEX inspection - pure stdlib, no androguard.

Recognise APKs inside the zip archive path and enrich the inspect tree with
what a CTF analyst actually needs from an Android handout, without a full
decompiler:

- binary AndroidManifest.xml (AXML) walk: package, versionName, versionCode,
  min/target SDK (the ``<uses-sdk>`` element), main activity (the
  ``<activity>``/``<activity-alias>`` holding an ``android.intent.action.MAIN``
  intent-filter action), permission list, application components
  (activities/services/receivers with their android:exported value or None
  when the attribute is absent);
- DEX string pool dump: the motivating SMD "whispers" handout hid its whole
  10x10 cipher table as const-strings in classes.dex - no bytecode needed;
- class list + per-class method counts: from class_defs (the classes the DEX
  defines - descriptors resolve through type_ids into string_ids; dumping raw
  type_ids would flood the list with ``Ljava/lang/*;`` entries) and from the
  class_data_item uleb128 counters (direct + virtual) - no method bytecode is
  parsed;
- signing presence: v1 from META-INF/*.RSA|DSA|EC member names, v2/v3 from a
  cheap APK Signing Block footer probe (the magic sits at a fixed offset
  before the central directory the EOCD names); when no raw-file reader is
  supplied the v2/v3 probe is skipped honestly rather than guessed.

Design contract (mirrors triage_web/archives.py):

- magic-first: APK recognition is member sentinels inside a magic-confirmed
  zip (AndroidManifest.xml + a classes*.dex); DEX/AXML parsing validates the
  binary magics (``dex\\n`` / ``\\x03\\x00\\x08\\x00``) before walking.
- bounded walks everywhere: every loop is capped by a module const, every
  declared length/count is read bounds-checked against the buffer; overrides
  via TRIAGE_* env vars (the TRIAGE_ARCHIVE_* precedent).
- honest degradation: malformed input never raises out of the public API:
  results carry ``error`` notes and ``*_truncated`` flags instead.
- no runtime dependencies: os/re/struct/dataclasses only (v1.6 invariant,
  explicitly no androguard).
- one-way dependency: this module must NOT import triage_web.archives
  (archives imports apk, like pcap imports pcap_codecs).
"""

from __future__ import annotations

import os
import re
import struct
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

# Caps (env-overridable, the TRIAGE_ARCHIVE_* pattern). The parse cap bounds
# how many bytes of any single Android member the enrichment will read+parse;
# archives.py reads members at MAX_PARSE_BYTES + 1 so oversize is detectable.
MAX_STRINGS = int(os.environ.get("TRIAGE_DEX_MAX_STRINGS", "2048"))
MAX_CLASSES = int(os.environ.get("TRIAGE_DEX_MAX_CLASSES", "2048"))
MAX_MANIFEST_PERMISSIONS = int(os.environ.get("TRIAGE_AXML_MAX_PERMISSIONS", "64"))
MAX_MANIFEST_COMPONENTS = int(os.environ.get("TRIAGE_AXML_MAX_COMPONENTS", "128"))
MAX_AXML_STRINGS = int(os.environ.get("TRIAGE_AXML_MAX_STRINGS", "1024"))
MAX_AXML_CHUNKS = int(os.environ.get("TRIAGE_AXML_MAX_CHUNKS", "4096"))
MAX_PARSE_BYTES = int(os.environ.get("TRIAGE_APK_MAX_PARSE_BYTES", str(64 * 1024 * 1024)))

# APK recognition: member sentinels on top of the already-magic-confirmed zip.
_DEX_MEMBER_RE = re.compile(r"classes(\d*)\.dex")

# AXML chunk types (ResChunk_header.type).
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_XML_START_NS_TYPE = 0x0100
_RES_XML_END_NS_TYPE = 0x0101
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_UTF8_FLAG = 0x100
_NO_INDEX = 0xFFFFFFFF

# TypedValue dataType codes we resolve to text; everything else stays honest
# (None) rather than guessed.
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

# android:name-style attrs arrive as resource ids via the resource-map chunk
# (prefix of the string pool); these six are the only ones this parse needs
# to canonicalise - every other attr falls back to its raw pool name.
_ANDROID_ATTRS = {
    0x01010003: "name",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
}
_ACTION_MAIN = "android.intent.action.MAIN"

# The manifest elements this parse reports as application components.
_COMPONENT_ELEMENTS = ("activity", "activity-alias", "service", "receiver")

# APK signing. v1 (jar signing) leaves META-INF/*.RSA|DSA|EC members; v2/v3
# blocks sit immediately before the zip central directory and end with a
# fixed 24-byte footer: u64 block size + the 16-byte magic. Scheme block ids
# per the APK Signature Scheme v2/v3 spec.
_EOCD_MAGIC = b"PK\x05\x06"
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_APK_SIG_SCHEME_V2 = 0x7109871A
_APK_SIG_SCHEME_V3 = 0xF05368C0
_MAX_EOCD_SEARCH = 65557  # 22-byte EOCD + the 65535-byte maximum comment
_SIGNING_FOOTER_LEN = 24

_DEX_MAGIC = b"dex\n"
_DEX_HEADER_SIZE = 112
_DEX_ENDIAN_TAG = 0x12345678


@dataclass
class ComponentInfo:
    """One application component: type is the manifest element name
    (activity/activity-alias/service/receiver); exported carries the
    android:exported value or None when the attribute is absent (pre-Android-12
    manifests commonly omit it - honest None, not a guess)."""

    type: str
    name: str
    exported: str | None = None


@dataclass
class ManifestInfo:
    """Fields pulled out of one binary AndroidManifest.xml."""

    package: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: str | None = None
    target_sdk: str | None = None
    main_activity: str | None = None
    permissions: list[str] = field(default_factory=list)
    components: list[ComponentInfo] = field(default_factory=list)
    error: str | None = None


@dataclass
class DexInfo:
    """Bounded dump of one classes*.dex member."""

    name: str
    size: int = 0
    size_capped: bool = False
    version: str | None = None
    string_count: int = 0
    strings: list[str] = field(default_factory=list)
    strings_truncated: bool = False
    type_count: int = 0
    class_count: int = 0
    classes: list[str] = field(default_factory=list)
    classes_truncated: bool = False
    method_counts: dict[str, int] = field(default_factory=dict)
    methods_truncated: bool = False
    error: str | None = None


@dataclass
class ApkInfo:
    """Tree-level APK enrichment: manifest fields plus one DexInfo per dex."""

    package: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: str | None = None
    target_sdk: str | None = None
    main_activity: str | None = None
    permissions: list[str] = field(default_factory=list)
    components: list[ComponentInfo] = field(default_factory=list)
    manifest_error: str | None = None
    dexes: list[DexInfo] = field(default_factory=list)
    sign_v1: list[str] = field(default_factory=list)
    sign_v2: bool = False
    sign_v3: bool = False
    sign_note: str | None = None
    notes: list[str] = field(default_factory=list)


def looks_like_apk(names: Iterable[str]) -> bool:
    """Member-sentinel APK rule (task item 1, literal): a zip whose members
    include AndroidManifest.xml and a classes*.dex is an APK. Callers have
    already confirmed the zip magic - this only checks the sentinels, never
    the file suffix."""
    seen = set(names)
    return "AndroidManifest.xml" in seen and any(_DEX_MEMBER_RE.fullmatch(n) for n in seen)


# ---------------------------------------------------------------------------
# Shared primitives
# ---------------------------------------------------------------------------


def _read_uleb128(data: bytes, off: int) -> tuple[int, int] | None:
    """ULEB128 read: (value, next_off), or None when truncated/overlong
    (>5 bytes cannot encode the u32 lengths DEX declares)."""
    result = 0
    shift = 0
    while True:
        if off >= len(data) or shift > 28:
            return None
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7


def _string_at(strings: list[str], idx: int) -> str:
    if idx == _NO_INDEX or idx >= len(strings):
        return ""
    return strings[idx]


# ---------------------------------------------------------------------------
# Binary XML (AXML)
# ---------------------------------------------------------------------------


def _decode_pool_len(data: bytes, off: int, end: int) -> tuple[int | None, int]:
    """String-pool length prefix: u16, or a high-bit u16 + u16 pair."""
    if off + 2 > end:
        return None, off
    (n,) = struct.unpack_from("<H", data, off)
    if n & 0x8000:
        if off + 4 > end:
            return None, off
        (hi,) = struct.unpack_from("<H", data, off + 2)
        return ((n & 0x7FFF) << 16) | hi, off + 4
    return n, off + 2


def _decode_pool_string(data: bytes, off: int, end: int, utf8: bool) -> str | None:
    """One string-pool entry (the parse_arsc.py encoding rules): UTF-16-LE
    with a u16 unit count, or UTF-8 with u16char + byte length prefixes."""
    try:
        if utf8:
            u16len, off = _decode_pool_len(data, off, end)
            bytelen, off = _decode_pool_len(data, off, end)
            if u16len is None or bytelen is None:
                return None
            return data[off : off + bytelen].decode("utf-8", "replace")
        n, off = _decode_pool_len(data, off, end)
        if n is None:
            return None
        return data[off : off + 2 * n].decode("utf-16-le", "replace")
    except (IndexError, ValueError):  # pragma: no cover - defensive net, unreachable via the bounded callers
        # every read above is bounds-guarded (end <= len(data)) and both decodes use errors="replace"
        return None


def _parse_string_pool(data: bytes, off: int, end: int, limit: int) -> tuple[list[str], bool, str | None]:
    """RES_STRING_POOL_TYPE chunk at ``off`` → (strings, hit_cap, error)."""
    if off + 28 > end or struct.unpack_from("<H", data, off)[0] != _RES_STRING_POOL_TYPE:
        return [], False, "string pool chunk missing/malformed"
    fields = struct.unpack_from("<HHI5I", data, off)
    _type, header_size, chunk_size, string_count, _style_count, flags, strings_start, _styles_start = fields
    if header_size < 28:
        return [], False, "string pool headerSize implausible"
    chunk_end = min(off + chunk_size, end)
    base = off + strings_start
    utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    error: str | None = None
    for i in range(min(string_count, limit)):
        pos = off + header_size + 4 * i
        if pos + 4 > chunk_end:
            error = "string offset table truncated"
            break
        (str_off,) = struct.unpack_from("<I", data, pos)
        if str_off > chunk_size:
            error = f"string offset {i} out of range"
            break
        value = _decode_pool_string(data, base + str_off, chunk_end, utf8)
        strings.append(value if value is not None else "")
    hit_cap = string_count > limit
    return strings, hit_cap, error


def _parse_start_element(
    data: bytes, off: int, end: int
) -> tuple[int, list[tuple[int, int, int, int, int]], str | None]:
    """RES_XML_START_ELEMENT_TYPE at ``off`` → (name_idx, attrs, error) with
    attrs as (ns_idx, name_idx, raw_value_idx, dataType, data) 5-tuples."""
    if off + 36 > end:
        return _NO_INDEX, [], "start element chunk truncated"
    (name_idx,) = struct.unpack_from("<I", data, off + 20)
    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, off + 24)
    if attr_size < 20:
        return name_idx, [], "attribute record size implausible"
    attrs_off = off + 16 + attr_start
    attrs: list[tuple[int, int, int, int, int]] = []
    for i in range(attr_count):
        pos = attrs_off + attr_size * i
        if pos + 20 > end:
            return name_idx, attrs, "attribute table truncated"
        ns, aname, raw, _tsize, _res0, dtype, dval = struct.unpack_from("<IIIHBBI", data, pos)
        attrs.append((ns, aname, raw, dtype, dval))
    return name_idx, attrs, None


def _parse_end_element(data: bytes, off: int, end: int) -> tuple[int, str | None]:
    if off + 24 > end:
        return _NO_INDEX, "end element chunk truncated"
    (name_idx,) = struct.unpack_from("<I", data, off + 20)
    return name_idx, None


def _attr_name(strings: list[str], resmap: list[int], idx: int) -> str:
    raw = _string_at(strings, idx)
    if idx < len(resmap):
        return _ANDROID_ATTRS.get(resmap[idx], raw)
    return raw


def _attr_value(strings: list[str], raw_idx: int, dtype: int, data_val: int) -> str | None:
    if raw_idx != _NO_INDEX and raw_idx < len(strings):
        return strings[raw_idx]
    if dtype == _TYPE_STRING:
        return _string_at(strings, data_val) or None
    if dtype == _TYPE_INT_BOOLEAN:
        return "true" if data_val else "false"
    if dtype == _TYPE_INT_DEC:
        return str(data_val)
    if dtype == _TYPE_INT_HEX:
        return f"0x{data_val:08x}"
    return None


def parse_manifest(data: bytes) -> ManifestInfo:
    """Bounded walk of one binary AndroidManifest.xml. Unknown chunk types
    (namespace chunks, extensions) are skipped, never interpreted; a lying
    chunk size can only cost the walk its remaining budget, and a lying
    declared total is clamped to the real buffer end."""
    info = ManifestInfo()
    if len(data) < 8 or data[:4] != struct.pack("<HH", _RES_XML_TYPE, 8):
        info.error = "not binary XML (AXML header magic mismatch)"
        return info
    (total_size,) = struct.unpack_from("<I", data, 4)
    end = min(total_size, len(data))
    if end < 8:
        info.error = "AXML declared total implausible"
        return info
    strings: list[str] = []
    resmap: list[int] = []
    current_activity: str | None = None
    in_filter = False
    off = 8
    chunks = 0
    while off + 8 <= end and chunks < MAX_AXML_CHUNKS:
        chunks += 1
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, off)
        if chunk_size < 8:
            info.error = info.error or "AXML chunk size implausible (anti-livelock stop)"
            break
        chunk_end = min(off + chunk_size, end)
        if chunk_type == _RES_STRING_POOL_TYPE and not strings:
            strings, hit_cap, pool_err = _parse_string_pool(data, off, end, MAX_AXML_STRINGS)
            if pool_err:
                info.error = info.error or pool_err
            if hit_cap:
                info.error = info.error or f"string pool capped at {MAX_AXML_STRINGS} entries"
        elif chunk_type == _RES_XML_RESOURCE_MAP_TYPE and not resmap:
            entry_count = min(max(0, (chunk_size - header_size) // 4), MAX_AXML_STRINGS)
            for i in range(entry_count):
                pos = off + header_size + 4 * i
                if pos + 4 > chunk_end:
                    info.error = info.error or "resource map truncated"
                    break
                (rid,) = struct.unpack_from("<I", data, pos)
                resmap.append(rid)
        elif chunk_type == _RES_XML_START_ELEMENT_TYPE:
            name_idx, attrs, elem_err = _parse_start_element(data, off, end)
            if elem_err:
                info.error = info.error or elem_err
            elem = _string_at(strings, name_idx)
            resolved = [
                (_attr_name(strings, resmap, aname), _attr_value(strings, raw, dtype, dval))
                for _ns, aname, raw, dtype, dval in attrs
            ]
            if elem == "manifest":
                for aname, avalue in resolved:
                    if avalue is None:
                        continue
                    if aname == "package" and info.package is None:
                        info.package = avalue
                    elif aname == "versionName" and info.version_name is None:
                        info.version_name = avalue
                    elif aname == "versionCode" and info.version_code is None:
                        info.version_code = avalue
            elif elem == "uses-sdk":
                for aname, avalue in resolved:
                    if avalue is None:
                        continue
                    if aname == "minSdkVersion" and info.min_sdk is None:
                        info.min_sdk = avalue
                    elif aname == "targetSdkVersion" and info.target_sdk is None:
                        info.target_sdk = avalue
            elif elem.startswith("uses-permission"):
                for aname, avalue in resolved:
                    if aname == "name" and avalue:
                        if avalue not in info.permissions:
                            if len(info.permissions) >= MAX_MANIFEST_PERMISSIONS:
                                info.error = (
                                    info.error
                                    or f"permission cap ({MAX_MANIFEST_PERMISSIONS}) reached - list truncated"
                                )
                            else:
                                info.permissions.append(avalue)
                        break
            elif elem in _COMPONENT_ELEMENTS:
                comp_name: str | None = None
                exported: str | None = None
                for aname, avalue in resolved:
                    if aname == "name" and avalue:
                        comp_name = avalue
                    elif aname == "exported" and avalue is not None:
                        exported = avalue
                if elem in ("activity", "activity-alias"):
                    current_activity = comp_name
                if comp_name is not None:
                    if len(info.components) >= MAX_MANIFEST_COMPONENTS:
                        info.error = info.error or f"component cap ({MAX_MANIFEST_COMPONENTS}) reached - list truncated"
                    else:
                        info.components.append(ComponentInfo(type=elem, name=comp_name, exported=exported))
            elif elem == "intent-filter":
                in_filter = True
            elif elem == "action" and in_filter:
                for aname, avalue in resolved:
                    if aname == "name" and avalue == _ACTION_MAIN and current_activity and info.main_activity is None:
                        info.main_activity = current_activity
                        break
        elif chunk_type == _RES_XML_END_ELEMENT_TYPE:
            name_idx, elem_err = _parse_end_element(data, off, end)
            if elem_err:
                info.error = info.error or elem_err
            elem = _string_at(strings, name_idx)
            if elem in ("activity", "activity-alias"):
                current_activity = None
            elif elem == "intent-filter":
                in_filter = False
        # namespace chunks (0x0100/0x0101) and anything unknown: skipped.
        off += chunk_size
    if chunks >= MAX_AXML_CHUNKS and off + 8 <= end:
        info.error = info.error or f"AXML chunk cap ({MAX_AXML_CHUNKS}) reached - walk stopped"
    return info


# ---------------------------------------------------------------------------
# DEX
# ---------------------------------------------------------------------------


def _read_dex_string(data: bytes, off: int) -> str | None:
    """string_data_item: uleb128 utf16-unit count + MUTF-8 bytes + NUL.
    MUTF-8 never embeds a raw 0x00 (NUL encodes as C0 80), so the first NUL
    is the terminator; decode is replacement-tolerant for a string dump."""
    if off >= len(data):
        return None
    decoded = _read_uleb128(data, off)
    if decoded is None:
        return None
    _utf16_len, pos = decoded
    nul = data.find(b"\x00", pos)
    if nul < 0:
        return None
    return data[pos:nul].decode("utf-8", "replace")


def _class_declared_method_count(data: bytes, off: int) -> int | None:
    """class_data_item: four uleb128 counters (static/instance fields,
    direct/virtual methods) - declared method count without parsing any
    encoded_method record. class_data_off == 0 means no class_data (legal)."""
    if off == 0:
        return 0
    values: list[int] = []
    pos = off
    for _ in range(4):
        decoded = _read_uleb128(data, pos)
        if decoded is None:
            return None
        value, pos = decoded
        values.append(value)
    return values[2] + values[3]


def parse_dex(data: bytes, name: str = "classes.dex") -> DexInfo:
    """Bounded DEX header + string pool + class-def walk. String pool is the
    const-string dump surface; classes/method counts come from class_defs
    without any bytecode parsing. Corruption → error note, never a raise."""
    dex = DexInfo(name=name, size=len(data))
    if len(data) < _DEX_HEADER_SIZE:
        dex.error = "smaller than the 112-byte DEX header"
        return dex
    if data[:4] != _DEX_MAGIC:
        dex.error = "bad DEX magic (not a dex file)"
        return dex
    dex.version = data[4:7].decode("ascii", "replace")
    (endian_tag,) = struct.unpack_from("<I", data, 40)
    if endian_tag != _DEX_ENDIAN_TAG:
        dex.error = f"unsupported endian tag 0x{endian_tag:08x}"
        return dex
    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", data, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", data, 96)
    dex.string_count = string_ids_size
    dex.type_count = type_ids_size
    dex.class_count = class_defs_size

    strings: list[str] = []
    if string_ids_size > MAX_STRINGS:
        dex.strings_truncated = True
    for i in range(min(string_ids_size, MAX_STRINGS)):
        pos = string_ids_off + 4 * i
        if pos + 4 > len(data):
            dex.error = dex.error or "string_ids table truncated"
            break
        (str_off,) = struct.unpack_from("<I", data, pos)
        value = _read_dex_string(data, str_off)
        if value is None:
            dex.error = dex.error or f"string_data_item {i} unreadable (truncated/overlong uleb or missing NUL)"
            strings.append("")
            continue
        strings.append(value)
    dex.strings = strings

    def descriptor(type_idx: int) -> str | None:
        if type_idx >= type_ids_size:
            return None
        pos = type_ids_off + 4 * type_idx
        if pos + 4 > len(data):
            return None
        (desc_idx,) = struct.unpack_from("<I", data, pos)
        if desc_idx >= len(strings):
            return None
        return strings[desc_idx]

    skipped = 0
    if class_defs_size > MAX_CLASSES:
        dex.classes_truncated = True
    for i in range(min(class_defs_size, MAX_CLASSES)):
        pos = class_defs_off + 32 * i
        if pos + 32 > len(data):
            dex.error = dex.error or "class_defs table truncated"
            dex.classes_truncated = True
            break
        fields = struct.unpack_from("<8I", data, pos)
        class_idx, _access, _super, _ifaces, _src, _anno, class_data_off, _statics = fields
        desc = descriptor(class_idx)
        if desc is None:
            skipped += 1
            continue
        dex.classes.append(desc)
        methods = _class_declared_method_count(data, class_data_off)
        if methods is None:
            dex.methods_truncated = True
        else:
            dex.method_counts[desc] = methods
    if dex.classes_truncated or skipped:
        dex.methods_truncated = True
    if skipped:
        dex.error = dex.error or f"{skipped} class descriptors skipped (beyond capped/truncated string pool)"
    return dex


# ---------------------------------------------------------------------------
# APK glue
# ---------------------------------------------------------------------------


def _dex_sort_key(name: str) -> tuple[int, str]:
    digits = _DEX_MEMBER_RE.fullmatch(name).group(1)  # type: ignore[union-attr]
    return (int(digits) if digits else 0, name)


def _v1_schemes(member_names: Sequence[str]) -> list[str]:
    """v1 (jar) signing: the signature block files under META-INF name their
    algorithm family by suffix. Deduped, order-stable."""
    schemes: list[str] = []
    for name in member_names:
        upper = name.upper()
        if not upper.startswith("META-INF/"):
            continue
        for suffix in (".RSA", ".DSA", ".EC"):
            scheme = suffix[1:]
            if upper.endswith(suffix) and scheme not in schemes:
                schemes.append(scheme)
    return schemes


def detect_signing_block(read_span: Callable[[int, int], bytes], file_size: int) -> tuple[bool, bool, str | None]:
    """Cheap APK Signing Block v2/v3 probe: (v2, v3, note).

    The block sits immediately before the zip central directory and ends with
    a fixed 24-byte footer (u64 block size + 16-byte magic); the EOCD names
    the central directory offset. Every unexpected shape degrades to an
    honest note, never an exception - this is a presence probe, not a
    signature verification."""
    if file_size <= 0:
        return False, False, None
    tail_len = min(file_size, _MAX_EOCD_SEARCH)
    tail = read_span(file_size - tail_len, tail_len)
    if len(tail) != tail_len:
        return False, False, "short read locating the EOCD - v2/v3 unknown"
    eocd = tail.rfind(_EOCD_MAGIC)
    if eocd < 0 or eocd + 22 > len(tail):  # the EOCD itself is 22 bytes
        return False, False, "EOCD not found - v2/v3 unknown"
    (cd_offset,) = struct.unpack_from("<I", tail, eocd + 16)
    if cd_offset < _SIGNING_FOOTER_LEN or cd_offset > file_size:
        return False, False, None  # no room for a block before the CD: unsigned
    footer = read_span(cd_offset - _SIGNING_FOOTER_LEN, _SIGNING_FOOTER_LEN)
    if len(footer) != _SIGNING_FOOTER_LEN or footer[8:] != _APK_SIG_BLOCK_MAGIC:
        return False, False, None
    (block_size,) = struct.unpack_from("<Q", footer, 0)
    if block_size < 24 or block_size > cd_offset or block_size > MAX_PARSE_BYTES:
        return False, False, f"signing block size implausible ({block_size}) - schemes unknown"
    # Real block layout: [u64 size][id-value pairs][u64 size][16-byte magic].
    # The size value excludes the first size field, so the pairs region is
    # exactly [cd_offset - size, cd_offset - 24).
    body = read_span(cd_offset - block_size, block_size - _SIGNING_FOOTER_LEN)
    if len(body) != block_size - _SIGNING_FOOTER_LEN:
        return False, False, "signing block body unreadable - schemes unknown"
    v2 = v3 = False
    off = 0
    while off + 12 <= len(body):
        (pair_len,) = struct.unpack_from("<Q", body, off)
        if pair_len < 12 or off + pair_len > len(body):
            return v2, v3, "signing block pair table truncated - scheme list may be incomplete"
        (pair_id,) = struct.unpack_from("<I", body, off + 8)
        if pair_id == _APK_SIG_SCHEME_V2:
            v2 = True
        elif pair_id == _APK_SIG_SCHEME_V3:
            v3 = True
        off += pair_len
    return v2, v3, None


def build_apk_info(
    read: Callable[[str], bytes | None],
    member_names: Sequence[str],
    read_span: Callable[[int, int], bytes] | None = None,
    file_size: int = 0,
) -> ApkInfo:
    """Assemble the tree-level APK enrichment from a capped member reader.
    Honest degradation throughout: an unreadable member or an over-cap member
    becomes an error-noted empty entry, never an exception. The optional
    raw-file span reader enables the v2/v3 signing probe; without it only v1
    is reported (skipped honestly, not guessed)."""
    apk_info = ApkInfo()
    manifest_bytes = read("AndroidManifest.xml")
    if manifest_bytes is None:
        apk_info.manifest_error = "AndroidManifest.xml unreadable (member open failed)"
    elif len(manifest_bytes) > MAX_PARSE_BYTES:
        apk_info.manifest_error = f"AndroidManifest.xml exceeds the parse cap ({MAX_PARSE_BYTES} bytes) - not parsed"
    else:
        parsed = parse_manifest(manifest_bytes)
        apk_info.package = parsed.package
        apk_info.version_name = parsed.version_name
        apk_info.version_code = parsed.version_code
        apk_info.min_sdk = parsed.min_sdk
        apk_info.target_sdk = parsed.target_sdk
        apk_info.main_activity = parsed.main_activity
        apk_info.permissions = parsed.permissions
        apk_info.components = parsed.components
        apk_info.manifest_error = parsed.error
    apk_info.sign_v1 = _v1_schemes(member_names)
    if read_span is not None:
        apk_info.sign_v2, apk_info.sign_v3, apk_info.sign_note = detect_signing_block(read_span, file_size)
    dex_names = sorted((n for n in member_names if _DEX_MEMBER_RE.fullmatch(n)), key=_dex_sort_key)
    for dex_name in dex_names:
        data = read(dex_name)
        if data is None:
            apk_info.dexes.append(DexInfo(name=dex_name, error="member unreadable (open failed)"))
            continue
        if len(data) > MAX_PARSE_BYTES:
            apk_info.dexes.append(
                DexInfo(
                    name=dex_name,
                    size=len(data),
                    size_capped=True,
                    error=f"member exceeds the parse cap ({MAX_PARSE_BYTES} bytes) - not parsed",
                )
            )
            continue
        apk_info.dexes.append(parse_dex(data, name=dex_name))
    if not apk_info.dexes:
        apk_info.notes.append("no DEX member parsed - string pool/class dump unavailable")
    return apk_info
