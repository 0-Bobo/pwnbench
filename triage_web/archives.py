"""Archive format detection, read-only inspection, and safe staged extraction
for the Pwnbench workbench.

Design contract:

- stdlib-first backend. Classification is magic-bytes-only: never the
  file suffix, never the client-supplied content-type (the extensionless-ELF
  corpus lesson).
- extraction performs exactly ONE validated staged write per call.
  Member names are re-checked at extract time (never trusting the
  inspect-time verdict); declared member sizes are never trusted at write
  time: zip and stream members copy through a 1 MB chunk loop that
  re-enforces MAX_MEMBER_BYTES chunk-by-chunk, tar members get a
  declared-size pre-check plus the tarfile ``filter="data"`` backstop (the
  ``FilterError`` → :class:`UnsafeArchiveError` wrap lives ONLY on that tar
  extract call, never in inspect, which never extracts) plus a post-extract
  size verification before the staged name persists. Staged files carry the
  ``triage_member_`` prefix, live under the per-process ``tmpstore`` root, and are
  ``chmod 0o700``: the same trust treatment as /api/load uploads, never
  archive-derived permissions.
- this module raises nothing HTTP. ``triage_web/server.py`` owns the
  thin route seam and maps :class:`UnsafeArchiveError` to a 400.
- nested recursion is live: :func:`inspect_archive` descends into
  nested archive members up to ``MAX_ARCHIVE_DEPTH`` with a visited
  chain-key set. Read-only throughout: nested bytes are read into memory
  bounded by ``MAX_MEMBER_BYTES`` and never written to disk during inspect.
- gz/bz2/xz streams always decompress through the capped streaming loop (the
  bomb guard: a gz'd-NUL payload would otherwise masquerade as an "empty
  tar" behind transparent compression and escape every cap). The decompressed
  payload is then classified by magic: a tar payload hands off to the tar
  listing (its members are the archive's members); anything else is listed as
  ONE synthetic member with ``nested=False``. Recursion into non-tar stream
  payloads is deliberately NOT performed: a gz'd zip surfaces as a kind="zip"
  member the user can extract and re-inspect.
- APK: a zip whose members include AndroidManifest.xml and a
  classes*.dex is recognised as an APK: the tree reports ``kind="apk"`` and
  carries a bounded ``apk`` enrichment (binary manifest fields, DEX string
  pool/class/method dump from :mod:`triage_web.apk`, pure stdlib: no
  androguard). Detection is member sentinels on top of the zip magic, never
  the suffix; every Android parse is capped and degrades honestly (error
  notes, never exceptions). ``detect_kind`` gains member-level "dex"/"axml"
  kinds; at container level APKs stay zips (the server gate is untouched).
- 7z (py7zr, runtime-optional behind ``HAS_PY7ZR``): py7zr 1.x exposes no
  streaming per-member read (the 0.x ``read()`` API is gone), so the listing
  decompresses each member it must classify through a cap-aborting in-memory
  sink; refused members are never read at all, member bytes are only
  reachable through py7zr's extractor, so our name/link verdicts run BEFORE
  any py7zr call and never lean on the library's own sanitizer. Extraction
  mirrors the tar mechanism: py7zr writes the single targeted member into a
  mkdtemp under the destination (it creates parent directories itself on
  1.1.4: the 0.x parent-dirs-in-targets requirement is gone), the extracted
  file is containment- and size-verified BEFORE the move to the sanitized
  staged name, and the mkdtemp is removed in a finally. No oversized member
  ever persists under a staged name (py7zr
  offers no streaming per-member copy, so the cap fires as a declared-size
  pre-check plus a post-extract verification instead of a mid-write abort).

The member-name checks are ported from ``scripts/fetch_openecsc_corpus.py``
(:210-218), never imported from it: triage_web must not depend on scripts.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import re
import shutil
import tarfile
import tempfile
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from triage_web import apk, tmpstore
from triage_web.autopwn.runner import target_kind

try:
    import py7zr

    HAS_PY7ZR = True  # exercised in the dev env, py7zr is a dev-group dependency
except ImportError:
    HAS_PY7ZR = False

# The degradation detail for every 7z operation when py7zr is absent, mirrors
# /api/capa's install-hint 400 ("capa not installed; run: pip install
# flare-capa").
_PY7ZR_INSTALL_HINT = "7z archives require py7zr. Run: pip install py7zr (or pip install 'triage-web[archives]')"

# Env-overridable caps, mirroring server.py's _MAX_UPLOAD_BYTES const pattern.
# Defaults are grounded in real-corpus maxima:
# largest single member 13.5 MB, largest declared total 186.7 MB, largest
# member count 2,606: every real handout fits comfortably inside these.
MAX_MEMBER_BYTES = int(os.environ.get("TRIAGE_ARCHIVE_MAX_MEMBER_BYTES", str(256 * 1024 * 1024)))
MAX_TOTAL_BYTES = int(os.environ.get("TRIAGE_ARCHIVE_MAX_TOTAL_BYTES", str(512 * 1024 * 1024)))
MAX_MEMBERS = int(os.environ.get("TRIAGE_ARCHIVE_MAX_MEMBERS", "4096"))
MAX_ARCHIVE_DEPTH = int(os.environ.get("TRIAGE_ARCHIVE_MAX_DEPTH", "3"))
MAX_MEMBER_PATH_LEN = int(os.environ.get("TRIAGE_ARCHIVE_MAX_PATH_LEN", "512"))

# A full tar header carries the ustar magic at offset 257; a 262-byte head
# covers it plus every shorter archive/executable magic checked in detect_kind.
_DETECTOR_HEAD_BYTES = 262

# The six container kinds detect_kind can report; zip/tar/gz/bz2/xz recurse
# via the stdlib listings, 7z via the py7zr listing path.
_ARCHIVE_KINDS = ("zip", "tar", "gz", "bz2", "xz", "7z")

# Stream copy chunk: caps are enforced chunk-by-chunk during extraction and
# streaming decompression, regardless of what any header declares
# (declared size ≠ written size).
_COPY_CHUNK_BYTES = 1024 * 1024

# Unix mode-bit fields stored in ZipInfo.external_attr's high 16 bits.
_S_IFMT = 0o170000
_S_IFREG = 0o100000
_S_IFLNK = 0o120000

# gz/bz2/xz single-file streams share one opener table; every opener accepts
# either a filesystem path or a file object as its "filename" argument.
_STREAM_OPENERS = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}


class UnsafeArchiveError(ValueError):
    """Raised for non-archives, unreadable containers, and cap violations.

    Same naming precedent as scripts/fetch_openecsc_corpus.py: the server
    route maps this straight to a 400 detail, so message text is contractual.
    """


@dataclass
class ArchiveMember:
    """One entry of an inspected archive (the JSON member model).

    ``compressed_size``/``compress_type`` are zip-only extras (the on-disk
    size and the method name) so a plain zip listing shows more than bare
    names; None for every other construction site."""

    path: str
    size: int
    kind: str
    is_dir: bool
    is_binary: bool
    nested: bool
    refused: bool = False
    refuse_reason: str | None = None
    depth: int = 0
    children: list = field(default_factory=list)
    compressed_size: int | None = None
    compress_type: str | None = None


@dataclass
class ArchiveTree:
    """Result of inspecting one archive: its members plus summary totals.

    ``apk`` carries the APK enrichment when the zip is an APK (member
    sentinels AndroidManifest.xml + classes*.dex): kind flips to "apk" and
    apk holds the bounded manifest/DEX dump. None for every other kind:
    the tar/stream/7z construction sites are untouched."""

    filename: str
    kind: str
    archive_path: str
    members: list
    totals: dict
    apk: apk.ApkInfo | None = None


def detect_kind(head: bytes) -> str:
    """Classify a head buffer by magic bytes only, never by suffix.

    Archive magics are checked before the executable magics so an archive is
    never misread as binary payload. ``ustar`` sits at offset 257 of a full
    tar header, so callers pass at least a 262-byte head (shorter heads simply
    cannot match the offset slice); use :func:`detect_kind_path` for the
    v7-tar fallback on a real path.
    """
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if head[:2] == b"\x1f\x8b":
        return "gz"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:3] == b"BZh":
        return "bz2"
    if head[257:262] == b"ustar":
        return "tar"
    # Android member kinds: DEX bytecode and binary XML. The APK
    # container itself is member-sentinel detection in _inspect_zip and stays
    # a zip at this level (the server archive gate keys on zip).
    if head[:4] == b"dex\n":
        return "dex"
    if head[:4] == b"\x03\x00\x08\x00":
        return "axml"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    return "unknown"


def _settle_tar_fallback(kind: str, source: object) -> str:
    """Settle the one detection only a real tar open can decide.

    A head that classifies as unknown may still be a pre-POSIX (v7) tar, which
    carries no magic: ``tarfile.is_tarfile`` settles those (the
    fallback). Compressed tars are NOT settled here: their magic honestly
    names the stream (gz/bz2/xz), and routing them through the capped stream
    branch first is what keeps a gz'd-NUL bomb from masquerading as an "empty
    tar" behind transparent compression (``tarfile.is_tarfile`` accepts it).
    """
    if kind == "unknown" and tarfile.is_tarfile(source):
        return "tar"
    return kind


def detect_kind_path(path: str | Path) -> str:
    """Path-based kind detection.

    Starts with the shared 4-byte elf/pe reader from the autopwn pipeline
    (``target_kind``) so the kind strings stay byte-identical with
    BinaryLoader, then runs the head-buffer scan, then the tar fallback for
    old tars that carry no ustar magic and compressed tars whose magic names
    their compression layer instead.
    """
    p = Path(path)
    kind = target_kind(p)
    if kind != "unknown":
        return kind
    with open(p, "rb") as fh:
        head = fh.read(_DETECTOR_HEAD_BYTES)
    return _settle_tar_fallback(detect_kind(head), p)


def _check_member_name(name: str) -> str | None:
    """Return a refusal reason for a hostile member name, or None when safe.

    Port of the four safe_extract_zip checks (scripts/fetch_openecsc_corpus.py
    :210-218) plus the path-length cap, each with a distinct message. Runs at
    inspect time (refusal marking) AND again at extract time, extract never
    trusts the inspect verdict alone.
    """
    if len(name) > MAX_MEMBER_PATH_LEN:
        return f"member path exceeds the MAX_MEMBER_PATH_LEN cap ({MAX_MEMBER_PATH_LEN})"
    if name.startswith("/") or name.startswith("\\"):
        return "absolute member path refused"
    if PureWindowsPath(name).drive or ":" in name:
        return "windows drive/colon member path refused"
    if any(part == ".." for part in re.split(r"[/\\]", name)):
        return "parent-directory traversal member path refused"
    return None


def _zip_member_is_link(info: zipfile.ZipInfo) -> bool:
    """True when the entry's unix mode bits name a non-regular file type.

    Symlink (0o120000) and hardlink/link variants are all caught; mode-0
    DOS-created entries count as regular. zipfile writes link targets as
    plain content on extraction, so the refusal is tree honesty plus forward
    safety: but the same check must hold if extraction ever
    changes.
    """
    return (info.external_attr >> 16) & _S_IFMT not in (0, _S_IFREG)


def _zip_link_reason(info: zipfile.ZipInfo) -> str | None:
    """Refusal reason for a link-type zip member, in the tree's phrasing."""
    if not _zip_member_is_link(info):
        return None
    if (info.external_attr >> 16) & _S_IFMT == _S_IFLNK:
        return "symlink member refused"
    return "non-regular member refused"


_ZIP_METHODS = {
    zipfile.ZIP_STORED: "stored",
    zipfile.ZIP_DEFLATED: "deflate",
    zipfile.ZIP_BZIP2: "bzip2",
    zipfile.ZIP_LZMA: "lzma",
}


def _zip_member_reason(info: zipfile.ZipInfo) -> str | None:
    """Full refusal reason for a zip member: name check, then link check.

    Directory entries skip the mode-bit check: a unix-created directory's
    0o040000 fmt is normal, and tree honesty only needs the name verdict.
    """
    reason = _check_member_name(info.filename)
    if reason is not None:
        return reason
    if info.is_dir():
        return None
    return _zip_link_reason(info)


def _tar_member_reason(info: tarfile.TarInfo) -> str | None:
    """Pre-scan refusal reason for a tar member: name check, then the
    link/device types filter="data" refuses at extract time (the
    inspect pre-scan and extract's backstop must agree)."""
    reason = _check_member_name(info.name)
    if reason is not None:
        return reason
    if info.issym():
        return "symlink member refused"
    if info.islnk():
        return "hardlink member refused"
    if info.isdev():
        return "device/fifo member refused"
    return None


def _chain_key(_chain: str, member_path: str) -> str:
    """A member's full parent-chain key (parent chain + member path), the
    visited-set key that keeps the same chain from descending twice."""
    return f"{_chain}/{member_path}" if _chain else member_path


def inspect_archive(
    path: str | Path | bytes | bytearray | io.BytesIO,
    depth: int = 0,
    _visited: set[str] | None = None,
    _chain: str = "",
) -> ArchiveTree:
    """List an archive's members read-only: no member is ever written to disk.

    Top-level callers pass a filesystem path. The nested-recursion entry
    passes the member's bytes (or an ``io.BytesIO`` of them) together
    with the caller's ``_visited`` chain-key set and ``_chain`` prefix, so
    top-level and nested inspection share one implementation and cannot
    disagree. Zip/tar containers list their member tables;
    gz/bz2/xz streams list one synthetic member (see the module docstring).
    Cap violations, non-archives, and corrupt containers raise
    :class:`UnsafeArchiveError` with a message naming the cause.
    """
    if _visited is None:
        _visited = set()
    if isinstance(path, str | Path):
        p = Path(path)
        kind = detect_kind_path(p)
        source: str | Path | io.BytesIO = p
        name = p.name
    else:
        src = io.BytesIO(path) if isinstance(path, bytes | bytearray) else path
        head = src.read(_DETECTOR_HEAD_BYTES)
        src.seek(0)
        kind = _settle_tar_fallback(detect_kind(head), src)
        src.seek(0)
        source = src
        name = _chain.rsplit("/", 1)[-1] if _chain else "nested"
    if kind == "unknown":
        raise UnsafeArchiveError(f"{name}: not an archive")
    if kind == "7z" and not HAS_PY7ZR:
        raise UnsafeArchiveError(_PY7ZR_INSTALL_HINT)
    return _inspect_container(source, kind, name, depth, _visited, _chain)


def _inspect_container(
    source: str | Path | io.BytesIO,
    kind: str,
    name: str,
    depth: int,
    _visited: set[str],
    _chain: str,
) -> ArchiveTree:
    """Dispatch to the per-kind listing: the one implementation shared by
    the path entry (top level) and the bytes entry (nested recursion)."""
    if kind == "zip":
        return _inspect_zip(source, name, depth, _visited, _chain)
    if kind == "tar":
        return _inspect_tar(source, name, depth, _visited, _chain)
    if kind == "7z":
        return _inspect_7z(source, name, depth, _visited, _chain)
    return _inspect_stream(source, kind, name, depth, _visited, _chain)


def _inspect_zip(
    source: str | Path | io.BytesIO,
    name: str,
    depth: int,
    _visited: set[str],
    _chain: str,
) -> ArchiveTree:
    """List a zip container: per-member refusal marking plus depth-capped
    recursion into archive-kind members. Read-only: the nested read below
    pulls bytes into memory, never to disk."""
    try:
        with zipfile.ZipFile(source) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_MEMBERS:
                raise UnsafeArchiveError(f"{name}: {len(infos)} members exceeds the MAX_MEMBERS cap ({MAX_MEMBERS})")
            members: list[ArchiveMember] = []
            declared_total = 0
            for info in infos:
                fname = info.filename
                if len(fname) > MAX_MEMBER_PATH_LEN:
                    raise UnsafeArchiveError(
                        f"{name}: member path {fname!r} exceeds the MAX_MEMBER_PATH_LEN cap ({MAX_MEMBER_PATH_LEN})"
                    )
                declared_total += info.file_size
                if declared_total > MAX_TOTAL_BYTES:
                    raise UnsafeArchiveError(
                        f"{name}: declared total {declared_total} bytes exceeds the"
                        f" MAX_TOTAL_BYTES cap ({MAX_TOTAL_BYTES})"
                    )
                reason = _zip_member_reason(info)
                children: list[ArchiveMember] = []
                member_kind = "dir"
                is_binary = False
                if not info.is_dir():
                    with zf.open(info) as member_fh:
                        peek = member_fh.read(_DETECTOR_HEAD_BYTES)
                    member_kind = detect_kind(peek)
                    is_binary = member_kind in ("elf", "pe") or b"\x00" in peek
                    if reason is None and member_kind in _ARCHIVE_KINDS and depth < MAX_ARCHIVE_DEPTH:
                        key = _chain_key(_chain, fname)
                        if key not in _visited:
                            _visited.add(key)
                            with zf.open(info) as nested_fh:
                                payload = nested_fh.read(MAX_MEMBER_BYTES + 1)
                            children, reason = _inspect_nested(payload, member_kind, key, depth, _visited)
                members.append(
                    ArchiveMember(
                        path=fname.rstrip("/") if info.is_dir() else fname,
                        size=0 if info.is_dir() else info.file_size,
                        kind="dir" if info.is_dir() else member_kind,
                        is_dir=info.is_dir(),
                        is_binary=False if info.is_dir() else is_binary,
                        nested=False if info.is_dir() else member_kind in _ARCHIVE_KINDS,
                        refused=reason is not None,
                        refuse_reason=reason,
                        depth=depth,
                        children=children,
                        compressed_size=None if info.is_dir() else info.compress_size,
                        compress_type=_ZIP_METHODS.get(info.compress_type, str(info.compress_type)),
                    )
                )
            apk_info: apk.ApkInfo | None = None
            tree_kind = "zip"
            member_names = [info.filename for info in infos]
            if apk.looks_like_apk(member_names):
                tree_kind = "apk"

                def read_apk_member(member_name: str) -> bytes | None:
                    try:
                        with zf.open(member_name) as member_fh:
                            return member_fh.read(apk.MAX_PARSE_BYTES + 1)
                    except Exception:
                        return None

                if isinstance(source, io.BytesIO):
                    stream = source

                    def read_raw_span(offset: int, length: int) -> bytes:
                        stream.seek(offset)
                        return stream.read(length)

                    pos = stream.tell()
                    file_size = stream.seek(0, io.SEEK_END)
                    stream.seek(pos)
                else:

                    def read_raw_span(offset: int, length: int) -> bytes:
                        with open(source, "rb") as raw_fh:
                            raw_fh.seek(offset)
                            return raw_fh.read(length)

                    file_size = os.path.getsize(source)
                apk_info = apk.build_apk_info(read_apk_member, member_names, read_raw_span, file_size)
            files = sum(1 for m in members if not m.is_dir)
            return ArchiveTree(
                filename=name,
                kind=tree_kind,
                archive_path=str(source),
                members=members,
                totals={
                    "members": len(members),
                    "files": files,
                    "dirs": len(members) - files,
                    "bytes": declared_total,
                    "refused": sum(1 for m in members if m.refused),
                },
                apk=apk_info,
            )
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError(f"{name}: unreadable zip container: {exc}") from exc


def _inspect_tar(
    source: str | Path | io.BytesIO,
    name: str,
    depth: int,
    _visited: set[str],
    _chain: str,
) -> ArchiveTree:
    """List a tar container (``r:*`` covers plain/compressed tars): the
    TarInfo pre-scan marks exactly what filter="data" would refuse at extract
    time. NO FilterError handling here: inspect never extracts, so a catch
    would be an unreachable branch."""
    try:
        if isinstance(source, str | Path):
            tf = tarfile.open(source, mode="r:*")  # owns the handle it opens
        else:
            tf = tarfile.open(fileobj=source, mode="r:*")
        with tf:
            infos = tf.getmembers()
            if len(infos) > MAX_MEMBERS:
                raise UnsafeArchiveError(f"{name}: {len(infos)} members exceeds the MAX_MEMBERS cap ({MAX_MEMBERS})")
            members: list[ArchiveMember] = []
            declared_total = 0
            for info in infos:
                declared_total += info.size
                if declared_total > MAX_TOTAL_BYTES:
                    raise UnsafeArchiveError(
                        f"{name}: declared total {declared_total} bytes exceeds the"
                        f" MAX_TOTAL_BYTES cap ({MAX_TOTAL_BYTES})"
                    )
                reason = _tar_member_reason(info)
                children: list[ArchiveMember] = []
                member_kind = "other"
                is_binary = False
                if info.isdir():
                    member_kind = "dir"
                elif info.isreg():
                    member_fh = tf.extractfile(info)
                    peek = member_fh.read(_DETECTOR_HEAD_BYTES)
                    member_kind = detect_kind(peek)
                    is_binary = member_kind in ("elf", "pe") or b"\x00" in peek
                    if reason is None and member_kind in _ARCHIVE_KINDS and depth < MAX_ARCHIVE_DEPTH:
                        key = _chain_key(_chain, info.name)
                        if key not in _visited:
                            _visited.add(key)
                            member_fh.seek(0)
                            payload = member_fh.read(MAX_MEMBER_BYTES + 1)
                            children, reason = _inspect_nested(payload, member_kind, key, depth, _visited)
                members.append(
                    ArchiveMember(
                        path=info.name,
                        size=info.size,
                        kind=member_kind,
                        is_dir=info.isdir(),
                        is_binary=is_binary,
                        nested=member_kind in _ARCHIVE_KINDS,
                        refused=reason is not None,
                        refuse_reason=reason,
                        depth=depth,
                        children=children,
                    )
                )
            files = sum(1 for m in members if not m.is_dir)
            return ArchiveTree(
                filename=name,
                kind="tar",
                archive_path=str(source),
                members=members,
                totals={
                    "members": len(members),
                    "files": files,
                    "dirs": len(members) - files,
                    "bytes": declared_total,
                    "refused": sum(1 for m in members if m.refused),
                },
            )
    except tarfile.ReadError as exc:
        raise UnsafeArchiveError(f"{name}: unreadable tar container: {exc}") from exc


def _decompress_stream_capped(source: str | Path | io.BytesIO, kind: str, name: str) -> bytes:
    """The streaming bomb guard: decompress a gz/bz2/xz stream through a
    capped 1 MB chunk loop: there is no member table and no header to lie,
    so the cap fires chunk-by-chunk. Shared by the stream listing and the
    stream extract path."""
    total = 0
    chunks: list[bytes] = []
    try:
        with _STREAM_OPENERS[kind](source, "rb") as fh:
            while chunk := fh.read(_COPY_CHUNK_BYTES):
                total += len(chunk)
                if total > MAX_MEMBER_BYTES:
                    raise UnsafeArchiveError(
                        f"{name}: decompressed stream exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
                    )
                chunks.append(chunk)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise UnsafeArchiveError(f"{name}: unreadable {kind} stream: {exc}") from exc
    return b"".join(chunks)


def _inspect_stream(
    source: str | Path | io.BytesIO,
    kind: str,
    name: str,
    depth: int,
    _visited: set[str],
    _chain: str,
) -> ArchiveTree:
    """List a gz/bz2/xz single-file stream.

    The payload is decompressed through the capped streaming loop first (the
    bomb guard fires before anything else looks at the payload), then
    classified: a tar payload hands off to the tar listing (chall.tar.gz's
    members ARE the archive's members); anything else is one synthetic member
    that never recurses (module docstring).
    """
    payload = _decompress_stream_capped(source, kind, name)
    if tarfile.is_tarfile(io.BytesIO(payload)):
        return _inspect_tar(io.BytesIO(payload), name, depth, _visited, _chain)
    peek = payload[:_DETECTOR_HEAD_BYTES]
    member_kind = detect_kind(peek)
    member = ArchiveMember(
        path=_stream_member_name(name),
        size=len(payload),
        kind=member_kind,
        is_dir=False,
        is_binary=member_kind in ("elf", "pe") or b"\x00" in peek,
        nested=False,
        depth=depth,
    )
    return ArchiveTree(
        filename=name,
        kind=kind,
        archive_path=str(source),
        members=[member],
        totals={"members": 1, "files": 1, "dirs": 0, "bytes": len(payload), "refused": 0},
    )


def _stream_member_name(archive_name: str) -> str:
    """The synthetic member name of a gz/bz2/xz stream: the archive basename
    minus its suffix (chall.gz → chall), per research Open Question 4."""
    return Path(archive_name).stem or archive_name


class _CappedBytesIO(io.BytesIO):
    """A BytesIO that aborts a member's decompression once it passes the cap
    and stays readable after py7zr's MemIO closes it (MemIO.close() seeks a
    seekable factory product back to 0 then closes it, a real close would
    invalidate the buffer before the listing reads it back)."""

    def __init__(self, cap: int, label: str):
        super().__init__()
        self._cap = cap
        self._label = label

    def write(self, s) -> int:
        if self.tell() + len(s) > self._cap:
            raise UnsafeArchiveError(f"{self._label}: member exceeds the MAX_MEMBER_BYTES cap ({self._cap})")
        return super().write(s)

    def close(self) -> None:
        self.seek(0)  # deliberately not closed: the bytes are read back after extraction


class _CappedMemberSink:
    """Duck-typed py7zr WriterFactory (``create(filename)`` is the only member
    py7zr touches): collects targeted members into :class:`_CappedBytesIO`
    buffers. Carries no py7zr names: the py7zr import stays behind HAS_PY7ZR
    and this class is safe to define (and never use) when it is absent."""

    def __init__(self, cap: int):
        self._cap = cap
        self.buffers: dict[str, _CappedBytesIO] = {}

    def create(self, filename: str) -> _CappedBytesIO:
        buf = _CappedBytesIO(self._cap, filename)
        self.buffers[filename] = buf
        return buf


def _read_7z_member(sz: py7zr.SevenZipFile, fname: str) -> bytes:
    """In-memory capped read of one 7z member through the sink.

    py7zr 1.x has no streaming per-member read (the 0.x ``read()`` was
    removed), so the listing decompresses each member it must classify; the
    sink aborts past MAX_MEMBER_BYTES. py7zr's extractor silently no-ops on
    unknown targets (verified on 1.1.4), so a missing buffer means the member
    never materialized. ``sz`` is reset first: the object is exhausted after
    every extract call."""
    sink = _CappedMemberSink(MAX_MEMBER_BYTES)
    sz.reset()
    try:
        sz.extract(targets=[fname], factory=sink)
    except (py7zr.exceptions.ArchiveError, py7zr.PasswordRequired, OSError, EOFError, lzma.LZMAError) as exc:
        raise UnsafeArchiveError(f"{fname}: unreadable 7z member: {exc}") from exc
    buf = sink.buffers.get(fname)
    if buf is None:
        raise UnsafeArchiveError(f"member not found in archive: {fname!r}")
    return buf.getvalue()


def _inspect_7z(
    source: str | Path | io.BytesIO,
    name: str,
    depth: int,
    _visited: set[str],
    _chain: str,
) -> ArchiveTree:
    """List a 7z container through py7zr (the caller gates on HAS_PY7ZR).

    Same checks and tree shape as zip/tar: _check_member_name on every name,
    MAX_MEMBERS / MAX_MEMBER_PATH_LEN / MAX_TOTAL_BYTES caps, per-member kind
    from an in-memory read of that single member (:func:`_read_7z_member`),
    symlink refusal via FileInfo.is_symlink, depth-capped recursion into
    archive-kind members. Refused members are never read at all, py7zr can
    only return member bytes through its extractor, so our verdicts must run
    BEFORE any py7zr call on the member (their kind stays "other"). A member
    read that fails (cap abort, corrupt member data) marks THAT member
    refused in the tree instead of failing the listing, mirroring the
    nested-refusal honesty of the zip/tar paths."""
    try:
        sz = py7zr.SevenZipFile(source)
        with sz:
            if sz.needs_password():
                raise UnsafeArchiveError(f"{name}: password-protected 7z archives are not supported")
            infos = sz.list()
            if len(infos) > MAX_MEMBERS:
                raise UnsafeArchiveError(f"{name}: {len(infos)} members exceeds the MAX_MEMBERS cap ({MAX_MEMBERS})")
            members: list[ArchiveMember] = []
            declared_total = 0
            for info in infos:
                fname = info.filename
                if len(fname) > MAX_MEMBER_PATH_LEN:
                    raise UnsafeArchiveError(
                        f"{name}: member path {fname!r} exceeds the MAX_MEMBER_PATH_LEN cap ({MAX_MEMBER_PATH_LEN})"
                    )
                declared_total += info.uncompressed
                if declared_total > MAX_TOTAL_BYTES:
                    raise UnsafeArchiveError(
                        f"{name}: declared total {declared_total} bytes exceeds the"
                        f" MAX_TOTAL_BYTES cap ({MAX_TOTAL_BYTES})"
                    )
                reason = _check_member_name(fname)
                if reason is None and info.is_symlink:
                    reason = "symlink member refused"
                children: list[ArchiveMember] = []
                is_dir = info.is_directory
                member_kind = "dir" if is_dir else "other"
                is_binary = False
                if not is_dir and reason is None:
                    try:
                        payload = _read_7z_member(sz, fname)
                    except UnsafeArchiveError as exc:
                        reason = str(exc)  # member-level failure: refused in the tree, listing survives
                    else:
                        peek = payload[:_DETECTOR_HEAD_BYTES]
                        member_kind = detect_kind(peek)
                        is_binary = member_kind in ("elf", "pe") or b"\x00" in peek
                        if member_kind in _ARCHIVE_KINDS and depth < MAX_ARCHIVE_DEPTH:
                            key = _chain_key(_chain, fname)
                            if key not in _visited:
                                _visited.add(key)
                                children, reason = _inspect_nested(payload, member_kind, key, depth, _visited)
                members.append(
                    ArchiveMember(
                        path=fname,
                        size=0 if is_dir else info.uncompressed,
                        kind=member_kind,
                        is_dir=is_dir,
                        is_binary=is_binary,
                        nested=False if is_dir else member_kind in _ARCHIVE_KINDS,
                        refused=reason is not None,
                        refuse_reason=reason,
                        depth=depth,
                        children=children,
                    )
                )
            files = sum(1 for m in members if not m.is_dir)
            return ArchiveTree(
                filename=name,
                kind="7z",
                archive_path=str(source),
                members=members,
                totals={
                    "members": len(members),
                    "files": files,
                    "dirs": len(members) - files,
                    "bytes": declared_total,
                    "refused": sum(1 for m in members if m.refused),
                },
            )
    except py7zr.Bad7zFile as exc:
        raise UnsafeArchiveError(f"{name}: unreadable 7z container: {exc}") from exc


def _inspect_nested(
    payload: bytes,
    member_kind: str,
    chain_key: str,
    depth: int,
    _visited: set[str],
) -> tuple[list, str | None]:
    """Inspect one nested archive member's bytes (already read, bounded by the
    caller at MAX_MEMBER_BYTES + 1).

    Returns (children, refuse_reason): children populate the parent member at
    depth+1; a non-None reason marks the PARENT member refused, oversized or
    unreadable nested archives surface in the tree instead of failing it.
    """
    if len(payload) > MAX_MEMBER_BYTES:
        return [], f"nested archive exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
    try:
        nested_tree = inspect_archive(payload, depth=depth + 1, _visited=_visited, _chain=chain_key)
    except UnsafeArchiveError as exc:
        return [], f"nested archive refused: {exc}"
    return nested_tree.members, None


# Single-user, local tool: concurrent archive requests follow
# last-inspect-wins semantics: a fresh id per inspect means the worst case
# under parallelism is a superseded archive_id, never a torn read of a member
# tree (plain dict swap, no locking, mirroring the _session.reset precedent
# in server.py).
_ARCHIVES: dict[str, ArchiveTree] = {}


def register_archive(tree: ArchiveTree) -> str:
    """Record a validated tree under a fresh uuid4 id and return that id."""
    archive_id = uuid.uuid4().hex
    _ARCHIVES[archive_id] = tree
    return archive_id


def get_archive(archive_id: str) -> ArchiveTree:
    """Return the tree recorded at inspect time; KeyError for unknown ids."""
    return _ARCHIVES[archive_id]


# ---------------------------------------------------------------------------
# Extraction: exactly one validated staged write per call
# ---------------------------------------------------------------------------


def _staged_member_name(member_name: str) -> str:
    """Collision-safe staged filename: triage_member_<uuid8>_<safe-basename>.

    Mirrors ``_safe_staged_upload_path``'s semantics (basename →
    [^A-Za-z0-9._-]→_ → tempdir containment) with the member-specific prefix
    and a uuid token: the same staged path treatment for extraction
    products. The member prefix is its own (not triage_ / triage_{label}_)
    because two members may share a basename; the uuid token keeps every
    extraction unique, mirroring the triage_{label}_ companion pattern at
    server.py:501. The FULL member name is never used raw as a path.
    """
    base = member_name.replace("\\", "/").rsplit("/", 1)[-1]
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base) or "member"
    return f"triage_member_{uuid.uuid4().hex[:8]}_{safe}"


def _capped_copy(src, out_path: Path, member_label: str) -> int:
    """Copy src → out_path in 1 MB chunks, enforcing MAX_MEMBER_BYTES
    chunk-by-chunk regardless of what any header declared (declared
    size ≠ written size: BinaryLoader reads whole files into RAM, so this cap
    is also the RAM guard for the /api/load handoff). Removes the partial
    file before aborting."""
    total = 0
    with open(out_path, "wb") as out:
        while chunk := src.read(_COPY_CHUNK_BYTES):
            total += len(chunk)
            if total > MAX_MEMBER_BYTES:
                break
            out.write(chunk)
    if total > MAX_MEMBER_BYTES:
        os.unlink(out_path)
        raise UnsafeArchiveError(
            f"{member_label}: member exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES}) while copying"
        )
    return total


def extract_member(archive_path: str | Path, member_name: str, dest_dir: str | Path) -> str:
    """Extract exactly ONE member to a sanitized, uniquely-named staged file.

    Re-runs the full member-name check (extract never trusts the inspect-time
    verdict), refuses link-type members before any write (the same
    refusal reasons the tree recorded), enforces MAX_MEMBER_BYTES during the
    copy (zip/stream) or via declared-size pre-check + tarfile
    ``filter="data"`` + post-extract verification (tar), and lands the result
    under dest_dir with the ``triage_member_`` prefix and chmod 0o700. Never
    extracts to anywhere outside dest_dir; returns the staged path.
    """
    reason = _check_member_name(member_name)
    if reason is not None:
        raise UnsafeArchiveError(f"{member_name!r}: {reason}")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    staged = dest / _staged_member_name(member_name)
    if not staged.resolve().is_relative_to(dest.resolve()):
        raise UnsafeArchiveError(f"{member_name!r}: staged path escapes the destination directory")
    kind = detect_kind_path(archive_path)
    if kind == "zip":
        return _extract_zip_member(Path(archive_path), member_name, staged)
    if kind == "tar":
        return _extract_tar_member(Path(archive_path), member_name, dest, staged)
    if kind in ("gz", "bz2", "xz"):
        return _extract_stream_member(Path(archive_path), kind, member_name, dest, staged)
    if kind == "7z":
        if not HAS_PY7ZR:
            raise UnsafeArchiveError(_PY7ZR_INSTALL_HINT)
        return _extract_7z_member(Path(archive_path), member_name, dest, staged)
    raise UnsafeArchiveError(f"{Path(archive_path).name}: {kind} members cannot be extracted")


def _extract_zip_member(archive_path: Path, member_name: str, staged: Path) -> str:
    """One zip member through the streamed capped copy, the declared
    file_size is never trusted, only the chunk-by-chunk enforcement."""
    with zipfile.ZipFile(archive_path) as zf:
        try:
            info = zf.getinfo(member_name)
        except KeyError as exc:
            raise UnsafeArchiveError(f"member not found in archive: {member_name!r}") from exc
        refusal = _zip_member_reason(info)
        if refusal is not None:
            raise UnsafeArchiveError(f"{member_name!r}: {refusal}")
        if info.is_dir():
            raise UnsafeArchiveError(f"{member_name!r}: directory members cannot be extracted")
        with zf.open(info) as member_src:  # closed even when the cap aborts the copy
            _capped_copy(member_src, staged, member_name)
    os.chmod(staged, 0o700)
    return str(staged)


def _extract_tar_member(source: str | Path | io.BytesIO, member_name: str, dest: Path, staged: Path) -> str:
    """ONE pinned tar mechanism: ``tf.extract(member, dest_tmp, filter="data")``
    into a mkdtemp under dest_dir, with the FilterError → UnsafeArchiveError
    wrap on exactly this call (the filter is the backstop behind the
    pre-scan), a declared-size pre-check, and a post-extract size verification
    BEFORE the move to the sanitized staged name. dest_tmp is removed in a
    finally. ``source`` is the archive path: or already-decompressed bytes
    when a compressed tar's member is extracted through the stream branch."""
    if isinstance(source, str | Path):
        tf = tarfile.open(source, mode="r:*")  # owns the handle it opens
    else:
        tf = tarfile.open(fileobj=source, mode="r:*")
    with tf:
        try:
            info = tf.getmember(member_name)
        except KeyError as exc:
            raise UnsafeArchiveError(f"member not found in archive: {member_name!r}") from exc
        refusal = _tar_member_reason(info)
        if refusal is not None:
            raise UnsafeArchiveError(f"{member_name!r}: {refusal}")
        if info.isdir():
            raise UnsafeArchiveError(f"{member_name!r}: directory members cannot be extracted")
        if info.size > MAX_MEMBER_BYTES:
            raise UnsafeArchiveError(
                f"{member_name!r}: declared size {info.size} exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
            )
        dest_tmp = Path(tempfile.mkdtemp(dir=dest))
        try:
            try:
                tf.extract(info, dest_tmp, filter="data")
            except tarfile.FilterError as exc:
                raise UnsafeArchiveError(f"{member_name!r}: refused unsafe member: {exc}") from exc
            extracted = dest_tmp.joinpath(*info.name.split("/"))
            if os.path.getsize(extracted) > MAX_MEMBER_BYTES:
                raise UnsafeArchiveError(
                    f"{member_name!r}: extracted size exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
                )
            os.replace(extracted, staged)
        finally:
            shutil.rmtree(dest_tmp, ignore_errors=True)
    os.chmod(staged, 0o700)
    return str(staged)


def _extract_stream_member(archive_path: Path, kind: str, member_name: str, dest: Path, staged: Path) -> str:
    """The gz/bz2/xz synthetic member (basename minus suffix) through the same
    capped copy loop: a lying/absent header cannot out-write the cap. A
    member of a compressed tar (listed via the inspect-time tar hand-off)
    extracts from the decompressed tar bytes through the same pinned tar
    mechanism."""
    if member_name == _stream_member_name(archive_path.name):
        with _STREAM_OPENERS[kind](archive_path, "rb") as src:
            _capped_copy(src, staged, member_name)
        os.chmod(staged, 0o700)
        return str(staged)
    payload = _decompress_stream_capped(archive_path, kind, archive_path.name)
    if not tarfile.is_tarfile(io.BytesIO(payload)):
        raise UnsafeArchiveError(f"member not found in archive: {member_name!r}")
    return _extract_tar_member(io.BytesIO(payload), member_name, dest, staged)


def _7z_extracted_path(dest_tmp: Path, member_name: str) -> Path:
    """Where py7zr writes the targeted member inside the extraction mkdtemp:
    the same checked name py7zr sanitizes internally (its
    get_sanitized_output_path backstop never sees a name our
    _check_member_name rejected first)."""
    return dest_tmp.joinpath(*member_name.split("/"))


def _extract_7z_member(archive_path: Path, member_name: str, dest: Path, staged: Path) -> str:
    """One 7z member through the pinned py7zr mechanism: the single targeted
    member is extracted by py7zr into a mkdtemp under dest_dir (py7zr creates
    parent directories itself on 1.1.4: the 0.x parent-dirs-in-targets
    requirement is gone), containment- and size-verified BEFORE the move to
    the sanitized staged name, mkdtemp removed in a finally. py7zr offers no
    streaming per-member copy, so the cap fires as a declared-size pre-check
    plus a post-extract verification (no
    oversized member ever persists under a STAGED name). Unknown, directory,
    and symlink members raise before any py7zr extract call."""
    try:
        sz = py7zr.SevenZipFile(archive_path)
    except py7zr.Bad7zFile as exc:
        raise UnsafeArchiveError(f"{archive_path.name}: unreadable 7z container: {exc}") from exc
    with sz:
        if sz.needs_password():
            raise UnsafeArchiveError("password-protected 7z archives are not supported")
        if member_name not in set(sz.getnames()):
            raise UnsafeArchiveError(f"member not found in archive: {member_name!r}")
        info = sz.getinfo(member_name)
        if info.is_directory:
            raise UnsafeArchiveError(f"{member_name!r}: directory members cannot be extracted")
        if info.is_symlink:
            raise UnsafeArchiveError(f"{member_name!r}: symlink member refused")
        if info.uncompressed > MAX_MEMBER_BYTES:
            raise UnsafeArchiveError(
                f"{member_name!r}: declared size {info.uncompressed} exceeds the"
                f" MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
            )
        dest_tmp = Path(tempfile.mkdtemp(dir=dest))
        try:
            sz.reset()
            try:
                sz.extract(path=dest_tmp, targets=[member_name])
            except (py7zr.exceptions.ArchiveError, py7zr.PasswordRequired, OSError, EOFError, lzma.LZMAError) as exc:
                raise UnsafeArchiveError(f"{member_name!r}: unreadable 7z member: {exc}") from exc
            extracted = _7z_extracted_path(dest_tmp, member_name)
            if not extracted.resolve().is_relative_to(dest_tmp.resolve()):
                raise UnsafeArchiveError(f"{member_name!r}: extracted path escapes the extraction temp directory")
            if not extracted.is_file():
                raise UnsafeArchiveError(f"member not found in archive: {member_name!r}")
            if os.path.getsize(extracted) > MAX_MEMBER_BYTES:
                raise UnsafeArchiveError(
                    f"{member_name!r}: extracted size exceeds the MAX_MEMBER_BYTES cap ({MAX_MEMBER_BYTES})"
                )
            os.replace(extracted, staged)
        finally:
            shutil.rmtree(dest_tmp, ignore_errors=True)
    os.chmod(staged, 0o700)
    return str(staged)


def extract_to_staged(archive_path: str | Path, member_name: str) -> str:
    """The route-facing wrapper: stage one member under the tmpstore root.

    Link-type members (zip symlinks/hardlinks; tar symlinks/hardlinks/devices;
    7z symlink entries) are refused by extract_member's pre-write scan before
    any write, with the same refusal reasons the tree recorded. No
    archive member is ever written outside the tempdir, and never with
    archive-derived permissions.
    """
    return extract_member(archive_path, member_name, tmpstore.staging_dir())
