import dataclasses
import logging
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import MISSING, asdict, dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from triage_web import (
    archives,
    binwalk,
    crypto,
    cyberchef,
    flagfmt,
    pcap,
    pcap_archives,
    pcap_files,
    pcap_filter,
    pcap_ftp,
    pcap_images,
    pcap_mail,
    pcap_nested,
    pcap_stego,
    pcap_tls,
    pcap_tlsdec,
    pcap_tshark,
    tmpstore,
)
from triage_web.analysis import (
    VULN_BOF,
    VULN_FMT,
    build_known_calls,
    build_string_map,
    code_example,
    find_binsh,
    find_crypto_tables,
    find_hardcoded_credentials,
    find_win_functions,
    overflow_sites,
    pwntools_skeleton,
    scan_gadgets,
    section_for_offset,
)
from triage_web.autopwn.trace_snapshots import MAX_SNAPSHOTS, PUMP_N_DEFAULT, TRACE_MAX_SECONDS
from triage_web.config import DEFAULT_MNEMONIC_COLOR, VULN_SEVERITY_COLORS
from triage_web.config import MNEMONIC_COLORS as MNEMONIC_COLOR_MAP
from triage_web.crypto import autochain as crypto_autochain
from triage_web.crypto import remote as crypto_remote
from triage_web.crypto import source_parse as crypto_source
from triage_web.crypto import toolkit as crypto_tools
from triage_web.engine import HAS_CAPSTONE, Disassembler, ROPEngine, XRefDB
from triage_web.frontend import HTML_PAGE
from triage_web.knowledge import EXPLOIT_TECHNIQUES, MITRE_VULN_MAP, VULN_PATTERNS
from triage_web.loader import BinaryLoader
from triage_web.solvers import execute_solver, generate_solver, get_solver_list

log = logging.getLogger("triage-web")


_DEFAULT_CORS_ORIGINS = ["http://localhost:8888", "http://127.0.0.1:8888"]


def _cors_origins() -> list[str]:
    env = os.environ.get("TRIAGE_CORS_ORIGINS")
    if not env:
        return _DEFAULT_CORS_ORIGINS
    return [o.strip() for o in env.split(",") if o.strip()]


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    tmpstore.sweep_stale()
    try:
        yield
    finally:
        crypto_remote.close_all()
        tmpstore.cleanup()


app = FastAPI(title="Pwnbench Web", docs_url=None, redoc_url=None, lifespan=_lifespan)

_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# GET but state-changing: starts a budgeted solve against attacker-chosen
# remote_host/remote_port query params, so it needs the same Origin check as
# a mutation. Browsers omit Origin on same-origin GETs (the page's own
# EventSource) and on cross-site <img>/<script> GETs alike, so without an
# Origin only Sec-Fetch-Site: same-origin, which pages cannot forge, passes.
_ORIGIN_REQUIRED_GET_PATHS = {"/api/autopwn/stream"}

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "font-src 'self' data:; "
    "img-src 'self' data:; "
    "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


_LOOPBACK_HOSTNAMES = {"127.0.0.1", "localhost", "::1"}


def _origin_is_same_as_host(origin: str, host: str | None) -> bool:
    """A loopback Origin matching the Host it was actually sent to is same-origin
    regardless of which --port the server is bound to.

    The hostname must be a literal loopback name, not just equal to Host: DNS
    rebinding makes an attacker's own domain's Origin and Host headers agree with
    each other by construction, so matching Origin against Host alone would let a
    rebound domain impersonate same-origin.
    """
    if not host:
        return False
    parsed = urlsplit(origin)
    return parsed.hostname in _LOOPBACK_HOSTNAMES and parsed.netloc == host


@app.middleware("http")
async def _reject_foreign_origin_mutations(request: Request, call_next):
    origin = request.headers.get("origin")
    origin_required = request.url.path in _ORIGIN_REQUIRED_GET_PATHS
    if origin is None and origin_required and request.headers.get("sec-fetch-site") != "same-origin":
        return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)
    if origin and (request.method in _MUTATING_METHODS or origin_required):
        allowed = _cors_origins()
        if (
            "*" not in allowed
            and origin not in allowed
            and not _origin_is_same_as_host(origin, request.headers.get("host"))
        ):
            return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)
    return await call_next(request)


def _trusted_hosts() -> list[str]:
    env = os.environ.get("TRIAGE_TRUSTED_HOSTS")
    if not env:
        return list(_LOOPBACK_HOSTNAMES)
    return [h.strip() for h in env.split(",") if h.strip()]


@app.middleware("http")
async def _reject_untrusted_host(request: Request, call_next):
    """Reject a DNS-rebound Host header on every request, not just mutations.

    Registered at module level (unlike main()'s old TrustedHostMiddleware call)
    so this applies no matter how the app is launched, including a raw
    `uvicorn triage_web.server:app` with no CLI arg parsing at all.
    """
    allowed = _trusted_hosts()
    if "*" not in allowed:
        host = (request.headers.get("host") or "").split(":")[0]
        if host not in allowed:
            return JSONResponse({"detail": "Invalid host header"}, status_code=400)
    return await call_next(request)


cyberchef.attach(app, _LOOPBACK_HOSTNAMES)

_MAX_UPLOAD_BYTES = int(os.environ.get("TRIAGE_MAX_UPLOAD_BYTES", str(500 * 1024 * 1024)))
_UPLOAD_CHUNK_BYTES = 1024 * 1024


def _unlink_quiet(path: str) -> None:
    try:
        os.unlink(path)
    except OSError as e:
        log.debug("could not remove temp file %s: %s", path, e)


async def _receive_upload(file: UploadFile, suffix: str = "", executable: bool = True) -> str:
    tmp = tmpstore.new_tempfile(suffix=suffix)
    try:
        total = 0
        while chunk := await file.read(_UPLOAD_CHUNK_BYTES):
            total += len(chunk)
            if total > _MAX_UPLOAD_BYTES:
                raise HTTPException(413, f"Upload exceeds the {_MAX_UPLOAD_BYTES}-byte limit")
            tmp.write(chunk)
    except BaseException:
        tmp.close()
        _unlink_quiet(tmp.name)
        raise
    tmp.close()
    if executable:
        os.chmod(tmp.name, 0o700)
    return tmp.name


def _stage_upload(target: str, filename: str, what: str, prefix: str = "triage_") -> str:
    dest = _safe_staged_upload_path(filename, prefix=prefix)
    if dest is None:
        log.debug("rejected unsafe staged-upload filename: %r; using temp path", filename)
        return target
    try:
        shutil.copy2(target, dest)
    except Exception as e:
        log.debug("could not stage %s at %s: %s; using temp path", what, dest, e)
        _unlink_quiet(dest)
        return target
    _unlink_quiet(target)
    return dest


@dataclass
class Session:
    loader: BinaryLoader | None = None
    disasm: Disassembler | None = None
    rop: ROPEngine | None = None
    xrefs: XRefDB | None = None
    path: str | None = None
    filename: str | None = None
    companions: dict[str, str] = field(default_factory=dict)
    _known_calls_cache: dict | None = None
    _overflow_sites_cache: list | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    autopwn_cancel: threading.Event | None = None
    trace_cancel: threading.Event | None = None
    capa_cancel: threading.Event | None = None

    def reset(self, **values: object) -> None:
        with self._lock:
            # Signal any live stream BEFORE clearing: an /api/unload or new
            # /api/load can land mid-run and those runs hold the event by
            # reference: without set() the solve thread keeps running into a
            # dead SSE, /api/*/cancel finds None, and a loader.close() failure
            # below can never skip the cancellation.
            for cancel_attr in ("autopwn_cancel", "trace_cancel", "capa_cancel"):
                ev = getattr(self, cancel_attr)
                if ev is not None:
                    ev.set()
            if self.loader is not None:
                self.loader.close()
            for f in fields(self):
                if f.name == "_lock":
                    continue
                if f.name in values:
                    setattr(self, f.name, values[f.name])
                elif f.default_factory is not MISSING:
                    setattr(self, f.name, f.default_factory())
                else:
                    setattr(self, f.name, f.default)

    def add_companion(self, label: str, path: str) -> str | None:
        with self._lock:
            if self.loader is None:
                raise HTTPException(400, "No binary loaded. Load one first.")
            replaced = self.companions.get(label)
            self.companions = {**self.companions, label: path}
            return replaced

    def remove_companion(self, label: str | None) -> dict[str, str]:
        with self._lock:
            if label is None:
                removed = dict(self.companions)
                self.companions = {}
            else:
                removed = {k: v for k, v in self.companions.items() if k == label}
                self.companions = {k: v for k, v in self.companions.items() if k != label}
            return removed

    def get_known_calls(self) -> dict:
        if self._known_calls_cache is None:
            self._known_calls_cache = build_known_calls(self.loader)
        return self._known_calls_cache

    def get_overflow_sites(self) -> list:
        if self.disasm is None:
            return []
        if self._overflow_sites_cache is None:
            self._overflow_sites_cache = overflow_sites(
                self.loader, self.disasm, self.get_known_calls(), self.loader.bits == 64
            )
        return self._overflow_sites_cache

    def require_loader(self) -> BinaryLoader:
        if self.loader is None:
            raise HTTPException(400, "No binary loaded. Load one first.")
        return self.loader

    def require_disasm(self) -> Disassembler:
        if self.disasm is None:
            raise HTTPException(400, "Disassembler not initialized. Load a binary first.")
        return self.disasm

    def require_rop(self) -> ROPEngine:
        if self.rop is None:
            raise HTTPException(400, "ROP engine not initialized. Load a binary first.")
        return self.rop

    def require_xrefs(self) -> XRefDB:
        if self.xrefs is None:
            raise HTTPException(400, "XRefs not initialized. Load a binary first.")
        return self.xrefs


_session = Session()


def _protected_paths() -> list[str | None]:
    return [_session.path, *_session.companions.values()]


tmpstore.register_protected(_protected_paths)


def _get_loader() -> BinaryLoader:
    return _session.require_loader()


def _parse_hex_param(value: str, field: str) -> int:
    try:
        return int(value, 16)
    except ValueError:
        raise HTTPException(400, f"Invalid hex value for '{field}': {value!r}") from None


def _size_to_next_function(loader: BinaryLoader, addr: int) -> int:
    next_addr = addr + 256
    for _name, a2 in loader.get_functions():
        if a2 > addr:
            next_addr = min(next_addr, a2)
            break
    return next_addr - addr


def _safe_staged_upload_path(filename: str, prefix: str = "triage_") -> str | None:
    normalized = filename.replace("\\", "/").replace("\x00", "")
    safe_name = os.path.basename(normalized) or "upload"
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    staging = tmpstore.staging_dir()
    dest = os.path.join(staging, prefix + safe_name)
    tempdir = Path(staging).resolve()
    resolved = Path(dest).resolve()
    if not resolved.is_relative_to(tempdir):
        return None
    return dest


_COMPANION_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _validate_companion_label(label: str) -> str:
    stripped = label.strip()
    if not _COMPANION_LABEL_RE.fullmatch(stripped):
        raise HTTPException(
            400,
            f"Invalid companion label {label!r}: must be 1-32 characters from [A-Za-z0-9_-]",
        )
    return stripped.lower()


def _discard_staged_companion(path: str | None, label: str) -> None:
    if not path:
        return
    tmp = os.path.realpath(tmpstore.root())
    real = os.path.realpath(path)
    if os.path.dirname(real) == tmp and os.path.basename(real).startswith(f"triage_{label}_"):
        try:
            os.unlink(real)
        except OSError as e:
            log.debug("could not remove staged companion %s: %s", real, e)


@app.get("/api/health")
def health():
    from triage_web.loader import HAS_LIEF, HAS_PEFILE, HAS_PYELFTOOLS

    return {
        "status": "ok",
        "deps": {
            "pyelftools": HAS_PYELFTOOLS,
            "pefile": HAS_PEFILE,
            "capstone": HAS_CAPSTONE,
            "lief": HAS_LIEF,
        },
    }


@app.get("/api/status")
def api_status(refresh: bool = False):
    from triage_web.autopwn.tracer import gdb_probe

    if refresh:
        gdb_probe.cache_clear()
    import importlib.util

    from triage_web.loader import HAS_LIEF, HAS_PEFILE, HAS_PYELFTOOLS

    def find_spec_ok(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except ImportError:
            return False

    capa_installed = find_spec_ok("capa")
    capa_rules_dir = _find_capa_rules_dir()
    gdb_availability = gdb_probe()

    engines = [
        {
            "id": "capstone",
            "name": "Capstone",
            "role": "Disassembly. Needed to load a binary.",
            "installed": HAS_CAPSTONE,
        },
        {"id": "pyelftools", "name": "pyelftools", "role": "ELF parsing", "installed": HAS_PYELFTOOLS},
        {"id": "pefile", "name": "pefile", "role": "PE parsing", "installed": HAS_PEFILE},
        {"id": "lief", "name": "LIEF", "role": "Advanced binary parsing (fallback loader)", "installed": HAS_LIEF},
        {
            "id": "capa",
            "name": "capa",
            "role": "Capability detection",
            "installed": capa_installed,
            "detail": (
                str(capa_rules_dir)
                if capa_rules_dir
                else "Rules not found. Run: git submodule update --init capa-rules"
            ),
        },
        {"id": "angr", "name": "angr", "role": "angr strategy and Find flag script", "installed": find_spec_ok("angr")},
        {"id": "z3", "name": "Z3", "role": "z3 strategy and Constraint solve script", "installed": find_spec_ok("z3")},
        {
            "id": "unicorn",
            "name": "Unicorn",
            "role": "emulate strategy and Emulate function script",
            "installed": find_spec_ok("unicorn"),
        },
        {
            "id": "triton",
            "name": "Triton",
            "role": "Concolic solve script",
            "installed": find_spec_ok("triton"),
        },
        {
            "id": "pwntools",
            "name": "pwntools",
            "role": "ret2libc, ROP execve, shellcode, format string, ret2win / BOF",
            "installed": find_spec_ok("pwn"),
        },
        {"id": "py7zr", "name": "py7zr", "role": "7z archive support (optional)", "installed": find_spec_ok("py7zr")},
        {
            "id": "gdb",
            "name": "gdb",
            "role": "Memory trace",
            "installed": gdb_availability != "missing",
        },
        {
            "id": "tshark",
            "name": "tshark",
            "role": "Network tshark view",
            "installed": pcap_tshark.find_tool("tshark") is not None,
        },
        {
            "id": "editcap",
            "name": "editcap",
            "role": "Converts other capture formats",
            "installed": pcap_tshark.find_tool("editcap") is not None,
        },
        {
            "id": "cryptography",
            "name": "cryptography",
            "role": "TLS decryption",
            "installed": find_spec_ok("cryptography"),
        },
        {"id": "bcrypt", "name": "bcrypt", "role": "bcrypt verify tool", "installed": find_spec_ok("bcrypt")},
    ]

    for e in engines:
        e["availability"] = "native" if e["installed"] else "missing"

    gdb_row = next(e for e in engines if e["id"] == "gdb")
    if gdb_availability == "missing":
        gdb_row["detail"] = "install gdb: sudo apt install gdb"
    for tool_id, hint in (
        ("tshark", "install tshark: sudo apt install tshark"),
        ("editcap", "install editcap: sudo apt install wireshark-cli"),
    ):
        row = next(e for e in engines if e["id"] == tool_id)
        if not row["installed"]:
            row["detail"] = hint

    return {
        "engines": engines,
        "runtime": {"platform": platform.system()},
    }


_INSTALLABLE_PACKAGES: dict[str, list[str]] = {
    "capstone": ["capstone>=5.0"],
    "pyelftools": ["pyelftools>=0.29"],
    "pefile": ["pefile>=2023.2.7"],
    "lief": ["lief>=0.14"],
    "capa": ["flare-capa>=7.0"],
    "angr": ["angr>=9.2", "bitstring<5"],
    "z3": ["z3-solver>=4.12"],
    "unicorn": ["unicorn>=2.0"],
    "pwntools": ["pwntools>=4.15"],
    # Triton is the Quarkslab concolic engine. `pip install triton` would pull
    # OpenAI's unrelated GPU Triton compiler, which also imports as `triton`
    # and would silently satisfy the probe while breaking every strategy call.
    "triton": ["triton-library>=0.9"],
    "py7zr": ["py7zr>=1.1.0"],
    "cryptography": ["cryptography==50.0.1"],
    "bcrypt": ["bcrypt>=4.1"],
}


@app.post("/api/status/install")
def api_status_install(body: dict):
    engine_id = body.get("id", "")
    specs = _INSTALLABLE_PACKAGES.get(engine_id)
    if specs is None:
        raise HTTPException(400, f"no installable package for {engine_id!r}")
    cmd = [sys.executable, "-m", "pip", "install", *specs]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False)  # noqa: S603
    except subprocess.TimeoutExpired as exc:
        return {"ok": False, "returncode": None, "timed_out": True, "output": (exc.output or "")[-4000:]}
    output = (proc.stdout or "") + (proc.stderr or "")
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "timed_out": False, "output": output[-4000:]}


@app.post("/api/shutdown")
def api_shutdown():  # pragma: no cover - calls os._exit; would kill the test runner
    import threading
    import time

    threading.Thread(target=lambda: (time.sleep(0.15), os._exit(0)), daemon=True).start()
    return {"status": "ok", "message": "Server shutting down"}


@app.post("/api/load")
async def api_load(path: str = Form(""), file: UploadFile = File(None)):
    original_name = None
    uploaded = bool(file and file.filename)
    if uploaded:
        ext = Path(file.filename).suffix
        target = await _receive_upload(file, suffix=ext)
        original_name = file.filename
        target = _stage_upload(target, file.filename, "upload")
    elif path:
        if not os.path.isfile(path):
            raise HTTPException(400, f"File not found: {path}")
        target = path
        original_name = os.path.basename(path)
    else:
        raise HTTPException(400, "Provide path or upload a file")
    try:
        loader = BinaryLoader(target)
        if not HAS_CAPSTONE:
            loader.close()
            raise HTTPException(400, "capstone is required for analysis")
        _session.reset(
            loader=loader,
            disasm=Disassembler(loader.arch, loader.bits),
            rop=ROPEngine(loader),
            xrefs=XRefDB(),
            path=target,
            filename=original_name,
        )
        return {"status": "ok", "info": loader.get_info(), "filename": original_name}
    except HTTPException:
        if uploaded:
            tmpstore.discard(target)
        raise
    except Exception as e:
        if uploaded:
            tmpstore.discard(target)
        raise HTTPException(500, f"Load failed: {e}") from e


@app.post("/api/archive/inspect")
async def api_archive_inspect(
    file: UploadFile = File(None),
    archive_id: str = Form(""),
    member: str = Form(""),
):
    """Inspect an uploaded archive: magic-first detection + read-only member tree.

    Dual input, mirroring api_load's "file XOR path" shape: a raw upload
    stages through the chunked, cap-enforced loop verbatim
    (_MAX_UPLOAD_BYTES and _safe_staged_upload_path are reused, never
    weakened), while Form archive_id+member drills DOWN one level, the
    recorded member is extracted to a staged file (archives'
    extract_to_staged, the single staged write) and re-inspected as its own
    registered archive, seeded with the accumulated depth so chained
    browsing cannot exceed MAX_ARCHIVE_DEPTH (per hop, no global
    server state). The archive half delegates entirely to triage_web.archives:
    thin seam, no member logic here, UnsafeArchiveError maps to a 400. The
    route-agnostic origin/host middleware above (:85-119) covers this POST
    automatically, so it sits inside the existing session/request-boundary
    hardening without duplicating any of it. The tree's APK
    enrichment (``apk``) is serialized verbatim into the response; it is
    ``None`` for every non-APK kind.
    """
    filename = ""
    target = ""
    parent_id: str | None = None
    seeded_depth = 0
    if file and file.filename:
        ext = Path(file.filename).suffix
        target = await _receive_upload(file, suffix=ext)
        filename = file.filename
        target = _stage_upload(target, file.filename, "archive upload")
    elif archive_id and member:
        try:
            outer = archives.get_archive(archive_id)
        except KeyError as exc:
            raise HTTPException(404, "Unknown archive_id") from exc
        match = next((m for m in outer.members if m.path == member), None)
        if match is None:
            raise HTTPException(404, "Unknown member")
        if match.refused:
            raise HTTPException(400, match.refuse_reason or "member refused")
        if match.is_dir or match.kind not in ("zip", "tar", "gz", "bz2", "xz", "7z"):
            raise HTTPException(400, f"{member}: not a nested archive (kind: {match.kind})")
        if match.depth + 1 > archives.MAX_ARCHIVE_DEPTH:
            raise HTTPException(
                400,
                f"{member}: drilling one more level exceeds the MAX_ARCHIVE_DEPTH recursion cap"
                f" ({archives.MAX_ARCHIVE_DEPTH})",
            )
        try:
            target = archives.extract_to_staged(outer.archive_path, member)
        except archives.UnsafeArchiveError as exc:
            raise HTTPException(400, str(exc)) from exc
        filename = member.replace("\\", "/").rsplit("/", 1)[-1]
        parent_id = archive_id
        seeded_depth = match.depth + 1
    else:
        raise HTTPException(400, "Provide an archive upload or archive_id+member to inspect")
    try:
        kind = archives.detect_kind_path(target)
        if kind not in ("zip", "tar", "gz", "bz2", "xz", "7z"):
            if parent_id is not None:
                tmpstore.discard(target)
                raise HTTPException(400, f"{filename}: not a nested archive")
            # Non-archives fall through cleanly with the staged path so the
            # frontend can continue into /api/load without a second upload:
            # the verified "format: Unknown" trap is avoided by design.
            return {"status": "not-archive", "staged_path": target, "filename": filename}
        tree = archives.inspect_archive(target, depth=seeded_depth)
        new_id = archives.register_archive(tree)
        response = {
            "status": "ok",
            "archive_id": new_id,
            "filename": filename,
            "kind": tree.kind,
            "staged_path": target,
            "members": [asdict(m) for m in tree.members],
            "totals": tree.totals,
            "apk": asdict(tree.apk) if tree.apk is not None else None,
        }
        if parent_id is not None:
            # Drill-down provenance: the re-inspect was seeded with the
            # accumulated depth, which is stamped on every member of the new
            # tree (== match.depth + 1).
            response["parent"] = parent_id
            response["depth"] = tree.members[0].depth if tree.members else seeded_depth
        return response
    except archives.UnsafeArchiveError as exc:
        tmpstore.discard(target)
        raise HTTPException(400, str(exc)) from exc
    except Exception:
        tmpstore.discard(target)
        raise


@app.post("/api/archive/extract")
def api_archive_extract(archive_id: str = Form(...), member: str = Form(...)):
    """Extract one member of a previously inspected archive to a staged file.

    The client names the archive by registry id and the member by its exact
    recorded tree path: no filesystem path parameter exists, so extract can
    never become an arbitrary-file processor: the member is matched
    against the tree recorded at inspect time and refusals stay refusals
    before any write happens. The staged path it returns feeds the existing
    /api/load path-form unchanged (the zero-modification handoff). Only
    top-level tree members are extractable here: nested members live inside
    their parent containers, and the frontend re-inspects a staged nested
    archive instead of reaching into it through this route.
    """
    try:
        tree = archives.get_archive(archive_id)
    except KeyError as exc:
        raise HTTPException(404, "Unknown archive_id") from exc
    match = next((m for m in tree.members if m.path == member), None)
    if match is None:
        raise HTTPException(404, "Unknown member")
    if match.is_dir:
        raise HTTPException(400, "Directory members cannot be extracted")
    if match.refused:
        raise HTTPException(400, match.refuse_reason or "member refused")
    try:
        staged = archives.extract_to_staged(tree.archive_path, member)
    except archives.UnsafeArchiveError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "ok", "path": staged, "filename": os.path.basename(staged), "kind": match.kind}


@app.post("/api/apk/info")
def api_apk_info(archive_id: str = Form(...)):
    """Return the parsed APK enrichment for a previously inspected archive.

    The client names the archive by registry id (same contract as the
    archive routes): no filesystem path parameter exists. Non-APK kinds
    degrade to a 400 with an install-hint-style message (never a 500),
    mirroring the /api/archive/* error shape.
    """
    try:
        tree = archives.get_archive(archive_id)
    except KeyError as exc:
        raise HTTPException(404, "Unknown archive_id") from exc
    if tree.apk is None:
        raise HTTPException(400, f"{tree.filename}: not an APK (kind: {tree.kind}); load it through the archive view")
    return {"status": "ok", "archive_id": archive_id, "filename": tree.filename, "apk": asdict(tree.apk)}


@app.post("/api/pcap/analyze")
async def api_pcap_analyze(
    file: UploadFile = File(...),
    flag_pattern: str | None = Form(None),
    keylog: str | None = Form(None),
    flag_format: str | None = Form(None),
):
    """Analyze an uploaded pcap/pcapng capture: container parse + registry entry.

    The upload half mirrors api_load's staged branch verbatim (chunked 1 MB
    read with the _MAX_UPLOAD_BYTES 413 cap, then _safe_staged_upload_path
    copy + unlink-tmp fallback: the staging trust boundary is reused,
    never weakened). Format detection is magic-first inside pcap.py: never
    the extension or content-type: so a lying .pcap filename with text
    content is a 400 ("not a pcap/pcapng capture"), unlike /api/load which
    "succeeds" on pcap bytes with format: Unknown (the Network tab routes
    captures here first). Everything capture-specific delegates to
    triage_web.pcap (thin seam); PcapFormatError maps to a 400 and a
    cap-bounded parse is a 200 with notes (bounded parse is success per
    the caps discipline). The Capture lives in pcap._CAPTURES keyed uuid4().hex:
    session-independent (loading a binary must not kill the network view)
    and last-analyze-wins. The stream ids in the pinned response's
    `streams` rows are referenced via the composite /api/pcap/stream/
    <capture_id>/<index> route (the pinned shape was a singular <id>; the
    composite implements it and is documented in the stream route's
    docstring). `findings` are the six ranked strategies' rows
    and `objects` the carved bytes, both from pcap.run_strategies; the
    optional flag_pattern Form param mirrors /api/autopwn's: it is
    flags.txt CONTENT for the flag_matches oracle (literal lines +
    ^anchored$ regex lines), never a free-form regex evaluated against
    attacker bytes, and it only relabels confidence (verified/shape-only),
    never the row set (the oracle never gates discovery).
    """
    ext = Path(file.filename).suffix
    target = await _receive_upload(file, suffix=ext)
    target = _stage_upload(target, file.filename, "capture upload")
    try:
        data = Path(target).read_bytes()
    finally:
        tmpstore.discard(target)
    keylog = _checked_keylog(keylog)
    if not flag_format:
        # The global active format is the default; an explicit form field wins.
        flag_format = flagfmt.pcap_shorthand(flagfmt.active()) or None
    try:
        pcap.compile_flag_format(flag_format)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    capture, data, converted = _read_any_capture(data)
    capture.stats["_raw"] = data
    capture.stats["_flag_format"] = flag_format
    capture.stats["_base_stats"] = dict(capture.stats)
    body = _run_pcap_pipeline(capture, file.filename, flag_pattern, keylog)
    unzipped = await run_in_threadpool(pcap_archives.annotate, capture, body, flag_pattern)
    pcap_images.merge_findings(body, unzipped)
    pcap_images.merge_findings(body, pcap_nested.scan_nested(capture, body, flag_pattern))
    await run_in_threadpool(pcap_images.annotate, capture, body, flag_pattern)
    await run_in_threadpool(pcap_stego.annotate, capture, body, flag_pattern)
    body["capture_id"] = pcap.register_capture(capture)
    if converted:
        body["converted_from"] = "editcap"
    return body


def _read_any_capture(data: bytes):
    try:
        return pcap.read_capture(data), data, False
    except pcap.PcapFormatError as exc:
        if pcap_tshark.find_tool("editcap") is None:
            raise HTTPException(400, str(exc)) from exc
        try:
            data = pcap_tshark.convert(data)
            return pcap.read_capture(data), data, True
        except (pcap_tshark.TsharkError, pcap.PcapFormatError) as failure:
            raise HTTPException(400, f"{exc}; conversion failed: {failure}") from failure


_MAX_KEYLOG_BYTES = 1024 * 1024


def _checked_keylog(text: str | None) -> str:
    text = text or ""
    if len(text.encode("utf-8", "ignore")) > _MAX_KEYLOG_BYTES:
        raise HTTPException(413, f"TLS key log exceeds the {_MAX_KEYLOG_BYTES}-byte limit")
    return text


def _merge_keylog(old: str, new: str) -> str:
    seen: set[str] = set()
    lines: list[str] = []
    for line in (old + "\n" + new).splitlines():
        line = line.strip()
        if line and line not in seen:
            seen.add(line)
            lines.append(line)
    return "\n".join(lines)[:_MAX_KEYLOG_BYTES]


def _run_pcap_pipeline(capture, filename: str, flag_pattern: str | None, keylog: str) -> dict:
    capture.stats["_keylog"] = keylog
    capture.stats["_flag_pattern"] = flag_pattern
    capture.stats["_filename"] = filename
    streams = pcap.build_streams(capture)
    tls_keys = pcap_tlsdec.decrypt_streams(capture, streams, keylog)
    with pcap.flag_shape(pcap.compile_flag_format(capture.stats.get("_flag_format"))):
        findings, objects = pcap.run_strategies(capture, streams, flag_pattern)
    tls = pcap_tls.analyze_tls(capture, streams)
    mail_findings = pcap_mail.analyze_mail(capture, streams)
    pcap_ftp.analyze_ftp(capture, streams)
    files = pcap_files.build_files(capture, streams)
    pcap_filter.index_capture(capture, streams)
    verified = [row for row in findings if row.get("confidence") == "verified"]
    findings = verified + mail_findings + findings[len(verified) :]
    endpoints = pcap.build_endpoints(capture)
    summary = pcap.build_summary(capture, streams)
    return {
        "status": "ok",
        "filename": filename,
        "format": capture.format,
        "linktype": capture.linktype,
        "stats": {
            "packets": capture.stats["packets"],
            "dissected": capture.stats["dissected"],
            "truncated_records": capture.stats["truncated_records"],
            "by_protocol": capture.stats["by_protocol"],
        },
        "streams": streams,
        "findings": findings,
        "redis": capture.stats.get("_redis", []),
        "objects": objects,
        "comments": [
            {**entry, "frame": None if entry["packet"] is None else entry["packet"] + 1}
            for entry in capture.stats["_comments"]
        ],
        "excess_comments": capture.stats["excess_comments"],
        "endpoints": endpoints,
        "summary": summary,
        "tls": tls,
        "tls_keys": tls_keys,
        "files": files,
        "files_capped": capture.stats.get("files_capped", False),
    }


@app.post("/api/pcap/keylog/{capture_id}")
def api_pcap_keylog(capture_id: str, keylog: str = Form(""), clear: bool = Form(False)):
    try:
        old = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    merged = "" if clear else _merge_keylog(old.stats.get("_keylog") or "", _checked_keylog(keylog))
    base = old.stats["_base_stats"]
    fresh = dataclasses.replace(old, stats={**base, "_base_stats": base})
    body = _run_pcap_pipeline(fresh, old.stats.get("_filename") or "capture", old.stats.get("_flag_pattern"), merged)
    pcap_images.merge_findings(body, pcap_archives.annotate(fresh, body, old.stats.get("_flag_pattern")))
    pcap_images.merge_findings(body, pcap_nested.scan_nested(fresh, body, old.stats.get("_flag_pattern")))
    pcap_images.annotate(fresh, body, old.stats.get("_flag_pattern"))
    pcap_stego.annotate(fresh, body, old.stats.get("_flag_pattern"))
    pcap._CAPTURES[capture_id] = fresh
    body["capture_id"] = capture_id
    return body


@app.get("/api/pcap/stream/{capture_id}/{index}")
def api_pcap_stream(capture_id: str, index: int):
    """Follow one reassembled stream from the _CAPTURES registry.

    This is a bounded JSON read, NOT an SSE endpoint despite the "stream"
    name (the /api/autopwn SSE precedent is a different mechanism). The path
    parameters are opaque registry keys validated ONLY against _CAPTURES and
    the stream-row list: no filesystem path ever derives from them, so the
    arbitrary-file anti-pattern is structurally impossible here (the
    first path-parameter routes in this server, kept safe by exactly that
    discipline). The pinned shape was a singular /api/pcap/stream/<id>; the
    composite <capture_id>/<index> implements it (also documented in the
    analyze route's docstring). The text payload is a latin-1 lossless
    rendering, every byte maps to exactly one char, capped by
    pcap.MAX_STREAM_BYTES (truncated_by_cap True when the cap fired) so
    the hex+ascii viewer and the strategies see identical bytes.
    objects lists the carve objects owning this stream, in the
    analyze response's object_index space.
    """
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    material = capture.stats.get("_stream_material") or []
    if index < 0 or index >= len(material):
        raise HTTPException(404, "unknown stream index")
    entry = material[index]
    cap = pcap.MAX_STREAM_BYTES
    data = entry["data"]
    truncated_by_cap = bool(entry["truncated_by_cap"])
    if len(data) > cap:
        data = data[:cap]
        truncated_by_cap = True
    return {
        "index": index,
        "proto": entry["proto"],
        "endpoints": entry["endpoints"],
        "bytes": entry["bytes"],
        "packets": entry["packets"],
        "truncated_by_cap": truncated_by_cap,
        "text": data.decode("latin-1"),
        "dns": entry.get("dns"),
        # the carved objects owning this stream (subset of the
        # analyze response's objects list, same index space, the frontend's
        # Extract buttons reference the capture-level object_index).
        "objects": [
            {"index": obj["index"], "kind": obj["kind"], "offset": obj["offset"], "bytes": obj["bytes"]}
            for obj in (capture.stats.get("_objects") or [])
            if obj.get("stream") == index
        ],
    }


@app.post("/api/pcap/extract/{capture_id}/{object_index}")
def api_pcap_extract(capture_id: str, object_index: int):
    """Carve one registered object to a staged file for the /api/load handoff.

    The path parameters are opaque registry indices validated ONLY
    against _CAPTURES and the capture's recorded object list, no filesystem
    path parameter exists, so this route can never become an arbitrary-file
    processor. The whole staged-write discipline delegates to
    pcap.extract_object (sanitized triage_pcap_ name, 1-MB-chunk capped copy,
    tempdir containment, chmod 0o700: the archives _staged_member_name /
    _capped_copy shapes); the response's staged path then feeds the UNCHANGED
    /api/load path-form (loadBinary(path)): the proven staged-upload handoff, zero
    /api/load changes. The carved file is inert data on disk; nothing here
    executes it (parse-never-execute). KeyError → 404 (unknown
    capture_id), IndexError → 404 (unknown object index), PcapCarveError →
    400 (the capped-copy abort, naming the cap). Response keys {status, path,
    filename, kind}: path/filename/kind are pinned for the Extract
    buttons. Note: the first path-Form-free POST route in this server to take
    BOTH ids from the path (archives' extract uses Form
    fields): a deliberate deviation from local style.
    """
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        result = pcap.extract_object(capture, object_index)
    except IndexError as exc:
        raise HTTPException(404, "unknown object index") from exc
    except pcap.PcapCarveError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "ok", **result}


@app.get("/api/pcap/tls/{capture_id}")
def api_pcap_tls(
    capture_id: str,
    stream: int | None = None,
    rtype: str | None = None,
    hs: str | None = None,
    text: str = "",
    hide_appdata: bool = False,
    offset: int = 0,
    limit: int = 200,
):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    return pcap_tls.query_records(capture, stream, rtype, hs, text[:200], hide_appdata, offset, limit)


@app.get("/api/pcap/tls/{capture_id}/{record_id}")
def api_pcap_tls_record(capture_id: str, record_id: int):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        return pcap_tls.record_detail(capture, record_id)
    except IndexError as exc:
        raise HTTPException(404, "unknown TLS record") from exc


@app.get("/api/pcap/file/{capture_id}/{file_id}")
def api_pcap_file(capture_id: str, file_id: int):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        row, data = pcap_files.get_file(capture, file_id)
    except IndexError as exc:
        raise HTTPException(404, "unknown file") from exc
    if len(data) > pcap_files.MAX_DOWNLOAD_BYTES:
        raise HTTPException(413, f"file exceeds the {pcap_files.MAX_DOWNLOAD_BYTES}-byte download cap")
    name = pcap_files.safe_download_name(row)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename=\"{name}\"; filename*=UTF-8''{name}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/pcap/preview/{capture_id}/{file_id}")
def api_pcap_preview(capture_id: str, file_id: int):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        _, data = pcap_files.get_file(capture, file_id)
    except IndexError as exc:
        raise HTTPException(404, "unknown file") from exc
    info = pcap_images.image_info(data) if len(data) <= pcap_images.MAX_IMAGE_BYTES else None
    if info is None:
        raise HTTPException(415, "not a previewable image")
    return Response(
        content=data,
        media_type=info[0],
        headers={
            "Content-Disposition": "inline",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/pcap/stego/{capture_id}/{file_id}")
def api_pcap_stego(capture_id: str, file_id: int, password: str = Form("")):
    if len(password) > pcap_stego.MAX_PASSWORD_CHARS:
        raise HTTPException(413, f"password exceeds the {pcap_stego.MAX_PASSWORD_CHARS}-character limit")
    if "\x00" in password:
        raise HTTPException(400, "password contains a NUL character")
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        row, data = pcap_files.get_file(capture, file_id)
    except IndexError as exc:
        raise HTTPException(404, "unknown file") from exc
    flag_pattern = capture.stats.get("_flag_pattern")
    if row.get("encrypted"):
        passwords = [password, *pcap_archives.candidates(capture)] if password else pcap_archives.candidates(capture)
        found, missing = pcap_archives.open_file(capture, file_id, passwords, flag_pattern), set()
        for entry in capture.stats["_files"]:
            entry["row"].setdefault("preview", pcap_images.image_info(entry["data"]) is not None)
    elif pcap_stego.media_kind(data) is not None:
        deadline = time.monotonic() + pcap_stego.BUDGET_SECONDS
        found, missing = pcap_stego.check_file(capture, file_id, password, flag_pattern, deadline)
    else:
        raise HTTPException(415, "checks need an image, a WAV file or an encrypted zip")
    result: dict = {"findings": []}
    pcap_images.merge_findings(result, found)
    result["files"] = [entry["row"] for entry in capture.stats.get("_files") or []]
    result["missing"] = sorted(missing)
    return result


@app.get("/api/pcap/packets/{capture_id}")
def api_pcap_packets(
    capture_id: str,
    filter: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=pcap_filter.MAX_PAGE),
):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        return pcap_filter.query_packets(capture, filter, offset, limit)
    except pcap_filter.FilterError as exc:
        raise HTTPException(400, str(exc)) from exc


def _dissect_target(capture_id: str):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    return capture, capture.stats.get("_raw") or b"", capture.stats.get("_keylog") or ""


@app.get("/api/pcap/dissect/{capture_id}")
def api_pcap_dissect(
    capture_id: str,
    filter: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
):
    _, data, keylog = _dissect_target(capture_id)
    try:
        result = pcap_tshark.packets(data, keylog, filter, offset, limit)
        result["hierarchy"] = pcap_tshark.hierarchy(data, keylog)
    except pcap_tshark.TsharkError as exc:
        raise HTTPException(400, str(exc)) from exc
    return result


@app.get("/api/pcap/dissect/{capture_id}/{number}")
def api_pcap_dissect_packet(capture_id: str, number: int):
    capture, data, keylog = _dissect_target(capture_id)
    if not 1 <= number <= len(capture.packets):
        raise HTTPException(404, "unknown packet number")
    try:
        return {"no": number, "text": pcap_tshark.packet_detail(data, number, keylog)}
    except pcap_tshark.TsharkError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/pcap/packet/{capture_id}/{number}")
def api_pcap_packet(capture_id: str, number: int):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        return pcap_filter.packet_detail(capture, number)
    except IndexError as exc:
        raise HTTPException(404, "unknown frame") from exc


@app.get("/api/pcap/follow/{capture_id}/{number}")
def api_pcap_follow(capture_id: str, number: int):
    try:
        capture = pcap.get_capture(capture_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown capture_id") from exc
    try:
        followed = pcap_filter.follow_stream(capture, number)
    except IndexError as exc:
        raise HTTPException(404, "unknown frame") from exc
    if followed is None:
        raise HTTPException(404, "frame is not part of a TCP/UDP stream")
    return followed


async def _read_crypto_source(source: str, source_file: UploadFile | None) -> str:
    if source_file and source_file.filename:
        raw = bytearray()
        while chunk := await source_file.read(_UPLOAD_CHUNK_BYTES):
            raw += chunk
            if len(raw) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
                raise HTTPException(400, f"Source exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap")
        return bytes(raw).decode("utf-8", errors="replace")
    if len(source.encode("utf-8")) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
        raise HTTPException(400, f"Source exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap")
    return source


_FLAG_PREFIX_PATTERN = r"^[ -~]{0,64}$"
_CRIB_PATTERN = r"^(?:[ -~]{3,64})?$"


@app.post("/api/crypto/analyze")
async def api_crypto_analyze(
    text: str = Form(""),
    file: UploadFile = File(None),
    flag_pattern: str | None = Form(None),
    source: str = Form(""),
    source_file: UploadFile = File(None),
    flag_prefix: str = Form("", pattern=_FLAG_PREFIX_PATTERN),
    crib: str = Form("", pattern=_CRIB_PATTERN),
):
    """Classify a crypto challenge and run the ranked strategy plan.

    The paste/upload duality mirrors api_load (server.py:445-446): exactly
    one of text/file must be non-empty, else a 400 with a distinct detail
    for BOTH and NEITHER. The upload half mirrors the committed
    /api/pcap/analyze template verbatim (chunked 1 MB read under the
    _MAX_UPLOAD_BYTES 413 cap, then _safe_staged_upload_path staging:
    the staging trust boundary is reused, never weakened); unlike the pcap
    route, crypto keeps no staged file (there is no Extract route, the
    analysis lives in the registry), so the staged path is read and
    unlinked in the same request. The tighter
    crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES cap applies AFTER staging on the
    staged read (400, monkeypatchable) and directly on the paste path:
    cap-before-parse. Bytes decode latin-1 LOSSLESSLY (the pcap
    stream-route precedent) so hostile bytes never hit a decode error.
    flag_pattern is flags.txt CONTENT (literal lines + ^anchored$ regex
    lines) for the ported flag_matches oracle: it only relabels result
    confidence (verified/shape-only), never the row set (the oracle never
    gates discovery). Everything crypto-specific delegates to
    triage_web.crypto (thin seam: classify → plan → run_plans
    synchronously: the budgets make it bounded); the pre-existing
    GET /api/crypto binary crypto-constant detector (server.py:1303) is
    untouched and path/method-distinct. The full analysis dict lives in
    crypto._CRYPTO_RESULTS keyed uuid4().hex: session-independent (a
    binary load must not kill the Crypto view) and last-analyze-wins;
    GET /api/crypto/result/<crypto_id> re-fetches it.
    """
    if text and file and file.filename:
        raise HTTPException(400, "Output / ciphertext: provide exactly one of text or file (both supplied)")
    if source and source_file and source_file.filename:
        raise HTTPException(400, "Source file: provide exactly one of source or source_file (both supplied)")
    has_source = bool(source) or bool(source_file and source_file.filename)
    if not text and not (file and file.filename) and not has_source:
        raise HTTPException(400, "Output / ciphertext: provide exactly one of text or file (neither supplied)")
    source_text = await _read_crypto_source(source, source_file) if has_source else None
    filename: str | None = None
    if file and file.filename:
        ext = Path(file.filename).suffix
        target = await _receive_upload(file, suffix=ext)
        target = _stage_upload(target, file.filename, "crypto upload")
        try:
            data = Path(target).read_bytes()
        finally:
            # No Extract route for crypto: the staged file's only reader is
            # this request: remove it immediately (the upload tests' tempdir
            # stays clean and filterwarnings=error holds).
            try:
                os.unlink(target)
            except OSError as e:
                log.debug("could not remove staged crypto upload %s: %s", target, e)
        if len(data) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
            raise HTTPException(
                400,
                f"Input exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap",
            )
        challenge_text = data.decode("latin-1")
        filename = file.filename
    else:
        data = text.encode("utf-8")
        if len(data) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
            raise HTTPException(
                400,
                f"Input exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap",
            )
        challenge_text = text
    view, source_report = await run_in_threadpool(crypto_source.build_combined_view, data, challenge_text, source_text)
    view = dataclasses.replace(view, flag_prefix=flag_prefix, crib=crib)
    plans, results = await run_in_threadpool(crypto.run_plans, view, flag_pattern)
    analysis = {
        "classification": {
            "signals": list(view.signals),
            "families": list(view.families),
            "ignored": list(view.ignored),
        },
        "plans": plans,
        "results": crypto.json_safe(results),
        "has_sympy": crypto.HAS_SYMPY,
    }
    if filename is not None:
        analysis["filename"] = filename
    if source_report is not None:
        analysis["source"] = source_report
        if source_file and source_file.filename:
            analysis["source_filename"] = source_file.filename
    crypto_id = crypto.register_result(analysis)
    return {"status": "ok", "crypto_id": crypto_id, **analysis}


@app.get("/api/crypto/result/{crypto_id}")
def api_crypto_result(crypto_id: str):
    """Re-fetch a stored analysis from the crypto registry.

    The path parameter is an opaque registry key validated ONLY against
    crypto._CRYPTO_RESULTS: no filesystem path ever derives from it (one
    opaque uuid with no composite: the path-traversal anti-pattern
    is structurally impossible). Unknown ids are a 404 naming the registry
    (the pcap get_capture discipline). The response is the stored analysis
    verbatim under the same {status, crypto_id, ...} shape the analyze
    route returned, so the frontend's second fetcher re-renders a
    deep-linked result without re-running the plan."""
    try:
        stored = crypto.get_result(crypto_id)
    except KeyError as exc:
        raise HTTPException(404, "unknown crypto_id: not in the analysis registry") from exc
    return {"status": "ok", "crypto_id": crypto_id, **stored}


@app.get("/api/crypto/strategies")
def api_crypto_strategies():
    return {"strategies": [s.name for s in crypto.STRATEGIES]}


async def _read_crypto_blob(text: str, upload: UploadFile | None, label: str) -> bytes:
    if upload and upload.filename:
        raw = bytearray()
        while chunk := await upload.read(_UPLOAD_CHUNK_BYTES):
            raw += chunk
            if len(raw) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
                raise HTTPException(400, f"{label} exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap")
        return bytes(raw)
    data = text.encode("utf-8")
    if len(data) > crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES:
        raise HTTPException(400, f"{label} exceeds the crypto {crypto.TRIAGE_CRYPTO_MAX_INPUT_BYTES}-byte cap")
    return data


@app.post("/api/crypto/strategies/{name}")
async def api_crypto_strategy_run(
    name: str,
    text: str = Form(""),
    file: UploadFile = File(None),
    source: str = Form(""),
    source_file: UploadFile = File(None),
    flag_pattern: str | None = Form(None),
    flag_prefix: str = Form("", pattern=_FLAG_PREFIX_PATTERN),
    crib: str = Form("", pattern=_CRIB_PATTERN),
):
    if name not in {s.name for s in crypto.STRATEGIES}:
        raise HTTPException(404, "unknown crypto strategy")
    has_output = bool(text) or bool(file and file.filename)
    has_source = bool(source) or bool(source_file and source_file.filename)
    if not has_output and not has_source:
        raise HTTPException(400, "provide an output or a source")
    data = await _read_crypto_blob(text, file, "Output")
    source_text = None
    if has_source:
        source_text = (await _read_crypto_blob(source, source_file, "Source")).decode("utf-8", errors="replace")
    output_text = data.decode("latin-1") if file and file.filename else text
    view, source_report = await run_in_threadpool(crypto_source.build_combined_view, data, output_text, source_text)
    view = dataclasses.replace(view, flag_prefix=flag_prefix, crib=crib)
    result = await run_in_threadpool(crypto.run_strategy, name, view, flag_pattern)
    body = {"status": "ok", "result": crypto.json_safe(result)}
    if source_report is not None:
        body["source"] = source_report
    return body


@app.get("/api/crypto/tools")
def api_crypto_tools():
    return crypto_tools.catalog()


@app.post("/api/crypto/tools/{tool_id}")
async def api_crypto_tool_run(tool_id: str, request: Request):
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > crypto_tools.TRIAGE_CRYPTO_TOOL_MAX_BODY:
        raise HTTPException(413, "request body too large")
    body = await request.body()
    if len(body) > crypto_tools.TRIAGE_CRYPTO_TOOL_MAX_BODY:
        raise HTTPException(413, "request body too large")
    try:
        return await run_in_threadpool(crypto_tools.run, tool_id, crypto_tools.parse_body(body))
    except crypto_tools.UnknownToolError as exc:
        raise HTTPException(404, "unknown crypto tool") from exc
    except crypto_tools.ToolError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/crypto/autochain")
async def api_crypto_autochain(
    text: str = Form(""),
    file: UploadFile = File(None),
    flag_pattern: str | None = Form(None),
):
    if not text and not (file and file.filename):
        raise HTTPException(400, "provide an output or a file")
    data = await _read_crypto_blob(text, file, "Output")
    try:
        result = await run_in_threadpool(crypto_autochain.solve, data, flag_pattern)
    except crypto_autochain.AutoChainBusy as exc:
        raise HTTPException(429, str(exc)) from exc
    except crypto_autochain.AutoChainError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "ok", **result}


async def _remote_payload(request: Request) -> dict:
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith("application/json"):
        raise HTTPException(415, "request body must be application/json")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > crypto_remote.MAX_BODY_BYTES:
        raise HTTPException(413, "request body too large")
    body = await request.body()
    if len(body) > crypto_remote.MAX_BODY_BYTES:
        raise HTTPException(413, "request body too large")
    try:
        return crypto_remote.parse_payload(body)
    except crypto_remote.RemoteError as exc:
        raise HTTPException(400, str(exc)) from exc


async def _remote_run(fn, payload: dict) -> dict:
    try:
        return await run_in_threadpool(fn, payload)
    except crypto_remote.Busy as exc:
        raise HTTPException(409, str(exc)) from exc
    except crypto_remote.NoSession as exc:
        raise HTTPException(404, str(exc)) from exc
    except crypto_remote.RemoteError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/crypto/remote/connect")
async def api_crypto_remote_connect(request: Request):
    payload = await _remote_payload(request)
    return await _remote_run(crypto_remote.start, payload)


@app.post("/api/crypto/remote/send")
async def api_crypto_remote_send(request: Request):
    payload = await _remote_payload(request)
    return await _remote_run(crypto_remote.send, payload)


@app.post("/api/crypto/remote/close")
async def api_crypto_remote_close(request: Request):
    payload = await _remote_payload(request)
    return await _remote_run(crypto_remote.close, payload)


@app.post("/api/load/companion")
async def api_load_companion(label: str = Form(...), path: str = Form(""), file: UploadFile = File(None)):
    _session.require_loader()
    safe_label = _validate_companion_label(label)
    original_name = None
    if file and file.filename:
        target = await _receive_upload(file, executable=False)
        original_name = file.filename
        target = _stage_upload(target, file.filename, "companion upload", prefix=f"triage_{safe_label}_")
    elif path:
        if not os.path.isfile(path):
            raise HTTPException(400, f"File not found: {path}")
        target = path
        original_name = os.path.basename(path)
    else:
        raise HTTPException(400, "Provide path or upload a file")
    try:
        replaced = _session.add_companion(safe_label, target)
    except HTTPException:
        if file and file.filename:
            _discard_staged_companion(target, safe_label)
        raise
    if replaced != target:
        _discard_staged_companion(replaced, safe_label)
    return {
        "status": "ok",
        "label": safe_label,
        "filename": original_name,
        "companions": {k: os.path.basename(v) for k, v in _session.companions.items()},
    }


@app.post("/api/unload/companion")
def api_unload_companion(label: str = Form("")):
    label = label.strip().lower()
    if label and label not in _session.companions:
        raise HTTPException(404, f"No companion loaded under label {label!r}")
    for removed_label, removed_path in _session.remove_companion(label or None).items():
        _discard_staged_companion(removed_path, removed_label)
    return {"status": "ok", "companions": {k: os.path.basename(v) for k, v in _session.companions.items()}}


@app.post("/api/unload")
def api_unload():
    _session.reset()
    return {"status": "ok"}


@app.get("/api/info")
def api_info():
    return _get_loader().get_info()


@app.get("/api/functions")
def api_functions(search: str = ""):
    loader = _get_loader()
    funcs = loader.get_functions()
    if search:
        funcs = [(n, a) for n, a in funcs if search.lower() in n.lower()]
    return [{"name": n, "address": hex(a)} for n, a in funcs]


@app.get("/api/imports")
def api_imports():
    loader = _get_loader()
    return [
        {
            "name": i["name"],
            "library": i["library"],
            "vuln": list(VULN_PATTERNS.get(i["name"], ())) if i["name"] in VULN_PATTERNS else None,
        }
        for i in loader.get_imports()
    ]


@app.get("/api/libraries")
def api_libraries():
    from triage_web.pcap import _FLAG_SHAPE_RE

    return [
        {"name": name, "flag_shaped": _FLAG_SHAPE_RE.search(name.encode("utf-8", "replace")) is not None}
        for name in _get_loader().get_needed_libraries()
    ]


@app.get("/api/binwalk")
def api_binwalk(max_hits: int = binwalk.DEFAULT_MAX_HITS):
    if not _session.path:
        raise HTTPException(400, "Load a binary first.")
    data = pathlib.Path(_session.path).read_bytes()[: binwalk.SCAN_WINDOW]
    return binwalk.scan_embedded(data, max_hits=max_hits)


@app.post("/api/binwalk/extract")
def api_binwalk_extract(offset: int = Form(...), kind: str | None = Form(None)):
    if not _session.path:
        raise HTTPException(400, "Load a binary first.")
    try:
        return binwalk.extract_embedded(_session.path, offset, kind=kind)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@app.get("/api/exports")
def api_exports():
    return _get_loader().get_exports()


@app.get("/api/sections")
def api_sections():
    loader = _get_loader()
    secs = loader.get_sections()
    for s in secs:
        try:
            data = loader.read_vaddr(s["vaddr"], min(s["size"], 4096))
            s["entropy"] = round(loader.compute_entropy(data), 3)
        except Exception:
            s["entropy"] = 0.0
    return secs


@app.get("/api/segments")
def api_segments():
    return _get_loader().get_segments()


@app.get("/api/strings")
def api_strings(min_len: int = 4, search: str = ""):
    loader = _get_loader()
    min_len = max(1, min(min_len, 256))
    strs = loader.get_strings(min_len=min_len)
    if search:
        strs = [s for s in strs if search.lower() in s.lower()]
    cols = ["#ff7b72", "#d29922", "#3fb950", "#58a6ff", "#bc8cff", "#f778ba", "#56d4dd"]
    return [{"text": s, "color": cols[hash(s) % len(cols)], "len": len(s)} for s in strs[:5000]]


@app.get("/api/hex")
def api_hex(off: str | None = None, vaddr: str | None = None, size: int = 512):
    loader = _get_loader()
    raw = loader._raw
    total = len(raw)
    size = max(16, min(int(size), 8192))

    if vaddr is not None:
        va = _parse_hex_param(vaddr, "vaddr")
        o = loader.vaddr_to_offset(va)
        base = o if o >= 0 else (va if 0 <= va < total else 0)
    else:
        base = _parse_hex_param(off, "off") if off else 0
    base = max(0, min(base, max(0, total - 1)))

    data = bytes(raw[base : base + size])
    section, base_va = section_for_offset(loader, base)
    return {
        "off": base,
        "vaddr": base_va,
        "size": len(data),
        "total": total,
        "section": section,
        "hex": data.hex(),
    }


@app.get("/api/hex/search")
def api_hex_search(q: str, kind: str = "auto", limit: int = 500):
    loader = _get_loader()
    raw = loader._raw
    if kind == "str":
        needle = q.encode("latin-1", "ignore")
    elif kind == "hex":
        hx = re.sub(r"[^0-9a-fA-F]", "", q)
        if hx and len(hx) % 2:
            raise HTTPException(400, f"odd-length hex query: {q!r}")
        needle = bytes.fromhex(hx) if hx else b""
    else:
        cleaned = re.sub(r"\s+|^0x", "", q, flags=re.I)
        if cleaned and re.fullmatch(r"[0-9a-fA-F]+", cleaned) and len(cleaned) % 2 == 0:
            needle = bytes.fromhex(cleaned)
        else:
            needle = q.encode("latin-1", "ignore")
    if not needle:
        return {"hits": [], "needle_len": 0, "total": len(raw)}
    hits = []
    i = raw.find(needle)
    while i != -1 and len(hits) < limit:
        hits.append(i)
        i = raw.find(needle, i + 1)
    return {"hits": hits, "needle_len": len(needle), "total": len(raw)}


@app.get("/api/disasm")
def api_disasm(vaddr: str = "0x0", size: int = 256):
    loader = _get_loader()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")
    data = loader.read_vaddr(addr, size)
    if not data:
        return {"insns": [], "address": addr, "count": 0}
    insns = disasm.disassemble(data, addr)
    result = []
    for i in insns:
        color = MNEMONIC_COLOR_MAP.get(i["mnemonic"].lower(), DEFAULT_MNEMONIC_COLOR)
        result.append(
            {
                "address": hex(i["address"]),
                "mnemonic": i["mnemonic"],
                "op_str": i["op_str"],
                "bytes": i["bytes"],
                "color": color,
            }
        )
    return {"insns": result, "address": addr, "count": len(result)}


@app.get("/api/disasm/functions")
def api_disasm_functions():
    loader = _get_loader()
    _session.require_disasm()

    known_calls = _session.get_known_calls()
    funcs = loader.get_functions()
    binary_has_vuln_calls = any(name in VULN_PATTERNS for name in known_calls.values())
    result = []
    for idx, (name, addr) in enumerate(funcs):
        size = min(funcs[idx + 1][1] - addr, 2048) if idx + 1 < len(funcs) else 32
        result.append(
            {
                "name": name,
                "address": hex(addr),
                "size": size,
                "binary_has_vuln_calls": binary_has_vuln_calls,
            }
        )
    return {"functions": result, "count": len(result)}


@app.get("/api/disasm/function")
def api_disasm_function(vaddr: str = "0x0", size: int = 0):
    loader = _get_loader()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")

    known_calls = _session.get_known_calls()

    if not size or size < 1:
        size = _size_to_next_function(loader, addr)

    data = loader.read_vaddr(addr, size)
    if not data:
        return {"insns": [], "address": hex(addr), "count": 0}
    analysis = disasm.analyze_function(data, addr, known_calls)
    return analysis


@app.get("/api/disasm/variables")
def api_disasm_variables(vaddr: str = "0x0", size: int = 0):
    loader = _get_loader()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")

    known_calls = _session.get_known_calls()

    if not size or size < 1:
        size = _size_to_next_function(loader, addr)

    data = loader.read_vaddr(addr, size)
    if not data:
        return {"stack_vars": [], "stack_frame": 0}
    analysis = disasm.analyze_function(data, addr, known_calls)
    return {
        "address": hex(addr),
        "stack_frame": analysis["stack_frame"],
        "stack_vars": analysis["stack_vars"],
        "calls": analysis["calls"],
    }


@app.get("/api/disasm/decompile")
def api_disasm_decompile(vaddr: str = "0x0"):
    loader = _get_loader()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")

    known_calls = _session.get_known_calls()

    nexts = [a2 for _, a2 in loader.get_functions() if a2 > addr]
    next_addr = min(nexts) if nexts else addr + 256
    size = min(next_addr - addr, 8192)

    data = loader.read_vaddr(addr, size)
    if not data:
        return {"code": "// no code at " + vaddr, "address": vaddr}

    analysis = disasm.analyze_function(data, addr, known_calls)
    string_map = build_string_map(loader, analysis.get("insns", []))
    func_name = (
        known_calls.get(addr) or next((n for n, a in loader.get_functions() if a == addr), "") or f"sub_{addr:x}"
    )
    pseudo_c = disasm.decompile_function(analysis, known_calls, string_map, func_name, read_mem=loader.read_vaddr)
    return {
        "address": vaddr,
        "code": pseudo_c,
        "func_name": func_name,
        "insn_count": len(analysis.get("insns", [])),
        "stack_frame": analysis.get("stack_frame", 0),
        "var_count": len(analysis.get("stack_vars", [])),
    }


@app.get("/api/disasm/decompile/pcode")
def api_disasm_decompile_pcode(vaddr: str = "0x0"):
    loader = _get_loader()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")

    known_calls = _session.get_known_calls()

    nexts = [a2 for _, a2 in loader.get_functions() if a2 > addr]
    next_addr = min(nexts) if nexts else addr + 256
    size = min(next_addr - addr, 8192)

    data = loader.read_vaddr(addr, size)
    if not data:
        return {"code": "// no code at " + vaddr, "address": vaddr}

    analysis = disasm.analyze_function(data, addr, known_calls)
    string_map = build_string_map(loader, analysis.get("insns", []))
    func_name = (
        known_calls.get(addr) or next((n for n, a in loader.get_functions() if a == addr), "") or f"sub_{addr:x}"
    )
    pcode_c = disasm.decompile_with_pcode(analysis, known_calls, string_map, func_name)
    return {
        "address": vaddr,
        "code": pcode_c,
        "func_name": func_name,
        "insn_count": len(analysis.get("insns", [])),
    }


@app.get("/api/xrefs")
def api_xrefs(vaddr: str = "0x0"):
    xrefs = _session.require_xrefs()
    addr = _parse_hex_param(vaddr, "vaddr")
    callers = [{"from": hex(f), "type": t} for f, t in xrefs.get_callers(addr)]
    callees = [{"to": hex(t), "type": typ} for t, typ in xrefs.get_callees(addr)]
    return {"address": vaddr, "callers": callers, "callees": callees}


@app.post("/api/xrefs/build")
def api_xrefs_build(vaddr: str = "0x0", size: int = 4096):
    loader = _get_loader()
    xrefs = _session.require_xrefs()
    disasm = _session.require_disasm()
    addr = _parse_hex_param(vaddr, "vaddr")
    data = loader.read_vaddr(addr, size)
    if not data:
        return {"count": 0, "status": "no data at address"}
    insns = disasm.disassemble(data, addr)
    xrefs.build_from_insns(insns)
    return {"count": len(insns), "status": "ok"}


@app.get("/api/vulns")
def api_vulns():
    loader = _get_loader()
    vulns = []
    for imp in loader.get_imports():
        if imp["name"] in VULN_PATTERNS:
            sev, desc, fix = VULN_PATTERNS[imp["name"]]
            vulns.append(
                {
                    "name": imp["name"],
                    "address": hex(imp["address"]) if imp.get("address") else "",
                    "severity": sev,
                    "description": desc,
                    "fix": fix,
                    "exploit_path": MITRE_VULN_MAP.get(imp["name"], {}).get("exploit_path", ""),
                    "color": VULN_SEVERITY_COLORS.get(sev, "#8b949e"),
                }
            )
    return sorted(
        vulns,
        key=lambda v: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(v["severity"], 4),
    )


@app.post("/api/rop/scan")
def api_rop_scan():
    rop = _session.require_rop()
    rop.scan()
    return rop.get_summary()


@app.get("/api/rop/gadgets")
def api_rop_gadgets(query: str = "", semantic_cls: str = Query("", alias="cls")):
    rop = _session.require_rop()
    return {"gadgets": rop.search(query=query, semantic_cls=semantic_cls), "total": len(rop.gadgets)}


@app.get("/api/protections")
def api_protections():
    return _get_loader().protections()


def _find_capa_rules_dir() -> Path | None:
    repo_root = Path(__file__).resolve().parent.parent
    env_rules = os.environ.get("TRIAGE_CAPA_RULES")
    candidates = [Path(env_rules) if env_rules else None, repo_root / "capa-rules"]
    try:
        import capa.main

        capa_root = Path(capa.main.get_default_root())
        candidates += [capa_root / "rules", capa_root.parent / "rules"]
    except ImportError:
        pass
    candidates += [Path("/usr/share/capa/rules"), Path(os.path.expanduser("~/.capa/rules"))]
    return next((p for p in candidates if p and p.is_dir() and next(p.rglob("*.yml"), None)), None)


@app.post("/api/capa")
def api_capa():
    try:
        import capa
        import capa.loader as cloader
        import capa.main
        import capa.rules
        import capa.rules.cache
    except ImportError:
        raise HTTPException(400, "capa not installed. Run: pip install flare-capa") from None

    loader = _get_loader()
    rules_dir = _find_capa_rules_dir()
    if not rules_dir:
        raise HTTPException(
            400,
            "CAPA rules not found. Run `git submodule update --init capa-rules`, "
            "or set TRIAGE_CAPA_RULES to a capa-rules checkout.",
        )

    # Cancellation: an /api/unload or a new /api/load mid-analysis must not
    # leave a minutes-long vivisect run feeding a dead session. reset() fires
    # the event registered here; the phase checks below stop work between
    # stages. find_capabilities itself is uninterruptible, so a cancel landing
    # during it stops the RESULT, not the CPU: the guard after the call
    # discards the result instead of returning data for a binary that is no
    # longer the one being analyzed.
    started_path = loader.path
    cancel = threading.Event()
    _session.capa_cancel = cancel

    try:
        if cancel.is_set():
            raise HTTPException(400, "Capa cancelled: the binary was unloaded")
        rules = capa.rules.get_rules([rules_dir])
        sigpaths = capa.main.get_default_signatures()
        if cancel.is_set():
            raise HTTPException(400, "Capa cancelled: the binary was unloaded")
        extractor = cloader.get_extractor(Path(loader.path), "auto", "auto", "vivisect", sigpaths)
        if cancel.is_set():
            raise HTTPException(400, "Capa cancelled: the binary was unloaded")
        result = capa.main.find_capabilities(rules, extractor, disable_progress=True)
        if cancel.is_set() or _session.path != started_path:
            raise HTTPException(409, "The binary changed during capa analysis; the result was discarded")
        caps = result.matches if hasattr(result, "matches") else result
        items = []
        for rule_name, matches in caps.items():
            ns = ""
            if hasattr(matches, "__iter__") and not isinstance(matches, dict):
                ns = getattr(next(iter(matches), None), "namespace", "")
            items.append(
                {
                    "rule": rule_name,
                    "namespace": str(ns) if ns else "",
                    "matches": len(matches) if hasattr(matches, "__len__") else 0,
                }
            )
        return {"capabilities": items, "count": len(items)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, f"CAPA analysis failed: {e}") from e


@app.get("/api/solver")
def api_solver(
    solver_type: str = "angr_find_flag",
    target_host: str | None = None,
    target_port: int | None = None,
):
    loader = _get_loader()
    rop = _session.rop
    gadgets = scan_gadgets(rop)
    pop_rdi_hex = gadgets.get("pop rdi; ret")
    pop_rdi = int(pop_rdi_hex, 16) if pop_rdi_hex is not None else None
    ov_sites = _session.get_overflow_sites()
    overflow_offset = ov_sites[0]["est_offset_to_ret"] if ov_sites else None
    try:
        code = generate_solver(
            solver_type,
            loader.path,
            loader.arch,
            loader.bits,
            pop_rdi=pop_rdi,
            overflow_offset=overflow_offset,
            companions=_session.companions,
            host=target_host,
            port=target_port,
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    return {"code": code, "type": solver_type, "arch": loader.arch, "bits": loader.bits}


@app.post("/api/solver/execute")
def api_solver_execute(body: dict):
    code = body.get("code", "")
    if not isinstance(code, str):
        raise HTTPException(400, "'code' must be a string")
    target_host = body.get("target_host")
    if target_host is not None and not isinstance(target_host, str):
        raise HTTPException(400, "'target_host' must be a string")
    target_port = body.get("target_port")
    if target_port is not None and (isinstance(target_port, bool) or not isinstance(target_port, int)):
        raise HTTPException(400, "'target_port' must be an integer")
    result = execute_solver(code, host=target_host, port=target_port)
    return result


@app.get("/api/solvers")
def api_solvers():
    return {"solvers": get_solver_list()}


@app.get("/api/flag-format")
def api_flag_format_get():
    """The global active flag format plus its recent history."""
    return {"active": flagfmt.active(), "history": flagfmt.history()}


@app.put("/api/flag-format")
def api_flag_format_put(body: dict):
    """Validate and persist the global active flag format ("" clears it).

    Invalid formats are a 400; the format is stored next to the project root
    (.triage/flag_format) and recorded in the recent history list."""
    text = body.get("flag_format")
    if not isinstance(text, str):
        raise HTTPException(400, "body must be a JSON object with a string 'flag_format' field")
    try:
        active = flagfmt.set_active(text)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(500, f"cannot persist flag format: {exc}") from exc
    return {"active": active, "history": flagfmt.history()}


@app.get("/api/symbols")
def api_symbols(search: str = ""):
    loader = _get_loader()
    syms = loader.get_symbols()
    if search:
        syms = [s for s in syms if search.lower() in s["name"].lower()]
    return syms


@app.get("/api/crypto")
def api_crypto():
    loader = _get_loader()
    return [{"name": n, "offset": hex(o)} for n, o in loader.detect_crypto()]


@app.get("/api/packer")
def api_packer():
    return _get_loader().detect_packer()


@app.get("/api/entropy")
def api_entropy():
    loader = _get_loader()
    if loader._entropy_cache is not None:
        return loader._entropy_cache
    raw = loader._raw
    block = 256
    blocks = []
    for i in range(0, len(raw), block):
        data = raw[i : i + block]
        blocks.append(round(loader.compute_entropy(data), 3))
    loader._entropy_cache = {"blocks": blocks, "block_size": block, "total_bytes": len(raw)}
    return loader._entropy_cache


@app.get("/api/memory-map")
def api_memory_map():
    loader = _get_loader()
    secs = []
    for s in loader.get_sections():
        off = s.get("offset", 0)
        size = s.get("size", 0)
        ent = 0.0
        if off >= 0 and size > 0:
            try:
                data = bytes(loader._raw[off : off + min(size, 4096)])
                ent = round(loader.compute_entropy(data), 3)
            except Exception as e:
                log.debug("entropy for section at 0x%x failed: %s", off, e)
        secs.append(
            {
                "name": s["name"],
                "vaddr": hex(s["vaddr"]),
                "size": s["size"],
                "flags": str(s.get("flags", 0)),
                "type": s.get("type", ""),
                "entropy": ent,
                "offset": s.get("offset", -1),
            }
        )
    segs = []
    for s in loader.get_segments():
        segs.append(
            {
                "type": s["type"],
                "vaddr": hex(s["vaddr"]),
                "memsz": s["memsz"],
                "filesz": s["filesz"],
                "flags": s["flags"],
            }
        )
    return {"sections": secs, "segments": segs}


@app.get("/api/vuln-hints")
def api_vuln_hints():
    loader = _get_loader()
    rop = _session.rop
    is64 = loader.bits == 64
    imports = {i["name"] for i in loader.get_imports()}
    imports_by_name = {i["name"]: i for i in loader.get_imports()}
    prot = loader.protections()
    nx = "Enabled" in str(prot.get("NX (No-Execute)", ""))
    pie = "Enabled" in str(prot.get("PIE (ASLR)", ""))
    canary = "Enabled" in str(prot.get("Stack Canary", ""))
    relro = "Full" in str(prot.get("RELRO", ""))
    static = len(loader.get_imports()) == 0

    win_functions = find_win_functions(loader)
    binsh = find_binsh(loader)
    gadgets = scan_gadgets(rop)
    ov_sites = _session.get_overflow_sites()
    # AES constant/T-table and credential rows join the hints;
    # both scanners are exception-free by design (bounded, 4 MiB/section cap).
    static_findings = find_crypto_tables(loader) + find_hardcoded_credentials(loader)

    filename = _session.filename or "chall"
    first_off = ov_sites[0]["est_offset_to_ret"] if ov_sites else None

    vulnerable_functions = []
    for imp_name in sorted(imports):
        if imp_name not in VULN_PATTERNS:
            continue
        if imp_name not in (
            VULN_BOF
            | VULN_FMT
            | {
                "malloc",
                "free",
                "system",
                "execve",
                "popen",
                "memcpy",
                "mprotect",
                "realloc",
                "calloc",
                "atoi",
                "strtol",
            }
        ):
            continue
        sev, desc, fix = VULN_PATTERNS[imp_name]
        info = imports_by_name.get(imp_name, {})
        address = info.get("address", None)
        vulnerable_functions.append(
            {
                "name": imp_name,
                "address": hex(address) if address else "",
                "severity": sev,
                "issue": desc,
                "fix": fix,
                "code": code_example(imp_name),
                "recipe": MITRE_VULN_MAP.get(imp_name, {}).get("exploit_path", ""),
            }
        )

    paths = []

    if ov_sites or (imports & VULN_BOF):
        off = first_off if first_off is not None else "OFFSET"
        if win_functions and nx:
            steps = [
                f"Overflow the buffer in {ov_sites[0]['function']}(), about {off} bytes to the saved return address"
                if ov_sites
                else "Overflow a stack buffer to the saved return address",
                f"Overwrite saved RIP with {win_functions[0]['name']} @ {win_functions[0]['address']}",
                "If it crashes inside the win function, add one `ret` gadget for 16-byte stack alignment",
            ]
            if pie:
                steps.append(
                    "PIE is ON and the win address is randomized. Leak the ELF base "
                    "(or use a partial overwrite of the low bytes of saved RIP)"
                )
            paths.append(
                {
                    "name": "ret2win",
                    "confidence": "medium" if (canary or pie) else "high",
                    "why": f"stack overflow primitive + win function `{win_functions[0]['name']}`"
                    + (". Stack canary present, leak it first" if canary else "")
                    + (". PIE is on, so an ELF leak is needed" if pie else ""),
                    "steps": steps,
                    "skeleton": pwntools_skeleton(
                        "ret2win", {"filename": filename, "offset": off, "win": win_functions[0]["name"]}
                    ),
                }
            )
        if not nx:
            paths.append(
                {
                    "name": "Shellcode injection (NX off)",
                    "confidence": "high",
                    "why": "NX is disabled, so the stack and bss are executable",
                    "steps": [
                        "Place shellcode in the overflowed buffer (or .bss)",
                        "Overwrite saved RIP with the address of your shellcode",
                        "Need a stack leak unless a jmp/call rsp gadget exists",
                    ],
                    "skeleton": pwntools_skeleton("shellcode", {"filename": filename, "offset": off}),
                }
            )
        if nx and not canary:
            has_syscall_chain = all(k in gadgets for k in ("pop rdi; ret",)) and (
                "syscall" in gadgets or "int 0x80" in gadgets
            )
            if "system" in imports or binsh:
                paths.append(
                    {
                        "name": "ret2system",
                        "confidence": "high" if ("system" in imports and binsh) else "medium",
                        "why": ("system@plt present" if "system" in imports else "no system@plt")
                        + (f' + "/bin/sh" @ {binsh["vaddr"] or binsh["offset"]}' if binsh else " + no /bin/sh string"),
                        "steps": [
                            f"padding = {off}",
                            f"pop rdi; ret @ {gadgets.get('pop rdi; ret', '<find one>')}",
                            f'rdi = &"/bin/sh" ({binsh["vaddr"] if binsh else "write it via read() into .bss"})',
                            "return into system@plt" + ("" if is64 else " (32-bit: arg goes on the stack, not rdi)"),
                        ],
                        "skeleton": pwntools_skeleton("ret2libc", {"filename": filename, "offset": off}),
                    }
                )
            if has_syscall_chain:
                paths.append(
                    {
                        "name": "execve syscall ROP",
                        "confidence": "medium",
                        "why": "pop gadgets and syscall present, no libc needed",
                        "steps": [
                            'Set rdi=&"/bin/sh", rsi=0, rdx=0, rax=59, then `syscall`',
                            'Write "/bin/sh\\0" into a known writable address first (read@plt into .bss)',
                        ],
                        "skeleton": pwntools_skeleton(
                            "syscall_rop",
                            {"filename": filename, "offset": off, "binsh": binsh["vaddr"] if binsh else "0x0"},
                        ),
                    }
                )
            paths.append(
                {
                    "name": "ret2libc (leak + return)",
                    "confidence": "medium",
                    "why": "dynamically linked, NX on, no canary: two-stage libc leak",
                    "steps": [
                        "Stage 1: leak a libc address (puts(puts@got)), return to main/vuln",
                        "Compute libc base from the leak",
                        'Stage 2: overflow again → system("/bin/sh") or a one_gadget',
                    ],
                    "skeleton": pwntools_skeleton("ret2libc", {"filename": filename, "offset": off}),
                }
            )
        if canary:
            paths.append(
                {
                    "name": "Defeat the stack canary first",
                    "confidence": "info",
                    "why": "canary present: a raw overwrite of RIP will trip __stack_chk_fail",
                    "steps": [
                        "Leak it: format string, an OOB read/print, or brute-force byte-by-byte on a forking server",
                        "Keep the leaked canary word in place in your payload, then overflow past it",
                    ],
                    "skeleton": "",
                }
            )

    if (imports & VULN_FMT) and "printf" in imports:
        paths.append(
            {
                "name": "Format string",
                "confidence": "medium",
                "why": "printf-family import present, exploitable if the format argument is user-controlled",
                "steps": [
                    "Find your arg offset: send `%p ` * 20 and count to your bytes",
                    "Leak: canary (`%N$p`), PIE/ELF base, libc (a __libc_start_main+ret on the stack)",
                    "Write: `fmtstr_payload(off, {target: value})`, "
                    + (
                        "printf@got → system@plt (partial RELRO)"
                        if not relro
                        else "__free_hook / return address (full RELRO)"
                    ),
                ],
                "skeleton": pwntools_skeleton("fmt", {"filename": filename}),
            }
        )

    if {"malloc", "free"} <= imports or {"malloc", "calloc"} & imports:
        paths.append(
            {
                "name": "Heap exploitation",
                "confidence": "medium" if {"malloc", "free"} <= imports else "low",
                "why": f"{'malloc+free' if {'malloc', 'free'} <= imports else 'allocator'} imported"
                + (
                    ". No free(): look for a use-after-free via a dangling menu pointer"
                    if "free" not in imports
                    else ""
                ),
                "steps": [
                    "Identify the menu: alloc / free / edit / view primitives and the max size",
                    "tcache poisoning (glibc <2.32) or safe-linking bypass (>=2.32): free two chunks, "
                    "corrupt fd, malloc back to an arbitrary address",
                    "Targets: __free_hook→system, a saved return address, a GOT entry, or FSOP on stdout",
                ],
                "skeleton": pwntools_skeleton("heap", {"filename": filename}),
            }
        )

    if not paths:
        paths.append(
            {
                "name": "No obvious memory-corruption primitive",
                "confidence": "info",
                "why": "none of the usual unsafe imports/patterns matched",
                "steps": [
                    "If this is a flag checker or crackme, generate Find flag (angr) under Exploit, Script templates",
                    "Look for logic bugs: off-by-one, signed/unsigned size checks, integer overflow before malloc",
                    "Diff strings/xrefs for a hidden menu option or command",
                ],
                "skeleton": "",
            }
        )

    conf_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    paths.sort(key=lambda p: conf_rank.get(p.get("confidence"), 4))

    return {
        "protections": {
            "NX": str(prot.get("NX (No-Execute)", "?")),
            "PIE": str(prot.get("PIE (ASLR)", "?")),
            "Canary": str(prot.get("Stack Canary", "?")),
            "RELRO": str(prot.get("RELRO", "?")),
        },
        "summary": {
            "arch": f"{loader.arch} {loader.bits}-bit",
            "static": static,
            "win_functions": win_functions,
            "binsh": binsh,
            "gadgets": gadgets,
        },
        "overflow_sites": ov_sites,
        "vulnerable_functions": vulnerable_functions,
        "static_findings": static_findings,
        "paths": paths,
    }


@app.get("/api/exploit-techniques")
def api_exploit_techniques():
    techniques = []
    mitre_to_funcs = {}
    try:
        loader = _get_loader()
    except HTTPException:
        return {"techniques": EXPLOIT_TECHNIQUES, "count": len(EXPLOIT_TECHNIQUES)}

    for imp in loader.get_imports():
        fname = imp["name"]
        if fname in MITRE_VULN_MAP:
            info = MITRE_VULN_MAP[fname]
            tid = info["tid"]
            mitre_to_funcs.setdefault(tid, []).append(fname)
    has_nx = True
    is_pe = loader.fmt == loader.FMT_PE
    try:
        for s in loader.get_sections():
            fl = s.get("flags", 0) or 0
            if is_pe:
                writable = bool(fl & 0x80000000)
                executable = bool(fl & 0x20000000)
            else:
                writable, executable = bool(fl & 0x1), bool(fl & 0x4)
            if ".text" in s.get("name", "") and not executable:
                has_nx = False
            if writable and executable:
                has_nx = False
    except Exception as e:
        log.debug("NX heuristic from section flags failed: %s", e)

    for t in EXPLOIT_TECHNIQUES:
        t_copy = dict(t)
        matched = mitre_to_funcs.get(t["mitre_id"], [])
        if matched:
            t_copy["matched_imports"] = matched
        if t["mitre_id"] == "T1059.006" and not has_nx:
            t_copy["nx_status"] = "disabled"
        techniques.append(t_copy)
    return {"techniques": techniques, "count": len(techniques)}


@app.get("/api/autopwn/recon")
def api_autopwn_recon(use_capa: bool = False):
    _get_loader()
    from triage_web.autopwn import recon

    return recon(_session.path, use_capa=use_capa, companions=_session.companions)


def _discard_workdirs(workdirs: list[Path]) -> None:
    for workdir in workdirs:
        tmpstore.discard(workdir)


def _parse_target_args(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    import shlex

    try:
        return tuple(shlex.split(raw))
    except ValueError:
        return tuple(raw.split())


def _resolve_remote(
    remote_host: str | None,
    remote_port: int | None,
    cleanup: list[Path] | None = None,
    *,
    target_mode: str | None = None,
    local_port: int | None = None,
) -> tuple[tuple[str, int] | None, str | None]:
    """Validate an operator-supplied target endpoint against the same SSRF guard find_remote() uses,
    or, for the "local" mode/sentinel, spin up a throwaway local socat service wrapping the loaded
    binary with a synthetic flag - so an exploit can still be verified once the real challenge server
    is offline/unreachable. target_mode ("remote"|"local") is the UI's explicit switch; when absent
    the legacy wire format applies untouched (remote_host="local" sentinel, host+port, or neither).
    A lone legacy remote_port is routed by mode: the remote port in remote mode, the local sandbox
    port in local mode. Invalid mode/param combos are rejected, never reinterpreted.
    Returns (remote, server_cmd)."""
    mode = (target_mode or "").strip().lower() or None
    if mode not in (None, "remote", "local"):
        raise HTTPException(status_code=400, detail=f"target_mode must be 'remote' or 'local', got {target_mode!r}")
    host = (remote_host or "").strip()
    if mode == "local" and host:
        raise HTTPException(
            status_code=400, detail="target_mode=local runs the sandboxed local service; clear the remote host first"
        )
    if mode == "remote" and not host:
        raise HTTPException(status_code=400, detail="target_mode=remote requires a remote host")
    if mode == "local" or (mode is None and host.lower() == "local"):
        from triage_web.autopwn.runner import (
            build_direct_server_cmd,
            build_server_cmd,
            pick_port,
            prepare_local_sim_workdir,
            synthesize_flag,
        )
        from triage_web.autopwn.strat_uaf import detect_self_listening

        flag_value = synthesize_flag("flag{[random 8]}")
        self_port = detect_self_listening(_session.path)
        if self_port is not None:
            return (("127.0.0.1", self_port), build_direct_server_cmd(_session.path, flag_value))
        workdir = prepare_local_sim_workdir(flag_value)
        if cleanup is not None:
            cleanup.append(workdir)
        port = int(local_port or remote_port or 0) or pick_port()
        server_cmd = build_server_cmd(_session.path, flag_value, port, workdir=workdir)
        return (("127.0.0.1", port), server_cmd)
    if not host or not remote_port:
        if mode == "remote":
            raise HTTPException(status_code=400, detail="target_mode=remote requires a remote port")
        return (None, None)
    from triage_web.autopwn.runner import _is_safe_host

    if not _is_safe_host(host):
        raise HTTPException(status_code=400, detail=f"remote host {host!r} is not a connectable public host")
    return ((host, int(remote_port)), None)


@app.post("/api/autopwn")
def api_autopwn(
    strategies: str | None = None,
    budget_s: float = 1200.0,
    flag_pattern: str | None = None,
    use_capa: bool = False,
    remote_host: str | None = None,
    remote_port: int | None = None,
    target_mode: str | None = None,
    local_port: int | None = None,
    args: str | None = None,
    stdin: str = "",
    find_binary_flag: bool = False,
):
    _get_loader()
    from triage_web.autopwn import solve

    only = [s.strip() for s in strategies.split(",")] if strategies else None
    target_args = _parse_target_args(args)
    budget = max(10.0, min(float(budget_s), 1800.0))
    if not flag_pattern:
        # The global active format is tried first (flagfmt.oracle_pattern()
        # already appends the stock accept shape as fallback).
        flag_pattern = flagfmt.oracle_pattern() or None
    workdirs: list[Path] = []
    try:
        remote, server_cmd = _resolve_remote(
            remote_host, remote_port, workdirs, target_mode=target_mode, local_port=local_port
        )
        result = solve(
            _session.path,
            only=only,
            budget_s=budget,
            flag_pattern=flag_pattern,
            use_capa=use_capa,
            companions=_session.companions,
            remote=remote,
            server_cmd=server_cmd,
            args=target_args,
            stdin=stdin,
            find_binary_flag=find_binary_flag,
        )
    finally:
        _discard_workdirs(workdirs)
    return {
        "path": result.path,
        "success": result.success,
        "flag": result.flag,
        "binary_flag": result.binary_flag,
        "binary_flag_reason": result.binary_flag_reason,
        "strategy": result.strategy,
        "seconds": result.seconds,
        "plans": result.plans,
        "attempts": result.attempts,
        "proof": result.proof,
        "notes": result.notes,
        "recon": result.recon,
    }


@app.get("/api/autopwn/stream")
def api_autopwn_stream(
    strategies: str | None = None,
    budget_s: float = 1200.0,
    flag_pattern: str | None = None,
    use_capa: bool = False,
    remote_host: str | None = None,
    remote_port: int | None = None,
    target_mode: str | None = None,
    local_port: int | None = None,
    args: str | None = None,
    stdin: str = "",
    find_binary_flag: bool = False,
):
    import json
    import queue
    import threading

    from triage_web.autopwn import solve

    _get_loader()
    path = _session.path
    companions = _session.companions
    only = [s.strip() for s in strategies.split(",")] if strategies else None
    target_args = _parse_target_args(args)
    budget = max(10.0, min(float(budget_s), 1800.0))
    if not flag_pattern:
        # The global active format is tried first (flagfmt.oracle_pattern()
        # already appends the stock accept shape as fallback).
        flag_pattern = flagfmt.oracle_pattern() or None
    workdirs: list[Path] = []
    try:
        remote, server_cmd = _resolve_remote(
            remote_host, remote_port, workdirs, target_mode=target_mode, local_port=local_port
        )
    except BaseException:
        _discard_workdirs(workdirs)
        raise

    cancel_event = threading.Event()
    _session.autopwn_cancel = cancel_event

    events: queue.Queue = queue.Queue()
    _DONE = object()

    def _run():
        try:
            solve(
                path,
                only=only,
                budget_s=budget,
                flag_pattern=flag_pattern,
                use_capa=use_capa,
                on_event=events.put,
                companions=companions,
                cancel=cancel_event,
                remote=remote,
                server_cmd=server_cmd,
                args=target_args,
                stdin=stdin,
                find_binary_flag=find_binary_flag,
            )
        except Exception as exc:
            events.put({"kind": "error", "message": f"{type(exc).__name__}: {exc}"})
        finally:
            _discard_workdirs(workdirs)
            events.put(_DONE)

    threading.Thread(target=_run, daemon=True).start()

    def _sse():
        while True:
            ev = events.get()
            if ev is _DONE:
                break
            yield f"data: {json.dumps(ev)}\n\n"

    return StreamingResponse(
        _sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/autopwn/cancel")
def api_autopwn_cancel():
    cancel_event = _session.autopwn_cancel
    if cancel_event is not None:
        cancel_event.set()
        return {"cancelled": True}
    # Say why instead of a bare false: after a reset() there is nothing to
    # signal, and the UI should know this click was a no-op.
    return {"cancelled": False, "reason": "no autopwn run in flight"}


@app.get("/api/trace/stream")
def api_trace_stream(
    pump_n: int = PUMP_N_DEFAULT,
    max_snapshots: int = MAX_SNAPSHOTS,
    max_seconds: float = TRACE_MAX_SECONDS,
    gdb_cmds: str = "",
):
    # SSE transport: a line-by-line clone of api_autopwn_stream above (daemon thread
    # + queue + _DONE sentinel + identical StreamingResponse), feeding it a TraceAdapter
    # run of the loaded binary instead of solve(). Tracing is opt-in: this route
    # is the ONLY trace entry on the server, /api/autopwn* gain zero trace behavior.
    import json
    import queue
    import threading

    from triage_web import traceview
    from triage_web.autopwn.runner import target_kind
    from triage_web.autopwn.tracer import TraceAdapter, gdb_probe

    _get_loader()
    path = _session.path
    pump = max(100, min(int(pump_n), 100000))
    snaps = max(100, min(int(max_snapshots), 50000))
    seconds = max(5.0, min(float(max_seconds), 600.0))
    cmds = tuple(line.strip() for line in gdb_cmds.splitlines() if line.strip())

    cancel_event = threading.Event()
    _session.trace_cancel = cancel_event

    events: queue.Queue = queue.Queue()
    _DONE = object()

    is_pe = target_kind(path) == "pe"
    if is_pe:
        # Honest degradation: the tracer runs ELF only: state it, don't crash.
        events.put({"kind": "trace_error", "message": "PE targets are not traced (the tracer runs ELF only)"})
        events.put(_DONE)

    probe_missing = False
    if not is_pe:
        # Capability-gate degrade: a missing gdb probe surfaces the install hint
        # instead of spawning: never a dead stream. The adapter error path remains
        # for unexpected failures; this gate only prevents the doomed spawn attempt.
        probe_missing = gdb_probe() == "missing"
    if probe_missing:
        hint = "gdb not available. Install it (sudo apt install gdb) and retry."
        events.put({"kind": "trace_error", "message": hint})
        events.put(_DONE)

    sent_seqs: set = set()
    # One annotator across BOTH forward paths: the flush loop must diff against
    # the last live-sent snapshot, not against its own predecessor only.
    annotator = traceview.DeltaAnnotator()

    def _on_event(ev):
        sent_seqs.add(ev.get("seq"))
        events.put({"kind": "snapshot", "snapshot": annotator.annotate(ev)})

    def _run():
        try:
            result = TraceAdapter().run(
                path,
                pump_n=pump,
                max_snapshots=snaps,
                max_seconds=seconds,
                net=False,
                cancel_event=cancel_event,
                gdb_cmds=cmds,
                on_event=_on_event,
            )
        except Exception as exc:
            events.put({"kind": "trace_error", "message": f"{type(exc).__name__}: {exc}"})
            events.put(_DONE)
            return
        if result.reason == "error":
            events.put({"kind": "trace_error", "message": result.note})
        else:
            answer_map = {a["seq"]: a["candidates"] for a in result.answers}
            flushed_answers: set = set()
            for snapshot in result.events:
                if snapshot.get("seq") in sent_seqs:
                    continue
                events.put({"kind": "snapshot", "snapshot": annotator.annotate(snapshot)})
                candidates = answer_map.get(snapshot["seq"])
                if candidates:
                    events.put({"kind": "answers", "seq": snapshot["seq"], "candidates": candidates})
                    flushed_answers.add(snapshot["seq"])
            for a in result.answers:
                if a["seq"] not in flushed_answers:
                    events.put({"kind": "answers", "seq": a["seq"], "candidates": a["candidates"]})
            events.put({"kind": "trace_done", "reason": result.reason, "event_count": result.event_count})
        events.put(_DONE)

    if not is_pe and not probe_missing:
        events.put({"kind": "trace_started", "path": path, "source": "gdb", "pump_n": pump})
        threading.Thread(target=_run, daemon=True).start()

    def _sse():
        while True:
            ev = events.get()
            if ev is _DONE:
                break
            yield f"data: {json.dumps(ev)}\n\n"

    return StreamingResponse(
        _sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/trace/cancel")
def api_trace_cancel():
    cancel_event = _session.trace_cancel
    if cancel_event is not None:
        cancel_event.set()
        return {"cancelled": True}
    return {"cancelled": False, "reason": "no trace run in flight"}


@app.post("/api/autopwn/writeup")
def api_autopwn_writeup(result: dict):
    from triage_web.autopwn.writeup import generate_writeup

    return {"markdown": generate_writeup(result)}


@app.get("/favicon.ico")
def favicon():
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
        "<defs>"
        '<linearGradient id="rim" x1="55" y1="55" x2="450" y2="450" gradientUnits="userSpaceOnUse">'
        '<stop stop-color="#20D7FF"/><stop offset=".27" stop-color="#2677FF"/>'
        '<stop offset=".52" stop-color="#8B5CF6"/><stop offset=".76" stop-color="#FF3D71"/>'
        '<stop offset="1" stop-color="#FFB52E"/></linearGradient>'
        '<linearGradient id="glass" x1="90" y1="90" x2="420" y2="420" gradientUnits="userSpaceOnUse">'
        '<stop stop-color="#171D29"/><stop offset="1" stop-color="#080B11"/></linearGradient>'
        "</defs>"
        '<rect x="54" y="54" width="404" height="404" rx="102" fill="url(#glass)" '
        'stroke="url(#rim)" stroke-width="24"/>'
        '<path d="M165 164 256 256 165 348" fill="none" stroke="#F4F7FB" stroke-width="30" '
        'stroke-linecap="round" stroke-linejoin="round"/>'
        '<path d="M270 358h83" fill="none" stroke="#F4F7FB" stroke-width="30" stroke-linecap="round"/>'
        "</svg>"
    )
    return Response(content=svg, media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        HTML_PAGE,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": CSP_POLICY,
            "X-Content-Type-Options": "nosniff",
        },
    )


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _trusted_hosts_for(host: str) -> list[str]:
    """Hostnames uvicorn should accept in the Host header: always loopback, plus
    whatever --host was explicitly bound to (e.g. a LAN IP), so a DNS-rebound
    hostname can't reach the server even on a non-default --port."""
    allowed = list(_LOOPBACK_HOSTS)
    if host not in allowed:
        allowed.append(host)
    return allowed


def _confirm_non_loopback_host(host: str, confirmed: bool) -> None:
    if host in _LOOPBACK_HOSTS or confirmed:
        return
    log.error(
        "Binding to %s exposes this server beyond localhost with no "
        "authentication; /api/solver/execute runs arbitrary client-supplied "
        "code and /api/load reads any local path the server process can "
        "see. Re-run with --i-understand-the-network-risk to confirm you "
        "trust this network.",
        host,
    )
    sys.exit(1)


def main():  # pragma: no cover - CLI entry point, starts uvicorn
    import argparse

    parser = argparse.ArgumentParser(
        description="Local CTF workbench for binary analysis, autopwn, packet captures and crypto challenges"
    )
    parser.add_argument("binary", nargs="?", help="Path to binary to load")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8888, help="Port (default: 8888)")
    parser.add_argument(
        "--i-understand-the-network-risk",
        action="store_true",
        dest="network_risk_ack",
        help="Required alongside a non-loopback --host (no auth; /api/solver/execute runs arbitrary code)",
    )
    args = parser.parse_args()

    if args.binary:
        try:
            loader = BinaryLoader(args.binary)
            if not HAS_CAPSTONE:
                log.error("capstone is required")
                sys.exit(1)
            _session.reset(
                loader=loader,
                disasm=Disassembler(loader.arch, loader.bits),
                rop=ROPEngine(loader),
                xrefs=XRefDB(),
                path=args.binary,
                filename=os.path.basename(args.binary),
            )
            log.info(f"Pre-loaded: {args.binary}")
        except Exception as e:
            log.error(f"Failed to load {args.binary}: {e}")
            sys.exit(1)

    import uvicorn

    _confirm_non_loopback_host(args.host, args.network_risk_ack)
    if not os.environ.get("TRIAGE_TRUSTED_HOSTS"):
        os.environ["TRIAGE_TRUSTED_HOSTS"] = ",".join(_trusted_hosts_for(args.host))
    log.info(f"Starting server at http://{args.host}:{args.port}")
    print(f"\n  \033[1;36mPwnbench  http://localhost:{args.port}\033[0m\n")
    config = uvicorn.Config(app, host=args.host, port=args.port, log_level="info")
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
