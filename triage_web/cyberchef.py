from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

from triage_web import archives

MEDIA_TYPES = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".ttf": "font/ttf",
    ".fnt": "text/plain",
    ".txt": "text/plain",
    ".gz": "application/gzip",
}

MAX_INSTALL_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 1024

CYBERCHEF_HOST = os.environ.get("TRIAGE_CYBERCHEF_HOST", "cyberchef.localhost").strip().lower()

_ENTRY_RE = re.compile(r"^CyberChef_v(\d+)\.(\d+)\.(\d+)\.html$")
_BAD_CHARS = frozenset('<>:"|?*') | {chr(c) for c in range(32)}
_SCRIPT_RE = re.compile(rb"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)

_NOT_INSTALLED_DETAIL = "CyberChef is not installed. Run: python -m triage_web.cyberchef install ZIP"
_NON_LOOPBACK_DETAIL = "CyberChef opens only when Pwnbench is reached through localhost, 127.0.0.1 or ::1"

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-cache",
}


class InstallError(ValueError):
    pass


def install_dir() -> Path:
    env = os.environ.get("TRIAGE_CYBERCHEF_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".triage" / "cyberchef"


def entry(root: Path | None = None) -> tuple[Path, str] | None:
    root = root if root is not None else install_dir()
    candidates: list[tuple[tuple[int, int, int], str]] = []
    try:
        with os.scandir(root) as it:
            for de in it:
                m = _ENTRY_RE.match(de.name)
                if not m:
                    continue
                try:
                    if not de.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                candidates.append((tuple(int(g) for g in m.groups()), de.name))
    except OSError:
        return None
    if not candidates:
        return None
    candidates.sort()
    version, name = candidates[-1]
    return root / name, ".".join(str(v) for v in version)


def resolve(rel: str, root: Path | None = None) -> Path | None:
    root = root if root is not None else install_dir()
    if not rel or "\\" in rel or any(c in _BAD_CHARS for c in rel):
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    suffix = Path(parts[-1]).suffix.lower()
    if suffix not in MEDIA_TYPES:
        return None
    try:
        root_resolved = root.resolve()
        target = (root / Path(*parts)).resolve()
    except OSError:
        return None
    if not target.is_relative_to(root_resolved):
        return None
    if not target.is_file():
        return None
    return target


@functools.lru_cache(maxsize=8)
def _inline_hashes(path: str, _mtime_ns: int, _size: int) -> tuple[str, ...]:
    data = Path(path).read_bytes()
    return tuple(
        "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode("ascii") + "'"
        for m in _SCRIPT_RE.finditer(data)
    )


def csp(entry_path: Path) -> str:
    st = entry_path.stat()
    hashes = _inline_hashes(str(entry_path), st.st_mtime_ns, st.st_size)
    script_src = " ".join(("'self'", *hashes, "'wasm-unsafe-eval'"))
    return (
        "default-src 'none'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self' blob:; "
        "worker-src 'self' blob:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )


def _split_host(host: str | None) -> tuple[str | None, int | None]:
    if not host:
        return None, None
    try:
        parsed = urlsplit("//" + host)
        return parsed.hostname, parsed.port
    except ValueError:
        return None, None


def status(host_header: str | None, scheme: str, loopback) -> dict:
    ent = entry()
    if ent is None:
        return {"installed": False, "version": None, "url": None, "detail": _NOT_INSTALLED_DETAIL}
    _, version = ent
    hostname, port = _split_host(host_header)
    if hostname is None or hostname not in loopback:
        return {"installed": True, "version": version, "url": None, "detail": _NON_LOOPBACK_DETAIL}
    netloc = CYBERCHEF_HOST if port is None else f"{CYBERCHEF_HOST}:{port}"
    return {"installed": True, "version": version, "url": f"{scheme}://{netloc}/", "detail": None}


def _cyberchef_headers(entry_path: Path | None) -> dict[str, str]:
    headers = dict(_SECURITY_HEADERS)
    if entry_path is not None:
        headers["Content-Security-Policy"] = csp(entry_path)
    return headers


def attach(app: FastAPI, loopback) -> None:
    @app.middleware("http")
    async def _cyberchef_dispatch(request: Request, call_next):
        hostname, _ = _split_host(request.headers.get("host"))
        if hostname != CYBERCHEF_HOST:
            return await call_next(request)
        ent = entry()
        entry_path = ent[0] if ent else None
        if request.method not in ("GET", "HEAD"):
            return JSONResponse(
                {"detail": "Method not allowed"},
                status_code=405,
                headers={**_cyberchef_headers(entry_path), "Allow": "GET, HEAD"},
            )
        if ent is None:
            return JSONResponse(
                {"detail": "CyberChef is not installed"}, status_code=404, headers=_cyberchef_headers(None)
            )
        rel = request.url.path.lstrip("/")
        target = entry_path if rel == "" else resolve(rel, entry_path.parent)
        if target is None:
            return JSONResponse({"detail": "Not found"}, status_code=404, headers=_cyberchef_headers(entry_path))
        media_type = "text/html" if target == entry_path else MEDIA_TYPES[target.suffix.lower()]
        return FileResponse(target, media_type=media_type, headers=_cyberchef_headers(entry_path))

    @app.get("/api/cyberchef")
    def api_cyberchef(request: Request) -> dict:
        return status(request.headers.get("host"), request.url.scheme, loopback)


def _validate_members(infos: list[zipfile.ZipInfo]) -> str:
    if len(infos) > MAX_MEMBERS:
        raise InstallError(f"too many members (limit {MAX_MEMBERS})")
    seen: set[str] = set()
    entry_name: str | None = None
    has_main_js = False
    for info in infos:
        key = info.filename.casefold()
        if key in seen:
            raise InstallError(f"duplicate member: {info.filename}")
        seen.add(key)
        reason = archives._zip_member_reason(info)
        if reason is not None:
            raise InstallError(f"member refused: {reason}: {info.filename}")
        if info.flag_bits & 0x1:
            raise InstallError(f"encrypted member refused: {info.filename}")
        if info.is_dir():
            continue
        name = info.filename.rstrip("/")
        if "/" not in name and _ENTRY_RE.match(name):
            if entry_name is not None:
                raise InstallError("not a CyberChef web build: expected one CyberChef_vX.Y.Z.html and assets/main.js")
            entry_name = name
        if info.filename == "assets/main.js":
            has_main_js = True
    if entry_name is None or not has_main_js:
        raise InstallError("not a CyberChef web build: expected one CyberChef_vX.Y.Z.html and assets/main.js")
    return entry_name


def _extract_members(zf: zipfile.ZipFile, infos: list[zipfile.ZipInfo], tmp_root: Path) -> None:
    total = 0
    for info in infos:
        if info.is_dir():
            continue
        suffix = PurePosixPath(info.filename).suffix.lower()
        if suffix not in MEDIA_TYPES:
            continue
        target = tmp_root.joinpath(*PurePosixPath(info.filename).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zf.open(info) as src, open(target, "xb") as out:
            while chunk := src.read(1024 * 1024):
                written += len(chunk)
                total += len(chunk)
                if written > MAX_MEMBER_BYTES:
                    raise InstallError(f"member exceeds the {MAX_MEMBER_BYTES}-byte limit: {info.filename}")
                if total > MAX_INSTALL_BYTES:
                    raise InstallError(f"install exceeds the {MAX_INSTALL_BYTES}-byte limit")
                out.write(chunk)


def _check_destination(dest: Path) -> None:
    if not dest.exists():
        return
    if dest.is_dir() and (not any(dest.iterdir()) or entry(dest) is not None):
        return
    raise InstallError(f"destination exists and is not a CyberChef install: {dest}")


def install(zip_path: str | Path, dest: Path | None = None) -> tuple[Path, str]:
    dest = Path(dest) if dest is not None else install_dir()
    zip_path = Path(zip_path)
    if not zip_path.is_file():
        raise InstallError(f"cannot read {zip_path}")
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise InstallError("not a valid zip file") from exc
    except OSError as exc:
        raise InstallError(f"cannot read {zip_path}") from exc
    with zf:
        infos = zf.infolist()
        entry_name = _validate_members(infos)
        _check_destination(dest)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise InstallError(f"cannot create {dest}") from exc
        tmp_root = Path(tempfile.mkdtemp(prefix=".cyberchef-", dir=dest.parent))
        try:
            _extract_members(zf, infos, tmp_root)
        except InstallError:
            shutil.rmtree(tmp_root, ignore_errors=True)
            raise
        version = ".".join(_ENTRY_RE.match(entry_name).groups())
        if dest.exists():
            shutil.rmtree(dest)
        os.replace(tmp_root, dest)
    return dest, version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m triage_web.cyberchef")
    sub = parser.add_subparsers(dest="command", required=True)
    install_cmd = sub.add_parser("install")
    install_cmd.add_argument("zip")
    install_cmd.add_argument("--dir", dest="dir")
    args = parser.parse_args(argv)
    dest = Path(args.dir).expanduser() if args.dir else None
    try:
        path, version = install(args.zip, dest)
    except (InstallError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Installed CyberChef {version} into {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
