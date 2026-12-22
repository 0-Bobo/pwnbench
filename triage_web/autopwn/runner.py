from __future__ import annotations

import ipaddress
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from triage_web import tmpstore

_FLAG_PATTERNS: tuple[str, ...] = (
    r"[A-Za-z0-9_]{0,20}(?:pico|HTB|flare|corctf|uiuctf|dice|CTF|ctf|flag|FLAG|key|KEY)"
    r"[A-Za-z0-9_]{0,20}\{[^}\r\n]{1,160}\}",
    r"FLAG-[0-9A-Za-z_?!.-]{4,120}",
    r"[A-Za-z0-9_]{2,32}\{[0-9A-Za-z_@!?.$%#*-]{4,160}\}",
)

# A brace body made up solely of printf conversion directives ("%016llx",
# "%s", "%d %s", "%%") is a format template baked into the binary, not a
# flag; every pattern that allows '%' matched these during the Google-CTF
# sweep and two challenges were "solved" with them.
_PRINTF_TEMPLATE = re.compile(
    r"^(?:\s|%[-+ #0]*[\d*]*(?:\.\d+|\.\*)?(?:hh|h|ll|l|j|z|t|L)?"
    r"[diouxXeEfFgGaAcspn%])+$"
)


@dataclass
class ProcResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    seconds: float
    cmd: str
    runnable: bool = True
    note: str = ""
    flags: list[str] = field(default_factory=list)
    cancelled: bool = False

    @property
    def text(self) -> str:
        return (self.stdout + b"\n" + self.stderr).decode("utf-8", "replace")

    def best_flag(self) -> str | None:
        return self.flags[0] if self.flags else None


def _on_linux() -> bool:
    return platform.system() == "Linux"


def target_kind(path: str | Path) -> str:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return "unknown"
    if magic[:4] == b"\x7fELF":
        return "elf"
    if magic[:2] == b"MZ":
        return "pe"
    return "unknown"


def _active_pattern() -> str:
    # The global active flag format (triage_web/flagfmt.py) leads the keyword
    # scan when one is active; the stock patterns stay as fallback. Lazy
    # import: keeps runner loadable from any entrypoint without a cycle.
    try:
        from triage_web import flagfmt

        return flagfmt.oracle_pattern()
    except Exception:
        return ""


def extract_flags(data: bytes | str, extra_pattern: str | None = None) -> list[str]:
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    seen: dict[str, None] = {}
    patterns: list[str] = []
    if extra_pattern:
        patterns.append(extra_pattern)
    active = _active_pattern()
    if active:
        patterns.append(active)
    patterns.extend(_FLAG_PATTERNS)
    for pat in patterns:
        for m in re.finditer(pat, text):
            hit = m.group(0).strip()
            braced = re.match(r"^[^{}]*\{([^{}]*)\}$", hit)
            if braced and _PRINTF_TEMPLATE.match(braced.group(1)):
                continue
            if hit not in seen:
                seen[hit] = None
    return list(seen)


CANCEL_EVENT: threading.Event | None = None


def _kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    # the direct child is a shell wrapping (sandbox ->) the target; killing
    # only the child leaves grandchildren holding the pipes, so communicate
    # below would block until the target finishes on its own
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def _popen(cmd: list[str], stdin: bytes, timeout: float, cancel: threading.Event | None = None) -> ProcResult:
    started = time.monotonic()
    deadline = started + max(1.0, timeout)
    effective = cancel or CANCEL_EVENT
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        return ProcResult(None, b"", str(exc).encode(), False, 0.0, " ".join(cmd), runnable=False)

    first = True
    while True:
        try:
            wait = min(1.0, max(0.05, deadline - time.monotonic()))
            if first:
                # communicate(input=...) may only be issued once per process: a
                # retry with input raises ValueError, so later slices retry bare
                first = False
                out, err = proc.communicate(input=stdin, timeout=wait)
            else:
                out, err = proc.communicate(timeout=wait)
            break
        except subprocess.TimeoutExpired:
            pass
        if effective is not None and effective.is_set() and proc.poll() is None:
            _kill_tree(proc)
            out, err = proc.communicate()
            return ProcResult(
                returncode=proc.returncode,
                stdout=out or b"",
                stderr=err or b"",
                timed_out=False,
                seconds=round(time.monotonic() - started, 3),
                cmd=" ".join(cmd),
                cancelled=True,
            )
        if time.monotonic() >= deadline:
            _kill_tree(proc)
            try:
                out, err = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:  # pragma: no cover - SIGKILLed targets cannot stall communicate
                out, err = b"", b""
            return ProcResult(
                returncode=None,
                stdout=out or b"",
                stderr=err or b"",
                timed_out=True,
                seconds=round(time.monotonic() - started, 3),
                cmd=" ".join(cmd),
            )
    res = ProcResult(
        returncode=proc.returncode,
        stdout=out,
        stderr=err,
        timed_out=False,
        seconds=round(time.monotonic() - started, 3),
        cmd=" ".join(cmd),
    )
    res.flags = extract_flags(out + b"\n" + err)
    return res


_SANDBOX_MODE = os.environ.get("TRIAGE_SANDBOX", "auto").lower()
_SB_UNAVAILABLE = "sandbox: no bwrap/unshare available; run refused (set TRIAGE_SANDBOX=auto to fall back unsandboxed)"
_SB_FALLBACK = "sandbox: no bwrap/unshare available; running unsandboxed (set TRIAGE_SANDBOX=strict to refuse instead)"


def _sh_probe(bash_prefix: list[str]) -> set[str]:
    key = tuple(bash_prefix)
    cache = _sh_probe.__dict__.setdefault("_c", {})
    if key in cache:
        return cache[key]
    probe = (
        "bwrap --unshare-all --ro-bind / / --dev /dev --tmpfs /tmp true 2>/dev/null && echo bwrap; "
        "unshare -rn true 2>/dev/null && echo unshare"
    )
    try:
        argv = [*bash_prefix, probe] if bash_prefix else ["/bin/bash", "-c", probe]
        out = subprocess.run(
            argv,
            capture_output=True,
            timeout=10,
            check=False,
        ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        out = ""
    tools = {t for t in ("bwrap", "unshare") if t in out.split()}
    if tools:
        # Never cache a failed probe: a transient failure would refuse every
        # later local spawn for the life of the process (remote runs never
        # notice: only net=False local work breaks, silently).
        cache[key] = tools
    return tools


def _sandbox_wrap(inner: str, work: str, *, net: bool | str, bash_prefix: list[str]) -> tuple[str, str]:
    if _SANDBOX_MODE == "off":
        return inner, "sandbox: disabled via TRIAGE_SANDBOX=off"
    if net == "full":
        # Narrow carve-out for strategies that must reach a fixed public host
        # (e.g. libc.rip) in the same connection as the target: skip the
        # loopback-only network namespace entirely rather than widen it for
        # every script.
        return inner, "sandbox: full network egress requested (unsandboxed)"
    tools = _sh_probe(bash_prefix)
    q = _sh_quote(work)
    if "bwrap" in tools and not net:
        cmd = (
            "bwrap --unshare-all --die-with-parent --new-session "
            f"--ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run "
            f"--bind {q} {q} --chdir {q} -- /bin/bash -c {_sh_quote(inner)}"
        )
        return cmd, "sandbox: bwrap (no network, ro-root, private /tmp)"
    if "unshare" in tools:
        lo = "ip link set lo up 2>/dev/null; " if net else ""
        msg = "sandbox: unshare (loopback-only island)" if net else "sandbox: unshare (no network)"
        return f"unshare -rn /bin/bash -c {_sh_quote(lo + inner)}", msg
    if _SANDBOX_MODE == "strict":
        return "", _SB_UNAVAILABLE
    return inner, _SB_FALLBACK


def _prepare_loader(path: Path) -> str | None:
    directory = path.parent.resolve()
    for zpath in directory.glob("*-libs.zip"):
        with zipfile.ZipFile(zpath) as zf:
            for member in zf.namelist():
                member_path = (directory / member).resolve()
                if member_path != directory and directory not in member_path.parents:
                    raise ValueError(f"unsafe zip entry in {zpath.name}: {member!r}")
            zf.extractall(directory)
    loaders = sorted(directory.glob("ld-linux*.so.*"))
    return loaders[0].name if loaders else None


def _is_safe_host(host: str) -> bool:
    try:
        for *_rest, sockaddr in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(sockaddr[0])
            if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
        return True
    except (OSError, ValueError):
        return False


def find_remote(path: Path) -> tuple[str, int] | None:
    desc = path.parent / "description.md"
    if not desc.is_file():
        return None
    m = re.search(r"\bnc\s+([\w.-]+)\s+(\d+)\b", desc.read_text(encoding="utf-8", errors="ignore"))
    if not m or not _is_safe_host(m.group(1)):
        return None
    return m.group(1), int(m.group(2))


def run_remote(host: str, port: int, *, stdin: bytes = b"", timeout: float = 15.0) -> ProcResult:
    start = time.time()
    addr = f"{host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=min(10.0, timeout)) as sock:
            sock.settimeout(timeout)
            if stdin:
                sock.sendall(stdin)
            chunks: list[bytes] = []
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except TimeoutError:
                pass
        return ProcResult(0, b"".join(chunks), b"", False, time.time() - start, addr, note=f"remote {addr}")
    except OSError as exc:
        return ProcResult(
            None,
            b"",
            str(exc).encode(),
            False,
            time.time() - start,
            addr,
            runnable=False,
            note=f"remote {addr} unreachable: {exc}",
        )


def run_target(
    path: str | Path,
    *,
    stdin: bytes = b"",
    argv: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
    cwd: str | Path | None = None,
    net: bool = False,
    cancel: threading.Event | None = None,
) -> ProcResult:
    path = Path(path).resolve()
    kind = target_kind(path)
    arg_str = " ".join(_sh_quote(a) for a in argv)
    env_prefix = "".join(f"{k}={_sh_quote(v)} " for k, v in (env or {}).items())

    if kind == "elf":
        if not argv and not env:
            remote = find_remote(path)
            if remote:
                res = run_remote(*remote, stdin=stdin, timeout=timeout)
                if res.runnable:
                    return res
        loader = _prepare_loader(path)
        if not _on_linux():
            return ProcResult(None, b"", b"no ELF runtime (this build requires Linux)", False, 0.0, "", runnable=False)
        work = str(cwd) if cwd else str(path.parent)
        if loader:
            exe = (
                f"./{_sh_quote(loader)} --library-path {_sh_quote(str(path.parent))} ./{_sh_quote(path.name)} {arg_str}"
            )
            chmod_stmt = f"chmod +x ./{_sh_quote(path.name)} ./{_sh_quote(loader)} 2>/dev/null; "
        else:
            exe = f"./{_sh_quote(path.name)} {arg_str}"
            chmod_stmt = ""
        inner = f"cd {_sh_quote(work)} && {chmod_stmt}exec {env_prefix}{exe}"
        cmd, note = _sandbox_wrap(inner, work, net=net, bash_prefix=["/bin/bash", "-c"])
        if not cmd:
            return ProcResult(None, b"", note.encode(), False, 0.0, "", runnable=False, note=note)
        res = _popen(["/bin/bash", "-c", cmd], stdin, timeout, cancel=cancel)
        res.note = note
        return res

    if kind == "pe":
        runner = shutil.which("wine")
        if runner:
            return _popen([runner, str(path), *argv], stdin, timeout, cancel=cancel)
        return ProcResult(None, b"", b"no PE runtime (install wine)", False, 0.0, "", runnable=False)

    return ProcResult(None, b"", f"unknown target format: {path}".encode(), False, 0.0, "", runnable=False)


def run_script(
    src: str,
    *,
    python: str | None = None,
    timeout: float = 60.0,
    stdin: bytes = b"",
    env: dict[str, str] | None = None,
    net: bool | str = True,
    server_cmd: str | None = None,
    server_port: int | None = None,
    cancel: threading.Event | None = None,
) -> ProcResult:
    src = "# -*- coding: utf-8 -*-\n" + src
    merged_env: dict[str, str] = {**_SYNTHETIC_ENV, **(env or {})}
    env_pairs = [f"{k}={_sh_quote(v)}" for k, v in merged_env.items()]
    heredoc = "__TRIAGE_SOLVER_EOF__"

    server_prefix, server_suffix = "", ""
    if server_cmd:
        wait = (
            f"for _i in $(seq 1 25); do (exec 3<>/dev/tcp/127.0.0.1/{server_port}) 2>/dev/null "
            "&& exec 3<&- 3>&- && break; sleep 0.2; done; "
            if server_port
            else "sleep 1; "
        )
        server_prefix = f"({server_cmd}) >/dev/null 2>&1 & SERVER_PID=$!; {wait}"
        server_suffix = "kill $SERVER_PID 2>/dev/null || true"

    if not _on_linux():
        refusal = "no python runtime for solver scripts (this build requires Linux)"
        return ProcResult(None, b"", refusal.encode(), False, 0.0, "", runnable=False)
    interp = python or sys.executable
    base = (
        server_prefix
        + " ".join(env_pairs)
        + (" " if env_pairs else "")
        + f"{interp} - <<'{heredoc}'\n{src}\n{heredoc}\n"
        + server_suffix
    )
    cmd, note = _sandbox_wrap(base, os.getcwd(), net=net, bash_prefix=["/bin/bash", "-c"])
    if not cmd:
        return ProcResult(None, b"", note.encode(), False, 0.0, "", runnable=False, note=note)
    res = _popen(["/bin/bash", "-c", cmd], stdin, timeout, cancel=cancel)
    res.note = note
    return res


def _is_loader_or_libc_name(name: str) -> bool:
    """True for candidate file names that are dynamic loaders / libc / shared-library
    ELFs rather than the service executable. .so files are valid ELF and the manifest
    lists them first under checker/, so first-ELF-wins mispicked 7 of 8 runnable pwn rows
    (a libc or the loader itself) while the serve probe still passed - confidently wrong."""
    return name.startswith("ld-linux") or name == "ld.so" or name.startswith("libc.so") or ".so" in name


def locate_service_binary(challenge_dir: str | Path, entry: dict) -> str | None:
    challenge_dir = Path(challenge_dir)
    for prefix in ("checker/", "src/build/", "src/bin/"):
        for file_entry in entry.get("files") or []:
            rel = file_entry.get("path", "")
            if rel.startswith(prefix):
                if _is_loader_or_libc_name(Path(rel).name):
                    continue  # skip before the ELF stat so a skipped name never even stats
                candidate = challenge_dir / rel
                if target_kind(candidate) == "elf":
                    return str(candidate)
    return None


def _first_elf_in(directory: Path) -> str | None:
    if not directory.is_dir():
        return None
    for candidate in sorted(directory.iterdir()):
        if candidate.is_file() and target_kind(candidate) == "elf":
            return str(candidate)
    return None


def _first_elf_in_filtered(directory: Path) -> str | None:
    """Like _first_elf_in, but loader/libc support files (ld-linux*, libc.so*)
    never qualify as the served binary."""
    if not directory.is_dir():
        return None
    for candidate in sorted(directory.iterdir()):
        if not candidate.is_file() or target_kind(candidate) != "elf":
            continue
        if _is_loader_or_libc_name(candidate.name):
            continue
        return str(candidate)
    return None


def stage_serve_tree(
    binary_path: str | Path,
    *,
    ld_path: str | Path | None = None,
    libdirs: list[str | Path] | None = None,
) -> dict | None:
    """Copy the served binary plus its bundled loader/libc files into an
    executable tmp workdir. Staging is unconditional: the corpus may carry
    loader files without exec bits and the serve must not depend on the
    source tree's permissions. Returns {"binary", "ld", "libdirs", "workdir"}
    with the staged paths ("libc" alongside "libdirs" when a libc.so* was
    staged), or None when the binary cannot be copied."""
    bp = Path(binary_path)
    try:
        bp.stat()
    except OSError:
        return None
    workdir = tmpstore.make_workdir("triage-serve-")
    dest = workdir / bp.name
    try:
        shutil.copyfile(bp, dest)
        dest.chmod(0o755)
    except OSError:
        return None
    staged = {"binary": str(dest), "ld": None, "libdirs": None, "workdir": str(workdir)}
    if ld_path is not None:
        try:
            ld_dest = workdir / Path(ld_path).name
            shutil.copyfile(ld_path, ld_dest)
            ld_dest.chmod(0o755)
            staged["ld"] = str(ld_dest)
        except OSError:
            staged["ld"] = None
            return staged
    if libdirs:
        lib_root = workdir / "lib"
        libc_name = None
        try:
            lib_root.mkdir()
            for d in libdirs:
                for f in sorted(Path(d).iterdir()):
                    if not f.is_file():
                        continue
                    t = lib_root / f.name
                    shutil.copyfile(f, t)
                    t.chmod(0o755)
                    if libc_name is None and f.name.startswith("libc.so"):
                        libc_name = f.name
        except OSError:
            return staged
        staged["libdirs"] = [str(lib_root)]
        staged["libc"] = str(lib_root / libc_name) if libc_name else None
    return staged


def build_service_binary(
    challenge_dir: str | Path,
    entry: dict,
    *,
    timeout: float = 120.0,
    cancel: threading.Event | None = None,
) -> str | None:
    challenge_dir = Path(challenge_dir)
    src_dir = challenge_dir / "src"

    if not _on_linux():
        return None

    # An existing usable ELF in the source tree beats a make run: several
    # challenge sources ship only the compiled artifact (their Makefile
    # references sources the corpus does not carry, or there is no Makefile at
    # all), so discovery must not gate on the make prerequisites.
    # `dist` holds shipped third-party runtimes (JS engines, emulator kits),
    # not the challenge service; loader/libc names are support files, never the
    # served target.
    build_dirs = [challenge_dir / "checker", src_dir / "build", src_dir]
    if src_dir.is_dir():
        build_dirs.extend(sorted(d for d in src_dir.iterdir() if d.is_dir() and d.name != "dist"))
    for directory in build_dirs:
        found = _first_elf_in_filtered(directory)
        if found:
            return found

    if not (src_dir / "Makefile").is_file():
        return None

    work = str(src_dir)
    inner = f"make -C {_sh_quote(work)} CC=gcc"
    cmd, _note = _sandbox_wrap(inner, work, net=False, bash_prefix=["/bin/bash", "-c"])
    if not cmd:
        return None
    res = _popen(["/bin/bash", "-c", cmd], b"", timeout, cancel=cancel)
    if res.returncode != 0:
        return None

    for directory in build_dirs:
        found = _first_elf_in(directory)
        if found:
            return found
    return None


def provide_service_binary(challenge_dir: str | Path, entry: dict) -> str | None:
    found = locate_service_binary(challenge_dir, entry)
    if found is not None:
        return found
    return build_service_binary(challenge_dir, entry)


def synthesize_flag(template: str) -> str | None:
    if "[random 8]" not in template:
        return None
    return template.replace("[random 8]", secrets.token_hex(4))


_SYNTHETIC_ENV: dict[str, str] = {}


def arm_synthetic_env(values: dict[str, str]) -> None:
    _SYNTHETIC_ENV.clear()
    _SYNTHETIC_ENV.update(values)


def disarm_synthetic_env() -> None:
    _SYNTHETIC_ENV.clear()


_FLAG_FILE_NAMES = ("flag", "flag.txt")


def stage_dummy_flag(binary_path: str | Path, *, force: bool = False) -> Path | None:
    """Copy the target into a throwaway workdir pre-seeded with dummy `flag` and
    `flag.txt` files (and arm a synthetic FLAG env var when the binary references
    one), so local strategies that pop a shell or read the flag file can finish
    without the real challenge service. Returns the workdir, or None when the
    target does not want a flag artifact or one already sits next to it. With
    force=True the artifact-wanting heuristic is skipped (callers that know the
    target opens a flag file by name supplied at exploit time)."""
    p = Path(binary_path)
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if raw[:4] != b"\x7fELF":
        return None
    if not force and any((p.parent / n).exists() for n in _FLAG_FILE_NAMES):
        return None
    if not force:
        wants_file = any(
            re.search(rb"[\x00\"'( ]" + re.escape(n.encode()) + rb"(?=[\x00\"',/ ])", raw) for n in _FLAG_FILE_NAMES
        )
        wants_env = re.search(rb"(?<![A-Za-z])FLAG(?![A-Za-z])", raw) is not None
        if not wants_file and not wants_env:
            return None
    else:
        wants_env = re.search(rb"(?<![A-Za-z])FLAG(?![A-Za-z])", raw) is not None
    value = synthesize_flag("flag{[random 8]}") or "flag{dummy_staged}"
    workdir = tmpstore.make_workdir("triage-flagstage-")
    dest = workdir / p.name
    shutil.copyfile(p, dest)
    try:
        dest.chmod(0o755)
    except OSError:
        pass
    for n in _FLAG_FILE_NAMES:
        (workdir / n).write_text(value + "\n", encoding="utf-8")
    if wants_env:
        arm_synthetic_env({"FLAG": value})
    return workdir


_BUNDLED_SCAN_DIRS: tuple[str, ...] = ("src/libs", "src/glibc", "src/lib", "src", "checker")


def _resolve_bundled_pair(challenge_dir: str | Path) -> dict | None:
    """The one executor-side bundled libc/ld resolver. Scans the fixed dir
    order (src/libs, src/glibc, src/lib, src, checker) and returns the first dir
    holding both an ld candidate (ld-linux* / ld.so) and a libc candidate (libc.so*)
    as the pair, plus every scanned dir containing *.so files as libdirs (pair dir
    first, deduped in scan order). Deterministic: fixed scan order, sorted iteration.
    Returns None when no dir holds both."""
    challenge_dir = Path(challenge_dir)
    pair: tuple[Path, Path, Path] | None = None
    so_dirs: list[Path] = []
    for rel in _BUNDLED_SCAN_DIRS:
        directory = challenge_dir / rel
        if not directory.is_dir():
            continue
        files = [p for p in sorted(directory.iterdir()) if p.is_file()]
        libc = next((p for p in files if p.name.startswith("libc.so")), None)
        ld = next((p for p in files if p.name.startswith("ld-linux") or p.name == "ld.so"), None)
        if any(".so" in p.name for p in files):
            so_dirs.append(directory)
        if pair is None and libc is not None and ld is not None:
            pair = (libc, ld, directory)
    if pair is None:
        return None
    libc, ld, pair_dir = pair
    libdirs = [pair_dir] + [d for d in so_dirs if d != pair_dir]
    return {
        "libc": str(libc.resolve()),
        "ld": str(ld.resolve()),
        "libdirs": [str(d.resolve()) for d in libdirs],
    }


_NO_ASLR_PREFIX = "setarch $(uname -m) -R"


def build_server_cmd(binary_path: str | Path, flag_value: str, port: int, *, workdir: str | Path | None = None) -> str:
    """Serve the target through socat's SHELL span with ASLR disabled, so the
    per-connection process layout (PIE load base, libc base) is deterministic
    and the harness can measure it once (measure_serve_bases) instead of every
    strategy leaking for it. Same span/quoting discipline as
    build_bundled_server_cmd (live-verified there)."""
    chdir = f",chdir={Path(workdir).resolve()!s}" if workdir else ""
    inner = f"exec {_NO_ASLR_PREFIX} {_sh_quote(str(Path(binary_path).resolve()))}"
    return f'FLAG={_sh_quote(flag_value)} socat TCP-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork SHELL:"{inner}"{chdir}'


def build_bundled_server_cmd(
    binary_path: str | Path,
    ld_path: str | Path,
    libdirs: list[str | Path],
    flag_value: str,
    port: int,
    *,
    workdir: str | Path | None = None,
) -> str:
    """The loader-wrapped serve command. On this host's socat
    1.8.0.0 the EXEC address splits at spaces (the "EXEC does not split
    arguments" assumption is wrong), while the SHELL address takes the REST of the
    spec as one /bin/sh -c command - so the bundled-loader invocation rides in a
    plain double-quoted SHELL span: the surrounding bash layer strips the double
    quotes (keeping the span one word) and socat hands the remainder - with the
    sh-level single-quoted path fragments intact - to /bin/sh -c. (The
    `/bin/sh -c` EXEC wrapper died silently on this build: socat split its
    `'\''`-quoted -c payload at the spaces with the quote chars still attached,
    and sh aborted on the unterminated quote - live-verified.) Every path
    fragment is resolved to an absolute path and _sh_quote'd at the sh level; the
    --library-path components are the colon-joined libdirs and MUST
    come out absolute - a relative path silently binds the system libc."""
    chdir = f",chdir={Path(workdir).resolve()!s}" if workdir else ""
    libs = ":".join(str(Path(d).resolve()) for d in libdirs)
    inner = (
        f"exec {_NO_ASLR_PREFIX} {_sh_quote(str(Path(ld_path).resolve()))} --library-path {_sh_quote(libs)} "
        f"{_sh_quote(str(Path(binary_path).resolve()))}"
    )
    return f'FLAG={_sh_quote(flag_value)} socat TCP-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork SHELL:"{inner}"{chdir}'


def measure_serve_bases(
    binary_path: str | Path,
    *,
    ld_path: str | Path | None = None,
    libdirs: list[str | Path] | None = None,
    timeout: float = 3.0,
) -> dict | None:
    """Launch the exact inner command the socat serve uses (same no-ASLR
    prefix, same loader wrapping), read the live process's maps for the binary
    load base and the linked libc base, then kill it. The bases are stable
    across connections because the serve builders disable ASLR, so one
    measurement stands for every connection the exploit strategies make.
    Returns {"bin_base", "libc_base", "libc_path"} (any entry None when not
    found), or None on non-Linux hosts or any launch/read failure - callers
    must treat None as "no measured bases" and fall back to leak-driven
    behavior. stdin is held open (never written) so stdin-blocking services
    stay alive for the whole read window."""
    if platform.system() != "Linux":
        return None
    bin_abs = str(Path(binary_path).resolve())
    parts = "exec " + _NO_ASLR_PREFIX + " "
    if ld_path is not None:
        parts += _sh_quote(str(Path(ld_path).resolve())) + " --library-path "
        parts += _sh_quote(":".join(str(Path(d).resolve()) for d in (libdirs or []))) + " "
    parts += _sh_quote(bin_abs)
    try:
        proc = subprocess.Popen(
            ["/bin/bash", "-c", parts],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, FileNotFoundError):
        return None
    deadline = time.monotonic() + max(0.5, timeout)
    bin_base = None
    libc_base = None
    libc_path = None
    try:
        maps_path = f"/proc/{proc.pid}/maps"
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                text = Path(maps_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                time.sleep(0.05)
                continue
            for line in text.splitlines():
                fields = line.split()
                if len(fields) < 6:
                    continue
                path_field = fields[5]
                start_str = fields[0].split("-", 1)[0]
                if bin_base is None and path_field == bin_abs:
                    bin_base = int(start_str, 16)
                if libc_base is None and path_field.rsplit("/", 1)[-1].startswith("libc.so"):
                    libc_base = int(start_str, 16)
                    libc_path = path_field
            if bin_base is not None and (libc_base is not None or ld_path is None):
                break
            time.sleep(0.05)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    if bin_base is None and libc_base is None:
        return None
    return {"bin_base": bin_base, "libc_base": libc_base, "libc_path": libc_path}


_SHT_NOTE = 7
_NT_GNU_BUILD_ID = 3


def _elf_build_id(data: bytes) -> str | None:
    """Read the GNU NT_GNU_BUILD_ID note from raw ELF64 bytes by walking the section
    headers with struct (no external dependency). Returns the hex build-id, or None
    when absent/unparseable."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    if data[4] != 2:  # ELFCLASS64 only
        return None
    endian = "<" if data[5] == 1 else ">"
    (e_shoff,) = struct.unpack_from(endian + "Q", data, 0x28)
    e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 0x3A)
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (sh_type,) = struct.unpack_from(endian + "I", data, off + 4)
        if sh_type != _SHT_NOTE:
            continue
        sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, off + 0x18)
        note = data[sh_offset : sh_offset + sh_size]
        pos = 0
        while pos + 12 <= len(note):
            namesz, descsz, ntype = struct.unpack_from(endian + "III", note, pos)
            pos += 12
            name = note[pos : pos + namesz]
            pos += (namesz + 3) & ~3
            desc = note[pos : pos + descsz]
            pos += (descsz + 3) & ~3
            if name.rstrip(b"\x00") == b"GNU" and ntype == _NT_GNU_BUILD_ID and descsz > 0:
                return desc.hex()
    return None


def bundled_libc_identity(libc_path: str | Path) -> str:
    """Human-readable identity of a bundled libc file:
    '<basename> (build-id <first 12 hex chars of .note.gnu.build-id>)', falling back to
    the bare basename when the note section is absent or any parse failure occurs.
    Pure function; no external dependency (no pwntools)."""
    name = Path(libc_path).name
    try:
        build_id = _elf_build_id(Path(libc_path).read_bytes())
    except Exception:
        return name
    if not build_id:
        return name
    return f"{name} (build-id {build_id[:12]})"


def build_direct_server_cmd(binary_path: str | Path, flag_value: str) -> str:
    return f"FLAG={_sh_quote(flag_value)} exec {_sh_quote(str(Path(binary_path).resolve()))}"


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def prepare_local_sim_workdir(flag_value: str) -> Path:
    """A throwaway directory containing a `flag` file, for simulating a CTF
    service locally when the real remote is offline/unreachable: covers both
    the FLAG env var convention (strat_uaf) and the `cat flag*` shell
    convention (strat_ret2win/strat_ret2libc) with the same synthetic value."""
    workdir = tmpstore.make_workdir("triage-localsim-")
    (workdir / "flag").write_text(flag_value, encoding="utf-8")
    return workdir


def serve_service(binary_path: str | Path, flag_value: str, exploit_script: str, port: int) -> ProcResult:
    return run_script(
        exploit_script,
        net=True,
        server_cmd=build_server_cmd(binary_path, flag_value, port),
        server_port=port,
    )


def _sh_quote(s: str) -> str:
    if s and re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", s):
        return s
    return "'" + s.replace("'", "'\\''") + "'"
