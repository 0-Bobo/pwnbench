from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

from triage_web import tmpstore
from triage_web.autopwn import runner
from triage_web.autopwn.runner import _sandbox_wrap, _sh_quote, extract_flags
from triage_web.autopwn.strat_smc import (
    _DEFAULT_LOAD_BASE,
    _ELF_MAGIC,
    SmcResult,
    _decoder_region,
    _phdrs,
    _rwe_region,
    _score,
)
from triage_web.loader import BinaryLoader

SENTINEL = "@@DUMP@@"
_DRIVER_NAME = "driver.py"
_MAX_DUMP = 0x100000

DUMP_DRIVER_TEMPLATE = """\
import base64
import gdb
import json

SENTINEL = "{sentinel}"
TARGET = "{target}"
FIRST_V = {first_v}
DELTA_V = {delta_v}
DELTA_S = {delta_s}
LENGTH = {length}


def emit(payload):
    print(SENTINEL + json.dumps(payload), flush=True)


def _base():
    try:
        pid = gdb.selected_inferior().pid
    except Exception:
        return None
    try:
        with open("/proc/%d/maps" % pid, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 6 and parts[5] == TARGET:
                    return int(parts[0].split("-")[0], 16)
    except OSError:
        return None
    return None


def _addr(delta):
    base = _base()
    if base is not None:
        return base + delta
    return FIRST_V + delta


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    try:
        gdb.execute("starti")
    except gdb.error as exc:
        emit({{"error": f"starti: {{exc}}"}})
        return
    stop_addr = _addr(DELTA_S)
    try:
        gdb.execute("tbreak *%d" % stop_addr)
        report = gdb.execute("continue", to_string=True) or ""
        pc = int(gdb.selected_frame().pc())
    except gdb.error as exc:
        emit({{"error": f"stop: {{exc}}"}})
        return
    if pc != stop_addr:
        tail = report.strip().splitlines()[-1] if report.strip() else "no report"
        emit({{"error": f"decoder stop not reached (pc {{pc:#x}}): {{tail}}"}})
        return
    addr = _addr(DELTA_V)
    try:
        blob = bytes(gdb.selected_inferior().read_memory(addr, LENGTH))
    except Exception as exc:
        emit({{"error": f"read: {{exc}}"}})
        return
    emit({{"vaddr": addr, "data": base64.b64encode(blob).decode()}})


main()
"""


_BASH_PREFIX = ["/bin/bash", "-c"]


def gdb_available() -> bool:
    from triage_web.autopwn.tracer import gdb_probe

    return gdb_probe() != "missing"


def _find_call_into(raw: bytes, target: int) -> int | None:
    for seg in _phdrs(raw):
        if seg["type"] != 1 or not (seg["flags"] & 1):
            continue
        blob = raw[seg["offset"] : seg["offset"] + seg["filesz"]]
        for i in range(len(blob) - 5):
            if blob[i] not in (0xE8, 0xE9):
                continue
            rel = int.from_bytes(blob[i + 1 : i + 5], "little", signed=True)
            site = seg["vaddr"] + i
            if site + 5 + rel == target:
                return site
    return None


def write_back(raw: bytes, vaddr: int, blob: bytes) -> tuple[bytes, int] | None:
    for p in _phdrs(raw):
        if p["type"] != 1:
            continue
        if p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
            off = p["offset"] + (vaddr - p["vaddr"])
            if off < 0 or off + len(blob) > len(raw):
                return None
            out = bytearray(raw)
            out[off : off + len(blob)] = blob
            return bytes(out), off
    return None


def parse_dump_output(stdout: bytes) -> dict:
    for line in stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith(SENTINEL):
            continue
        try:
            row = json.loads(line[len(SENTINEL) :])
        except ValueError:
            continue
        if isinstance(row, dict):
            return row
    return {}


def build_dump_command(
    binary: Path,
    workdir: Path,
    *,
    stop_delta: int,
    region_delta: int,
    length: int,
    first_vaddr: int,
    net: bool = False,
) -> tuple[str, Path, str]:
    binary = Path(binary).resolve()
    workdir = Path(workdir).resolve()
    staged = workdir / _DRIVER_NAME
    staged.write_text(
        DUMP_DRIVER_TEMPLATE.format(
            sentinel=SENTINEL,
            target=str(binary),
            first_v=int(first_vaddr),
            delta_v=int(region_delta),
            delta_s=int(stop_delta),
            length=int(length),
        ),
        encoding="utf-8",
    )
    work = str(workdir)
    inner = (
        f"cd {_sh_quote(work)} && chmod +x {_sh_quote(str(binary))} 2>/dev/null; "
        f'exec gdb -batch -nx -iex "set debuginfod enabled off" -ex "source {_DRIVER_NAME}" '
        f"--args ./{_sh_quote(binary.name)}"
    )
    cmd, note = _sandbox_wrap(inner, work, net=net, bash_prefix=_BASH_PREFIX)
    return cmd, staged, note


def dump_dynamic(
    path: str,
    *,
    region: tuple[int, int] | None = None,
    stop: int | None = None,
    stdin: bytes = b"",
    timeout: float = 60.0,
    net: bool = False,
    chain: bool = True,
) -> SmcResult:
    log: list[str] = []
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return SmcResult(False, reason=f"dynamic dump: unreadable target: {exc}", log=log)
    if len(raw) < 64 or raw[:4] != _ELF_MAGIC or raw[4] != 2:
        return SmcResult(False, reason="dynamic dump: not an ELF64 image", log=log)
    if not gdb_available():
        return SmcResult(False, reason="dynamic dump: gdb unavailable", log=log)

    try:
        ldr = BinaryLoader(path)
        try:
            bits = ldr.get_info().get("bits", 64)
        finally:
            ldr.close()
    except Exception:
        bits = 64

    loads = [p for p in _phdrs(raw) if p["type"] == 1]
    if not loads:
        return SmcResult(False, reason="dynamic dump: no PT_LOAD segments", log=log)
    first_v = min(p["vaddr"] for p in loads) & ~0xFFF

    if region is None:
        try:
            ldr = BinaryLoader(path)
            try:
                hint = _decoder_region(raw) or _rwe_region(ldr)
            finally:
                ldr.close()
        except Exception:
            hint = None
        if hint is None:
            return SmcResult(
                False,
                reason="dynamic dump: no SMC region identified statically; pass region=(vaddr, length)",
                log=log,
            )
        vaddr = _DEFAULT_LOAD_BASE + hint[0]
        length = hint[1]
    else:
        vaddr, length = int(region[0]), int(region[1])

    if length <= 0 or length > _MAX_DUMP:
        return SmcResult(False, reason=f"dynamic dump: implausible region length {length:#x}", log=log)

    if stop is None:
        stop = _find_call_into(raw, vaddr)
        if stop is not None:
            log.append(f"call into region {vaddr:#x} found at {stop:#x}; dumping after the decoder returns")
        else:
            stop = vaddr
            log.append(f"no call into {vaddr:#x} found; falling back to a breakpoint at the region start")

    workdir = tmpstore.make_workdir("triage_smc_dump_")
    try:
        src = Path(path).resolve()
        work_bin = workdir / src.name
        shutil.copyfile(src, work_bin)
        cmd, _staged, note = build_dump_command(
            work_bin,
            workdir,
            stop_delta=stop - first_v,
            region_delta=vaddr - first_v,
            length=length,
            first_vaddr=first_v,
            net=net,
        )
        if not cmd:
            return SmcResult(False, reason=f"dynamic dump refused: {note}", log=log)
        log.append(note)
        res = runner._popen([*_BASH_PREFIX, cmd], stdin, timeout)
        row = parse_dump_output(res.stdout)
        if not row:
            tail = res.text.strip()[-200:]
            return SmcResult(
                False,
                reason=f"dynamic dump: gdb produced no dump (rc={res.returncode}) {tail}".strip(),
                log=log,
            )
        if "error" in row:
            return SmcResult(False, reason=f"dynamic dump: {row['error']}", log=log)
        try:
            blob = base64.b64decode(row.get("data", ""), validate=True)
        except Exception:
            return SmcResult(False, reason="dynamic dump: undecodable dump payload", log=log)
        if len(blob) != length:
            return SmcResult(False, reason=f"dynamic dump: short read ({len(blob)} of {length} bytes)", log=log)
        back = write_back(raw, vaddr, blob)
        if back is None:
            return SmcResult(False, reason=f"dynamic dump: vaddr {vaddr:#x} maps outside every PT_LOAD", log=log)
        patched, file_off = back
        dump_path = workdir / f"{src.name}.dump"
        dump_path.write_bytes(patched)
        try:
            dump_path.chmod(0o755)
        except OSError:
            pass
        r = SmcResult(
            ok=True,
            transform="dynamic-dump",
            region=(file_off, len(blob)),
            dump_path=str(dump_path),
            score=_score(blob, bits),
            log=log,
        )
        log.append(f"dumped {len(blob)} decrypted bytes @ {vaddr:#x} (stop {stop:#x}) -> {dump_path.name}")
        flags = extract_flags(patched)
        if flags:
            r.flag = flags[0]
            log.append(f"flag string in the dumped image: {flags[0]}")
            return r
        if chain:
            from triage_web.autopwn.strat_smc import _chain

            r.flag = _chain(str(dump_path), timeout, log)
        if not r.flag:
            r.reason = "dynamic dump captured the decrypted region; dumped image saved. Run emulate/keygen/angr on it"
        return r
    except BaseException:
        tmpstore.discard(str(workdir))
        raise
