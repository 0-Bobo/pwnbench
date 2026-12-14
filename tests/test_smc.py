from __future__ import annotations

import ast
import base64
import json
import platform
import subprocess
from pathlib import Path

import pytest

from triage_web import autopwn as ap
from triage_web import tmpstore
from triage_web.autopwn import runner, smc_dump, strat_smc

FLAG = "flag{dyn_dump0}"
PAYLEN = 96
KEY = 0x5B

C_SOURCE = r"""
#define PAYLEN 96
void payload(void);
void payload(void) {
    volatile long a = 0x1122334455667788UL;
    volatile long b = 0x99aabbccddeeff01UL;
    volatile long c = 0x0102030405060708UL;
    volatile long d = 0xf1f2f3f4f5f6f7f8UL;
    volatile long e = 0x1a2b3c4d5e6f7081UL;
    volatile long f = 0x81706f5e4d3c2b1aUL;
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    (void)e;
    (void)f;
    __asm__ volatile("jmp 2f; .ascii \"flag{dyn_dump0}\";\n2:");
}
void main(void) {
    unsigned char *p = (unsigned char *)(void *)&payload;
    for (int i = 0; i < PAYLEN; i++) {
        p[i] ^= (unsigned char)(0x5B + i);
    }
    if (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xE5) {
        payload();
    }
}
void _start(void) {
    main();
    __asm__ volatile("mov $60, %rax; xor %edi, %edi; syscall");
    __builtin_unreachable();
}
"""

_GCC: bool | None = None


def _gcc_available() -> bool:
    global _GCC
    if _GCC is None:
        try:
            res = subprocess.run(["gcc", "--version"], capture_output=True, timeout=15)
            _GCC = res.returncode == 0
        except OSError:
            _GCC = False
    return _GCC


def _mini_elf(size: int = 0x200, load_vaddr: int = 0x400000, load_off: int = 0) -> bytes:
    raw = bytearray(size)
    raw[0:4] = b"\x7fELF"
    raw[4] = 2
    raw[0x20:0x28] = (0x40).to_bytes(8, "little")
    raw[0x36:0x38] = (0x38).to_bytes(2, "little")
    raw[0x38:0x3A] = (1).to_bytes(2, "little")
    phdr = (
        (1).to_bytes(4, "little")
        + (5).to_bytes(4, "little")
        + (load_off).to_bytes(8, "little")
        + (load_vaddr).to_bytes(8, "little")
        + (load_vaddr).to_bytes(8, "little")
        + (size - load_off).to_bytes(8, "little")
        + (size - load_off).to_bytes(8, "little")
        + (0x1000).to_bytes(8, "little")
    )
    raw[0x40 : 0x40 + len(phdr)] = phdr
    return bytes(raw)


def _sentinel_row(**fields: object) -> bytes:
    return (smc_dump.SENTINEL + json.dumps(fields) + "\n").encode()


class _FakeProc:
    def __init__(self, stdout: bytes = b"", returncode: int = 0):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = b""
        self.timed_out = False
        self.seconds = 0.0
        self.cmd = []
        self.runnable = True
        self.note = ""
        self.flags = []

    @property
    def text(self):
        return self.stdout.decode("utf-8", "replace")


def test_write_back_maps_the_dump_vaddr_through_pt_load():
    raw = _mini_elf()
    blob = b"\x90" * 16
    back = smc_dump.write_back(raw, 0x400010, blob)
    assert back is not None
    patched, off = back
    assert patched[:4] == b"\x7fELF"
    assert off == 0x10
    assert patched[0x10:0x20] == blob
    assert patched[0x20:0x200] == raw[0x20:0x200]


def test_write_back_rejects_a_vaddr_outside_every_load():
    assert smc_dump.write_back(_mini_elf(), 0x999000, b"\x90" * 4) is None


def test_dump_driver_template_renders_valid_python_with_pinned_literals():
    rendered = smc_dump.DUMP_DRIVER_TEMPLATE.format(
        sentinel=smc_dump.SENTINEL,
        target="/mnt/c/x/fix_g",
        first_v=0x400000,
        delta_v=0x1136,
        delta_s=0x1120,
        length=96,
    )
    ast.parse(rendered)
    for pin in ("@@DUMP@@", "starti", "tbreak *", "read_memory", "/proc/", "base64", "/mnt/c/x/fix_g"):
        assert pin in rendered
    assert "DELTA_S = 4384" in rendered
    assert "DELTA_V = 4406" in rendered
    assert "LENGTH = 96" in rendered


@pytest.mark.skipif(platform.system() != "Linux", reason="sandbox tools are Linux-only")
def test_build_dump_command_stages_the_driver_and_wraps_the_sandbox(tmp_path):
    target = tmp_path / "fix_g"
    target.write_bytes(b"MZfake")
    cmd, staged, note = smc_dump.build_dump_command(
        target, tmp_path, stop_delta=0x1120, region_delta=0x1136, length=96, first_vaddr=0x400000
    )
    assert staged == tmp_path / "driver.py" and staged.exists()
    assert "sandbox: bwrap" in note or "sandbox: unshare" in note
    assert "-batch -nx" in cmd
    assert "--args ./fix_g" in cmd
    assert "source driver.py" in cmd


def test_parse_dump_output_ignores_chatter_and_decodes_the_sentinel_row():
    out = (
        b"GNU gdb (Ubuntu 13.3) 13.3\n"
        b"Breakpoint 1 at 0x401120\n"
        + _sentinel_row(vaddr=4194304, data="AAEC")
        + b"[Inferior 1 (process 123) exited normally]\n"
    )
    row = smc_dump.parse_dump_output(out)
    assert row["vaddr"] == 4194304 and row["data"] == "AAEC"
    assert smc_dump.parse_dump_output(b"nothing useful\n") == {}


def test_dump_dynamic_reports_missing_gdb_cleanly(tmp_path):
    target = tmp_path / "fix_g"
    target.write_bytes(_mini_elf())
    monkey_gdb = pytest.MonkeyPatch()
    monkey_gdb.setattr(smc_dump, "gdb_available", lambda: False)
    try:
        r = smc_dump.dump_dynamic(str(target), region=(0x400010, 16), chain=False)
    finally:
        monkey_gdb.undo()
    assert not r.ok
    assert "gdb unavailable" in r.reason


def test_dump_dynamic_maps_a_gdb_error_row_to_a_failed_result(tmp_path, monkeypatch):
    target = tmp_path / "fix_g"
    target.write_bytes(_mini_elf())
    monkeypatch.setattr(smc_dump, "gdb_available", lambda: True)
    seen = {}

    def fake_popen(cmd, stdin, timeout):
        seen["cmd"] = cmd
        seen["stdin"] = stdin
        return _FakeProc(stdout=_sentinel_row(error="read: nope"))

    monkeypatch.setattr(smc_dump.runner, "_popen", fake_popen)
    r = smc_dump.dump_dynamic(str(target), region=(0x400010, 16), chain=False, stdin=b"")
    assert not r.ok
    assert "read: nope" in r.reason
    assert seen["stdin"] == b""


def test_dump_dynamic_pins_deltas_to_the_page_aligned_load_base(tmp_path, monkeypatch):
    target = tmp_path / "fix_g"
    target.write_bytes(_mini_elf(load_vaddr=0x400120, load_off=0x120))
    monkeypatch.setattr(smc_dump, "gdb_available", lambda: True)
    seen = {}

    def fake_popen(cmd, stdin, timeout):
        driver = sorted(tmpstore.root().glob("triage_smc_dump_*/driver.py"), key=lambda p: p.stat().st_mtime)[-1]
        seen["driver"] = driver.read_text(encoding="utf-8")
        return _FakeProc(stdout=_sentinel_row(vaddr=0x400130, data=base64.b64encode(b"\x90" * 16).decode()))

    monkeypatch.setattr(smc_dump.runner, "_popen", fake_popen)
    r = smc_dump.dump_dynamic(str(target), region=(0x400130, 16), chain=False)
    assert r.ok, r.reason + str(r.log)
    assert "FIRST_V = 4194304" in seen["driver"]
    assert "DELTA_V = 304" in seen["driver"]
    assert "DELTA_S = 304" in seen["driver"]


def test_dump_dynamic_writes_the_patched_image_next_to_the_copied_target(tmp_path, monkeypatch):
    target = tmp_path / "fix_g"
    raw = _mini_elf()
    target.write_bytes(raw)
    blob = b"\x55\x48\x89\xe5" + b"\x90" * 12
    monkeypatch.setattr(smc_dump, "gdb_available", lambda: True)
    monkeypatch.setattr(
        smc_dump.runner,
        "_popen",
        lambda cmd, stdin, timeout: _FakeProc(
            stdout=_sentinel_row(vaddr=0x400010, data=base64.b64encode(blob).decode())
        ),
    )
    r = smc_dump.dump_dynamic(str(target), region=(0x400010, 16), chain=False)
    assert r.ok, r.reason + str(r.log)
    assert r.transform == "dynamic-dump"
    assert r.dump_path and Path(r.dump_path).exists()
    assert tmpstore.root() in Path(r.dump_path).parents
    dumped = Path(r.dump_path).read_bytes()
    assert dumped[:4] == b"\x7fELF"
    assert dumped[0x10:0x20] == blob
    assert dumped[0x20:0x200] == raw[0x20:0x200]


def test_dump_dynamic_reports_a_short_read(tmp_path, monkeypatch):
    target = tmp_path / "fix_g"
    target.write_bytes(_mini_elf())
    monkeypatch.setattr(smc_dump, "gdb_available", lambda: True)
    monkeypatch.setattr(
        smc_dump.runner,
        "_popen",
        lambda cmd, stdin, timeout: _FakeProc(
            stdout=_sentinel_row(vaddr=0x400010, data=base64.b64encode(b"\x90" * 4).decode())
        ),
    )
    r = smc_dump.dump_dynamic(str(target), region=(0x400010, 16), chain=False)
    assert not r.ok
    assert "short read" in r.reason


def test_find_call_into_resolves_the_rel32_call_site():
    raw = bytearray(_mini_elf(0x400))
    base = 0x400000
    call_site = 0x100
    target = 0x180
    rel = target - (base + call_site + 5)
    raw[call_site] = 0xE8
    raw[call_site + 1 : call_site + 5] = rel.to_bytes(4, "little", signed=True)
    assert smc_dump._find_call_into(bytes(raw), target) == base + call_site
    assert smc_dump._find_call_into(_mini_elf(), 0x400180) is None


def test_solve_smc_falls_back_to_dynamic_dump_only_when_opted_in(monkeypatch, vuln_samples):
    calls = []

    def fake_dump(path, **kw):
        calls.append((path, kw))
        return strat_smc.SmcResult(True, flag="flag{dyn}", transform="dynamic-dump", dump_path="dump.elf", log=["dyn"])

    monkeypatch.setattr(smc_dump, "dump_dynamic", fake_dump)
    path = str(vuln_samples["vuln_rwx"])

    r = strat_smc.solve_smc(path, timeout=30)
    assert calls == []
    assert not r.ok and r.transform == "identity"

    r = strat_smc.solve_smc(path, timeout=30, dynamic=True)
    assert len(calls) == 1
    assert calls[0][1]["region"][0] > 0x400000
    assert r.ok and r.flag == "flag{dyn}" and r.dump_path == "dump.elf"

    def failing_dump(path, **kw):
        calls.append((path, kw))
        return strat_smc.SmcResult(False, reason="gdb unavailable", transform="dynamic-dump")

    monkeypatch.setattr(smc_dump, "dump_dynamic", failing_dump)
    r = strat_smc.solve_smc(path, timeout=30, dynamic=True)
    assert not r.ok
    assert r.transform == "identity"
    assert "dynamic dump fallback failed" in "".join(r.log)


def test_smc_attempt_surfaces_the_dynamic_dump_path(monkeypatch, autopwn_samples):
    monkeypatch.setattr(
        strat_smc,
        "solve_smc",
        lambda *a, **k: strat_smc.SmcResult(True, flag="flag{dyn}", transform="dynamic-dump", dump_path="dump.elf"),
    )
    att = ap._run_strategy("smc", str(autopwn_samples["memflag"]), None, 30)
    assert att.ok and att.flag == "flag{dyn}"
    assert "[dynamic dump: dump.elf]" in att.detail
    assert att.script == "dump.elf"


def _compile_fixture(tmp_path: Path) -> Path:
    src = tmp_path / "smc_dyn.c"
    src.write_text(C_SOURCE, encoding="utf-8")
    out = tmp_path / "smc_dyn_g"
    res = subprocess.run(
        [
            "gcc",
            "-O0",
            "-no-pie",
            "-nostdlib",
            "-Wl,-N",
            "-fno-stack-protector",
            "-fcf-protection=none",
            "-o",
            str(out),
            str(src),
        ],
        cwd=tmp_path,
        capture_output=True,
        timeout=120,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    return out


def _payload_symbol(elf_path: Path) -> tuple[int, int]:
    from elftools.elf.elffile import ELFFile

    with open(elf_path, "rb") as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab")
        sym = next(s for s in symtab.iter_symbols() if s.name == "payload")
        return int(sym["st_value"]), int(sym["st_size"])


def _symbol_value(elf_path: Path, name: str) -> int:
    from elftools.elf.elffile import ELFFile

    with open(elf_path, "rb") as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab")
        sym = next(s for s in symtab.iter_symbols() if s.name == name)
        return int(sym["st_value"])


def _make_text_rwe(elf_path: Path) -> None:
    import struct

    raw = bytearray(elf_path.read_bytes())
    phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    phentsize = struct.unpack_from("<H", raw, 0x36)[0]
    phnum = struct.unpack_from("<H", raw, 0x38)[0]
    for i in range(phnum):
        base = phoff + i * phentsize
        ptype, flags = struct.unpack_from("<II", raw, base)
        if ptype == 1 and flags & 1:
            struct.pack_into("<I", raw, base + 4, 7)
    elf_path.write_bytes(bytes(raw))


def _encrypt_payload(elf_path: Path, vaddr: int, length: int) -> None:
    raw = bytearray(elf_path.read_bytes())
    off = None
    for p in strat_smc._phdrs(bytes(raw)):
        if p["type"] == 1 and p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
            off = p["offset"] + (vaddr - p["vaddr"])
            break
    assert off is not None
    for i in range(length):
        raw[off + i] ^= (KEY + i) & 0xFF
    elf_path.write_bytes(bytes(raw))


def _decoder_callsite(elf_path: Path, vaddr: int) -> int:
    raw = elf_path.read_bytes()
    sites = []
    for seg in strat_smc._phdrs(raw):
        if seg["type"] != 1 or not (seg["flags"] & 1):
            continue
        blob = raw[seg["offset"] : seg["offset"] + seg["filesz"]]
        for i in range(len(blob) - 5):
            if blob[i] not in (0xE8, 0xE9):
                continue
            rel = int.from_bytes(blob[i + 1 : i + 5], "little", signed=True)
            site = seg["vaddr"] + i
            if site + 5 + rel == vaddr and not vaddr <= site < vaddr + 0x100:
                sites.append(site)
    assert sites
    return sites[-1]


@pytest.mark.skipif(platform.system() != "Linux" or not _gcc_available(), reason="gcc unavailable")
def test_dynamic_dump_captures_the_runtime_decrypted_payload(tmp_path):
    built = _compile_fixture(tmp_path)
    vaddr, size = _payload_symbol(built)
    assert size >= PAYLEN
    assert _symbol_value(built, "main") >= vaddr + PAYLEN
    _make_text_rwe(built)
    _encrypt_payload(built, vaddr, PAYLEN)

    r = smc_dump.dump_dynamic(str(built), region=(vaddr, PAYLEN), chain=False, stop=_decoder_callsite(built, vaddr))
    assert r.ok, r.reason + " | " + " | ".join(r.log)
    assert r.transform == "dynamic-dump"
    assert r.dump_path and Path(r.dump_path).exists()
    assert not Path(r.dump_path).resolve().is_relative_to(Path(__file__).resolve().parent.parent)

    dumped = Path(r.dump_path).read_bytes()
    assert dumped[:4] == b"\x7fELF"
    assert FLAG.encode() in dumped
    assert r.flag == FLAG

    rr = runner.run_target(r.dump_path, timeout=30)
    assert rr.returncode == 0, rr.text
