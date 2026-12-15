from __future__ import annotations

import pathlib

import pytest

from triage_web import loader, pcap_tshark
from triage_web.autopwn import runner
from triage_web.autopwn.strat_static_strings import solve_static_strings

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"


def test_get_needed_libraries_caches_the_first_scan() -> None:
    ldr = loader.BinaryLoader(str(SAMPLES / "elf64_crackme"))
    try:
        first = ldr.get_needed_libraries()
        second = ldr.get_needed_libraries()
        assert second == first
    finally:
        ldr.close()


def test_get_needed_libraries_reads_pe_imports() -> None:
    ldr = loader.BinaryLoader(str(SAMPLES / "pe64_hello.exe"))
    try:
        needed = ldr.get_needed_libraries()
    finally:
        ldr.close()
    assert needed and any("KERNEL32" in n.upper() for n in needed)


def test_get_needed_libraries_falls_back_to_pe_directory_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    ldr = loader.BinaryLoader(str(SAMPLES / "pe64_hello.exe"))
    try:
        monkeypatch.setattr(ldr, "_lief_bin", None)
        monkeypatch.setattr(
            ldr,
            "_pe",
            SimpleNamespace(DIRECTORY_ENTRY_IMPORT=[SimpleNamespace(dll=b"KERNEL32.dll")]),
        )
        monkeypatch.setattr(ldr, "_needed_cache", None)
        needed = ldr.get_needed_libraries()
    finally:
        ldr.close()
    assert needed == ["KERNEL32.dll"]


def test_solve_static_strings_reports_an_unreadable_path() -> None:
    res = solve_static_strings(str(SAMPLES))
    assert not res.ok and "unreadable" in res.reason


def test_stage_dummy_flag_survives_a_chmod_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "pathlib.Path.chmod",
        lambda self, mode: (_ for _ in ()).throw(OSError(1, "no chmod")),
    )
    out = runner.stage_dummy_flag(str(SAMPLES / "keycheck"), force=True)
    assert out is not None


def test_run_script_waits_for_and_kills_the_local_service() -> None:
    proc = runner.run_script("print('ok')", timeout=25, server_cmd="echo srv-ready", server_port=19877)
    assert proc.returncode == 0 and "ok" in proc.stdout.decode()


def test_tshark_run_wraps_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):
        raise OSError(2, "gone")

    monkeypatch.setattr(pcap_tshark.subprocess, "run", boom)
    with pytest.raises(pcap_tshark.TsharkError, match="could not run"):
        pcap_tshark._run(["definitely-missing-tool", "-v"])


def test_convert_rejects_an_oversized_conversion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_tshark, "_require", lambda name: "editcap")
    monkeypatch.setattr(pcap_tshark, "_run", lambda args: ("", True))
    monkeypatch.setattr(pcap_tshark.os.path, "getsize", lambda p: 10**9)
    with pytest.raises(pcap_tshark.TsharkError, match="size limit"):
        pcap_tshark.convert(b"whatever")
