"""Property tests for the serve-staging path: staging, base measurement, and
the socat command builders that strategies and the benchmark both ride on."""

from __future__ import annotations

import stat
import sys
from pathlib import Path

import pytest

from triage_web.autopwn.runner import (
    build_bundled_server_cmd,
    build_server_cmd,
    measure_serve_bases,
    stage_serve_tree,
)


def _make_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    src = tmp_path / "src"
    lib = src / "lib"
    lib.mkdir(parents=True)
    binary = src / "chall"
    binary.write_bytes(b"\x7fELF-fake")
    ld = lib / "ld-linux-x86-64.so.2"
    ld.write_bytes(b"\x7fELF-ld-fake")
    libc = lib / "libc.so.6"
    libc.write_bytes(b"\x7fELF-libc-fake")
    extra = lib / "libfoo.so"
    extra.write_bytes(b"elf-ish")
    return binary, ld, lib


def test_stage_copies_binary_ld_and_libdir_with_exec_bits(tmp_path: Path) -> None:
    binary, ld, lib = _make_tree(tmp_path)

    staged = stage_serve_tree(binary, ld_path=ld, libdirs=[lib])

    assert staged is not None
    workdir = Path(staged["workdir"])
    staged_bin = Path(staged["binary"])
    assert staged_bin.parent == workdir
    assert staged_bin.name == "chall"
    assert staged_bin.read_bytes() == binary.read_bytes()
    assert stat.S_IMODE(staged_bin.stat().st_mode) & 0o111
    assert staged["ld"] is not None and Path(staged["ld"]).name == "ld-linux-x86-64.so.2"
    assert stat.S_IMODE(Path(staged["ld"]).stat().st_mode) & 0o111
    assert staged["libdirs"] == [str(workdir / "lib")]
    assert staged["libc"] == str(workdir / "lib" / "libc.so.6")
    for copied in (workdir / "lib").iterdir():
        assert stat.S_IMODE(copied.stat().st_mode) & 0o111
    assert (workdir / "lib" / "libfoo.so").read_bytes() == b"elf-ish"


def test_stage_is_unconditional_for_non_executable_sources(tmp_path: Path) -> None:
    binary, ld, lib = _make_tree(tmp_path)
    binary.chmod(0o644)

    staged = stage_serve_tree(binary, ld_path=ld, libdirs=[lib])

    assert staged is not None
    assert stat.S_IMODE(Path(staged["binary"]).stat().st_mode) & 0o111


def test_stage_returns_none_for_missing_binary(tmp_path: Path) -> None:
    assert stage_serve_tree(tmp_path / "nope") is None


def test_stage_degrades_to_binary_only_when_ld_missing(tmp_path: Path) -> None:
    binary, _ld, _lib = _make_tree(tmp_path)

    staged = stage_serve_tree(binary, ld_path=tmp_path / "absent-ld.so")

    assert staged is not None
    assert staged["ld"] is None
    assert stat.S_IMODE(Path(staged["binary"]).stat().st_mode) & 0o111


def test_stage_without_libdirs_has_no_libc_entry(tmp_path: Path) -> None:
    binary, ld, _lib = _make_tree(tmp_path)

    staged = stage_serve_tree(binary, ld_path=ld)

    assert staged is not None
    assert staged["libdirs"] is None
    assert "libc" not in staged


def test_measure_bases_is_deterministic_and_page_aligned() -> None:
    first = measure_serve_bases(str(Path(sys.executable)), timeout=3.0)
    second = measure_serve_bases(str(Path(sys.executable)), timeout=3.0)

    assert first is not None and second is not None
    assert first == second
    assert first["bin_base"] is not None and first["bin_base"] % 0x1000 == 0
    assert first["libc_path"] is not None and "libc.so" in Path(first["libc_path"]).name


def test_measure_bases_none_for_missing_binary() -> None:
    assert measure_serve_bases("/nonexistent/binary", timeout=3.0) is None


def test_build_server_cmd_is_deterministic_and_absolute(tmp_path: Path) -> None:
    cmd_a = build_server_cmd("/srv/chall", "FLAG{a}", 9999, workdir=tmp_path)
    cmd_b = build_server_cmd("/srv/chall", "FLAG{a}", 9999, workdir=tmp_path)

    assert cmd_a == cmd_b
    assert "TCP-LISTEN:9999,bind=127.0.0.1,reuseaddr,fork" in cmd_a
    assert "chdir=" in cmd_a
    assert "setarch" in cmd_a
    assert "/srv/chall" in cmd_a
    assert "FLAG{a}" in cmd_a


def test_build_bundled_server_cmd_resolves_relative_libdirs(tmp_path: Path) -> None:
    libdir = tmp_path / "lib"
    libdir.mkdir()
    cmd = build_bundled_server_cmd(
        "chall",
        "lib/ld.so",
        [libdir],
        "FLAG{b}",
        7080,
        workdir=tmp_path / "w",
    )

    assert str(libdir.resolve()) in cmd
    assert str(Path("lib/ld.so").resolve()) in cmd
    assert str(Path("chall").resolve()) in cmd
    assert str((tmp_path / "w").resolve()) in cmd


@pytest.mark.parametrize("port", [1, 65535])
def test_build_server_cmd_carries_any_valid_port(port: int) -> None:
    assert f"TCP-LISTEN:{port}," in build_server_cmd("/srv/x", "FLAG{c}", port)
