"""Service binary location/ELF validation, bundled libc pairing, server_cmd, ports, flags, sandbox probes."""

from __future__ import annotations

import re

import pytest
from _autopwn_helpers import _FakeCompleted

from triage_web.autopwn.runner import ProcResult


def test_locate_service_binary_prefers_checker_over_src_build(tmp_path):
    from triage_web.autopwn import runner

    (tmp_path / "checker").mkdir()
    (tmp_path / "checker" / "chall").write_bytes(b"\x7fELF")
    (tmp_path / "src" / "build").mkdir(parents=True)
    (tmp_path / "src" / "build" / "chall").write_bytes(b"\x7fELF")

    entry = {"files": [{"path": "checker/chall"}, {"path": "src/build/chall"}]}
    found = runner.locate_service_binary(tmp_path, entry)
    assert found == str(tmp_path / "checker" / "chall")


def test_locate_service_binary_falls_back_to_src_build(tmp_path):
    from triage_web.autopwn import runner

    (tmp_path / "src" / "build").mkdir(parents=True)
    (tmp_path / "src" / "build" / "chall").write_bytes(b"\x7fELF")

    entry = {"files": [{"path": "src/build/chall"}]}
    found = runner.locate_service_binary(tmp_path, entry)
    assert found == str(tmp_path / "src" / "build" / "chall")


def test_locate_service_binary_none_when_absent_or_non_elf(tmp_path):
    from triage_web.autopwn import runner

    assert runner.locate_service_binary(tmp_path, {"files": []}) is None
    assert runner.locate_service_binary(tmp_path, {}) is None

    (tmp_path / "checker").mkdir()
    (tmp_path / "checker" / "notes.txt").write_bytes(b"not an elf")
    entry = {"files": [{"path": "checker/notes.txt"}]}
    assert runner.locate_service_binary(tmp_path, entry) is None


def test_is_loader_or_libc_name_negative_controls_plain_binaries():
    from triage_web.autopwn import runner

    for name in (
        "middleout",
        "linecrosser",
        "logloglog_patched",
        "the_wilderness",
        "no_headache",
        "blind_writer",
        "ctf-teams",
        "yet_another_guessing_game",
        "chall",
    ):
        assert not runner._is_loader_or_libc_name(name), name


def test_is_loader_or_libc_name_flags_loader_libc_and_shared_lib_names():
    from triage_web.autopwn import runner

    for name in ("ld-linux-x86-64.so.2", "ld.so", "libc.so.6", "libc.so", "libpcre.so.1", "libfoo.so"):
        assert runner._is_loader_or_libc_name(name), name


@pytest.mark.parametrize(
    ("so_files", "expected_rel"),
    [
        # round-1/pwn01 No Headache: checker/libc.so.6 lists first; real binary in src/build/
        (["checker/libc.so.6", "src/build/no_headache"], "src/build/no_headache"),
        # round-1/pwn02 Line crosser: real binary sits next to the mispicked libc
        (
            [
                "checker/libc.so.6",
                "checker/linecrosser",
                "src/ld-linux-x86-64.so.2",
                "src/libc.so.6",
                "src/build/linecrosser",
            ],
            "checker/linecrosser",
        ),
        # round-2/pwn01 The Wilderness: the loader itself lists first
        (
            ["checker/ld-linux-x86-64.so.2", "checker/libc.so.6", "checker/the_wilderness"],
            "checker/the_wilderness",
        ),
        # round-2/pwn02 guessing game: correct pre-fix too (positive control)
        (
            ["checker/yet_another_guessing_game", "src/libs/ld-linux-x86-64.so.2", "src/libs/libc.so.6"],
            "checker/yet_another_guessing_game",
        ),
        # round-2/pwn03 Blind Writer: real binary in src/bin/, outside the pre-fix prefixes
        (
            ["checker/glibc/libc.so.6", "src/bin/blind_writer", "src/glibc/ld-linux-x86-64.so.2"],
            "src/bin/blind_writer",
        ),
        # round-3/pwn02 Log4x86: pre-fix picks the loader itself; patched binary is runnable
        (
            ["checker/ld.so", "checker/libc.so.6", "checker/logloglog_patched", "src/libs/libpcre.so.1"],
            "checker/logloglog_patched",
        ),
        # round-4/pwn01 CTF-TeaMS: the second src/bin row
        (["checker/glibc/libc.so.6", "src/bin/ctf-teams", "src/glibc/libc.so.6"], "src/bin/ctf-teams"),
        # round-4/pwn02 middleout
        (
            ["checker/libc.so.6", "checker/middleout", "src/lib/ld-linux-x86-64.so.2", "src/lib/libc.so.6"],
            "checker/middleout",
        ),
    ],
    ids=[
        "pwn01-no-headache",
        "pwn02-linecrosser",
        "wilderness",
        "guessing-game",
        "blind-writer",
        "log4x86",
        "ctf-teams",
        "middleout",
    ],
)
def test_locate_service_binary_r4_matrix_picks_the_real_executable(tmp_path, so_files, expected_rel):
    from triage_web.autopwn import runner

    for rel in so_files:
        candidate = tmp_path / rel
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_bytes(b"\x7fELF" + b"\x00" * 12)
    entry = {"files": [{"path": rel} for rel in so_files]}
    found = runner.locate_service_binary(tmp_path, entry)
    assert found == str(tmp_path / expected_rel)


@pytest.mark.parametrize(
    ("so_files", "pair_dir", "ld_name", "extra_libdirs"),
    [
        # guessing-game shape: pair in src/libs
        (["src/libs/ld-linux-x86-64.so.2", "src/libs/libc.so.6"], "src/libs", "ld-linux-x86-64.so.2", []),
        # blind_writer / ctf-teams shape: pair in src/glibc
        (["src/glibc/ld-linux-x86-64.so.2", "src/glibc/libc.so.6"], "src/glibc", "ld-linux-x86-64.so.2", []),
        # middleout shape: pair in src/lib
        (["src/lib/ld-linux-x86-64.so.2", "src/lib/libc.so.6"], "src/lib", "ld-linux-x86-64.so.2", []),
        # linecrosser shape: pair directly in src/
        (["src/ld-linux-x86-64.so.2", "src/libc.so.6"], "src", "ld-linux-x86-64.so.2", []),
        # logloglog_patched shape: pair in checker/, second libdir src/libs (libpcre.so.1)
        (["checker/ld.so", "checker/libc.so.6", "src/libs/libpcre.so.1"], "checker", "ld.so", ["src/libs"]),
    ],
    ids=["src-libs", "src-glibc", "src-lib", "src", "checker-plus-src-libs"],
)
def test_resolve_bundled_pair_finds_the_five_corpus_shapes(tmp_path, so_files, pair_dir, ld_name, extra_libdirs):
    from triage_web.autopwn import runner

    for rel in so_files:
        candidate = tmp_path / rel
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_bytes(b"\x7fELF" + b"\x00" * 12)
    pair = runner._resolve_bundled_pair(tmp_path)
    assert pair is not None
    assert pair["ld"] == str((tmp_path / pair_dir / ld_name).resolve())
    assert pair["libc"] == str((tmp_path / pair_dir / "libc.so.6").resolve())
    assert pair["libdirs"] == [str((tmp_path / d).resolve()) for d in [pair_dir, *extra_libdirs]]


def test_resolve_bundled_pair_none_without_a_pair(tmp_path):
    from triage_web.autopwn import runner

    assert runner._resolve_bundled_pair(tmp_path) is None
    (tmp_path / "src" / "libs").mkdir(parents=True)
    (tmp_path / "src" / "libs" / "libc.so.6").write_bytes(b"\x7fELF")
    assert runner._resolve_bundled_pair(tmp_path) is None  # libc without an ld is not a pair
    (tmp_path / "checker").mkdir()
    (tmp_path / "checker" / "notes.txt").write_bytes(b"no libs here")
    assert runner._resolve_bundled_pair(tmp_path) is None


def test_build_bundled_server_cmd_composes_quoted_loader_wrapper():
    from pathlib import Path

    from triage_web.autopwn import runner

    def rp(p):
        return str(Path(p).resolve())

    cmd = runner.build_bundled_server_cmd(
        "/srv/chall", "/srv/ld-linux-x86-64.so.2", ["/srv/libs", "/srv/more"], "SYN{a&b}", 4444, workdir="/work/dir"
    )
    assert "FLAG=" + runner._sh_quote("SYN{a&b}") in cmd
    assert "TCP-LISTEN:4444,bind=127.0.0.1,reuseaddr,fork" in cmd
    assert ",chdir=" + rp("/work/dir") in cmd
    assert "SHELL:" in cmd and "exec " in cmd and "--library-path" in cmd
    # socat 1.8.0.0: the EXEC address splits at spaces, while SHELL takes the
    # rest of the spec as one /bin/sh -c command - the plain double-quoted SHELL
    # span keeps the loader invocation one bash word and the sh-level
    # single-quoted fragments survive both layers (the old sh -c EXEC wrapper
    # reached sh with literal quote chars and died silently; live-verified)
    inner = ("exec " + runner._NO_ASLR_PREFIX + " {} --library-path {} {}").format(
        runner._sh_quote(rp("/srv/ld-linux-x86-64.so.2")),
        runner._sh_quote(rp("/srv/libs") + ":" + rp("/srv/more")),
        runner._sh_quote(rp("/srv/chall")),
    )
    assert 'SHELL:"' + inner + '"' in cmd


def test_build_bundled_server_cmd_no_chdir_without_workdir():
    from pathlib import Path

    from triage_web.autopwn import runner

    def rp(p):
        return str(Path(p).resolve())

    cmd = runner.build_bundled_server_cmd("/srv/chall", "/srv/ld.so", ["/srv/libs"], "SYN{x}", 5555)
    assert "TCP-LISTEN:5555,bind=127.0.0.1,reuseaddr,fork" in cmd
    assert "chdir=" not in cmd
    assert "--library-path " + runner._sh_quote(rp("/srv/libs")) in cmd
    inner = (
        "exec "
        + runner._NO_ASLR_PREFIX
        + " "
        + runner._sh_quote(rp("/srv/ld.so"))
        + " --library-path "
        + runner._sh_quote(rp("/srv/libs"))
        + " "
        + runner._sh_quote(rp("/srv/chall"))
    )
    assert 'SHELL:"' + inner + '"' in cmd


def test_build_bundled_server_cmd_emits_absolute_library_path():
    from pathlib import Path

    from triage_web.autopwn import runner

    cmd = runner.build_bundled_server_cmd(
        "checker/middleout", "src/lib/ld-linux-x86-64.so.2", ["src/lib", "checker"], "SYN{x}", 6666
    )
    m = re.search(r"--library-path (\S+)", cmd)
    assert m, cmd
    libs = m.group(1).strip("'")
    assert Path(libs).is_absolute(), libs  # a relative --library-path silently binds the system libc


def _pad4(blob: bytes) -> bytes:
    return blob + b"\x00" * (-len(blob) % 4)


def _craft_elf64_with_notes(notes: list[tuple[bytes, int, bytes]]) -> bytes:
    import struct

    shnum = len(notes) + 1
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # little-endian
    struct.pack_into("<Q", header, 0x28, 64)  # e_shoff
    struct.pack_into("<H", header, 0x3A, 64)  # e_shentsize
    struct.pack_into("<H", header, 0x3C, shnum)  # e_shnum
    section_headers = bytearray()
    # a non-note section first, so the SHT_NOTE scan has something to skip
    section_headers += struct.pack("<IIQQQQIIQQ", 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
    blobs = bytearray()
    offset = 64 + shnum * 64
    for name, ntype, desc in notes:
        body = struct.pack("<III", len(name), len(desc), ntype) + _pad4(name) + _pad4(desc)
        section_headers += struct.pack("<IIQQQQIIQQ", 0, 7, 0, 0, offset, len(body), 0, 0, 4, 0)
        blobs += body
        offset += len(body)
    return bytes(header + section_headers + blobs)


def test_bundled_libc_identity_reads_gnu_build_id(tmp_path):
    import struct

    from triage_web.autopwn import runner

    elf = _craft_elf64_with_notes([(b"GNU\x00", 3, bytes.fromhex("d68a21cf526d5b1b3a9c9dba7ddce13e2e0b7c1e"))])
    libc = tmp_path / "libc.so.6"
    libc.write_bytes(elf)
    assert runner.bundled_libc_identity(libc) == "libc.so.6 (build-id d68a21cf526d)"
    assert struct.calcsize("<IIQQQQIIQQ") == 64  # fixture builder assumption


def test_bundled_libc_identity_falls_back_to_basename(tmp_path):
    import struct

    from triage_web.autopwn import runner

    libc = tmp_path / "libc.so.6"
    # a note section, but not the GNU build-id note
    libc.write_bytes(_craft_elf64_with_notes([(b"LSB\x00", 1, b"\x01\x02\x03\x04")]))
    assert runner.bundled_libc_identity(libc) == "libc.so.6"
    # valid magic, wrong ELF class
    libc.write_bytes(b"\x7fELF" + b"\x00" * 60)
    assert runner.bundled_libc_identity(libc) == "libc.so.6"
    # e_shoff beyond the data - struct raises, parse failure falls back
    truncated = bytearray(b"\x7fELF" + b"\x00" * 60)
    struct.pack_into("<Q", truncated, 0x28, 1 << 40)
    struct.pack_into("<H", truncated, 0x3C, 1)
    libc.write_bytes(bytes(truncated))
    assert runner.bundled_libc_identity(libc) == "libc.so.6"
    # not ELF at all (short input) and a missing file (OSError)
    libc.write_bytes(b"garbage garbage garbage garbage garbage garbage")
    assert runner.bundled_libc_identity(libc) == "libc.so.6"
    assert runner.bundled_libc_identity(tmp_path / "missing.so") == "missing.so"


def test_synthesize_flag_substitutes_random8_token():
    from triage_web.autopwn import runner

    out = runner.synthesize_flag("SYN{c0rpus_free_t3st_b0dy_[random 8]}")
    assert out is not None
    assert re.fullmatch(r"SYN\{c0rpus_free_t3st_b0dy_[a-f0-9]{8}\}", out)


def test_synthesize_flag_none_without_token():
    from triage_web.autopwn import runner

    assert runner.synthesize_flag("openECSC{no_token_here}") is None


def test_build_service_binary_compiles_source_only_challenge(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n\tgcc -o build/chall main.c\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})

    captured = {}

    def fake_popen(cmd, *a, **kw):
        captured["cmd"] = cmd

        class _P:
            returncode = 0
            pid = 1

            def communicate(self, input=None, timeout=None):
                (src / "build").mkdir(exist_ok=True)
                (src / "build" / "chall").write_bytes(b"\x7fELF")
                return (b"", b"")

            def poll(self):
                return 0

            def kill(self):
                pass

            def wait(self, timeout=None):
                return 0

        return _P()

    monkeypatch.setattr(runner.subprocess, "Popen", fake_popen)

    found = runner.build_service_binary(tmp_path, {"files": []})
    assert found == str(src / "build" / "chall")
    full_cmd = " ".join(captured["cmd"])
    assert "make" in full_cmd and "-C" in full_cmd and "CC=gcc" in full_cmd


def test_build_service_binary_none_on_compile_failure(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n\tfalse\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: _FakeCompleted(1, b"", b"compile error"))

    assert runner.build_service_binary(tmp_path, {"files": []}) is None


def test_build_service_binary_none_when_no_elf_produced(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: _FakeCompleted(0, b"", b""))

    assert runner.build_service_binary(tmp_path, {"files": []}) is None


def test_build_service_binary_none_without_makefile(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    def must_not_run(*a, **k):
        raise AssertionError("must not invoke make without a Makefile")

    monkeypatch.setattr(runner.subprocess, "run", must_not_run)
    assert runner.build_service_binary(tmp_path, {"files": []}) is None


def test_build_service_binary_runs_make_in_the_sandbox(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})

    captured = {}

    def fake_popen(cmd, stdin, timeout, cancel=None):
        captured["cmd"] = cmd
        (tmp_path / "checker").mkdir(exist_ok=True)
        (tmp_path / "checker" / "chall").write_bytes(b"\x7fELF")
        return ProcResult(0, b"", b"", False, 0.0, " ".join(cmd))

    monkeypatch.setattr(runner, "_popen", fake_popen)
    found = runner.build_service_binary(tmp_path, {"files": []})
    assert found == str(tmp_path / "checker" / "chall")
    script = captured["cmd"][-1]
    assert "make" in script and "-C" in script and "CC=gcc" in script


def test_build_service_binary_none_without_runtime(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: False)

    def must_not_run(*a, **k):
        raise AssertionError("must not invoke make without a Linux runtime")

    monkeypatch.setattr(runner.subprocess, "run", must_not_run)
    assert runner.build_service_binary(tmp_path, {"files": []}) is None


def test_build_service_binary_none_when_sandbox_unavailable(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text("all:\n")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_SANDBOX_MODE", "strict")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: set())

    def must_not_run(*a, **k):
        raise AssertionError("must not invoke make without a sandbox")

    monkeypatch.setattr(runner.subprocess, "run", must_not_run)
    assert runner.build_service_binary(tmp_path, {"files": []}) is None


def test_provide_service_binary_prefers_prebuilt(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    (tmp_path / "checker").mkdir()
    (tmp_path / "checker" / "chall").write_bytes(b"\x7fELF")
    entry = {"files": [{"path": "checker/chall"}]}

    def must_not_build(*a, **k):
        raise AssertionError("must not build when a pre-built binary exists")

    monkeypatch.setattr(runner, "build_service_binary", must_not_build)
    found = runner.provide_service_binary(tmp_path, entry)
    assert found == str(tmp_path / "checker" / "chall")


def test_provide_service_binary_falls_back_to_build(tmp_path, monkeypatch):
    from triage_web.autopwn import runner

    entry = {"files": []}
    monkeypatch.setattr(runner, "build_service_binary", lambda *a, **k: "/built/chall")
    assert runner.provide_service_binary(tmp_path, entry) == "/built/chall"


def test_build_server_cmd_quotes_values():
    from pathlib import Path

    from triage_web.autopwn import runner

    binary_path = "/srv/chall's path"
    cmd = runner.build_server_cmd(binary_path, "FLAG{a&b}", 4444)
    assert "socat" in cmd
    assert "TCP-LISTEN:4444,bind=127.0.0.1,reuseaddr,fork" in cmd
    assert 'SHELL:"exec ' + runner._NO_ASLR_PREFIX in cmd
    assert runner._sh_quote(str(Path(binary_path).resolve())) in cmd
    assert runner._sh_quote("FLAG{a&b}") in cmd


def test_pick_port_returns_a_free_port_not_already_bound():
    import socket as _socket

    from triage_web.autopwn import runner

    held = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    try:
        held.bind(("127.0.0.1", 0))
        held_port = held.getsockname()[1]
        for _ in range(20):
            port = runner.pick_port()
            assert port != held_port
            with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", port))
    finally:
        held.close()


def test_serve_service_calls_run_script_with_server_cmd_and_port(monkeypatch):
    from triage_web.autopwn import runner

    captured = {}

    def fake_run_script(script, **kwargs):
        captured["script"] = script
        captured.update(kwargs)
        return ProcResult(0, b"flag{x}", b"", False, 0.0, "script")

    def must_not_popen(*a, **k):
        raise AssertionError("serve_service must not spawn subprocess.Popen directly")

    monkeypatch.setattr(runner, "run_script", fake_run_script)
    monkeypatch.setattr(runner.subprocess, "Popen", must_not_popen)

    res = runner.serve_service("/bin/chall", "FLAG{abc}", "print('exploit')", 12345)

    assert captured["script"] == "print('exploit')"
    assert captured["net"] is True
    assert captured["server_port"] == 12345
    assert captured["server_cmd"] == runner.build_server_cmd("/bin/chall", "FLAG{abc}", 12345)
    assert res.stdout == b"flag{x}"


def test_flag_matches_grades_a_synthetic_flags_dot_txt():
    import sys
    from pathlib import Path

    scripts_dir = str(Path(__file__).resolve().parent.parent.parent / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from flag_oracle import flag_matches

    flags_txt = "flag{real_recovered_value}\n" + r"^SYN\{[0-9a-f]{4}\}$" + "\n"
    assert flag_matches("flag{real_recovered_value}", flags_txt)
    assert flag_matches("SYN{dead}", flags_txt)
    assert not flag_matches("flag{this_is_a_test_flag}", flags_txt)


def test_sandbox_probe_does_not_cache_a_failed_probe(monkeypatch):
    # A hung probe (cold cache, slow tooling) can exceed the probe's 10 s
    # timeout; caching the empty set used to refuse every later local spawn
    # (trace + loopback strategies) even after the tools became available,
    # while remote runs kept working (net="full" skips the sandbox), so only
    # local work broke, silently.
    import subprocess

    from triage_web.autopwn import runner

    runner._sh_probe.__dict__.pop("_c", None)
    calls = {"n": 0}

    def flaky_probe(cmd, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd="/bin/bash", timeout=10)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"bwrap unshare\n", stderr=b"")

    monkeypatch.setattr(runner.subprocess, "run", flaky_probe)
    prefix = ["/bin/bash", "-lc"]
    assert runner._sh_probe(prefix) == set()  # first attempt: hung, refused
    assert calls["n"] == 1
    assert runner._sh_probe(prefix) == {"bwrap", "unshare"}  # retried, not poisoned
    assert runner._sh_probe(prefix) == {"bwrap", "unshare"}  # success now cached
    assert calls["n"] == 2
    runner._sh_probe.__dict__.pop("_c", None)
