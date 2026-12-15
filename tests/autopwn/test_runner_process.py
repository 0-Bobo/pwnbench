"""ProcessRunner: deadlines, secret matching, unix/tcp fallback, stdin feeds, sandbox profiles."""

from __future__ import annotations

import sys

import pytest

from triage_web.autopwn.runner import ProcResult


class _FakeProc:
    def __init__(self, out=b"flag{sub}\n"):
        self.out = out
        self.returncode = 0
        self.pid = 4242
        self.args = ["fake"]

    def communicate(self, input=None, timeout=None):
        return (self.out, b"")

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = 1

    def wait(self, timeout=None):
        return self.returncode

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_popen_paths(monkeypatch):
    from triage_web.autopwn import runner

    ok = runner._popen(["x"], b"", 1.0)

    monkeypatch.setattr(runner.subprocess, "Popen", lambda *a, **k: _FakeProc())
    ok = runner._popen(["echo"], b"", 1.0)
    assert ok.returncode == 0 and ok.flags == ["flag{sub}"]

    def missing(*a, **k):
        raise FileNotFoundError("no such binary")

    monkeypatch.setattr(runner.subprocess, "Popen", missing)
    m = runner._popen(["definitely-missing-binary"], b"", 1.0)
    assert not m.runnable


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX process groups")
def test_popen_timeout_kills_through_the_process_group(monkeypatch):
    from triage_web.autopwn import runner

    class _TimeoutProc(_FakeProc):
        killed = False

        def __init__(self, args=("x",)):
            super().__init__()
            self.args = list(args)

        def communicate(self, input=None, timeout=None):
            # the target stalls until _kill_tree reaps the process group
            if not self.killed:
                raise runner.subprocess.TimeoutExpired(cmd="x", timeout=1, output=b"partial", stderr=b"")
            return (b"partial", b"")

        def poll(self):
            return 0 if self.killed else None

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            self.killed = True
            return 0

    def _no_pgid(_pid):
        raise ProcessLookupError

    monkeypatch.setattr(runner.os, "getpgid", _no_pgid)
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *a, **k: _TimeoutProc(*a))
    t = runner._popen(["x"], b"", 1.0)
    assert t.timed_out and t.stdout == b"partial"


@pytest.mark.slow
def test_popen_interactive_stdin_target_outliving_the_first_slice():
    # Interactive-timeout regression: a stdin-fed target that outlives the first
    # 1.0s communicate() slice used to re-enter communicate(input=...) and raise
    # "ValueError: Cannot send input after starting communication".
    import sys

    from triage_web.autopwn import runner

    src = "import sys, time\ndata = sys.stdin.buffer.read()\ntime.sleep(1.6)\nprint('got:' + data.decode())\n"
    r = runner._popen([sys.executable, "-c", src], b"hello", 5.0)
    assert r.returncode == 0 and not r.timed_out
    assert b"got:hello" in r.stdout
    assert r.flags == []


def test_run_target_elf_on_linux(monkeypatch, autopwn_samples):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(runner, "_popen", lambda cmd, stdin, to, **kwargs: ProcResult(0, b"L", b"", False, 0.0, cmd[0]))
    r = runner.run_target(autopwn_samples["memflag"], argv=("a b",), env={"K": "v"})
    assert r.stdout == b"L"


def test_find_remote_parses_the_nc_line_from_a_sibling_description(tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "description.md").write_text("Connect with:\n\n`nc lil-overflow.challs.olicyber.it 34002`\n")

    assert runner.find_remote(binary) == ("lil-overflow.challs.olicyber.it", 34002)


def test_find_remote_rejects_a_private_or_loopback_host(tmp_path):
    from triage_web.autopwn import runner

    for host in ("127.0.0.1", "localhost", "169.254.169.254", "10.0.0.5", "192.168.1.1"):
        binary = tmp_path / f"chall-{host.replace('.', '_')}"
        binary.write_bytes(b"\x7fELF")
        (tmp_path / "description.md").write_text(f"`nc {host} 1337`")
        assert runner.find_remote(binary) is None, host


def test_is_safe_host_accepts_public_rejects_private(monkeypatch):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner.socket, "getaddrinfo", lambda host, _p: [(0, 0, 0, "", ("93.184.216.34", 0))])
    assert runner._is_safe_host("example.com")

    monkeypatch.setattr(runner.socket, "getaddrinfo", lambda host, _p: [(0, 0, 0, "", ("127.0.0.1", 0))])
    assert not runner._is_safe_host("localhost")

    monkeypatch.setattr(runner.socket, "getaddrinfo", lambda host, _p: [(0, 0, 0, "", ("169.254.169.254", 0))])
    assert not runner._is_safe_host("metadata.internal")

    def boom(_h, _p):
        raise OSError("no such host")

    monkeypatch.setattr(runner.socket, "getaddrinfo", boom)
    assert not runner._is_safe_host("does-not-resolve.invalid")


def test_find_remote_returns_none_without_a_description_or_nc_line(tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    assert runner.find_remote(binary) is None

    (tmp_path / "description.md").write_text("Just read the binary, no remote service here.")
    assert runner.find_remote(binary) is None


class _FakeSocket:
    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.sent = b""

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, _n):
        return self._chunks.pop(0) if self._chunks else b""

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        pass


def test_run_remote_sends_stdin_and_collects_the_reply(monkeypatch):
    from triage_web.autopwn import runner

    sock = _FakeSocket([b"flag{", b"recovered}"])
    monkeypatch.setattr(runner.socket, "create_connection", lambda addr, timeout: sock)

    res = runner.run_remote("example.olicyber.it", 1337, stdin=b"payload\n")
    assert res.runnable and res.stdout == b"flag{recovered}"
    assert sock.sent == b"payload\n"


def test_run_remote_marks_unreachable_hosts_as_not_runnable(monkeypatch):
    from triage_web.autopwn import runner

    def boom(addr, timeout):
        raise OSError("connection refused")

    monkeypatch.setattr(runner.socket, "create_connection", boom)
    res = runner.run_remote("example.olicyber.it", 1337)
    assert not res.runnable and "unreachable" in res.note


class _TimeoutAfterSocket(_FakeSocket):
    def recv(self, _n):
        if self._chunks:
            return self._chunks.pop(0)
        raise TimeoutError


def test_run_remote_keeps_a_partial_reply_when_the_connection_times_out(monkeypatch):
    from triage_web.autopwn import runner

    sock = _TimeoutAfterSocket([b"partial-"])
    monkeypatch.setattr(runner.socket, "create_connection", lambda addr, timeout: sock)

    res = runner.run_remote("example.olicyber.it", 1337)
    assert res.runnable and res.stdout == b"partial-"


def test_run_target_prefers_a_live_remote_over_the_local_binary(monkeypatch, tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "description.md").write_text("`nc chall.olicyber.it 9999`")

    monkeypatch.setattr(runner, "_is_safe_host", lambda _host: True)
    monkeypatch.setattr(
        runner, "run_remote", lambda host, port, **kw: ProcResult(0, b"remote-flag", b"", False, 0.0, f"{host}:{port}")
    )

    def must_not_run_locally(*_a, **_k):
        raise AssertionError("should not fall back to a local run when the remote is reachable")

    monkeypatch.setattr(runner, "_prepare_loader", must_not_run_locally)
    assert runner.run_target(binary).stdout == b"remote-flag"


def test_run_target_falls_back_to_local_when_the_remote_is_unreachable(monkeypatch, tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "description.md").write_text("`nc chall.olicyber.it 9999`")

    monkeypatch.setattr(
        runner, "run_remote", lambda *a, **k: ProcResult(None, b"", b"", False, 0.0, "", runnable=False)
    )
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(
        runner,
        "_popen",
        lambda cmd, stdin, to, **kwargs: ProcResult(0, b"local", b"", False, 0.0, cmd[0]),
    )
    assert runner.run_target(binary).stdout == b"local"


def test_run_target_skips_remote_when_argv_or_env_are_given(monkeypatch, tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "description.md").write_text("`nc chall.olicyber.it 9999`")

    def must_not_check_remote(_path):
        raise AssertionError("argv/env requests a specific local invocation, not the remote service")

    monkeypatch.setattr(runner, "find_remote", must_not_check_remote)
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(
        runner,
        "_popen",
        lambda cmd, stdin, to, **kwargs: ProcResult(0, b"local", b"", False, 0.0, cmd[0]),
    )
    assert runner.run_target(binary, argv=("x",)).stdout == b"local"


def test_prepare_loader_finds_an_already_unzipped_loader(tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "ld-linux-x86-64.so.2").write_bytes(b"loader")

    assert runner._prepare_loader(binary) == "ld-linux-x86-64.so.2"


def test_prepare_loader_returns_none_without_a_custom_loader(tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "plain"
    binary.write_bytes(b"\x7fELF")
    assert runner._prepare_loader(binary) is None


def test_prepare_loader_extracts_a_paired_libs_zip(tmp_path):
    import zipfile

    from triage_web.autopwn import runner

    binary = tmp_path / "chall2"
    binary.write_bytes(b"\x7fELF")
    with zipfile.ZipFile(tmp_path / "chall2-libs.zip", "w") as zf:
        zf.writestr("ld-linux-x86-64.so.2", "loader-bytes")
        zf.writestr("libc.so.6", "libc-bytes")

    assert runner._prepare_loader(binary) == "ld-linux-x86-64.so.2"
    assert (tmp_path / "libc.so.6").exists()


def test_prepare_loader_rejects_a_zip_slip_entry(tmp_path):
    import zipfile

    from triage_web.autopwn import runner

    binary = tmp_path / "chall4"
    binary.write_bytes(b"\x7fELF")
    with zipfile.ZipFile(tmp_path / "chall4-libs.zip", "w") as zf:
        zf.writestr("../../evil.so", "escaped")

    with pytest.raises(ValueError, match="unsafe zip entry"):
        runner._prepare_loader(binary)
    assert not (tmp_path.parent.parent / "evil.so").exists()


def test_run_target_elf_uses_custom_loader_on_native_linux(monkeypatch, tmp_path):
    from triage_web.autopwn import runner

    binary = tmp_path / "chall4"
    binary.write_bytes(b"\x7fELF")
    (tmp_path / "ld-linux-x86-64.so.2").write_bytes(b"loader")

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    captured = {}

    def fake_popen(cmd, stdin, timeout, **kwargs):
        captured["cmd"] = cmd
        return ProcResult(0, b"ok", b"", False, 0.0, cmd[0])

    monkeypatch.setattr(runner, "_popen", fake_popen)
    r = runner.run_target(binary)
    assert r.stdout == b"ok"
    script = captured["cmd"][-1]
    assert "--library-path" in script and "ld-linux-x86-64.so.2" in script


def test_run_target_no_runtime_and_pe_and_unknown(monkeypatch, autopwn_samples, pe_path, tmp_path):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner.platform, "system", lambda: "Darwin")
    assert not runner.run_target(autopwn_samples["memflag"]).runnable

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner, "_popen", lambda c, i, t, **kwargs: ProcResult(0, b"PE", b"", False, 0.0, "pe"))
    monkeypatch.setattr(runner.shutil, "which", lambda _n: "/usr/bin/wine")
    assert runner.run_target(pe_path).stdout == b"PE"
    monkeypatch.setattr(runner.shutil, "which", lambda _n: None)
    assert not runner.run_target(pe_path).runnable

    junk = tmp_path / "j"
    junk.write_bytes(b"????")
    assert not runner.run_target(junk).runnable


def test_run_script_paths(monkeypatch):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"unshare"})
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    captured = {}

    def fake_popen(cmd, stdin, to, **kwargs):
        captured["cmd"] = cmd
        return ProcResult(0, b"ran", b"", False, 0.0, cmd[0])

    monkeypatch.setattr(runner, "_popen", fake_popen)
    assert runner.run_script("print(1)").stdout == b"ran"
    assert f"{sys.executable} -" in captured["cmd"][-1]

    assert runner.run_script("x", python="/p").stdout == b"ran"
    assert "/p -" in captured["cmd"][-1]

    monkeypatch.setattr(runner.platform, "system", lambda: "Darwin")
    assert not runner.run_script("x").runnable


def test_sh_probe_returns_empty_when_the_probe_shell_cannot_spawn(monkeypatch):
    from triage_web.autopwn import runner

    def boom(*_a, **_k):
        raise OSError("cannot spawn probe shell")

    monkeypatch.setattr(runner.subprocess, "run", boom)
    assert runner._sh_probe(["__cov_probe_only__"]) == set()


def test_sandbox_wrap_picks_the_strongest_layer(monkeypatch):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_SANDBOX_MODE", "auto")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"bwrap"})
    cmd, note = runner._sandbox_wrap("echo hi", "/work", net=False, bash_prefix=["/bin/bash", "-c"])
    assert cmd.startswith("bwrap --unshare-all") and "bwrap" in note

    monkeypatch.setattr(runner, "_sh_probe", lambda _p: {"bwrap", "unshare"})
    cmd, note = runner._sandbox_wrap("echo hi", "/work", net=True, bash_prefix=["/bin/bash", "-c"])
    assert cmd.startswith("unshare -rn") and "ip link set lo up" in cmd and "loopback-only" in note

    monkeypatch.setattr(runner, "_sh_probe", lambda _p: set())
    cmd, note = runner._sandbox_wrap("echo hi", "/work", net=False, bash_prefix=["/bin/bash", "-c"])
    assert cmd == "echo hi" and "unsandboxed" in note and "strict" in note

    monkeypatch.setattr(runner, "_SANDBOX_MODE", "strict")
    cmd, note = runner._sandbox_wrap("echo hi", "/work", net=False, bash_prefix=["/bin/bash", "-c"])
    assert cmd == "" and "refused" in note

    monkeypatch.setattr(runner, "_SANDBOX_MODE", "off")
    cmd, note = runner._sandbox_wrap("echo hi", "/work", net=False, bash_prefix=["/bin/bash", "-c"])
    assert cmd == "echo hi" and "disabled" in note


def test_strict_sandbox_refuses_to_run_unsandboxed(monkeypatch, autopwn_samples):
    from triage_web.autopwn import runner

    monkeypatch.setattr(runner, "_SANDBOX_MODE", "strict")
    monkeypatch.setattr(runner, "_sh_probe", lambda _p: set())

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    r = runner.run_target(autopwn_samples["memflag"])
    assert not r.runnable and "refused" in r.note

    monkeypatch.setattr(runner.shutil, "which", lambda _n: "/usr/bin/python3")
    r = runner.run_script("print(1)")
    assert not r.runnable and "refused" in r.note


def test_sh_quote(monkeypatch):
    from triage_web.autopwn import runner

    assert runner._sh_quote("safe_name") == "safe_name"
    assert runner._sh_quote("has space") == "'has space'"
    assert runner._sh_quote("tick's") == "'tick'\\''s'"
