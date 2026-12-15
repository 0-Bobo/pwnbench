from __future__ import annotations

import ast
import platform
import subprocess
import sys

import pytest

from triage_web import solvers
from triage_web.autopwn import runner
from triage_web.autopwn.runner import ProcResult

_REMOTE_SOLVER_IDS = (
    "got_overwrite",
    "heap_menu_tcache",
    "one_gadget_rce",
    "partial_overwrite",
    "ret2csu_chain",
    "ret2libc",
    "shellcode_exploit",
    "srop_chain",
    "stack_pivot",
)


def _emitted_header(src: str) -> str:
    return src.split("BINARY =", 1)[0]


def _exec_target_header(src: str) -> dict:
    ns: dict = {}
    exec(compile(_emitted_header(src), "<target-header>", "exec"), ns)  # noqa: S102
    return ns


def test_solver_list_matches_generators() -> None:
    listed = {s["id"] for s in solvers.get_solver_list()}
    assert listed == set(solvers.SOLVER_GENERATORS)


@pytest.mark.parametrize("solver_id", sorted(solvers.SOLVER_GENERATORS))
@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("recovered", [(None, None), (0x401234, 40)], ids=["unrecovered", "recovered"])
def test_generated_script_is_valid_python(solver_id: str, bits: int, recovered: tuple[int | None, int | None]) -> None:
    pop_rdi, overflow_offset = recovered
    src = solvers.generate_solver(
        solver_id,
        "./target.bin",
        "x86_64" if bits == 64 else "x86",
        bits,
        pop_rdi=pop_rdi,
        overflow_offset=overflow_offset,
    )
    ast.parse(src)
    compile(src, f"<{solver_id}:{bits}:{recovered}>", "exec")
    assert "BINARY = './target.bin'" in src


def test_generate_solver_rejects_unknown_type() -> None:
    with pytest.raises(ValueError, match="Unknown solver type"):
        solvers.generate_solver("does_not_exist", "./x.bin", "x86", 64)


def test_angr_find_flag_script_tolerates_a_claripy_less_angr_install() -> None:
    import sys
    import types

    src = solvers.generate_solver("angr_find_flag", "./target.bin", "x86_64", 64)
    preamble = src.split("proj = angr.Project", 1)[0]

    sentinel = object()
    fake_angr = types.ModuleType("angr")
    fake_angr.claripy = sentinel
    real_angr, real_claripy = sys.modules.get("angr"), sys.modules.get("claripy")
    sys.modules["angr"] = fake_angr
    sys.modules["claripy"] = None
    try:
        ns: dict = {}
        exec(compile(preamble, "<angr_find_flag preamble>", "exec"), ns)  # noqa: S102
        assert ns["claripy"] is sentinel
    finally:
        sys.modules["angr"] = real_angr
        if real_claripy is None:
            sys.modules.pop("claripy", None)
        else:
            sys.modules["claripy"] = real_claripy


_SROP_REGS_64 = ("frame.rax", "frame.rdi", "frame.rsi", "frame.rdx", "frame.rip")
_SROP_REGS_32 = ("frame.eax", "frame.ebx", "frame.ecx", "frame.edx", "frame.eip")


@pytest.mark.parametrize("bits", [32, 64])
def test_srop_chain_emits_bit_appropriate_register_names(bits: int) -> None:
    src = solvers.generate_solver("srop_chain", "./target.bin", "x86_64" if bits == 64 else "x86", bits)
    ast.parse(src)
    compile(src, f"<srop_chain:{bits}>", "exec")

    own_regs, other_regs = (_SROP_REGS_64, _SROP_REGS_32) if bits == 64 else (_SROP_REGS_32, _SROP_REGS_64)
    for reg in own_regs:
        assert reg in src
    for reg in other_regs:
        assert reg not in src


def test_srop_chain_does_not_hardcode_the_kernel_abi() -> None:
    src = solvers.generate_solver("srop_chain", "./target.bin", "x86", 32)
    ast.parse(src)
    compile(src, "<srop_chain:kernel>", "exec")
    assert 'kernel="amd64"' not in src


def test_srop_chain_packs_the_syscall_gadget_at_the_target_bit_width() -> None:
    src = solvers.generate_solver("srop_chain", "./target.bin", "x86", 32)
    ast.parse(src)
    compile(src, "<srop_chain:pack_width>", "exec")
    assert "pack(SYSCALL)" in src
    assert "p64(SYSCALL)" not in src


def test_ret2libc_bakes_a_real_pop_rdi_and_offset() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64, pop_rdi=0x401234, overflow_offset=40)
    ast.parse(src)
    compile(src, "<ret2libc:known>", "exec")
    assert "POP_RDI = 0x401234" in src
    assert "OFFSET  = 40" in src
    assert "POP_RDI = 0x0" not in src


def test_ret2libc_falls_back_to_runtime_gadget_search_when_pop_rdi_unknown() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<ret2libc:unknown>", "exec")
    assert "POP_RDI = 0x0" not in src
    assert 'rop.find_gadget(["pop rdi", "ret"])' in src
    assert "OFFSET  = 64" in src


def test_one_gadget_rce_bakes_a_real_pop_rdi_and_offset() -> None:
    src = solvers.generate_solver("one_gadget_rce", "./target.bin", "x86_64", 64, pop_rdi=0x401234, overflow_offset=40)
    ast.parse(src)
    compile(src, "<one_gadget_rce:known>", "exec")
    assert "POP_RDI = 0x401234" in src
    assert "OFFSET  = 40" in src
    assert "POP_RDI = 0x0" not in src


def test_one_gadget_rce_falls_back_to_runtime_gadget_search_when_pop_rdi_unknown() -> None:
    src = solvers.generate_solver("one_gadget_rce", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<one_gadget_rce:unknown>", "exec")
    assert "POP_RDI = 0x0" not in src
    assert 'rop.find_gadget(["pop rdi", "ret"])' in src
    assert "OFFSET  = 64" in src


def test_other_generators_unaffected_by_the_new_trailing_kwargs() -> None:
    for solver_id in sorted(solvers.SOLVER_GENERATORS):
        src = solvers.generate_solver(solver_id, "./target.bin", "x86_64", 64)
        ast.parse(src)
        compile(src, f"<{solver_id}>", "exec")


def test_shellcode_exploit_bakes_a_real_offset() -> None:
    src = solvers.generate_solver("shellcode_exploit", "./target.bin", "x86_64", 64, overflow_offset=88)
    ast.parse(src)
    compile(src, "<shellcode:known>", "exec")
    assert "OFFSET  = 88" in src


def test_shellcode_exploit_keeps_the_documented_fallback_offset() -> None:
    src = solvers.generate_solver("shellcode_exploit", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<shellcode:unknown>", "exec")
    assert "OFFSET  = 64" in src


def test_shellcode_exploit_exposes_buf_addr_as_a_named_constant() -> None:
    src = solvers.generate_solver("shellcode_exploit", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<shellcode:buf_addr>", "exec")
    assert "BUF_ADDR = 0xdeadbeef" in src
    assert "p64(BUF_ADDR)" in src
    assert "p64(0xdeadbeef)" not in src


def test_shellcode_exploit_relies_on_elf_auto_detected_arch() -> None:
    src = solvers.generate_solver("shellcode_exploit", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<shellcode:arch>", "exec")
    assert 'context.arch  = "x86"' not in src
    assert "context.binary = ELF(BINARY" in src


def test_unicorn_emulate_func_declares_input_bytes_as_a_named_constant() -> None:
    src = solvers.generate_solver("unicorn_emulate_func", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<unicorn:input_bytes>", "exec")
    assert 'INPUT_BYTES = b"INPUT-GOES-HERE\\x00"' in src
    assert "uc.mem_write(ARG1, INPUT_BYTES)" in src
    assert 'uc.mem_write(ARG1, b"INPUT-GOES-HERE' not in src


_FLAG_BUILDER = bytes.fromhex("c700464c4147c740042d34303966c740083200c3")


def test_static_string_reconstruct_recovers_the_flag(tmp_path) -> None:
    blob = tmp_path / "builder.bin"
    blob.write_bytes(_FLAG_BUILDER)

    src = solvers.generate_solver("static_string_reconstruct", str(blob), "x86", 32)
    result = solvers.execute_solver(src)

    assert result["returncode"] == 0, result["stderr"]
    assert "FLAG-4092" in result["stdout"]
    assert "looks like a flag" in result["stdout"]


def test_static_string_reconstruct_on_a_real_elf(crackme_path) -> None:
    src = solvers.generate_solver("static_string_reconstruct", str(crackme_path), "x86_64", 64)
    result = solvers.execute_solver(src)

    assert result["returncode"] == 0, result["stderr"]
    assert "FLAG{ok}" in result["stdout"]


@pytest.mark.parametrize("code", ["", "   \n\t"])
def test_execute_solver_rejects_empty_code(code: str) -> None:
    r = solvers.execute_solver(code)
    assert r == {"stdout": "", "stderr": "No code provided", "returncode": -1}


def test_execute_solver_reports_a_nonzero_exit() -> None:
    r = solvers.execute_solver("import sys; sys.exit(3)")
    assert r["returncode"] == 3


def test_execute_solver_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(solvers, "SOLVER_TIMEOUT", 1)
    r = solvers.execute_solver("import time; time.sleep(30)")
    assert r["returncode"] == -1
    assert "timed out" in r["stderr"]


def test_execute_solver_wraps_unexpected_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a, **_k):
        raise RuntimeError("subprocess exploded")

    monkeypatch.setattr(solvers, "run_script", boom)
    r = solvers.execute_solver("print('hi')")
    assert r["returncode"] == -1
    assert "subprocess exploded" in r["stderr"]


def test_execute_solver_reports_the_strict_sandbox_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = b"sandbox: no bwrap/unshare available - target ran UNSANDBOXED - refused (TRIAGE_SANDBOX=strict)"
    unrunnable = ProcResult(
        returncode=None,
        stdout=b"",
        stderr=refusal,
        timed_out=False,
        seconds=0.0,
        cmd="",
        runnable=False,
    )
    monkeypatch.setattr(solvers, "run_script", lambda *a, **k: unrunnable)
    r = solvers.execute_solver("print('hi')")
    assert r["returncode"] == -1
    assert refusal.decode() in r["stderr"]


def test_execute_solver_reports_a_timeout_from_run_script(monkeypatch: pytest.MonkeyPatch) -> None:
    timed_out = ProcResult(
        returncode=None,
        stdout=b"",
        stderr=b"",
        timed_out=True,
        seconds=0.0,
        cmd="",
    )
    monkeypatch.setattr(solvers, "run_script", lambda *a, **k: timed_out)
    r = solvers.execute_solver("print('hi')")
    assert r["returncode"] == -1
    assert "timed out" in r["stderr"]


@pytest.mark.parametrize("solver_id", _REMOTE_SOLVER_IDS)
def test_remote_solver_scripts_embed_the_target_override_header(
    solver_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TARGET_HOST", raising=False)
    monkeypatch.delenv("TARGET_PORT", raising=False)
    src = solvers.generate_solver(solver_id, "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, f"<{solver_id}>", "exec")
    ns = _exec_target_header(src)
    assert ns["TARGET_HOST"] == "target"
    assert ns["TARGET_PORT"] == 1337
    assert "remote(TARGET_HOST, TARGET_PORT)" in src
    assert 'remote("target", 1337)' not in src


@pytest.mark.parametrize("solver_id", _REMOTE_SOLVER_IDS)
def test_remote_solver_scripts_resolve_the_target_from_env(solver_id: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TARGET_HOST", "env.host")
    monkeypatch.setenv("TARGET_PORT", "4242")
    ns = _exec_target_header(solvers.generate_solver(solver_id, "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "env.host"
    assert ns["TARGET_PORT"] == 4242


def test_remote_solver_scripts_resolve_the_target_from_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TARGET_HOST", raising=False)
    monkeypatch.delenv("TARGET_PORT", raising=False)
    monkeypatch.setattr(sys, "argv", ["solver.py", "argv.host", "1234"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "argv.host"
    assert ns["TARGET_PORT"] == 1234


def test_remote_solver_scripts_prefer_argv_over_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TARGET_HOST", "env.host")
    monkeypatch.setenv("TARGET_PORT", "4242")
    monkeypatch.setattr(sys, "argv", ["solver.py", "argv.host", "1234"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "argv.host"
    assert ns["TARGET_PORT"] == 1234


def test_remote_solver_scripts_ignore_the_pwntools_flag_positionals(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TARGET_HOST", raising=False)
    monkeypatch.delenv("TARGET_PORT", raising=False)
    monkeypatch.setattr(sys, "argv", ["solver.py", "REMOTE"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "target"
    assert ns["TARGET_PORT"] == 1337
    monkeypatch.setattr(sys, "argv", ["solver.py", "REMOTE", "argv.host", "1234"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "argv.host"
    assert ns["TARGET_PORT"] == 1234


def test_remote_solver_scripts_require_a_host_and_port_pair(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TARGET_HOST", raising=False)
    monkeypatch.delenv("TARGET_PORT", raising=False)
    monkeypatch.setattr(sys, "argv", ["solver.py", "only.host"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "target"
    monkeypatch.setattr(sys, "argv", ["solver.py", "argv.host", "not-a-port"])
    ns = _exec_target_header(solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64))
    assert ns["TARGET_HOST"] == "target"


def test_generate_solver_bakes_the_requested_host_and_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TARGET_HOST", raising=False)
    monkeypatch.delenv("TARGET_PORT", raising=False)
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64, host="10.0.0.5", port=9999)
    assert "TARGET_HOST = '10.0.0.5'" in src
    assert "TARGET_PORT = 9999" in src
    ns = _exec_target_header(src)
    assert ns["TARGET_HOST"] == "10.0.0.5"
    assert ns["TARGET_PORT"] == 9999


def test_local_solver_scripts_do_not_carry_the_target_block() -> None:
    for solver_id in sorted(set(solvers.SOLVER_GENERATORS) - set(_REMOTE_SOLVER_IDS)):
        assert "TARGET_HOST" not in solvers.generate_solver(solver_id, "./target.bin", "x86_64", 64)


def test_execute_solver_passes_the_target_through_as_env(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def fake_run_script(code: str, **kwargs):
        captured["code"] = code
        captured.update(kwargs)
        return ProcResult(0, b"ok", b"", False, 0.0, "")

    monkeypatch.setattr(solvers, "run_script", fake_run_script)
    r = solvers.execute_solver("print('hi')", host="h.example", port=1234)
    assert r["returncode"] == 0
    assert captured["env"] == {"TARGET_HOST": "h.example", "TARGET_PORT": "1234"}

    captured.clear()
    solvers.execute_solver("print('hi')")
    assert captured["env"] is None


_FIXTURE_C = """#include <stdio.h>
int main(void) {
    puts("FIXTURE-BANNER ok");
    fflush(stdout);
    return 0;
}
"""


def _fixture_tools_available() -> bool:
    if platform.system() != "Linux":
        return False
    try:
        probe = subprocess.run(
            ["bash", "-c", "command -v gcc >/dev/null && command -v socat >/dev/null"],
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


requires_fixture_tools = pytest.mark.skipif(not _fixture_tools_available(), reason="gcc/socat unavailable")


def _compile_banner_fixture(tmp_path) -> str:
    src = tmp_path / "banner_fixture.c"
    src.write_text(_FIXTURE_C, encoding="utf-8")
    elf = tmp_path / "banner_fixture"
    proc = subprocess.run(["gcc", "-O0", "-o", str(elf), str(src)], capture_output=True, timeout=120, check=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return str(elf)


def _emitted_conn(src: str) -> str:
    return "def conn():" + src.split("def conn():", 1)[1].split("\n\n", 1)[0] + "\n"


def _banner_driver(src: str) -> str:
    return (
        _emitted_header(src)
        + "from pwn import *\n\n"
        + _emitted_conn(src)
        + "\nargs.REMOTE = True\nio = conn()\nprint(io.recvline(timeout=15).decode(errors='replace'))\nio.close()\n"
    )


@requires_fixture_tools
def test_emitted_solver_reaches_a_local_fixture_service(tmp_path) -> None:
    elf = _compile_banner_fixture(tmp_path)

    baked_port = runner.pick_port()
    baked_src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64, host="127.0.0.1", port=baked_port)
    res = runner.run_script(
        _banner_driver(baked_src),
        net=True,
        server_cmd=runner.build_server_cmd(elf, "flag{smoke}", baked_port),
        server_port=baked_port,
        timeout=90.0,
    )
    assert res.runnable, res.stderr.decode("utf-8", "replace")
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")[-800:]
    assert "FIXTURE-BANNER" in res.stdout.decode("utf-8", "replace")

    env_port = runner.pick_port()
    env_src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64)
    res = runner.run_script(
        _banner_driver(env_src),
        net=True,
        server_cmd=runner.build_server_cmd(elf, "flag{smoke}", env_port),
        server_port=env_port,
        timeout=90.0,
        env={"TARGET_HOST": "127.0.0.1", "TARGET_PORT": str(env_port)},
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")[-800:]
    assert "FIXTURE-BANNER" in res.stdout.decode("utf-8", "replace")


def test_format_string_emits_the_bounded_probe_and_argv_retry() -> None:
    src = solvers.generate_solver("format_string_exploit", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<format_string:probe>", "exec")
    assert 'b"%%%d$p" % i for i in range(1, 17)' in src
    assert "use_argv" in src
    assert "process([elf.path, PROBE]" in src
    assert "fmtstr_payload(offset" in src
    assert "FMT_OFFSET = 0" in src


def test_format_string_bakes_a_recovered_fmt_offset_and_skips_the_sweep() -> None:
    src = solvers.generate_solver("format_string_exploit", "./target.bin", "x86_64", 64, fmt_offset=7)
    ast.parse(src)
    compile(src, "<format_string:offset>", "exec")
    assert "FMT_OFFSET = 7" in src
    assert "FMT_OFFSET = 0" not in src


def test_got_overwrite_discovers_the_fmt_offset_with_a_marker_sweep() -> None:
    src = solvers.generate_solver("got_overwrite", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<got_overwrite:sweep>", "exec")
    assert 'TARGET_FUNC = "atoi"' in src
    assert "MARKER_QWORD" in src
    assert "sweep_fmt_offset(io)" in src
    assert "fmtstr_payload(offset" in src
    assert "FMT_OFFSET  = 6" not in src


def test_got_overwrite_bakes_a_recovered_fmt_offset() -> None:
    src = solvers.generate_solver("got_overwrite", "./target.bin", "x86_64", 64, fmt_offset=11)
    ast.parse(src)
    compile(src, "<got_overwrite:offset>", "exec")
    assert "FMT_OFFSET = 11" in src
    assert "FMT_OFFSET = 0" not in src


def test_generate_solver_fmt_offset_leaves_other_solvers_untouched() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64, fmt_offset=7)
    ast.parse(src)
    assert "FMT_OFFSET" not in src


def test_generate_solver_stages_companions_as_a_labelled_header() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64, companions={"libc": "./lib/libc.so.6"})
    ast.parse(src)
    assert "COMPANIONS = {'libc': './lib/libc.so.6'}" in src


def test_ret2csu_finds_the_gadget_pair_by_byte_pattern() -> None:
    src = solvers.generate_solver("ret2csu_chain", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<ret2csu:bytes>", "exec")
    assert 'CSU_POP = b"\\x5b\\x5d\\x41\\x5c\\x41\\x5d\\x41\\x5e\\x41\\x5f\\xc3"' in src
    assert "CSU_CALL = (" in src
    assert "find_in_exec(CSU_POP)" in src
    assert "find_in_exec(CSU_CALL)" in src
    assert "+ 0x1a" not in src
    assert 'CALL_FUNC = "read"' in src


def test_one_gadget_uses_a_companion_or_bundled_libc_identity() -> None:
    src = solvers.generate_solver("one_gadget_rce", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<one_gadget:libc>", "exec")
    assert "/lib/x86_64-linux-gnu" not in src
    assert 'LIBC_PATH = os.environ.get("LIBC_PATH") or "./libc.so.6"' in src


def test_one_gadget_replaces_pinned_offsets_with_a_paste_block() -> None:
    src = solvers.generate_solver("one_gadget_rce", "./target.bin", "x86_64", 64)
    ast.parse(src)
    assert "ONE_GADGET_OFFSETS = []" in src
    assert "one_gadget" in src
    assert "ONE_GADGET_OFFSETS = [0x" not in src


def test_one_gadget_stage1_leak_matches_the_ret2libc_shape() -> None:
    src = solvers.generate_solver("one_gadget_rce", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<one_gadget:stage1>", "exec")
    assert 'SECOND_FN = "gets"' in src
    assert "elf.got[SECOND_FN]" in src
    assert "csu" in src


def test_ret2libc_emits_a_second_got_leak_and_alignment_note() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<ret2libc:refresh>", "exec")
    assert "elf.got[SECOND_FN]" in src
    assert "movaps" in src
    assert "RET_GADGET" in src


def test_ret2libc_resolves_libc_from_the_bundle_not_the_distro() -> None:
    src = solvers.generate_solver("ret2libc", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<ret2libc:libc>", "exec")
    assert "/lib/x86_64-linux-gnu" not in src
    assert 'LIBC_PATH = os.environ.get("LIBC_PATH") or "./libc.so.6"' in src


def test_stack_pivot_emits_staged_blob_and_pivot_mode_order() -> None:
    src = solvers.generate_solver("stack_pivot", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<stack_pivot:shape>", "exec")
    assert "STAGE_NAME = 0x40" in src
    assert "STAGE_BLOB = 0x100" in src
    assert "p64(chain_addr - 8)" in src
    assert src.index('"leave"') < src.index('"pop_rsp"') < src.index('"xchg"')


def test_heap_menu_tcache_emits_menu_map_probe_and_safe_linking_note() -> None:
    src = solvers.generate_solver("heap_menu_tcache", "./target.bin", "x86_64", 64)
    ast.parse(src)
    compile(src, "<heap_menu_tcache:shape>", "exec")
    assert 'MENU_ALLOC = b"1"' in src
    assert 'MENU_FREE = b"2"' in src
    assert 'MENU_EDIT = b"3"' in src
    assert 'MENU_PRINT = b"4"' in src
    assert "H-MENU-FAIL" in src
    assert "safe-linking" in src


def test_partial_overwrite_patches_only_the_low_saved_rip_bytes() -> None:
    src = solvers.generate_solver("partial_overwrite", "./target.bin", "x86_64", 64, overflow_offset=56)
    ast.parse(src)
    compile(src, "<partial_overwrite:shape>", "exec")
    assert "OFFSET  = 56" in src
    assert "p64(RETURN_TO)[:N_BYTES]" in src
    assert "N_BYTES = 1" in src
