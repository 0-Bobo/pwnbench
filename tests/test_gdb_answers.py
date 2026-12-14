from __future__ import annotations

import platform
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from triage_web.autopwn import registry, tracer
from triage_web.autopwn import strat_gdb_answers as mod
from triage_web.autopwn.strat_gdb_answers import (
    DEFAULT_STDIN_LINES,
    MAX_STDIN_LINES,
    WRITE_SYSCALL_CATCH,
    _flag_shaped,
    _numeric_feed,
    _stage_stdin,
    build_gdb_cmds,
    solve_gdb_answers,
)
from triage_web.autopwn.trace_snapshots import FLAG_PATTERN
from triage_web.autopwn.tracer import TraceResult
from triage_web.autopwn.writeup import _CWE_IDS, _REMEDIATION, _SEVERITY, _VULN_CLASS

GDB_WHY = "runtime-only value: trace under gdb and decode registers/memory"


def _dummy(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.write_bytes(b"\x7fELF" + b"\x00" * 8)
    return target


def _gate_open(monkeypatch: pytest.MonkeyPatch, imports: frozenset[str] = frozenset({"puts"})) -> None:
    monkeypatch.setattr(mod, "_gate_refusal", lambda p: None)
    monkeypatch.setattr(mod, "_imports_of", lambda p: imports)


def _install_adapter(monkeypatch: pytest.MonkeyPatch, script: list[TraceResult], calls: list, blobs: list) -> None:
    class _Adapter:
        def run(self, binary, **kwargs):
            calls.append(kwargs)
            blobs.append((Path(binary).parent / kwargs["stdin"]).read_bytes())
            return script.pop(0)

    monkeypatch.setattr(mod, "TraceAdapter", _Adapter)


def _view(target: Path, **overrides: object) -> registry.StaticView:
    fields: dict = {
        "path": str(target),
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset(),
        "func_names": frozenset(),
        "strings_lc": "",
        "wins": (),
        "smc_reason": None,
        "gnu_stack": "rw",
    }
    fields.update(overrides)
    return registry.StaticView(**fields)


def test_build_gdb_cmds_breaks_the_identified_import_surface():
    assert build_gdb_cmds(frozenset({"malloc", "puts", "strcmp", "__isoc99_scanf", "scanf"})) == (
        "break scanf",
        "break __isoc99_scanf",
        "break puts",
        "break strcmp",
    )


def test_build_gdb_cmds_falls_back_to_write_syscall_catch():
    assert build_gdb_cmds(frozenset()) == (WRITE_SYSCALL_CATCH,)
    assert build_gdb_cmds(frozenset({"malloc", "free"})) == (WRITE_SYSCALL_CATCH,)


def test_stage_stdin_writes_newline_terminated_file(tmp_path):
    name = _stage_stdin(tmp_path, [b"0", b"1"], 2)
    assert name == ".gdb_answers_stdin_2.txt"
    assert (tmp_path / name).read_bytes() == b"0\n1\n"


def test_numeric_feed_keeps_decimal_candidates():
    assert _numeric_feed(["415710747049308268", "31337", "-7"]) == ["415710747049308268", "31337", "-7"]


def test_numeric_feed_converts_fitting_hex_and_skips_the_rest():
    assert _numeric_feed(["2823a0c041"]) == [str(int("2823a0c041", 16)), "2823a0c041"]
    assert _numeric_feed(["15af56f2f4295e9d38"]) == []
    assert _numeric_feed(["flag{test}"]) == []


def test_numeric_feed_caps_at_max_stdin_lines():
    assert len(_numeric_feed([str(i) for i in range(64)])) == MAX_STDIN_LINES


def test_flag_shaped_filters_and_dedups_in_order():
    assert _flag_shaped(["deadbeef", "flag{abcd}", "flag{abcd}", "flag{efgh}"], FLAG_PATTERN) == [
        "flag{abcd}",
        "flag{efgh}",
    ]


def test_solve_recovers_flag_on_first_run(monkeypatch, tmp_path):
    target = _dummy(tmp_path)
    _gate_open(monkeypatch)
    script = [
        TraceResult(
            events=[{"seq": 0}],
            event_count=1,
            seconds=0.01,
            reason="completed",
            note="",
            snapshot_bytes=64,
            answers=[{"seq": 0, "candidates": ["deadbeef", "flag{runtime_built}"]}],
        )
    ]
    calls: list = []
    blobs: list = []
    _install_adapter(monkeypatch, script, calls, blobs)
    result = solve_gdb_answers(target)
    assert result.ok
    assert result.flag == "flag{runtime_built}"
    assert result.candidates == ["flag{runtime_built}"]
    assert result.reason == "flag candidate matched after 1 trace run(s)"
    assert calls[0]["gdb_cmds"] == ("break puts",)
    assert blobs == [b"\n".join(DEFAULT_STDIN_LINES) + b"\n"]
    assert not (tmp_path / ".gdb_answers_stdin_0.txt").exists()


def test_solve_feeds_decoded_numbers_forward(monkeypatch, tmp_path):
    target = _dummy(tmp_path)
    _gate_open(monkeypatch)
    script = [
        TraceResult(
            events=[{"seq": 0}],
            event_count=1,
            seconds=0.01,
            reason="completed",
            note="",
            snapshot_bytes=64,
            answers=[{"seq": 0, "candidates": ["415710747049308268"]}],
        ),
        TraceResult(
            events=[{"seq": 1}],
            event_count=1,
            seconds=0.01,
            reason="completed",
            note="",
            snapshot_bytes=64,
            answers=[{"seq": 1, "candidates": ["flag{fed_forward}"]}],
        ),
    ]
    calls: list = []
    blobs: list = []
    _install_adapter(monkeypatch, script, calls, blobs)
    result = solve_gdb_answers(target)
    assert result.ok
    assert result.flag == "flag{fed_forward}"
    assert result.reason == "flag candidate matched after 2 trace run(s)"
    assert len(calls) == 2
    assert blobs[1] == b"415710747049308268\n"


def test_solve_caps_at_three_runs_and_reports_failure(monkeypatch, tmp_path):
    target = _dummy(tmp_path)
    _gate_open(monkeypatch)
    script = []
    for seq, cand in enumerate(("111", "222", "333")):
        script.append(
            TraceResult(
                events=[{"seq": seq}],
                event_count=1,
                seconds=0.01,
                reason="completed",
                note="",
                snapshot_bytes=64,
                answers=[{"seq": seq, "candidates": [cand]}],
            )
        )
    calls: list = []
    blobs: list = []
    _install_adapter(monkeypatch, script, calls, blobs)
    result = solve_gdb_answers(target)
    assert not result.ok
    assert result.flag is None
    assert result.candidates == []
    assert len(calls) == 3
    assert result.reason == "no flag-shaped candidate in runtime state after 3 trace run(s)"


def test_solve_stops_early_when_the_trace_fails(monkeypatch, tmp_path):
    target = _dummy(tmp_path)
    _gate_open(monkeypatch)
    script = [
        TraceResult(events=[], event_count=0, seconds=0.01, reason="error", note="boom", snapshot_bytes=0, answers=[])
    ]
    calls: list = []
    blobs: list = []
    _install_adapter(monkeypatch, script, calls, blobs)
    result = solve_gdb_answers(target)
    assert not result.ok
    assert len(calls) == 1
    assert result.reason == "trace failed: error: boom"


def test_solve_honours_a_custom_flag_pattern(monkeypatch, tmp_path):
    target = _dummy(tmp_path)
    _gate_open(monkeypatch)
    script = [
        TraceResult(
            events=[{"seq": 0}],
            event_count=1,
            seconds=0.01,
            reason="completed",
            note="",
            snapshot_bytes=64,
            answers=[{"seq": 0, "candidates": ["flag{builtin}", "ptm{custom}"]}],
        )
    ]
    calls: list = []
    blobs: list = []
    _install_adapter(monkeypatch, script, calls, blobs)
    result = solve_gdb_answers(target, flag_pattern=r"ptm\{.+?\}")
    assert result.flag == "ptm{custom}"
    assert result.candidates == ["ptm{custom}"]


def test_solve_refuses_non_elf_without_tracing(monkeypatch, tmp_path):
    target = tmp_path / "prog.exe"
    target.write_bytes(b"MZ" + b"\x00" * 62)

    def _boom(*args, **kwargs):
        raise AssertionError("adapter must not run")

    monkeypatch.setattr(mod, "TraceAdapter", _boom)
    result = solve_gdb_answers(target)
    assert not result.ok
    assert result.flag is None
    assert "not an ELF" in result.reason


def test_gdb_answers_scores_for_stdin_reading_x86_elf(monkeypatch, tmp_path):
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")
    assert registry._score_gdb_answers(_view(tmp_path, imports=frozenset({"__isoc99_scanf", "puts"}))) == (74, GDB_WHY)


def test_gdb_answers_scores_for_checker_words_alone(monkeypatch, tmp_path):
    monkeypatch.setattr(tracer, "gdb_probe", lambda: "native")
    assert registry._score_gdb_answers(_view(tmp_path, strings_lc="correct\nwelcome")) == (74, GDB_WHY)


@pytest.mark.parametrize(
    ("overrides", "probe"),
    [
        ({"fmt": "PE"}, "native"),
        ({"arch": "arm"}, "native"),
        ({"imports": frozenset({"socket", "puts"})}, "native"),
        ({"wins": ("win",)}, "native"),
        ({"imports": frozenset({"fgets"})}, "native"),
        ({"imports": frozenset({"scanf"})}, "native"),
        ({"imports": frozenset({"__isoc99_scanf"})}, "missing"),
    ],
)
def test_gdb_answers_refuses_to_score(monkeypatch, tmp_path, overrides, probe):
    monkeypatch.setattr(tracer, "gdb_probe", lambda: probe)
    assert registry._score_gdb_answers(_view(tmp_path, **overrides)) is None


def test_gdb_answers_is_registered_after_uncalled_fn():
    names = [s.name for s in registry.STRATEGIES]
    assert "gdb_answers" in names
    idx = names.index("gdb_answers")
    assert names[idx - 1] == "uncalled_fn"
    assert names[idx + 1] == "z3"
    # +1: 35 vm_lift; 40 srop; 46 pie_ret2libc; 47 heap; 48 pivot;
    # 51 triton_concolic; 53 ussd_channel; 54 gs_vm; 73 meda/medisplay;
    # 56 fmt_write/one_gadget/partial_overwrite
    # (append-time pins trail the classic set; order pinned in each strategy's tests)
    assert len(names) == 36


def test_run_strategy_dispatches_and_clamps_timeout(monkeypatch, tmp_path):
    seen: dict = {}

    def _fake(path, *, flag_pattern=None, timeout=120.0, args=(), stdin=""):
        seen["path"] = path
        seen["flag_pattern"] = flag_pattern
        seen["timeout"] = timeout
        seen["args"] = args
        seen["stdin"] = stdin
        return SimpleNamespace(ok=True, flag="flag{dispatched}", candidates=["flag{dispatched}"], reason="done")

    monkeypatch.setattr("triage_web.autopwn.strat_gdb_answers.solve_gdb_answers", _fake)
    ctx = registry.RunCtx(path=str(tmp_path / "target"), flag_pattern=None, remaining=5.0)
    attempt = registry.run_strategy("gdb_answers", ctx)
    assert attempt.strategy == "gdb_answers"
    assert attempt.ok
    assert attempt.flag == "flag{dispatched}"
    assert "candidates=1" in attempt.detail
    assert "done" in attempt.detail
    assert seen["timeout"] == 30.0


def test_writeup_documents_gdb_answers():
    assert _SEVERITY["gdb_answers"] == "medium"
    assert _CWE_IDS["gdb_answers"] == "200"
    assert "runtime" in _VULN_CLASS["gdb_answers"]
    assert _REMEDIATION["gdb_answers"]


def _gcc_available() -> bool:
    if platform.system() != "Linux":
        return False
    try:
        probe = subprocess.run(["gcc", "--version"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


@pytest.mark.skipif(not _gcc_available(), reason="gcc unavailable")
def test_live_e2e_gdb_answers_recovers_runtime_built_flag(monkeypatch, tmp_path):
    src = tmp_path / "value_gate.c"
    src.write_text(
        "#include <stdio.h>\n"
        "\n"
        "int main(void)\n"
        "{\n"
        "    char flag[64];\n"
        "    long a, b, c, guess;\n"
        '    puts("welcome to the value gate");\n'
        '    if (scanf("%ld %ld %ld", &a, &b, &c) != 3) {\n'
        '        puts("bad input");\n'
        "        return 1;\n"
        "    }\n"
        '    sprintf(flag, "flag{%lx%lx%lx}", 0x15af56UL, 0xf2f429UL, 0x5e9d38UL);\n'
        '    puts("enter the key");\n'
        '    if (scanf("%ld", &guess) != 1) {\n'
        '        puts("bad input");\n'
        "        return 1;\n"
        "    }\n"
        "    if (guess == a + b + c) {\n"
        '        printf("%s\\n", flag);\n'
        "    } else {\n"
        '        puts("wrong");\n'
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    elf = tmp_path / "value_gate"
    compiled = subprocess.run(["gcc", "-O0", "-g", "-o", str(elf), str(src)], capture_output=True, timeout=60)
    assert compiled.returncode == 0, compiled.stderr.decode("utf-8", "replace")
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    result = solve_gdb_answers(elf)
    assert result.ok, result.log
    assert result.flag == "flag{15af56f2f4295e9d38}"
    assert result.candidates == ["flag{15af56f2f4295e9d38}"]
