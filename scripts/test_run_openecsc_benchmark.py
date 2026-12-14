from __future__ import annotations

import json
import runpy
import types
from pathlib import Path

import pytest
import run_openecsc_benchmark as bench
from flag_oracle import flag_matches

from triage_web.autopwn.runner import ProcResult, extract_flags

ELF_MAGIC = b"\x7fELF" + b"\x00" * 12


def _wd_fast_target():
    return "ok-fast"


def _wd_slow_target():
    import time

    time.sleep(60)
    return "should never return"


def _write_challenge_dir(tmp_path, challenge: str, files: list[tuple[str, bytes]]) -> dict:
    chall_dir = tmp_path
    for part in challenge.split("/"):
        chall_dir = chall_dir / part
    attachments = chall_dir / "attachments"
    attachments.mkdir(parents=True, exist_ok=True)
    declared = []
    for name, content in files:
        (attachments / name).write_bytes(content)
        declared.append({"name": name, "type": "upload", "path": f"./attachments/{name}", "dynamic": False})
    return {"files": declared}


def test_combined_flag_pattern_ors_two_lines_and_locates_embedded_flag():
    flags_text = "^SYN\\{[a-z]{3}\\}$\n^ALT\\{[a-z]{3}\\}$\n"
    pattern = bench.combined_flag_pattern(flags_text)
    assert pattern == "(?:SYN\\{[a-z]{3}\\}|ALT\\{[a-z]{3}\\})"
    hits = extract_flags(b"Welcome\nYour flag: SYN{abc} enjoy\n", pattern)
    assert hits[0] == "SYN{abc}"
    hits2 = extract_flags(b"no banner here, just ALT{xyz} mid-sentence\n", pattern)
    assert hits2[0] == "ALT{xyz}"


def test_combined_flag_pattern_returns_none_for_literal_only():
    assert bench.combined_flag_pattern("SYN{literal_only}\n") is None


def test_spawn_reimport_as_mp_main_is_a_no_op(capsys):
    runpy.run_path(bench.__file__, run_name="__mp_main__")
    captured = capsys.readouterr()
    assert captured.out == ""


class _FakeSolveResult:
    def __init__(self, success, flag, seconds=1.2, strategy="angr", attempts=None):
        self.success = success
        self.flag = flag
        self.seconds = seconds
        self.strategy = strategy
        self.attempts = attempts or []


def test_classify_solved_surfaces_angr_confidence():
    fake = _FakeSolveResult(
        True,
        "SYN{abc}",
        attempts=[
            {
                "strategy": "angr",
                "ok": True,
                "seconds": 1.0,
                "detail": "recovered",
                "flag": "SYN{abc}",
                "confidence": "verified",
            }
        ],
    )
    result = bench.classify("round-1/rev01", {"kind": "static", "solvability": "mechanical"}, fake, "^SYN\\{abc\\}$\n")
    assert result.outcome == "solved"
    assert result.angr_confidence == "verified"


def test_classify_out_of_scope_for_service_kind():
    entry = {"kind": "service", "solvability": "needs-new-strategy", "solvability_note": ""}
    not_attempted = bench.classify("round-1/pwn01", entry, None, "^SYN\\{x\\}$\n")
    assert not_attempted.outcome == "out-of-scope"

    fake = _FakeSolveResult(True, "SYN{x}")
    attempted = bench.classify("round-1/pwn01", entry, fake, "^SYN\\{x\\}$\n")
    assert attempted.outcome == "solved"


def test_classify_out_of_scope_for_manual_only():
    entry = {"kind": "static", "solvability": "manual-only", "solvability_note": "no autopwn shape"}
    result = bench.classify("round-2/rev02", entry, _FakeSolveResult(False, None), "^SYN\\{x\\}$\n")
    assert result.outcome == "out-of-scope"
    assert result.note == "no autopwn shape"


@pytest.mark.parametrize(
    "argv, bad_id",
    [
        (["not-a-valid-challenge-path"], "not-a-valid-challenge-path"),
        (["round-1/rev01", "bogus/path"], "bogus/path"),
    ],
    ids=["single", "list-form"],
)
def test_cli_rejects_non_matching_positional_before_filesystem_access(monkeypatch, capsys, argv, bad_id):
    calls = []
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(bench, "load_manifest", lambda *a, **k: calls.append(("load_manifest", a)))
    code = bench.main(argv)
    assert code != 0
    assert calls == []
    assert bad_id in capsys.readouterr().err


def test_combined_flag_pattern_two_line_or_graded_end_to_end_by_flag_matches():
    flags_text = "^SYN\\{[a-z]{3}\\}$\n^ALT\\{[a-z]{3}\\}$\n"
    pattern = bench.combined_flag_pattern(flags_text)
    for program_output, expected_hit in (
        (b"banner\nflag: SYN{abc} trailer\n", "SYN{abc}"),
        (b"different banner ALT{xyz} noise\n", "ALT{xyz}"),
    ):
        hit = extract_flags(program_output, pattern)[0]
        assert hit == expected_hit
        assert flag_matches(hit, flags_text)


def test_classify_false_positive_when_flag_shaped_but_does_not_match():
    fake = _FakeSolveResult(True, "flag{wrong}")
    entry = {"kind": "static", "solvability": "mechanical"}
    result = bench.classify("round-2/rev01", entry, fake, "^SYN\\{right\\}$\n")
    assert result.outcome == "false-positive"


def test_classify_no_flag_when_solve_did_not_succeed():
    fake = _FakeSolveResult(False, None)
    entry = {"kind": "static", "solvability": "mechanical"}
    result = bench.classify("round-2/rev02", entry, fake, "^SYN\\{x\\}$\n")
    assert result.outcome == "no-flag"


def test_classify_timeout_when_solve_result_is_none():
    entry = {"kind": "static", "solvability": "mechanical"}
    result = bench.classify("round-2/rev03", entry, None, "^SYN\\{x\\}$\n")
    assert result.outcome == "timeout"


def test_attempt_rows_projection_strips_flag_script_and_caps_reason():
    fake = _FakeSolveResult(
        True,
        "SYN{abc}",
        attempts=[
            {
                "strategy": "angr",
                "ok": True,
                "seconds": 2.5,
                "detail": "stdin=<key> stdout=b'Correct!\\n'",
                "flag": "SYN{abc}",
                "script": "pwn.remote('127.0.0.1', 9999)",
                "confidence": "verified",
            },
            {"strategy": "z3", "ok": False, "seconds": 0.4, "detail": "d" * 300},
        ],
    )
    result = bench.classify("round-1/rev01", {"kind": "static", "solvability": "mechanical"}, fake, "^SYN\\{abc\\}$\n")
    assert result.outcome == "solved"
    assert len(result.attempts) == 2
    for row in result.attempts:
        assert set(row.keys()) == {"strategy", "ok", "confidence", "seconds", "reason"}
    assert not any("flag" in row or "script" in row for row in result.attempts)
    assert result.attempts[0]["strategy"] == "angr"
    assert result.attempts[0]["confidence"] == "verified"
    assert result.attempts[1]["confidence"] == ""
    assert len(result.attempts[1]["reason"]) <= 160


def test_timeout_and_out_of_scope_rows_carry_empty_attempts():
    manual_entry = {"kind": "static", "solvability": "manual-only", "solvability_note": "no autopwn shape"}
    out_of_scope = bench.classify("round-2/rev02", manual_entry, _FakeSolveResult(False, None), "^SYN\\{x\\}$\n")
    assert out_of_scope.outcome == "out-of-scope"
    assert out_of_scope.attempts == []
    timeout = bench.classify("round-2/rev03", {"kind": "static", "solvability": "mechanical"}, None, "^SYN\\{x\\}$\n")
    assert timeout.outcome == "timeout"
    assert timeout.attempts == []


def test_false_positive_and_no_flag_rows_carry_attempts():
    attempts = [
        {"strategy": "angr", "ok": True, "seconds": 3.0, "detail": "shape-only candidate", "confidence": "shape-only"}
    ]
    entry = {"kind": "static", "solvability": "mechanical"}
    false_positive = bench.classify(
        "round-2/rev01", entry, _FakeSolveResult(True, "flag{wrong}", attempts=attempts), "^SYN\\{right\\}$\n"
    )
    assert false_positive.outcome == "false-positive"
    assert false_positive.attempts and false_positive.attempts[0]["strategy"] == "angr"
    no_flag = bench.classify("round-2/rev02", entry, _FakeSolveResult(False, None, attempts=attempts), "^SYN\\{x\\}$\n")
    assert no_flag.outcome == "no-flag"
    assert no_flag.attempts and no_flag.attempts[0]["reason"] == "shape-only candidate"


def test_run_with_watchdog_returns_the_real_result_for_a_fast_target():
    result = bench.run_with_watchdog(_wd_fast_target, (), 30.0)
    assert result == "ok-fast"


@pytest.mark.slow
def test_run_with_watchdog_hard_kills_an_overrunning_target():
    import time

    started = time.monotonic()
    result = bench.run_with_watchdog(_wd_slow_target, (), 2.0)
    elapsed = time.monotonic() - started
    assert result is None
    assert elapsed < 30.0


def test_resolve_target_keys_a_dotted_companion_by_lowercased_stem(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path, "round-1/rev01", [("primary", ELF_MAGIC), ("Helper.PY", b"print('hi')\n")]
    )
    primary, companions = bench.resolve_target(tmp_path, "round-1/rev01", challenge_json)[:2]
    assert primary is not None and primary.endswith("primary")
    assert "helper" in companions and companions["helper"].endswith("Helper.PY")


def test_resolve_target_no_binary_for_archive_only_challenge(tmp_path):
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("payload.zip", b"PK\x03\x04garbage")])
    assert bench.resolve_target(tmp_path, "round-1/rev01", challenge_json) == (None, {}, None)


def test_resolve_target_no_binary_for_no_declared_files(tmp_path):
    (tmp_path / "round-1" / "rev01").mkdir(parents=True)
    assert bench.resolve_target(tmp_path, "round-1/rev01", {"files": []}) == (None, {}, None)


def test_resolve_target_fails_closed_on_companion_label_outside_charset(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path, "round-1/rev01", [("primary", ELF_MAGIC), ("bad name.bin", b"data")]
    )
    assert bench.resolve_target(tmp_path, "round-1/rev01", challenge_json) == (None, {}, None)


def test_resolve_target_fails_closed_on_companion_label_collision(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path, "round-1/rev01", [("primary", ELF_MAGIC), ("notes.txt", b"a"), ("Notes.md", b"b")]
    )
    assert bench.resolve_target(tmp_path, "round-1/rev01", challenge_json) == (None, {}, None)


# ---------------------------------------------------------------------------
# Phase 45: nested-attachment resolution. When no top-level ELF/PE exists, the
# declared archive attachments (zip/tar/7z) are followed ONE level deep for a
# plausible executable member; the unwrap is recorded as provenance.
# ---------------------------------------------------------------------------


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_resolve_target_extracts_single_elf_member_from_zip(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path,
        "round-3/rev02",
        [("revrev.zip", _zip_bytes({"rev0": ELF_MAGIC, "rev1": b"\x70\x00\x1b\x00" + b"\x00" * 32}))],
    )
    primary, companions, provenance = bench.resolve_target(tmp_path, "round-3/rev02", challenge_json)

    assert primary is not None
    assert Path(primary).name.startswith("triage_member_")  # archives.py staged-extraction discipline
    assert Path(primary).read_bytes() == ELF_MAGIC
    # the archive itself still classifies as a companion (existing behavior unchanged)
    assert companions.get("revrev", "").endswith("revrev.zip")
    assert provenance == "target extracted from revrev.zip -> member rev0"


def test_resolve_target_picks_largest_executable_member_deterministically(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path,
        "round-1/rev01",
        [("chall.zip", _zip_bytes({"a_small": ELF_MAGIC, "b_big": ELF_MAGIC + b"\x00" * 48, "c_small": ELF_MAGIC}))],
    )
    primary, _companions, provenance = bench.resolve_target(tmp_path, "round-1/rev01", challenge_json)

    assert primary is not None and Path(primary).read_bytes() == ELF_MAGIC + b"\x00" * 48
    assert provenance == (
        "target extracted from chall.zip -> member b_big (largest, then name order, of 3 executable members)"
    )


def test_resolve_target_breaks_size_ties_by_member_name_order(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path, "round-1/rev01", [("chall.zip", _zip_bytes({"beta": ELF_MAGIC, "alpha": ELF_MAGIC}))]
    )
    _primary, _companions, provenance = bench.resolve_target(tmp_path, "round-1/rev01", challenge_json)

    assert provenance == (
        "target extracted from chall.zip -> member alpha (largest, then name order, of 2 executable members)"
    )


def test_resolve_target_non_executable_zip_degrades_honestly(tmp_path):
    challenge_json = _write_challenge_dir(
        tmp_path, "round-1/rev01", [("stuff.zip", _zip_bytes({"notes.txt": b"hello", "readme.md": b"hi"}))]
    )
    assert bench.resolve_target(tmp_path, "round-1/rev01", challenge_json) == (None, {}, None)


def test_resolve_target_nested_zip_in_zip_is_one_level_only(tmp_path):
    inner = _zip_bytes({"rev0": ELF_MAGIC})
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("outer.zip", _zip_bytes({"inner.zip": inner}))])
    # documented limit: one level only, so the nested ELF is NOT reached
    assert bench.resolve_target(tmp_path, "round-1/rev01", challenge_json) == (None, {}, None)


def test_resolve_target_macho_member_counts_as_executable(tmp_path):
    thin_macho = b"\xcf\xfa\xed\xfe" + b"\x00" * 16
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("tool.zip", _zip_bytes({"tool": thin_macho}))])
    primary, _companions, provenance = bench.resolve_target(tmp_path, "round-1/rev01", challenge_json)

    assert primary is not None and Path(primary).name.startswith("triage_member_")
    assert provenance == "target extracted from tool.zip -> member tool"


def test_run_one_static_archive_challenge_stamps_provenance_and_passes_context(tmp_path, monkeypatch):
    challenge_json = _write_challenge_dir(tmp_path, "round-3/rev02", [("revrev.zip", _zip_bytes({"rev0": ELF_MAGIC}))])
    chall_dir = tmp_path / "round-3" / "rev02"
    (chall_dir / "challenge.json").write_text(json.dumps(challenge_json), encoding="utf-8")
    (chall_dir / "flags.txt").write_text("^SYN\\{x\\}$\n", encoding="utf-8")
    manifest = {"challenges": {"round-3/rev02": {"kind": "static", "solvability": "mechanical"}}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)

    captured = {}

    def fake_watchdog(target, args, timeout):
        captured["target"] = target
        captured["args"] = args
        return _FakeSolveResult(False, None)

    monkeypatch.setattr(bench, "run_with_watchdog", fake_watchdog)

    result = bench.run_one("round-3/rev02", tmp_path, 30.0)

    provenance = "target extracted from revrev.zip -> member rev0"
    assert result.outcome == "no-flag"
    assert result.target_provenance == provenance
    assert captured["args"][0] is not None and Path(captured["args"][0]).name.startswith("triage_member_")
    assert captured["args"][4] == provenance  # context rides into solve() for the results.jsonl record


def test_table_target_column_appears_only_with_provenance(tmp_path, monkeypatch, capsys):
    manifest = {"challenges": {"round-1/rev01": {"kind": "static", "solvability": "mechanical"}}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)  # main() reads this module constant

    def fake_run_one_with(challenge, corpus_dir, budget):
        return bench.ChallengeResult(
            challenge, "no-flag", 1.0, target_provenance="target extracted from revrev.zip -> member rev0"
        )

    monkeypatch.setattr(bench, "run_one", fake_run_one_with)
    bench.main(["round-1/rev01"])
    out = capsys.readouterr().out
    header = out.splitlines()[0].split()
    assert header[-1] == "target"  # Phase 45 column rides the trace-column precedent
    assert "trace" not in header
    assert "target extracted from revrev.zip -> member rev0" in out

    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "no-binary", 0.0))
    bench.main(["round-1/rev01"])
    out = capsys.readouterr().out
    assert "target" not in out.splitlines()[0].split()  # plain table shape unchanged without provenance


def test_json_rows_carry_target_provenance(tmp_path, monkeypatch, capsys):
    manifest = {"challenges": {"round-1/rev01": {"kind": "static", "solvability": "mechanical"}}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)  # main() reads this module constant

    def fake_run_one_with(challenge, corpus_dir, budget):
        return bench.ChallengeResult(
            challenge, "no-flag", 1.0, target_provenance="target extracted from revrev.zip -> member rev0"
        )

    monkeypatch.setattr(bench, "run_one", fake_run_one_with)
    bench.main(["round-1/rev01", "--json"])
    records = json.loads(capsys.readouterr().out)
    assert records[0]["target_provenance"] == "target extracted from revrev.zip -> member rev0"

    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "no-binary", 0.0))
    bench.main(["round-1/rev01", "--json"])
    records = json.loads(capsys.readouterr().out)
    assert records[0]["target_provenance"] is None


def _write_service_manifest(tmp_path, challenge: str, flags_text: str, **entry_overrides) -> tuple[Path, dict]:
    chall_dir = tmp_path
    for part in challenge.split("/"):
        chall_dir = chall_dir / part
    chall_dir.mkdir(parents=True)
    (chall_dir / "flags.txt").write_text(flags_text, encoding="utf-8")
    entry = {"kind": "service", "solvability": "needs-new-strategy", "solvability_note": "", "files": []}
    entry.update(entry_overrides)
    return chall_dir, {"challenges": {challenge: entry}}


def _stub_service_harness(monkeypatch, *, binary_path="/srv/chall", port=9999, flag_template="SYN{[random 8]}"):
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: binary_path)
    monkeypatch.setattr(bench, "_service_flag_template", lambda d: flag_template)
    monkeypatch.setattr(bench, "synthesize_flag", lambda t: "SYN{deadbeef}")
    monkeypatch.setattr(bench, "pick_port", lambda: port)
    monkeypatch.setattr(
        bench, "serve_service", lambda b, f, s, p: ProcResult(0, b"SERVE_PROBE_OK\n", b"", False, 0.1, "probe")
    )


def test_run_one_service_resolves_via_provide_service_binary_not_resolve_target(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch, binary_path="/srv/chall", port=9999)

    def must_not_resolve_target(*a, **k):
        raise AssertionError("resolve_target must not be used for service challenges")

    monkeypatch.setattr(bench, "resolve_target", must_not_resolve_target)

    captured = {}

    def fake_watchdog(target, args, timeout):
        captured["target"] = target
        captured["args"] = args
        return _FakeSolveResult(False, None)

    monkeypatch.setattr(bench, "run_with_watchdog", fake_watchdog)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "no-flag"
    assert captured["target"] is bench._solve_wrapper_remote
    assert captured["args"][0] == "/srv/chall"
    assert captured["args"][3] == "127.0.0.1"
    assert captured["args"][4] == 9999
    assert "chdir=" in captured["args"][5]  # workdir wired (R4: the exploit shell cats the flag file)
    assert captured["args"][6] is None  # no bundled pair in the fake challenge dir
    assert result.serve == {
        "binary": "chall",
        "loader": "system",
        "flag_source": "synthesized deploy FLAG (+ flag file workdir)",
    }
    assert result.bundled_used is False


def test_run_one_service_serve_service_called_once_real_attempt_uses_solve_server_cmd(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    serve_calls = []
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: "/srv/chall")
    monkeypatch.setattr(bench, "_service_flag_template", lambda d: "SYN{[random 8]}")
    monkeypatch.setattr(bench, "synthesize_flag", lambda t: "SYN{deadbeef}")
    monkeypatch.setattr(bench, "pick_port", lambda: 9999)

    def fake_serve_service(binary_path, flag_value, exploit_script, port):
        serve_calls.append((binary_path, flag_value, exploit_script, port))
        return ProcResult(0, b"SERVE_PROBE_OK\n", b"", False, 0.1, "probe")

    monkeypatch.setattr(bench, "serve_service", fake_serve_service)

    solve_calls = []

    def fake_solve(path, **kw):
        solve_calls.append(kw)
        return _FakeSolveResult(False, None)

    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: target(*args))
    monkeypatch.setattr(bench, "solve", fake_solve)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "no-flag"
    assert len(serve_calls) == 1
    assert len(solve_calls) == 1
    assert solve_calls[0]["remote"] == ("127.0.0.1", 9999)
    assert "chdir=" in solve_calls[0]["server_cmd"]
    assert solve_calls[0]["companions"] is None


def test_run_one_service_source_only_compiled_path_is_served_not_out_of_scope(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch, binary_path="/src/build/compiled-chall")
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: _FakeSolveResult(False, None))

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome != "out-of-scope"


def test_run_one_service_served_and_solved_is_graded_solved(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{abc\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: _FakeSolveResult(True, "SYN{abc}"))

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "solved"


def test_run_one_service_unresolvable_binary_returns_out_of_scope_no_local_instance(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: None)

    def must_not_serve(*a, **k):
        raise AssertionError("must not serve when no local instance resolved")

    monkeypatch.setattr(bench, "serve_service", must_not_serve)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "out-of-scope"
    assert "no" in result.note and "local instance" in result.note


def test_run_one_service_missing_flag_template_returns_out_of_scope(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: "/srv/chall")
    monkeypatch.setattr(bench, "_service_flag_template", lambda d: None)

    def must_not_serve(*a, **k):
        raise AssertionError("must not serve without a FLAG template")

    monkeypatch.setattr(bench, "serve_service", must_not_serve)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "out-of-scope"


def test_run_one_service_probe_failure_returns_out_of_scope_port_bind(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: "/srv/chall")
    monkeypatch.setattr(bench, "_service_flag_template", lambda d: "SYN{[random 8]}")
    monkeypatch.setattr(bench, "synthesize_flag", lambda t: "SYN{deadbeef}")
    monkeypatch.setattr(bench, "pick_port", lambda: 9999)
    monkeypatch.setattr(
        bench, "serve_service", lambda b, f, s, p: ProcResult(1, b"", b"socat: bind failed", False, 0.1, "probe")
    )

    def must_not_solve(*a, **k):
        raise AssertionError("must not attempt solve() when the serve probe fails")

    monkeypatch.setattr(bench, "run_with_watchdog", must_not_solve)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "out-of-scope"
    assert "port-bind" in result.note
    # pre-probe early return: all four serve fields stay at their defaults
    assert result.bundled_used is None
    assert result.bundled_libc is None
    assert result.flag_shape_only is None
    assert result.serve is None


@pytest.mark.parametrize("challenge_id", ["round-2/pwn01", "round-3/pwn01"])
def test_run_one_service_docker_no_go_short_circuits_without_serving(tmp_path, monkeypatch, challenge_id):
    _chall_dir, manifest = _write_service_manifest(tmp_path, challenge_id, "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)

    def must_not_call(*a, **k):
        raise AssertionError("must not be called for a Docker no-go challenge")

    monkeypatch.setattr(bench, "provide_service_binary", must_not_call)
    monkeypatch.setattr(bench, "serve_service", must_not_call)

    result = bench.run_one(challenge_id, tmp_path, 30.0)

    assert result.outcome == "out-of-scope"
    assert "Docker" in result.note
    # pre-probe early return: all four serve fields stay at their defaults
    assert result.bundled_used is None
    assert result.bundled_libc is None
    assert result.flag_shape_only is None
    assert result.serve is None


def test_run_one_service_solved_row_stamps_bundled_serve_fields(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{abc\\}$\n")
    libs = _chall_dir / "src" / "libs"
    libs.mkdir(parents=True)
    (libs / "ld-linux-x86-64.so.2").write_bytes(ELF_MAGIC)
    (libs / "libc.so.6").write_bytes(ELF_MAGIC)
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: _FakeSolveResult(True, "SYN{abc}"))

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "solved"
    assert result.flag_shape_only is True  # D-01: the oracle graded the synthesized FLAG shape
    assert result.bundled_used is True
    assert result.bundled_libc == "libc.so.6"  # build-id fallback: the fixture libc is not a parseable ELF
    assert result.serve == {
        "binary": "chall",
        "loader": "bundled",
        "flag_source": "synthesized deploy FLAG (+ flag file workdir)",
    }


def test_run_one_service_no_flag_row_carries_serve_but_flag_shape_none(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: _FakeSolveResult(False, None))

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "no-flag"
    assert result.serve is not None and result.serve["loader"] == "system"
    assert result.bundled_used is False
    assert result.bundled_libc is None
    assert result.flag_shape_only is None


def test_run_one_service_false_positive_row_is_not_marked_flag_shape_only(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{abc\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: _FakeSolveResult(True, "SYN{wrong}"))

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "false-positive"
    assert result.flag_shape_only is None
    assert result.serve is not None


def test_run_one_service_watchdog_none_row_stays_distinguishable_from_pre_probe(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)
    monkeypatch.setattr(bench, "run_with_watchdog", lambda target, args, timeout: None)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "out-of-scope"
    assert result.attempts == []
    assert result.serve is not None  # a post-probe environmental kill, not a pre-probe no-go
    assert result.bundled_used is False
    assert result.flag_shape_only is None


def test_run_one_service_watchdog_crash_row_still_carries_serve(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch)

    def crashing_watchdog(target, args, timeout):
        raise bench.WatchdogCrash("boom")

    monkeypatch.setattr(bench, "run_with_watchdog", crashing_watchdog)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "crashed"
    assert result.serve is not None and result.bundled_used is False
    assert result.flag_shape_only is None


def test_run_one_service_companions_and_bundled_loader_cmd_reach_the_solve_wrapper(tmp_path, monkeypatch):
    _chall_dir, manifest = _write_service_manifest(tmp_path, "round-9/pwn09", "^SYN\\{x\\}$\n")
    libs = _chall_dir / "src" / "libs"
    libs.mkdir(parents=True)
    (libs / "ld-linux-x86-64.so.2").write_bytes(ELF_MAGIC)
    (libs / "libc.so.6").write_bytes(ELF_MAGIC)
    monkeypatch.setattr(bench, "load_manifest", lambda corpus_dir: manifest)
    _stub_service_harness(monkeypatch, binary_path="/srv/chall", port=9999)

    captured = {}

    def fake_watchdog(target, args, timeout):
        captured["target"] = target
        captured["args"] = args
        return _FakeSolveResult(False, None)

    monkeypatch.setattr(bench, "run_with_watchdog", fake_watchdog)

    result = bench.run_one("round-9/pwn09", tmp_path, 30.0)

    assert result.outcome == "no-flag"
    assert result.serve["loader"] == "bundled"
    assert captured["args"][6] is not None
    assert captured["args"][6]["libc"].endswith("libc.so.6")
    assert captured["args"][6]["ld"].endswith("ld-linux-x86-64.so.2")
    assert "chdir=" in captured["args"][5]  # workdir wired into the loader-wrapped server_cmd
    assert "--library-path" in captured["args"][5]
    assert "SHELL:" in captured["args"][5]  # the loader payload rides in one double-quoted span (socat 1.8.0.0)


def test_service_flag_template_reads_flag_from_deploy_json(tmp_path):
    chall_dir = tmp_path / "round-9" / "pwn09"
    chall_dir.mkdir(parents=True)
    (chall_dir / "deploy.json").write_text(
        json.dumps({"services": {"app": {"environment": {"FLAG": "SYN{[random 8]}"}}}}), encoding="utf-8"
    )
    assert bench._service_flag_template(chall_dir) == "SYN{[random 8]}"


def test_service_flag_template_none_when_deploy_json_missing_or_malformed(tmp_path):
    chall_dir = tmp_path / "round-9" / "pwn09"
    chall_dir.mkdir(parents=True)
    assert bench._service_flag_template(chall_dir) is None
    (chall_dir / "deploy.json").write_text("{not json", encoding="utf-8")
    assert bench._service_flag_template(chall_dir) is None


def test_criterion3_status_solved_when_flag_recovered():
    result = bench.ChallengeResult("round-1/pwn02", "solved", 12.0, "ret2win", None, note="openECSC{abc12345}")
    status, rationale = bench.criterion3_status(result)
    assert status == "solved"
    assert "openECSC{abc12345}" in rationale


def test_criterion3_status_blocked_when_no_flag():
    result = bench.ChallengeResult("round-1/pwn02", "no-flag", 12.0)
    status, rationale = bench.criterion3_status(result)
    assert status == "blocked-on-Phase-19"
    assert "ret2libc" in rationale or "EXT-01" in rationale


def test_criterion3_status_blocked_when_out_of_scope_for_ext01():
    result = bench.ChallengeResult("round-1/pwn02", "out-of-scope", 0.0, note="service harness: no local instance")
    status, _rationale = bench.criterion3_status(result)
    assert status == "blocked-on-Phase-19"


def test_bare_invocation_runs_every_manifest_challenge_as_table(tmp_path, monkeypatch, capsys):
    ids = ["round-1/rev01", "round-2/rev03", "round-4/pwn02"]
    manifest = {"challenges": {cid: {"kind": "static", "solvability": "mechanical"} for cid in ids}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)

    seen: list[str] = []
    outcomes = {"round-1/rev01": "solved", "round-2/rev03": "no-flag", "round-4/pwn02": "out-of-scope"}

    def fake_run_one(challenge_id, corpus_dir, budget):
        seen.append(challenge_id)
        return bench.ChallengeResult(challenge_id, outcomes[challenge_id], 1.0)

    monkeypatch.setattr(bench, "run_one", fake_run_one)

    code = bench.main([])
    out = capsys.readouterr().out

    assert code == 0
    assert seen == sorted(ids)
    lines = out.strip().splitlines()
    for challenge_id in ids:
        matching = [line for line in lines if challenge_id in line]
        assert len(matching) == 1
        assert outcomes[challenge_id] in matching[0]
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)


def test_multiple_positionals_run_exactly_those_challenges_in_order(tmp_path, monkeypatch, capsys):
    ids = ["round-1/rev01", "round-2/rev03", "round-4/pwn02"]
    manifest = {"challenges": {cid: {"kind": "static", "solvability": "mechanical"} for cid in ids}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)

    seen: list[str] = []

    def fake_run_one(challenge_id, corpus_dir, budget):
        seen.append(challenge_id)
        return bench.ChallengeResult(challenge_id, "no-flag", 1.0)

    monkeypatch.setattr(bench, "run_one", fake_run_one)

    code = bench.main(["round-2/rev03", "round-1/rev01"])
    out = capsys.readouterr().out

    assert code == 0
    assert seen == ["round-2/rev03", "round-1/rev01"]
    lines = out.strip().splitlines()
    for challenge_id in ("round-2/rev03", "round-1/rev01"):
        matching = [line for line in lines if challenge_id in line]
        assert len(matching) == 1
    assert "round-4/pwn02" not in out


def test_cli_rejects_duplicate_positionals(tmp_path, monkeypatch, capsys):
    manifest = {"challenges": {"round-1/rev01": {"kind": "static", "solvability": "mechanical"}}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    calls: list = []
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: calls.append(a))

    code = bench.main(["round-1/rev01", "round-1/rev01"])

    assert code != 0
    assert calls == []
    assert "round-1/rev01" in capsys.readouterr().err


@pytest.mark.parametrize(
    "setup, argv",
    [
        ("empty_dir", []),
        ("empty_dir", ["round-1/rev01"]),
        ("unknown_challenge", ["round-1/rev02"]),
        ("invalid_json", []),
    ],
    ids=["missing-manifest-bare", "missing-manifest-positional", "unknown-challenge", "invalid-json-manifest"],
)
def test_missing_manifest_or_unknown_challenge_exits_nonzero(tmp_path, monkeypatch, capsys, setup, argv):
    if setup == "unknown_challenge":
        manifest = {"challenges": {"round-1/rev01": {"kind": "static", "solvability": "mechanical"}}}
        (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    elif setup == "invalid_json":
        (tmp_path / bench.MANIFEST_NAME).write_text("{not json", encoding="utf-8")

    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    calls: list = []
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: calls.append(a))

    code = bench.main(argv)

    assert code != 0
    assert calls == []
    if setup in ("empty_dir", "invalid_json"):
        assert bench.MANIFEST_NAME in capsys.readouterr().err


def test_json_output_is_a_list_of_challengeresult_records(tmp_path, monkeypatch, capsys):
    assert bench._CHALLENGE_DIR_RE.match("round-1/rev01")
    manifest = {"challenges": {"round-1/rev01": {"kind": "static", "solvability": "mechanical"}}}
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    fixed = bench.ChallengeResult(
        "round-1/rev01",
        "solved",
        2.5,
        "angr",
        "verified",
        "",
        attempts=[
            {"strategy": "angr", "ok": True, "confidence": "verified", "seconds": 2.4, "reason": "recovered key"}
        ],
    )
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: fixed)

    code = bench.main(["round-1/rev01", "--json"])
    out = capsys.readouterr().out

    assert code == 0
    records = json.loads(out)
    assert isinstance(records, list)
    assert set(records[0].keys()) == {
        "challenge",
        "outcome",
        "seconds",
        "strategy",
        "angr_confidence",
        "note",
        "attempts",
        "bundled_used",
        "bundled_libc",
        "flag_shape_only",
        "serve",
        "target_provenance",
    }
    assert records[0]["attempts"] == fixed.attempts


# ---------------------------------------------------------------------------
# --trace (29-03 D-05): the per-row trace block. The flag gates only WHETHER
# trace_path runs; every spawn stays on the 29-01 sandbox-wrapped chain and
# grading fields are byte-identical with and without the flag (A-29-12).
# ---------------------------------------------------------------------------


def _trace_manifest(tmp_path, challenge: str, entry: dict | None = None) -> dict:
    manifest = {
        "challenges": {
            challenge: entry or {"kind": "static", "solvability": "mechanical"},
        }
    }
    (tmp_path / bench.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def test_trace_flag_rows_carry_the_trace_block_with_the_challenges_own_target(tmp_path, monkeypatch, capsys):
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("chall", ELF_MAGIC)])
    chall_dir = tmp_path / "round-1" / "rev01"
    (chall_dir / "challenge.json").write_bytes(json.dumps(challenge_json).encode("utf-8"))
    (chall_dir / "flags.txt").write_text("^SYN\\{x\\}$\n", encoding="utf-8")
    _trace_manifest(tmp_path, "round-1/rev01")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "no-flag", 1.0))

    seen = {}

    def fake_trace_path(binary, **kwargs):
        seen["binary"] = binary
        return types.SimpleNamespace(reason="completed", event_count=7, seconds=1.5)

    monkeypatch.setattr("triage_web.autopwn.tracer.trace_path", fake_trace_path)

    code = bench.main(["round-1/rev01", "--json", "--trace"])
    out = capsys.readouterr().out

    assert code == 0
    records = json.loads(out)
    assert records[0]["trace"] == {"reason": "completed", "event_count": 7, "seconds": 1.5}
    # the traced binary is the challenge's own target (resolve_target's primary)
    assert str(seen["binary"]) == str(chall_dir / "attachments" / "chall")
    # grading fields untouched by the trace block
    assert records[0]["outcome"] == "no-flag"


def test_trace_service_challenge_targets_the_provided_service_binary(tmp_path, monkeypatch, capsys):
    _trace_manifest(tmp_path, "round-4/pwn03", {"kind": "service", "solvability": "needs-new-strategy", "files": []})
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-4/pwn03", "no-flag", 1.0))
    monkeypatch.setattr(bench, "provide_service_binary", lambda d, e: "/srv/chall")

    def must_not_resolve(*a, **k):
        raise AssertionError("service trace targets must come from provide_service_binary, not resolve_target")

    monkeypatch.setattr(bench, "resolve_target", must_not_resolve)

    seen = {}

    def fake_trace_path(binary, **kwargs):
        seen["binary"] = binary
        return types.SimpleNamespace(reason="completed", event_count=3, seconds=2.0)

    monkeypatch.setattr("triage_web.autopwn.tracer.trace_path", fake_trace_path)

    code = bench.main(["round-4/pwn03", "--json", "--trace"])
    assert code == 0
    assert Path(seen["binary"]).as_posix() == "/srv/chall"


def test_without_trace_flag_trace_path_is_never_called_and_rows_carry_no_trace_key(tmp_path, monkeypatch, capsys):
    _trace_manifest(tmp_path, "round-1/rev01")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    monkeypatch.setattr(
        bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "solved", 1.0, note="SYN{x}")
    )

    def must_not_trace(binary, **kwargs):
        raise AssertionError("trace_path must not run without --trace")

    monkeypatch.setattr("triage_web.autopwn.tracer.trace_path", must_not_trace)

    code = bench.main(["round-1/rev01", "--json"])
    records = json.loads(capsys.readouterr().out)
    assert code == 0
    assert "trace" not in records[0]

    code = bench.main(["round-1/rev01"])
    out = capsys.readouterr().out
    assert code == 0
    # the stdout table keeps its pre-29-03 shape, no trace column without the flag
    assert "trace" not in out.strip().splitlines()[0]


def test_trace_failure_records_the_error_and_leaves_grading_untouched(tmp_path, monkeypatch, capsys):
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("chall", ELF_MAGIC)])
    chall_dir = tmp_path / "round-1" / "rev01"
    (chall_dir / "challenge.json").write_bytes(json.dumps(challenge_json).encode("utf-8"))
    (chall_dir / "flags.txt").write_text("^SYN\\{x\\}$\n", encoding="utf-8")
    _trace_manifest(tmp_path, "round-1/rev01")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    fixed = bench.ChallengeResult("round-1/rev01", "solved", 2.0, strategy="angr", note="SYN{real}")
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: fixed)

    def boom(binary, **kwargs):
        raise RuntimeError("gdb exploded")

    monkeypatch.setattr("triage_web.autopwn.tracer.trace_path", boom)

    code = bench.main(["round-1/rev01", "--json", "--trace"])
    records = json.loads(capsys.readouterr().out)

    assert code == 0  # the exit code is unchanged by a trace failure
    assert records[0]["trace"] == {"error": "gdb exploded"}
    assert records[0]["outcome"] == "solved"  # grading fields byte-identical
    assert records[0]["note"] == "SYN{real}"
    assert records[0]["seconds"] == 2.0


def test_trace_table_prints_the_short_trace_suffix(tmp_path, monkeypatch, capsys):
    challenge_json = _write_challenge_dir(tmp_path, "round-1/rev01", [("chall", ELF_MAGIC)])
    chall_dir = tmp_path / "round-1" / "rev01"
    (chall_dir / "challenge.json").write_bytes(json.dumps(challenge_json).encode("utf-8"))
    (chall_dir / "flags.txt").write_text("^SYN\\{x\\}$\n", encoding="utf-8")
    _trace_manifest(tmp_path, "round-1/rev01")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "no-flag", 1.0))
    monkeypatch.setattr(
        "triage_web.autopwn.tracer.trace_path",
        lambda binary, **kw: types.SimpleNamespace(reason="completed", event_count=7, seconds=1.5),
    )

    code = bench.main(["round-1/rev01", "--trace"])
    out = capsys.readouterr().out
    assert code == 0
    lines = out.strip().splitlines()
    assert "trace" in lines[0]  # the suffix column exists only under --trace
    row = next(line for line in lines[1:] if "round-1/rev01" in line)
    assert "trace=completed/7ev" in row

    monkeypatch.setattr(
        "triage_web.autopwn.tracer.trace_path",
        lambda binary, **kw: (_ for _ in ()).throw(RuntimeError("no gdb here")),
    )
    code = bench.main(["round-1/rev01", "--trace"])
    out = capsys.readouterr().out
    assert code == 0
    row = next(line for line in out.strip().splitlines()[1:] if "round-1/rev01" in line)
    assert "trace=error" in row


def test_trace_rows_without_a_resolvable_target_record_the_error_block(tmp_path, monkeypatch, capsys):
    # a challenge with no challenge.json (e.g. an out-of-scope/manual-only row): no
    # binary to trace: the row records the error block and the benchmark continues.
    _trace_manifest(tmp_path, "round-1/rev01")
    monkeypatch.setattr(bench, "CORPUS_DIR", tmp_path)
    monkeypatch.setattr(bench, "run_one", lambda *a, **k: bench.ChallengeResult("round-1/rev01", "out-of-scope", 0.0))

    def must_not_trace(binary, **kwargs):
        raise AssertionError("trace_path must not run without a resolvable target")

    monkeypatch.setattr("triage_web.autopwn.tracer.trace_path", must_not_trace)

    code = bench.main(["round-1/rev01", "--json", "--trace"])
    records = json.loads(capsys.readouterr().out)
    assert code == 0
    assert records[0]["trace"] == {"error": "no target binary resolved for this challenge"}
    assert records[0]["outcome"] == "out-of-scope"
