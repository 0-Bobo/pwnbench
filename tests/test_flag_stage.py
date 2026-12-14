from __future__ import annotations

import pytest

from triage_web.autopwn import runner


def _fake_elf(tokens: bytes) -> bytes:
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 8 + tokens


def test_stage_dummy_flag_copies_the_target_and_seeds_flag_files(tmp_path):
    src = tmp_path / "chal"
    src.write_bytes(_fake_elf(b'fopen("flag.txt","r")\x00'))
    workdir = runner.stage_dummy_flag(str(src))
    assert workdir is not None
    staged = workdir / "chal"
    assert staged.exists()
    for name in ("flag", "flag.txt"):
        assert (workdir / name).read_text(encoding="utf-8").startswith("flag{")
    runner.disarm_synthetic_env()


def test_stage_dummy_flag_skips_a_target_without_flag_tokens(tmp_path):
    src = tmp_path / "chal"
    src.write_bytes(_fake_elf(b"just a calculator\x00"))
    assert runner.stage_dummy_flag(str(src)) is None


def test_stage_dummy_flag_skips_when_a_flag_file_already_sits_next_to_the_target(tmp_path):
    src = tmp_path / "chal"
    src.write_bytes(_fake_elf(b'fopen("flag","r")\x00'))
    (tmp_path / "flag").write_text("flag{already_here}\n", encoding="utf-8")
    assert runner.stage_dummy_flag(str(src)) is None


def test_stage_dummy_flag_skips_non_elf(tmp_path):
    src = tmp_path / "chal.class"
    src.write_bytes(b"caf#1Babexyz" + b"flag.txt\x00")
    assert runner.stage_dummy_flag(str(src)) is None


def test_stage_dummy_flag_arms_a_synthetic_flag_env_for_a_getenv_target(tmp_path):
    src = tmp_path / "chal"
    src.write_bytes(_fake_elf(b'getenv("FLAG")\x00flag.txt\x00'))
    try:
        workdir = runner.stage_dummy_flag(str(src))
        assert workdir is not None
        assert runner._SYNTHETIC_ENV.get("FLAG", "").startswith("flag{")
    finally:
        runner.disarm_synthetic_env()


def test_run_script_merges_the_synthetic_env(monkeypatch, tmp_path):
    captured: dict[str, str] = {}

    def fake_popen(cmd, stdin, timeout, **kwargs):
        captured["cmd"] = cmd[-1]
        return runner.ProcResult(None, b"", b"", 0, 0.0, "")

    monkeypatch.setattr(runner, "_on_linux", lambda: True)
    monkeypatch.setattr(runner, "_sandbox_wrap", lambda base, cwd, net, bash_prefix: (base, "note"))
    monkeypatch.setattr(runner, "_popen", fake_popen)
    runner.arm_synthetic_env({"FLAG": "flag{synthetic}"})
    try:
        runner.run_script("print(1)\n", env={"A": "1"}, timeout=5)
    finally:
        runner.disarm_synthetic_env()
    assert "A=1" in captured["cmd"]
    assert "FLAG='flag{synthetic}'" in captured["cmd"]


def test_solve_stages_a_dummy_flag_and_reports_the_original_path(monkeypatch, tmp_path, autopwn_samples):
    import triage_web.autopwn as ap
    from triage_web import tmpstore
    from triage_web.autopwn import runner

    original = str(autopwn_samples["memflag"])
    workdir = tmp_path / "staged"
    workdir.mkdir()
    (workdir / autopwn_samples["memflag"].name).write_bytes(autopwn_samples["memflag"].read_bytes())
    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    monkeypatch.setattr(runner, "stage_dummy_flag", lambda _p: workdir)
    monkeypatch.setattr(ap, "collect_evidence_rows", lambda *a, **k: ())
    discarded: list = []
    monkeypatch.setattr(tmpstore, "discard", lambda d: discarded.append(d))

    seen_paths: list[str] = []

    def fake_run_strategy(name, ctx, **_k):
        seen_paths.append(ctx.path)
        return ap.Attempt(name, False, 0.0, "skip")

    monkeypatch.setattr(ap, "run_strategy", fake_run_strategy)
    res = ap.solve(original, only=["emulate"], budget_s=10)
    assert res.path == original
    assert seen_paths and seen_paths[0].startswith(str(workdir))
    assert discarded == [workdir]


@pytest.mark.parametrize("raw", [b"plain text no tokens here"])
def test_stage_dummy_flag_ignores_non_matching_payloads(tmp_path, raw):
    src = tmp_path / "chal"
    src.write_bytes(_fake_elf(raw))
    assert runner.stage_dummy_flag(str(src)) is None
