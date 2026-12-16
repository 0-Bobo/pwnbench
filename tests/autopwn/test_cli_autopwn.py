"""CLI autopwn command: writeup path, failure lines, timeout summaries."""

from __future__ import annotations

import json


def test_cli_recon(capsys, autopwn_samples):
    from triage_web.autopwn.__main__ import main

    rc = main([str(autopwn_samples["memflag"]), "--recon"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "plan:" in out and "emulate" in out


def test_cli_solve_json(capsys, tmp_path, monkeypatch, autopwn_samples):
    import shutil

    import triage_web.autopwn.__main__ as cli

    monkeypatch.setattr(cli, "default_writeup_path", lambda result: tmp_path / "out-writeup.md")
    # a real flag artifact next to the copy keeps the run in flag-hunt mode,
    # the mode where a recovered value may be claimed
    target = tmp_path / "memflag"
    shutil.copy2(autopwn_samples["memflag"], target)
    (tmp_path / "flag.txt").write_text("flag{MEMbuilt_42}\n", encoding="utf-8")

    rc = cli.main([str(target), "--json", "--budget", "40"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["success"] and payload["flag"] == "flag{MEMbuilt_42}"
    assert (tmp_path / "out-writeup.md").exists()
    assert "flag{MEMbuilt_42}" in (tmp_path / "out-writeup.md").read_text()


def test_cli_solve_prints_the_writeup_path_on_success(capsys, tmp_path, monkeypatch, autopwn_samples):
    import triage_web.autopwn.__main__ as cli

    monkeypatch.setattr(cli, "default_writeup_path", lambda result: tmp_path / "out-writeup.md")
    rc = cli.main([str(autopwn_samples["memflag"]), "--budget", "40"])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"writeup: {tmp_path / 'out-writeup.md'}" in out


def test_cli_reports_failure_detail(capsys, tmp_path):
    from triage_web.autopwn.__main__ import main

    bad = tmp_path / "n.elf"
    bad.write_bytes(b"\x7fELF" + b"\x00" * 40)
    rc = main([str(bad), "--only", "emulate"])
    assert rc == 1
    assert "no flag" in capsys.readouterr().out


def test_cli_no_flag_lists_attempted_strategies(monkeypatch, capsys, tmp_path):
    from triage_web.autopwn.__main__ import main

    monkeypatch.setenv("TRIAGE_RESULTS", str(tmp_path / "r.jsonl"))
    bad = tmp_path / "n.elf"
    bad.write_bytes(b"\x7fELF" + b"\x00" * 40)
    rc = main([str(bad), "--only", "emulate"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "no flag" in out
    assert "emulate" in out
