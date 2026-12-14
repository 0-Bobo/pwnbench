"""fmt strategy: hint overflow challenge, builder, fallback scoring, timeouts."""

from __future__ import annotations

import re
import shlex

from _autopwn_helpers import _CAN_RUN_ELF, _UAF_HOSTILE_PATH


def test_fmt_generates_a_probe_script_for_a_non_running_target(pe_path):
    from triage_web.autopwn.strat_fmt import solve_format_string

    r = solve_format_string(str(pe_path))
    assert "%p." in r.script
    assert not r.ok


def test_fmt_local_probe_reaches_the_shared_runner_route(vuln_samples):
    from triage_web.autopwn.strat_fmt import solve_format_string

    res = solve_format_string(str(vuln_samples["vuln_pie"]))
    if _CAN_RUN_ELF:
        assert "Traceback" not in res.leak and "BrokenPipeError" not in res.leak
        assert re.search(r"0x[0-9a-f]+", res.leak), f"expected a real %p leak, got: {res.leak!r}"
    else:
        assert res.script


def test_fmt_server_argv_is_a_bash_launch():
    from triage_web.autopwn import strat_fmt

    argv = strat_fmt._server_argv("svc-bin", 9999)
    assert argv[:2] == ["/bin/bash", "-lc"]
    assert argv[-1] == "chmod +x svc-bin 2>/dev/null; exec svc-bin 9999"


def test_fmt_server_argv_quotes_a_hostile_path():
    from triage_web.autopwn import strat_fmt

    argv = strat_fmt._server_argv(_UAF_HOSTILE_PATH, 9999)
    assert argv[:2] == ["/bin/bash", "-lc"]
    words = shlex.split(argv[-1])
    assert _UAF_HOSTILE_PATH in words


def test_fmt_probe_network_survives_a_missing_runtime(monkeypatch):
    from triage_web.autopwn import strat_fmt

    def _boom(*a, **k):
        raise FileNotFoundError("No such file or directory: 'bash'")

    monkeypatch.setattr(strat_fmt.subprocess, "Popen", _boom)
    log: list[str] = []
    leak, flag = strat_fmt._probe_network("svc-bin", "127.0.0.1", 9999, log)
    assert (leak, flag) == ("", None)
    assert any("could not start the service" in m for m in log)
