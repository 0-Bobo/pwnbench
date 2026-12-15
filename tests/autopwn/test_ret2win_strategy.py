"""ret2win strategy scoring and script emission."""

from __future__ import annotations

from _autopwn_helpers import _CAN_RUN_ELF


def test_ret2win_emits_a_script_and_finds_the_win_and_offset(autopwn_samples):
    from triage_web.autopwn.strat_ret2win import solve_ret2win

    r = solve_ret2win(str(autopwn_samples["ret2win"]), timeout=90)
    assert r.win == "win"
    assert r.offset == 40
    assert "process(" in r.script and "p64(WIN)" in r.script
    if _CAN_RUN_ELF:
        assert r.ok and r.flag == "flag{ret2win_reached}"


def test_ret2win_offset_heuristic_resolves_plt_names_on_a_statically_linked_sink(crackme_path):
    from triage_web.autopwn.strat_ret2win import solve_ret2win

    r = solve_ret2win(str(crackme_path), timeout=30)
    assert r.win == "win"
    assert r.offset == 40


def test_ret2win_script_survives_a_target_that_never_reads_stdin(crackme_path):
    from triage_web.autopwn.strat_ret2win import solve_ret2win

    r = solve_ret2win(str(crackme_path), timeout=30)
    if _CAN_RUN_ELF:
        assert "Traceback" not in r.reason
        assert "BrokenPipeError" not in r.reason


def test_ret2win_gives_up_cleanly_without_a_win_function(autopwn_samples):
    from triage_web.autopwn.strat_ret2win import solve_ret2win

    r = solve_ret2win(str(autopwn_samples["memflag"]))
    assert not r.ok and "no win function" in r.reason
