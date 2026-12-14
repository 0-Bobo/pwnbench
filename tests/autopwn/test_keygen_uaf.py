"""Keygen strategy and UAF hostile-input survival."""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
from _autopwn_helpers import _CAN_RUN_ELF, _UAF_HOSTILE_PATH

from triage_web.autopwn import solve
from triage_web.autopwn.classify import classify


def test_keygen_recovers_a_constant_compare_and_runs_it(autopwn_samples):
    from triage_web.autopwn.strat_keygen import solve_keygen

    r = solve_keygen(str(autopwn_samples["keygate"]))
    assert r.ok
    assert r.key == "deadbeef"
    assert r.key_int == 0xDEADBEEF
    assert r.win == "win"
    if _CAN_RUN_ELF:
        assert r.flag == "flag{keygate_static}"


def test_keygen_ignores_a_scanf_retval_check_and_picks_the_magic(autopwn_samples):
    from triage_web.autopwn.strat_keygen import solve_keygen

    r = solve_keygen(str(autopwn_samples["keygate"]))
    assert r.key_int == 0xDEADBEEF


def test_keygen_no_win_function(autopwn_samples):
    from triage_web.autopwn.strat_keygen import solve_keygen

    r = solve_keygen(str(autopwn_samples["memflag"]))
    assert not r.ok and "no win-style function" in r.reason


def test_keygen_no_guard_when_win_is_a_plain_overflow(autopwn_samples):
    from triage_web.autopwn.strat_keygen import solve_keygen

    r = solve_keygen(str(autopwn_samples["ret2win"]))
    assert not r.ok and "no constant-compare guard" in r.reason


def test_classify_lists_keygen_for_a_keycheck_with_a_win(autopwn_samples):
    names = [p.name for p in classify(str(autopwn_samples["keygate"]))]
    assert "keygen" in names


def test_solve_uses_keygen_for_keygate(autopwn_samples):
    res = solve(str(autopwn_samples["keygate"]), budget_s=40)
    assert res.success
    assert res.flag == "flag{keygate_static}"
    assert res.attempts[0]["strategy"] == "keygen"


def test_uaf_rejects_targets_without_free_and_getenv(autopwn_samples):
    from triage_web.autopwn.strat_uaf import solve_uaf

    r = solve_uaf(str(autopwn_samples["ret2win"]))
    assert not r.ok and "dangling-callback shape" in r.reason


def test_uaf_recon_helpers():
    from triage_web.autopwn import strat_uaf as u

    raw = b"...LOGIN|...WATCH...CREATE|...BID...Sec-WebSocket-Key...on port 8765..."
    assert u._is_websocket(raw)
    assert u._server_port(raw, []) == 8765
    verbs = u._command_verbs(raw)
    assert verbs == {"login": "LOGIN|", "watch": "WATCH", "create": "CREATE|", "bid": "BID"}
    assert u._server_port(b"no banner", []) == 8765
    assert not u._is_websocket(b"plain tcp")


def test_uaf_emitted_exploit_is_parameterised():
    from triage_web.autopwn.strat_uaf import _emit_exploit

    script = _emit_exploit("/bin/target", 0x402536, 0x28, 8765, True, {}, route="id")
    assert "FLAG_FUNC = 0x402536" in script
    assert "STRUCT    = 40" in script
    assert "ROUTE     = 'id'" in script
    assert "ws_handshake" in script and "TRIAGE_FD" in script
    compile(script, "<uaf>", "exec")
    ptr_script = _emit_exploit("/bin/target", 0x402536, 0x28, 8765, True, {}, route="ptr")
    assert "route=ptr" in ptr_script and "needs a separate leak" in ptr_script
    compile(ptr_script, "<uaf>", "exec")


@pytest.mark.slow
def test_uaf_solves_a_real_dangling_callback_service(autopwn_samples):
    from triage_web.autopwn.strat_uaf import solve_uaf

    r = solve_uaf(str(autopwn_samples["uaf_service"]), timeout=40)
    assert r.ok and r.flag == "flag{triage_uaf_selftest}"


def test_uaf_server_shell_cmd_quotes_a_hostile_path(monkeypatch):
    from triage_web.autopwn import strat_uaf as u

    cmd = u._server_shell_cmd(_UAF_HOSTILE_PATH)
    words = shlex.split(cmd)
    expected_path = str(Path(_UAF_HOSTILE_PATH).resolve())
    assert expected_path in words
    assert words[0] == f"FLAG={u._SELFTEST_FLAG}"
    assert words[1:3] == ["exec", expected_path]


def test_uaf_classifies_how_the_callback_arg_is_used():
    import capstone as cs

    from triage_web.autopwn import strat_uaf as u

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)

    def body(hexstr):
        return list(md.disasm(bytes.fromhex(hexstr), 0x1000))

    assert u._classify_arg1_use(body("488b4708"), {}) == "ptr"
    assert u._classify_arg1_use(body("4989fd4c3ba830050000"), {}) == "id"
    assert u._classify_arg1_use(body("89ffe800000000"), {0x1007: "send@GLIBC_2.2.5"}) == "fd"
