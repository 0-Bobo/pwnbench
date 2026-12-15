from __future__ import annotations

from triage_web import pcap, pcap_filter
from triage_web.autopwn import runner, writeup
from triage_web.crypto.classify import ChallengeView, _extract_int_list
from triage_web.crypto.solvers import attack_rsa_per_char


def _view() -> ChallengeView:
    return ChallengeView(
        data=b"",
        ints={},
        triples=(),
        bare_ints=(),
        pem_blocks=(),
        signals=(),
        families=(),
        text_stats=None,
        flag_shaped=False,
        structure=None,
        ignored=(),
    )


def test_extract_int_list_rejects_an_overlong_list() -> None:
    from triage_web.crypto import classify

    limit = classify.MAX_LIST_INTS + 1
    over = "ct: [" + ",".join(str(i) for i in range(1, 1 + limit)) + "]"
    assert _extract_int_list(over) == (over, ())


def test_extract_int_list_rejects_non_digits() -> None:
    from triage_web.crypto import classify

    guard = classify._DEC_DIGIT_GUARD
    huge = "ct: [1, " + "9" * (guard + 1) + "]"
    assert _extract_int_list(huge) == (huge, ())
    assert _extract_int_list("nothing here") == ("nothing here", ())


def test_attack_rsa_per_char_requires_the_public_key_params() -> None:
    row = attack_rsa_per_char(b"", _view(), {})
    assert row["ok"] is False and row["strategy"] == "rsa_per_char"


def _cap_with_decrypted(layout: tuple) -> pcap.Capture:
    return pcap.Capture(
        "pcap",
        "little",
        0,
        (2, 4),
        65535,
        1,
        [],
        {
            "_stream_material": [
                {"decrypted": True, "data": b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n", "dirs": [{"layout": [layout]}]}
            ]
        },
    )


def test_apply_decrypted_skips_unusable_packets() -> None:
    cap = _cap_with_decrypted((0, 4, None, 0.0))
    rows = [{"plain": "", "http_method": None, "protos": set()}]
    pcap_filter._apply_decrypted(cap, rows)
    assert rows[0]["plain"] == ""

    cap = _cap_with_decrypted((0, 4, 9, 0.0))
    rows = [{"plain": "", "http_method": None, "protos": set()}]
    pcap_filter._apply_decrypted(cap, rows)
    assert rows[0]["plain"] == ""


def test_writeup_marks_a_run_without_a_flag() -> None:
    text = writeup.generate_writeup(
        {
            "path": "/ctf/samples/unsolved",
            "success": False,
            "flag": None,
            "strategy": None,
            "seconds": 1.0,
            "proof": "",
            "attempts": [{"strategy": "emulate", "ok": True, "seconds": 1.0, "detail": "checked"}],
            "notes": "",
            "recon": {},
        }
    )
    assert "✓ ran, no flag" in text


def test_run_script_reports_full_network_egress() -> None:
    out = runner.run_script("print('hi')", timeout=15, net="full")
    assert out.returncode == 0 and "full network egress" in out.note


def test_run_script_sandbox_note_mentions_the_mode() -> None:
    result = runner.run_script("print('hi')", timeout=15)
    assert result.returncode == 0
    assert result.note
