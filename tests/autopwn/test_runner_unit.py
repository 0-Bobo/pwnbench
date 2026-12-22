"""target_kind/extract_flags/ProcResult and classify() unit coverage."""

from __future__ import annotations

import pytest

from triage_web.autopwn.classify import classify
from triage_web.autopwn.runner import ProcResult, extract_flags, target_kind


def test_target_kind_from_magic(autopwn_samples, tmp_path):
    assert target_kind(autopwn_samples["memflag"]) == "elf"
    junk = tmp_path / "j.bin"
    junk.write_bytes(b"not a binary")
    assert target_kind(junk) == "unknown"
    assert target_kind(tmp_path / "missing") == "unknown"


@pytest.mark.parametrize(
    ("blob", "want"),
    [
        (b"here is flag{abc_123}!", "flag{abc_123}"),
        (b"FLAG-4092849uio2jfklsj4kl\n", "FLAG-4092849uio2jfklsj4kl"),
        (b"picoCTF{s0lved}", "picoCTF{s0lved}"),
        (b"nothing here", None),
    ],
)
def test_extract_flags(blob, want):
    got = extract_flags(blob)
    assert (got[0] if got else None) == want


def test_extract_flags_honours_a_custom_pattern():
    assert extract_flags(b"ACME-SECRET-9", r"ACME-[A-Z0-9-]+")[0] == "ACME-SECRET-9"


@pytest.mark.parametrize(
    ("blob",),
    [
        (b'printf("CTF{%016llx}", v);',),
        (b'printf("CTF{%s}", buf);',),
        (b"CTF{%d %s}",),
        (b"flag{%%}",),
    ],
)
def test_extract_flags_rejects_printf_templates(blob):
    # Format directives baked into binaries are flag-shaped strings, not
    # flags; the Google-CTF sweep solved two challenges with these.
    assert extract_flags(blob) == []


@pytest.mark.parametrize(
    ("blob", "want"),
    [
        (b"CTF{50%_off}", "CTF{50%_off}"),
        (b"CTF{%n0t_a_f0rmat}", "CTF{%n0t_a_f0rmat}"),
    ],
)
def test_extract_flags_keeps_percent_shaped_flags(blob, want):
    assert extract_flags(blob)[0] == want


def test_procresult_helpers():
    r = ProcResult(0, b"out", b"err", False, 0.1, "cmd", flags=["flag{x}"])
    assert r.best_flag() == "flag{x}"
    assert "out" in r.text and "err" in r.text
    assert ProcResult(0, b"", b"", False, 0.0, "").best_flag() is None


def test_classify_memflag_prefers_emulation(autopwn_samples):
    plans = classify(str(autopwn_samples["memflag"]))
    assert plans[0].name == "emulate"
    assert {p.name for p in plans} <= {
        "emulate",
        "angr",
        "ret2win",
        "format_string",
        "uncalled_fn",
        "gdb_answers",
        "stdin_fuzz",
        "static_strings",
        "ret2libc",
    }


def test_classify_ret2win_target_lists_ret2win(autopwn_samples):
    names = [p.name for p in classify(str(autopwn_samples["ret2win"]))]
    assert "ret2win" in names


def test_classify_password_checker_lists_angr(autopwn_samples):
    names = [p.name for p in classify(str(autopwn_samples["keycheck"]))]
    assert "angr" in names


def test_classify_argv_only_overflow_with_no_stdin_signal_still_lists_angr(crackme_path):
    names = [p.name for p in classify(str(crackme_path))]
    assert "angr" in names


def test_classify_lists_format_string_for_a_printf_user(vuln_samples):
    names = [p.name for p in classify(str(vuln_samples["vuln_pie"]))]
    assert {"format_string", "ret2win"} <= set(names)


def test_classify_keeps_pie_ret2libc_off_a_win_target(vuln_samples):
    names = [p.name for p in classify(str(vuln_samples["vuln_pie"]))]
    assert "pie_ret2libc" not in names


def test_classify_keeps_pie_ret2libc_off_non_pie_targets(autopwn_samples):
    names = [p.name for p in classify(str(autopwn_samples["ret2libc"]))]
    assert "pie_ret2libc" not in names and "ret2libc" in names


def test_classify_leads_with_smc_for_a_writable_executable_segment(vuln_samples):
    plans = classify(str(vuln_samples["vuln_rwx"]))
    assert plans[0].name == "smc" and plans[0].score == 90
