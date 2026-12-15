"""Global active flag format: compile grammar, persistence, history."""

from __future__ import annotations

import os
import re

import pytest

import triage_web.pcap as pcap
from triage_web import flagfmt


@pytest.fixture(autouse=True)
def _flag_format_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_FLAG_FORMAT_DIR", str(tmp_path / ".triage"))


@pytest.mark.parametrize(
    "text",
    ["SMDCC", "ctf", "kx-2024", "SMDCC{...}", "SMDCC{}", "CTF[...]", "CTF[]", "ptm(...)", "ptm()", "flag{}"],
)
def test_shorthand_compiles_to_the_same_bytes_regex_as_pcap(text) -> None:
    assert flagfmt.compile(text).pattern == pcap.compile_flag_format(text).pattern


def test_shorthand_matches_a_real_flag_in_a_byte_stream() -> None:
    pattern = flagfmt.compile("SMDCC{...}")
    assert pattern.search(b"noise \xd8 SMDCC{wh4t3v3r} tail")
    assert not pattern.search(b"SMDCC-nobrace")


@pytest.mark.parametrize("text", [None, "", "   "])
def test_empty_input_compiles_to_none(text) -> None:
    assert flagfmt.compile(text) is None


def test_sample_flag_derives_the_prefix_shape() -> None:
    pattern = flagfmt.compile("SMDCC{wh4t3v3r}")
    assert pattern.pattern == pcap.compile_flag_format("SMDCC{...}").pattern
    assert flagfmt.prefix("SMDCC{wh4t3v3r}") == "SMDCC"
    assert flagfmt.prefix_bytes("SMDCC{wh4t3v3r}") == b"SMDCC{"


def test_raw_regex_passthrough_matches_its_own_shape() -> None:
    pattern = flagfmt.compile(r"FLAG-[0-9]{4,8}")
    assert pattern.search(b"the flag is FLAG-123456!")
    assert not pattern.search(b"FLAG-12")


def test_shorthand_wins_over_regex_interpretation() -> None:
    # "CTF{...}" is valid both as shorthand and as a regex; the shorthand
    # (PREFIX{...} shape) must win.
    assert flagfmt.compile("CTF{...}").pattern == pcap.compile_flag_format("CTF{...}").pattern


def test_sample_wins_over_regex_interpretation() -> None:
    # "SMDCC{a+b}" could be read as a regex; the PREFIX{...} shape wins.
    assert flagfmt.compile("SMDCC{a+b}").pattern == pcap.compile_flag_format("SMDCC{...}").pattern


def test_bracket_regex_still_takes_the_passthrough_path() -> None:
    pattern = flagfmt.compile("[A-F0-9]{32}")
    assert pattern.search(b"DEADBEEF00112233445566778899AABB")


@pytest.mark.parametrize("text", ["!!!", "PREFIX{unterminated"])
def test_invalid_input_raises_value_error(text) -> None:
    with pytest.raises(ValueError):
        flagfmt.compile(text)


def test_a_regex_looking_input_with_a_literal_brace_is_accepted_passthrough() -> None:
    # "flag{(}" is not shorthand but IS a valid regex (literal brace): the
    # passthrough accepts it rather than rejecting a working pattern.
    assert flagfmt.compile("flag{(}").search(b"flag{(x}")


def test_broken_regex_error_mentions_the_failure() -> None:
    with pytest.raises(ValueError, match="not a valid regex"):
        flagfmt.compile("(")


def test_persistence_round_trip(tmp_path) -> None:
    assert flagfmt.load() == ""
    flagfmt.save("SMDCC{...}")
    assert flagfmt.load() == "SMDCC{...}"
    assert flagfmt.active() == "SMDCC{...}"


def test_set_active_validates_and_records_history() -> None:
    flagfmt.set_active("SMDCC{...}")
    flagfmt.set_active("CTF{...}")
    assert flagfmt.load() == "CTF{...}"
    assert flagfmt.history() == ["CTF{...}", "SMDCC{...}"]


def test_history_dedups_and_keeps_most_recent_first() -> None:
    flagfmt.set_active("CTF{...}")
    flagfmt.set_active("SMDCC{...}")
    flagfmt.set_active("CTF{...}")  # re-save moves it to the front, no duplicate
    assert flagfmt.history() == ["CTF{...}", "SMDCC{...}"]


def test_history_is_capped_at_eight() -> None:
    for i in range(10):
        flagfmt.set_active(f"CTF{i}{{...}}")
    history = flagfmt.history()
    assert len(history) == 8
    assert history[0] == "CTF9{...}"
    assert history[-1] == "CTF2{...}"


def test_clearing_keeps_history_but_deactivates() -> None:
    flagfmt.set_active("SMDCC{...}")
    assert flagfmt.set_active("") == ""
    assert flagfmt.load() == ""
    assert flagfmt.history() == ["SMDCC{...}"]


def test_history_survives_a_corrupt_store(tmp_path) -> None:
    store = os.environ["TRIAGE_FLAG_FORMAT_DIR"]
    os.makedirs(store, exist_ok=True)
    with open(os.path.join(store, "flag_format_history"), "w", encoding="utf-8") as fh:
        fh.write("not json")
    assert flagfmt.history() == []


def test_history_ignores_a_json_store_that_is_not_a_list(tmp_path) -> None:
    store = os.environ["TRIAGE_FLAG_FORMAT_DIR"]
    os.makedirs(store, exist_ok=True)
    with open(os.path.join(store, "flag_format_history"), "w", encoding="utf-8") as fh:
        fh.write('"SMDCC{...}"')  # valid JSON, wrong shape
    assert flagfmt.history() == []


def test_oracle_pattern_tries_the_active_format_first_with_the_stock_shape_fallback() -> None:
    from triage_web.autopwn import _ACCEPT_PATTERN

    assert flagfmt.oracle_pattern() == ""
    flagfmt.set_active("SMDCC{...}")
    expected = f"(?:{pcap.compile_flag_format('SMDCC{...}').pattern.decode()})|(?:{_ACCEPT_PATTERN.pattern})"
    assert flagfmt.oracle_pattern() == expected
    assert re.search(flagfmt.oracle_pattern(), "SMDCC{real}")
    assert re.search(flagfmt.oracle_pattern(), "flag{stock}")  # fallback stays alive


def test_oracle_pattern_falls_back_to_stock_on_a_hand_edited_store() -> None:
    flagfmt.save("(unbalanced")
    assert flagfmt.oracle_pattern() == ""


def test_pcap_shorthand_translations() -> None:
    assert flagfmt.pcap_shorthand("") == ""
    assert flagfmt.pcap_shorthand(None) == ""
    assert flagfmt.pcap_shorthand("SMDCC{...}") == "SMDCC{...}"
    assert flagfmt.pcap_shorthand("SMDCC{wh4t3v3r}") == "SMDCC{...}"
    assert flagfmt.pcap_shorthand("FLAG-[0-9]{4,8}") == "FLAG-{...}"
    assert flagfmt.pcap_shorthand("[A-F0-9]{32}") == ""  # no literal prefix to give


def test_prefix_bytes_is_none_for_regex_without_a_literal_prefix() -> None:
    assert flagfmt.prefix_bytes("[A-F0-9]{32}") is None
    assert flagfmt.prefix_bytes("SMDCC") == b"SMDCC"
    assert flagfmt.prefix_bytes("SMDCC[...]") == b"SMDCC["


def test_prefix_bytes_falls_back_to_the_raw_text_when_no_grammar_matches() -> None:
    # A space defeats shorthand, sample, and every regex hint; the text
    # itself is still a usable literal keyword.
    assert flagfmt.prefix_bytes("CTF flag") == b"CTF flag"


def test_solver_constants_fall_back_to_empty_on_a_hand_edited_store() -> None:
    flagfmt.save("CTF flag")  # prefix_bytes resolves it, compile() rejects it
    assert flagfmt.solver_constants() == ""


def test_solver_constants_embed_format_regex_and_prefix() -> None:
    assert flagfmt.solver_constants() == ""
    flagfmt.set_active("SMDCC{...}")
    constants = flagfmt.solver_constants()
    assert "FLAG_FORMAT = 'SMDCC{...}'" in constants
    assert "FLAG_FORMAT_RE = 'SMDCC\\\\{[^\\\\}\\\\n]{1,200}\\\\}'" in constants
    assert "FLAG_PREFIX = b'SMDCC{'" in constants


def test_generated_solvers_untouched_without_an_active_format() -> None:
    from triage_web import solvers

    angr = solvers.generate_solver("angr_find_flag", "fake_path", "amd64", 64)
    static = solvers.generate_solver("static_string_reconstruct", "fake_path", "amd64", 64)
    assert "FLAG_FORMAT" not in angr
    assert 'find=lambda s: b"flag" in s.posix.dumps(1) or b"Correct" in s.posix.dumps(1)' in angr
    assert 're.search(r"flag|ctf|' in static


def test_generated_solvers_embed_the_active_format() -> None:
    from triage_web import solvers

    flagfmt.set_active("SMDCC{...}")
    angr = solvers.generate_solver("angr_find_flag", "fake_path", "amd64", 64)
    static = solvers.generate_solver("static_string_reconstruct", "fake_path", "amd64", 64)
    assert angr.startswith("FLAG_FORMAT = 'SMDCC{...}'\n")
    assert "FLAG_FORMAT_RE = 'SMDCC" in angr
    assert "b'SMDCC{' in s.posix.dumps(1)" in angr  # prefix keyword tried first
    assert 're.search(r"SMDCC\\{|flag|ctf|' in static  # prefix keyword tried first
    compile(angr, "angr.py", "exec")
    compile(static, "static.py", "exec")


def test_triton_solver_template_body_is_unchanged_by_an_active_format() -> None:
    from triage_web import solvers

    triton = solvers.generate_solver("triton_solve_flag", "fake_path", "amd64", 64)
    flagfmt.set_active("SMDCC{...}")
    triton_with_format = solvers.generate_solver("triton_solve_flag", "fake_path", "amd64", 64)
    # The template body itself carries no baked format; only the generate_solver
    # header (tested above) embeds it. Assert the body text is byte-identical.
    assert triton in triton_with_format
    compile(triton_with_format, "triton.py", "exec")


def test_keyword_scan_leads_with_the_active_prefix_and_keeps_defaults(monkeypatch, tmp_path) -> None:
    from triage_web import flagfmt
    from triage_web.autopwn import runner

    # "sm0rg asbord" holds a space, so the stock patterns cannot match it;
    # only the active format sees it.
    text = "lost... SMDCC{sm0rg asbord} ...then flag{stock_shape} and FLAG-1234"
    assert runner.extract_flags(text) == ["flag{stock_shape}", "FLAG-1234"]
    monkeypatch.setenv("TRIAGE_FLAG_FORMAT_DIR", str(tmp_path / ".triage"))
    flagfmt.set_active("SMDCC{...}")
    assert runner.extract_flags(text) == ["SMDCC{sm0rg asbord}", "flag{stock_shape}", "FLAG-1234"]
    # caller-explicit extra_pattern is a regex scanned first, above the active format
    assert runner.extract_flags("ZZ9 lost SMDCC{sm0rg asbord}", extra_pattern=r"ZZ9 \w+") == [
        "ZZ9 lost",
        "SMDCC{sm0rg asbord}",
    ]
