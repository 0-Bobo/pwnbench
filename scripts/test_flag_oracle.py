from __future__ import annotations

import flag_oracle


def test_literal_exact_match():
    assert flag_oracle.flag_matches("A{dead}", "A{dead}\n")


def test_literal_rejects_near_miss():
    assert not flag_oracle.flag_matches("A{deae}", "A{dead}\n")


def test_regex_anchored_line():
    assert flag_oracle.flag_matches("SYN{abcd1234}", r"^SYN\{[a-z0-9]{8}\}$" + "\n")


def test_regex_rejects_wrong_shape():
    assert not flag_oracle.flag_matches("flag{wrong}", r"^SYN\{[a-z0-9]{8}\}$" + "\n")


def test_two_line_or_either_alternative_passes():
    flags_txt = r"^SYN\{[a-z]{3}\}$" + "\n" + r"^ALT\{[0-9]{3}\}$" + "\n"
    assert flag_oracle.flag_matches("SYN{abc}", flags_txt)
    assert flag_oracle.flag_matches("ALT{123}", flags_txt)


def test_blank_lines_are_skipped_not_matched():
    flags_txt = "\n   \nA{dead}\n\n"
    assert flag_oracle.flag_matches("A{dead}", flags_txt)
    assert not flag_oracle.flag_matches("", flags_txt)
    assert not flag_oracle.flag_matches("   ", flags_txt)


def test_candidate_with_trailing_newline_still_matches_regex_line():
    assert flag_oracle.flag_matches("SYN{x}\n", r"^SYN\{x\}$" + "\n")


def test_candidate_with_trailing_space_still_matches_regex_line():
    assert flag_oracle.flag_matches("SYN{x} ", r"^SYN\{x\}$" + "\n")


def test_candidate_with_surrounding_whitespace_still_matches_literal_line():
    assert flag_oracle.flag_matches("  A{dead}  \n", "A{dead}\n")
