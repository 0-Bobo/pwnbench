"""Plan/report parity between staged routes and direct oracle calls."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from triage_web import crypto

# ---------------------------------------------------------------------------
# The ported oracle: parity matrix vs scripts/flag_oracle.py
# ---------------------------------------------------------------------------


def _import_oracle():
    """The parity source: scripts/flag_oracle.py. Tests may import the
    scripts/ directory (the prohibition binds triage_web runtime code)."""

    scripts_dir = str(Path(__file__).resolve().parent.parent.parent / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import flag_oracle

    return flag_oracle.flag_matches


@pytest.mark.parametrize(
    ("candidate", "flags_text"),
    [
        ("flag{plain_in_stream_77}", "^flag\\{[a-z0-9_]+\\}$"),  # anchored hit
        ("flag{ and a fake{brace}", "^flag\\{[a-z0-9_]+\\}$"),  # anchored miss
        ("flag{plain_in_stream_77}", "flag{plain_in_stream_77}"),  # literal hit
        ("flag{plain_in_stream_77}", "flag{other}"),  # literal miss
        ("picoCTF{x}", "nope\n^picoCTF\\{[a-z]+\\}$"),  # multi-line OR
        ("  flag{ws}  ", " flag{ws} \n"),  # whitespace-strip on both sides
        ("anything", ""),  # empty flags text
        ("anything", "\n \n"),  # blank lines only
        ("SYN{dead}", "^SYN\\{[a-z]+\\}$"),  # a non-flag-shaped prefix
        ("a.b*c", "^a\\.b\\*c$"),  # regex metacharacters in the candidate
        ("a.b*c", "a.b*c"),  # literal equality has no regex meaning
    ],
)
def test_flag_matches_parity_with_the_scripts_oracle(candidate: str, flags_text: str) -> None:
    oracle = _import_oracle()
    assert crypto.flag_matches(candidate, flags_text) == oracle(candidate, flags_text)


def test_flag_matches_never_raises_on_hostile_regex_bytes() -> None:
    # The ported re.error -> False guard (pcap.py:1127-1135): malformed
    # ^...$ lines grade False instead of raising. The scripts oracle has
    # NO such guard (it raises): that is exactly why the port carries
    # one; the parity matrix above covers the oracle's valid-line domain.
    assert crypto.flag_matches("flag{a}", "^[$") is False
    assert crypto.flag_matches("flag{a}", "^($") is False
    assert crypto.flag_matches("flag{a}", "^a$*$") is False
    assert crypto.flag_matches("flag{a}", "*((") is False  # literal branch, no regex
    assert crypto.flag_matches("flag{a}", "$]") is False
