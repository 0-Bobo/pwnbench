from __future__ import annotations

from triage_web import pcap_images


def test_repaired_misread_recovers_a_flag_brace_from_an_i() -> None:
    text = "ae\n_\ne\nFa\nWi\ney\nagiC4ts4r3Cutsy 4\n&\n"
    row = {"id": 1, "stream": 2, "packet": 3}
    found = pcap_images._findings(text, row, None)
    values = [r["value"] for r in found]
    assert "flag{C4ts4r3Cutsy}" in values
    repaired = next(r for r in found if r["value"] == "flag{C4ts4r3Cutsy}")
    assert repaired["confidence"] == "shape-only"
    assert "repaired" in repaired["detail"]


def test_repair_leaves_genuine_words_alone() -> None:
    assert pcap_images.repair_misread("agile delivery team") is None
    assert pcap_images.repair_misread("flag{plain}") is None
    assert pcap_images.repair_misread("") is None


def test_repair_closes_an_open_brace_only() -> None:
    assert pcap_images.repair_misread("flag{C4ts4r3Cutsy") == "flag{C4ts4r3Cutsy}"
    assert pcap_images.repair_misread("aGL1nt_5ty13") == "flag{1nt_5ty13}"
