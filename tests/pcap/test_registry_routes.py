"""Capture registry ids/lookups, pcap import surface, session/client module sanity."""

from __future__ import annotations

from pathlib import Path

import pytest
from _pcap_helpers import make_pcap

from triage_web import pcap

# ---------------------------------------------------------------------------
# Registry: the _ARCHIVES shape (register/get, last-analyze-wins)
# ---------------------------------------------------------------------------


def _one_packet_capture() -> pcap.Capture:
    return pcap.read_capture(make_pcap([(1, 0, b"x")]))


def test_register_capture_returns_a_32_hex_id_and_get_returns_the_same_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    capture = _one_packet_capture()
    capture_id = pcap.register_capture(capture)
    assert len(capture_id) == 32
    assert all(c in "0123456789abcdef" for c in capture_id)
    assert pcap.get_capture(capture_id) is capture


def test_register_capture_twice_yields_distinct_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Single-user, local tool: each analyze registers a
    # fresh id and the caller carries the latest one (last-analyze-wins, the
    # archives._ARCHIVES swap precedent); no cross-request locking.
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    first_id = pcap.register_capture(_one_packet_capture())
    second_id = pcap.register_capture(_one_packet_capture())
    assert first_id != second_id


def test_get_capture_with_an_unknown_id_raises_key_error_named_by_the_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pcap, "_CAPTURES", {})
    with pytest.raises(KeyError) as exc:
        pcap.get_capture("nonexistent")
    assert exc.value.args[0] == "nonexistent"


# ---------------------------------------------------------------------------
# Module hygiene: parse-never-run + dependency direction
# ---------------------------------------------------------------------------


def test_pcap_module_imports_nothing_forbidden() -> None:
    source = Path(pcap.__file__).read_text(encoding="utf-8")
    assert "from scripts" not in source
    assert "import scripts" not in source
    assert "fastapi" not in source.lower()
    for forbidden in ("scapy", "dpkt", "pyshark", "tshark", "subprocess", "eval(", "exec("):
        assert forbidden not in source, forbidden
