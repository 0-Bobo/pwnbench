"""Crypto strategy registry ordering."""

from __future__ import annotations

import pytest

from triage_web import crypto

# ---------------------------------------------------------------------------
# Registry: the _CAPTURES/_ARCHIVES shape (pcap.py:430-442 precedent)
# ---------------------------------------------------------------------------


def test_register_result_returns_a_32_hex_id_and_get_returns_the_same_dict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    analysis = {"plans": [{"name": "rsa_small_e"}]}
    crypto_id = crypto.register_result(analysis)
    assert len(crypto_id) == 32
    assert all(ch in "0123456789abcdef" for ch in crypto_id)
    assert crypto.get_result(crypto_id) is analysis


def test_register_result_twice_yields_distinct_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    first = crypto.register_result({"a": 1})
    second = crypto.register_result({"b": 2})
    assert first != second


def test_get_result_with_an_unknown_id_raises_key_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    with pytest.raises(KeyError) as exc:
        crypto.get_result("nonexistent")
    assert exc.value.args[0] == "nonexistent"
