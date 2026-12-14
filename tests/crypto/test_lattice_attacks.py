# ruff: noqa: S311

"""Lattice attacks: knapsack, HNP and Mersenne twister outputs."""

from __future__ import annotations

import random
import re

import pytest

from triage_web import crypto
from triage_web.crypto.classify import (
    build_view,
)
from triage_web.crypto.lattice import LatticeRefused


def _run_named(name: str, text: str) -> dict:
    view = build_view(text.encode(), text)
    strat = next(s for s in crypto.STRATEGIES if s.name == name)
    return strat.run(view.data, view, crypto.registry._strategy_caps())


def _make_knapsack(n: int, seed: int, density: float = 0.7) -> tuple[str, list[int], int]:
    rng = random.Random(seed)
    bits = int(n / density)
    while True:
        weights = [rng.getrandbits(bits) | 1 for _ in range(n)]
        subset = [i for i in range(n) if rng.random() < 0.5]
        if subset and 0 < len(subset) < n:
            break
    target = sum(weights[i] for i in subset)
    text = f"weights = {', '.join(map(str, weights))}\nsum = {target}\n"
    return text, subset, target


def _knapsack_chosen(text: str, result: dict) -> int:
    weights = [int(w) for w in re.search(r"weights = ([\d, ]+)", text).group(1).split(",")]
    return sum(weights[i] for i in result["params"]["subset"])


@pytest.mark.parametrize("n,seed", [(16, 1), (24, 2), (31, 3), (31, 4)])
def test_knapsack_lll_recovers_a_subset_summing_to_the_target(n: int, seed: int) -> None:
    text, _subset, target = _make_knapsack(n, seed)
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is True
    assert _knapsack_chosen(text, row) == target


def test_knapsack_lll_degrades_to_the_fallback_without_sympy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    text, _subset, target = _make_knapsack(12, 5)
    view = build_view(text.encode(), text)
    assert any(p["name"] == "knapsack_lll" and p["score"] == 78 for p in crypto.plan(view))
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is True and _knapsack_chosen(text, row) == target


def test_knapsack_lll_over_envelope_refuses_without_sympy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    text, _subset, _target = _make_knapsack(24, 6)
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is False
    assert "HAS_SYMPY is False" in row["detail"]


def test_knapsack_lll_decodes_the_negated_target_vector() -> None:
    from triage_web.crypto.strategies import _decode_knapsack

    weights = (3, 5, 7, 11, 13, 17, 19, 23)
    subset = [0, 2, 3]
    target = sum(weights[i] for i in subset)
    positive = [1 if i in subset else -1 for i in range(len(weights))] + [0]
    negative = [-x for x in positive]
    assert _decode_knapsack([[1] * 9, negative], weights, target) == subset
    assert _decode_knapsack([positive], weights, target) == subset
    assert _decode_knapsack([[2] + [1] * 7 + [0]], weights, target) is None
    assert _decode_knapsack([positive], weights, target + 1) is None


def test_knapsack_lll_dense_instance_is_refused_at_score_and_run() -> None:
    weights = [(1 << 31) + i * 2 + 1 for i in range(30)]
    text = f"weights = {', '.join(map(str, weights))}\nsum = {sum(weights[:9])}\n"
    view = build_view(text.encode(), text)
    assert view.structure.knapsack_density >= 0.9408
    assert all(p["name"] != "knapsack_lll" for p in crypto.plan(view))
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is False and "CJLOSS bound" in row["detail"]


def test_knapsack_lll_entry_gates() -> None:
    row = _run_named("knapsack_lll", "nothing here")
    assert row["ok"] is False and "no weights" in row["detail"]
    weights = [(1 << 80) + i for i in range(40)]
    text = f"weights = {', '.join(map(str, weights))}\nsum = {sum(weights[:5])}\n"
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is False and "TRIAGE_CRYPTO_LLL_MAX_DIM" in row["detail"]
    ones = ", ".join(["1"] * 10)
    row = _run_named("knapsack_lll", f"weights = {ones}\nsum = 3\n")
    assert row["ok"] is False and "undefined" in row["detail"]


def test_knapsack_lll_ladder_exhaustion_names_the_ladder() -> None:
    text, _subset, target = _make_knapsack(12, 7)
    text = text.replace(f"sum = {target}", f"sum = {target + 1}")
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is False and "delta ladder" in row["detail"]


def test_knapsack_lll_reports_a_refused_lattice(monkeypatch: pytest.MonkeyPatch) -> None:
    from triage_web.crypto import lattice

    def refuse(*_args, **_kwargs):
        raise LatticeRefused("forced")

    monkeypatch.setattr(lattice, "lll_reduce", refuse)
    text, _subset, _target = _make_knapsack(12, 8)
    row = _run_named("knapsack_lll", text)
    assert row["ok"] is False and "lattice refused: forced" in row["detail"]


def _make_hnp(m: int, p_bits: int, s: int, seed: int) -> tuple[str, int]:
    rng = random.Random(seed)
    p = (1 << (p_bits - 1)) | rng.getrandbits(p_bits - 1) | 1
    k_high = rng.getrandbits(p_bits - s - 2)
    x = rng.getrandbits(s)
    k = (k_high << s) + x
    lines = [f"p = {p}", f"k_high = {k_high}", f"s = {s}"]
    for i in range(m):
        t = rng.randrange(1, p)
        a = (t * k % p) >> s
        lines += [f"t{i} = {t}", f"a{i} = {a}"]
    return "\n".join(lines) + "\n", k


@pytest.mark.parametrize("m,p_bits,s,seed", [(6, 128, 40, 1), (8, 160, 50, 2), (10, 160, 60, 3)])
def test_hnp_lll_recovers_the_secret(m: int, p_bits: int, s: int, seed: int) -> None:
    text, k = _make_hnp(m, p_bits, s, seed)
    row = _run_named("hnp_lll", text)
    assert row["ok"] is True
    assert row["params"]["k"] == k


def test_hnp_lll_recovers_through_the_fallback_without_sympy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    text, k = _make_hnp(4, 64, 20, 4)
    row = _run_named("hnp_lll", text)
    assert row["ok"] is True and row["params"]["k"] == k


def test_hnp_lll_ranks_and_refuses_honestly() -> None:
    text, _k = _make_hnp(6, 128, 40, 5)
    view = build_view(text.encode(), text)
    assert any(p["name"] == "hnp_lll" and p["score"] == 76 for p in crypto.plan(view))
    row = _run_named("hnp_lll", "t0 = 5\na0 = 3\nt1 = 7\na1 = 2\n")
    assert row["ok"] is False and "missing" in row["detail"]
    row = _run_named("hnp_lll", "p = 97\nk_high = 3\ns = 40\nt0 = 5\na0 = 3\nt1 = 7\na1 = 2\n")
    assert row["ok"] is False and "outside" in row["detail"]
    row = _run_named("hnp_lll", "p = 97\nk_high = 3\ns = 3\nt0 = 5\na0 = 3\n")
    assert row["ok"] is False and "pairs" in row["detail"]
    huge = "p = 0x" + "f" * 2500 + "\nk_high = 3\ns = 3\nt0 = 5\na0 = 3\nt1 = 7\na1 = 2\n"
    row = _run_named("hnp_lll", huge)
    assert row["ok"] is False and "missing" in row["detail"]


def test_hnp_lll_dimension_cap_and_wrong_observations() -> None:
    text, _k = _make_hnp(31, 128, 40, 6)
    row = _run_named("hnp_lll", text)
    assert row["ok"] is False and "TRIAGE_CRYPTO_LLL_MAX_DIM" in row["detail"]
    text, _k = _make_hnp(6, 128, 40, 7)
    broken = re.sub(r"a0 = \d+", "a0 = 1", text)
    row = _run_named("hnp_lll", broken)
    assert row["ok"] is False and "regenerating" in row["detail"]


def test_hnp_lll_reports_a_refused_lattice(monkeypatch: pytest.MonkeyPatch) -> None:
    from triage_web.crypto import lattice

    def refuse(*_args, **_kwargs):
        raise LatticeRefused("forced")

    monkeypatch.setattr(lattice, "lll_reduce", refuse)
    text, _k = _make_hnp(6, 128, 40, 8)
    row = _run_named("hnp_lll", text)
    assert row["ok"] is False and "lattice refused: forced" in row["detail"]


def _make_mt_outputs(seed: int, n: int = 3, byte: bool = False) -> tuple[str, list[int]]:
    rng = random.Random(seed)
    outs = [rng.randrange(256) if byte else rng.getrandbits(32) for _ in range(n)]
    lines = [f"output{i} = {v}" for i, v in enumerate(outs)]
    return "random outputs from the seed:\n" + "\n".join(lines), outs


def test_mt19937_seed_recovers_a_word_stream_seed() -> None:
    text, _outs = _make_mt_outputs(54321)
    row = _run_named("mt19937_seed", text)
    assert row["ok"] is True
    assert row["params"] == {"seed": 54321, "variant": "word"}


def test_mt19937_seed_recovers_a_byte_stream_seed() -> None:
    text, _outs = _make_mt_outputs(4242, n=6, byte=True)
    row = _run_named("mt19937_seed", text)
    assert row["ok"] is True
    assert row["params"]["variant"] == "byte"


def test_mt19937_seed_needs_enough_outputs() -> None:
    row = _run_named("mt19937_seed", "random seed output: 11 22")
    assert row["ok"] is False and "confirm-on-3" in row["detail"]


def test_mt19937_seed_exhaustion_stops_and_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MT_MAX_SEED", 1000)
    text, _outs = _make_mt_outputs(900000)
    row = _run_named("mt19937_seed", text)
    assert row["ok"] is False
    assert "0..1000" in row["detail"] and "TRIAGE_CRYPTO_MT_MAX_SEED" in row["detail"]


def test_mt19937_seed_default_cap_is_the_const_and_ranks_62() -> None:
    assert crypto.TRIAGE_CRYPTO_MT_MAX_SEED == 1048576
    text, _outs = _make_mt_outputs(7)
    view = build_view(text.encode(), text)
    assert any(p["name"] == "mt19937_seed" and p["score"] == 62 for p in crypto.plan(view))


def test_mt19937_seed_wrong_confirmation_does_not_match(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MT_MAX_SEED", 50000)
    text, outs = _make_mt_outputs(31337)
    bad = text.replace(f"output2 = {outs[2]}", f"output2 = {(outs[2] + 1) % 2**32}")
    row = _run_named("mt19937_seed", bad)
    assert row["ok"] is False
