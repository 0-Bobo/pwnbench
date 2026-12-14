"""Regression tests for the Phase 31 crypto-tab hardening gaps (quick plan
261125-crypto-phase31-gaps): a crafted paste must never stall the server,
hostile input must never return HTTP 500, lattice attacks must never crash,
real Wiener handouts must be found, and a whole-input hex/base64 blob must
be decoded for the XOR strategies. Fixtures are built inline (synthetic,
no network, no sample files) per the repo's security-tooling rules."""

from __future__ import annotations

import asyncio
import hashlib
import time

import pytest
from fastapi.testclient import TestClient

from triage_web import crypto, server
from triage_web.crypto import classify, lattice
from triage_web.crypto.classify import (
    MAX_NOTES,
    MAX_PEM_BLOCKS,
    MAX_TRIPLES,
    build_view,
)
from triage_web.crypto.lattice import LLL_FALLBACK_MAX_WORK, LatticeRefused, lll_reduce
from triage_web.crypto.registry import _BY_NAME, Strategy, plan, run_plans, run_strategy


@pytest.fixture
def app_client() -> TestClient:
    return TestClient(server.app)


class _FixtureRng:
    def __init__(self, seed: int) -> None:
        self._seed = seed
        self._counter = 0
        self._buffer = b""

    def _take(self, nbytes: int) -> bytes:
        while len(self._buffer) < nbytes:
            self._buffer += hashlib.sha256(f"{self._seed}:{self._counter}".encode()).digest()
            self._counter += 1
        chunk, self._buffer = self._buffer[:nbytes], self._buffer[nbytes:]
        return chunk

    def getrandbits(self, bits: int) -> int:
        nbytes = (bits + 7) // 8
        return int.from_bytes(self._take(nbytes), "big") >> (nbytes * 8 - bits)

    def random(self) -> float:
        return self.getrandbits(53) / (1 << 53)

    def randrange(self, start: int, stop: int) -> int:
        span = stop - start
        bits = span.bit_length()
        while True:
            value = self.getrandbits(bits)
            if value < span:
                return start + value


# ---------------------------------------------------------------------------
# Gap 1: crafted input must not stall classification; the two analysis
# routes must never run analysis on the event loop.
# ---------------------------------------------------------------------------


def test_stall_triple_flood_is_linear_and_capped() -> None:
    unit = "n=1 e=3 c=0 "
    text = unit * (256 * 1024 // len(unit))
    started = time.perf_counter()
    view = build_view(text.encode(), text)
    elapsed = time.perf_counter() - started
    assert len(view.triples) == MAX_TRIPLES
    assert any("triples" in note and str(MAX_TRIPLES) in note for note in view.ignored)
    assert elapsed < 2.0


def test_stall_caps_are_boundary_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classify, "MAX_TRIPLES", 3)
    monkeypatch.setattr(classify, "MAX_LABELED_INTS", 10)

    # Five complete c's sharing one (n, e) yield exactly 3 triples (the cap).
    text = "n=100 e=3 c=1 c=2 c=3 c=4 c=5"
    view = build_view(text.encode(), text)
    assert len(view.triples) == 3
    assert any("triples" in note and "3" in note for note in view.ignored)

    # 30 distinct labelled integers yield at most 10 entries in view.ints,
    # plus one ignored note naming the labelled-scan cap.
    text2 = " ".join(f"s{i}={i}" for i in range(30))
    view2 = build_view(text2.encode(), text2)
    assert len(view2.ints) <= 10
    assert any("labelled integers" in note and "10" in note for note in view2.ignored)


def test_stall_triple_pairing_matches_the_old_semantics() -> None:
    # c0 precedes any n/e: unpairable, skipped, no ignored event for it.
    # c pairs with the latest n/e (no suffix). c1 pairs with the exact
    # n1/e1. c2 has no exact n2/e2, so it falls back to the latest (n, e)
    # family values, which by then are n=30, e=7.
    text = "c0=999 n=10 e=3 c=100 n1=20 e1=5 c1=200 n=30 e=7 c2=300 c=400"
    view = build_view(text.encode(), text)
    triples = [(t.n, t.e, t.c) for t in view.triples]
    assert triples == [(10, 3, 100), (20, 5, 200), (30, 7, 300), (30, 7, 400)]


def test_stall_same_modulus_flood_does_not_build_a_pair_list() -> None:
    n = 561
    text = " ".join(f"n={n} e=3 c={i}" for i in range(2000))
    started = time.perf_counter()
    view = build_view(text.encode(), text)
    plans = plan(view)
    _plans, results = run_plans(view, None)
    elapsed = time.perf_counter() - started
    assert len(view.triples) == MAX_TRIPLES
    assert plans
    assert results
    assert elapsed < 2.0


def test_stall_pem_flood_is_linear() -> None:
    unit = "-----BEGIN A-----\n"
    text = unit * (1024 * 1024 // len(unit))
    started = time.perf_counter()
    view = build_view(text.encode(), text)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert any("pem" in note and str(MAX_PEM_BLOCKS) in note for note in view.ignored)


def test_stall_notes_are_capped() -> None:
    unit = "n=zzz "
    text = unit * (1024 * 1024 // len(unit))
    view = build_view(text.encode(), text)
    assert len(view.ignored) <= MAX_NOTES + 1
    assert len(view.signals) <= MAX_NOTES + 1


def test_stall_analyze_and_strategy_routes_run_in_a_worker_thread(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _loop_state() -> str:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return "no running loop"
        return "loop running"

    plan_calls: list[str] = []
    real_run_plans = crypto.run_plans

    def run_plans_spy(view, flag_pattern):
        plan_calls.append(_loop_state())
        return real_run_plans(view, flag_pattern)

    strategy_calls: list[str] = []
    real_run_strategy = crypto.run_strategy

    def run_strategy_spy(name, view, flag_pattern):
        strategy_calls.append(_loop_state())
        return real_run_strategy(name, view, flag_pattern)

    monkeypatch.setattr(crypto, "run_plans", run_plans_spy)
    monkeypatch.setattr(crypto, "run_strategy", run_strategy_spy)
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})

    r1 = app_client.post("/api/crypto/analyze", data={"text": "n=1 e=3 c=0"})
    assert r1.status_code == 200
    assert plan_calls == ["no running loop"]

    r2 = app_client.post("/api/crypto/strategies/caesar", data={"text": "hello world " * 5})
    assert r2.status_code == 200
    assert strategy_calls == ["no running loop"]


# ---------------------------------------------------------------------------
# Gap 2: hostile input degrades to an ignored entry or a 400, never a 500.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "c = \u00b2",
        "n = \u2460\u2461",
        "e = \u0663",
    ],
)
def test_hostile_non_ascii_digits_are_ignored_not_raised(
    text: str, app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    view = build_view(text.encode("utf-8"), text)
    assert any("unparseable value" in note for note in view.ignored)
    assert view.ints == {}
    r1 = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r1.status_code == 200
    r2 = app_client.post("/api/crypto/strategies/caesar", data={"text": text})
    assert r2.status_code == 200


def test_hostile_source_integers_over_the_cap_are_ignored(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    for source in (
        "n = 0x" + "f" * 6000,
        "xs = [0x" + "f" * 6000 + ", 1]",
        "n = int('" + "f" * 6000 + "', 16)",
    ):
        r = app_client.post("/api/crypto/analyze", data={"text": "", "source": source})
        assert r.status_code == 200
        body = r.json()
        names = {c["name"] for c in body["source"]["constants"]}
        assert "n" not in names
    r3 = app_client.post("/api/crypto/analyze", data={"text": "", "source": "n = " + "9" * 3000})
    assert r3.status_code == 200
    body3 = r3.json()
    assert any("parse cap" in note for note in body3["source"]["ignored"])


def test_hostile_source_literal_overflow_is_ignored(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    source = "n = 0x" + "f" * 400 + " + 1j"
    r = app_client.post("/api/crypto/analyze", data={"text": "", "source": source})
    assert r.status_code == 200
    names = {c["name"] for c in r.json()["source"]["constants"]}
    assert "n" not in names


def test_hostile_source_surrogate_strings_are_replaced(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    source = 'x = "\\ud800"\nct = "\\ud800"'
    r = app_client.post("/api/crypto/analyze", data={"text": "", "source": source})
    assert r.status_code == 200
    r.json()


def test_hostile_tool_parameters_answer_400(app_client: TestClient) -> None:
    r1 = app_client.post(
        "/api/crypto/tools/hash",
        content=b'{"data": "\\ud800", "algorithm": "sha256"}',
        headers={"content-type": "application/json"},
    )
    assert r1.status_code == 400

    r2 = app_client.post(
        "/api/crypto/tools/hash",
        content=b'{"\\ud800": "x", "algorithm": "sha256"}',
        headers={"content-type": "application/json"},
    )
    assert r2.status_code == 400

    r3 = app_client.post(
        "/api/crypto/tools/pbkdf2",
        json={
            "password": "a",
            "salt": "b",
            "algorithm": "sha256",
            "iterations": 1,
            "length": 8,
            "expected": "\u00b2\u00b2",
        },
    )
    assert r3.status_code == 400
    assert "expected" in r3.json()["detail"]


def test_hostile_decode_bytes_encode_error_is_a_tool_error() -> None:
    from triage_web.crypto import toolkit

    with pytest.raises(toolkit.ToolError):
        toolkit.run("hash", {"data": "\ud800", "algorithm": "sha256"})


def _baseline_params(tool) -> dict:
    params: dict = {}
    for p in tool.params:
        if p.kind == "text":
            params[p.name] = "hello world"
        elif p.kind == "bytes":
            params[p.name] = "hello"
            params[p.name + "_fmt"] = "text"
        elif p.kind == "int":
            low = p.minimum if p.minimum is not None else 1
            high = p.maximum if p.maximum is not None else 1_000_000
            params[p.name] = max(low, min(3, high))
        elif p.kind == "bigint":
            params[p.name] = "3"
        elif p.kind in ("intlist", "bigintlist"):
            params[p.name] = "3 5 7"
        elif p.kind == "choice":
            params[p.name] = p.choices[0]
        elif p.kind == "bool":
            params[p.name] = False
    return params


def test_hostile_every_tool_survives_hostile_text() -> None:
    from triage_web.crypto import toolkit

    toolkit.load()
    hostile_values = ("\u00b2", "\U0001f600\U0001f600\U0001f600", "\x00" * 5)
    slow_tools = {"bcrypt_verify", "scrypt"}
    for tool in toolkit.TOOLS.values():
        baseline = _baseline_params(tool)
        text_or_bytes = [p for p in tool.params if p.kind in ("text", "bytes")]
        values = hostile_values[:1] if tool.id in slow_tools else hostile_values
        for p in text_or_bytes:
            for hostile in values:
                params = dict(baseline)
                params[p.name] = hostile
                try:
                    result = toolkit.run(tool.id, params)
                except toolkit.ToolError:
                    continue
                assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# Gap 3: lattice failures become fallback results or honest rows; a
# raising strategy is isolated instead of crashing the whole plan/route.
# ---------------------------------------------------------------------------


def _make_knapsack(n: int, seed: int, bits: int) -> tuple[str, int]:
    rng = _FixtureRng(seed)
    while True:
        weights = [rng.getrandbits(bits) | 1 for _ in range(n)]
        subset = [i for i in range(n) if rng.random() < 0.5]
        if subset and 0 < len(subset) < n:
            break
    target = sum(weights[i] for i in subset)
    text = f"weights = {', '.join(map(str, weights))}\nsum = {target}\n"
    return text, target


def _make_hnp(m: int, p_bits: int, s: int, seed: int) -> str:
    rng = _FixtureRng(seed)
    p = (1 << (p_bits - 1)) | rng.getrandbits(p_bits - 1) | 1
    k_high = rng.getrandbits(p_bits - s - 2)
    x = rng.getrandbits(s)
    k = (k_high << s) + x
    lines = [f"p = {p}", f"k_high = {k_high}", f"s = {s}"]
    for i in range(m):
        t = rng.randrange(1, p)
        a = (t * k % p) >> s
        lines += [f"t{i} = {t}", f"a{i} = {a}"]
    return "\n".join(lines) + "\n"


def test_lattice_sympy_failure_never_reaches_the_client(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    text, _target = _make_knapsack(31, 1, 100)
    r1 = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r1.status_code == 200
    row1 = next(row for row in r1.json()["results"] if row["strategy"] == "knapsack_lll")
    assert row1["ok"] is False
    assert "envelope" in row1["detail"]

    r2 = app_client.post("/api/crypto/strategies/knapsack_lll", data={"text": text})
    assert r2.status_code == 200
    assert r2.json()["result"]["ok"] is False


def test_lattice_small_instance_falls_back_and_solves() -> None:
    text, target = _make_knapsack(8, 3, 80)
    strat = _BY_NAME["knapsack_lll"]
    view = build_view(text.encode(), text)
    row = strat.run(view.data, view, {"lll_max_dim": crypto.TRIAGE_CRYPTO_LLL_MAX_DIM})
    assert row["ok"] is True
    weights = view.structure.weights
    assert sum(weights[i] for i in row["params"]["subset"]) == target


def test_lattice_generic_sympy_exception_uses_the_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import sympy.polys.matrices

    def boom(self, delta):
        raise RuntimeError("forced sympy failure")

    monkeypatch.setattr(sympy.polys.matrices.DomainMatrix, "lll", boom)
    basis = [[2, 0, 5], [0, 2, 7], [1, 1, 9]]
    assert lll_reduce([row[:] for row in basis]) == lattice.lll_fallback([row[:] for row in basis])


def test_lattice_work_cap_refuses_before_any_reduction(monkeypatch: pytest.MonkeyPatch) -> None:
    import sympy.polys.matrices

    calls: list[int] = []
    real_lll = sympy.polys.matrices.DomainMatrix.lll

    def spy(self, delta):
        calls.append(1)
        return real_lll(self, delta)

    monkeypatch.setattr(sympy.polys.matrices.DomainMatrix, "lll", spy)
    text = _make_hnp(10, 2048, 30, 1)
    strat = _BY_NAME["hnp_lll"]
    view = build_view(text.encode(), text)
    started = time.perf_counter()
    row = strat.run(view.data, view, {"lll_max_dim": crypto.TRIAGE_CRYPTO_LLL_MAX_DIM})
    elapsed = time.perf_counter() - started
    assert row["ok"] is False
    assert "LLL_MAX_WORK" in row["detail"]
    assert calls == []
    assert elapsed < 1.0


def test_lattice_fallback_work_cap_refuses_without_sympy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    rng = _FixtureRng(42)
    small_bound = 1 << 80
    small_basis = [[rng.randrange(-small_bound, small_bound) for _ in range(9)] for _ in range(9)]
    assert len(lll_reduce([row[:] for row in small_basis])) == 9

    big_bound = 1 << 100
    big_basis = [[rng.randrange(-big_bound, big_bound) for _ in range(13)] for _ in range(13)]
    with pytest.raises(LatticeRefused) as exc:
        lll_reduce([row[:] for row in big_basis])
    assert "envelope" in str(exc.value)


def test_lattice_fallback_work_constant_separates_the_two_anchors() -> None:
    assert 9**4 * 80 < LLL_FALLBACK_MAX_WORK < 13**4 * 100


@pytest.mark.parametrize("exc_type", [ZeroDivisionError, RecursionError])
def test_lattice_strategy_exception_is_isolated(
    exc_type: type[Exception], app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    text = (
        "n=1000 e=3 c=5\n"
        "the quick brown fox jumps over the lazy dog while the sun sets slowly behind the "
        "distant hills and a cool breeze moves gently through the quiet autumn forest every evening"
    )
    view = build_view(text.encode(), text)
    broken = _BY_NAME["caesar"]

    def raiser(data, view, caps):
        raise exc_type("boom")

    monkeypatch.setitem(_BY_NAME, "caesar", Strategy(broken.name, broken.score, raiser))

    plans, results = run_plans(view, None)
    assert plans
    caesar_row = next(r for r in results if r["strategy"] == "caesar")
    assert caesar_row["ok"] is False
    assert exc_type.__name__ in caesar_row["detail"]
    assert "hello" not in caesar_row["detail"]
    other_names = {r["strategy"] for r in results} - {"caesar"}
    assert other_names

    single_row = run_strategy("caesar", view, None)
    assert single_row["ok"] is False
    assert exc_type.__name__ in single_row["detail"]

    r = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# Gap 5: a whole-input hex/base64 blob must be decoded once and fed to the
# XOR strategies as byte material, instead of XOR-ing the hex/base64 text.
# ---------------------------------------------------------------------------


def _xor_single(plaintext: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in plaintext)


def test_blob_whole_input_hex_decodes_for_xor_single(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "_CRYPTO_RESULTS", {})
    plaintext = b"the quick brown fox jumps over the lazy dog while the sun sets slowly over the distant hills"
    text = _xor_single(plaintext, 0x55).hex()
    view = build_view(text.encode(), text)
    assert view.decoded == _xor_single(plaintext, 0x55)

    plans, results = run_plans(view, None)
    assert any(p["name"] == "xor_single" for p in plans)
    row = next(r for r in results if r["strategy"] == "xor_single")
    assert row["ok"] is True
    assert row["flag"] == plaintext.decode()

    r = app_client.post("/api/crypto/analyze", data={"text": text})
    assert r.status_code == 200
    body = r.json()
    xor_row = next(row for row in body["results"] if row["strategy"] == "xor_single")
    assert xor_row["ok"] is True


_BLOB_REPEATING_KEY = b"t31xkqr"
_BLOB_REPEATING_PLAINTEXT = (
    "Dispatch from the relay station: the secondary antenna rotated two degrees off its "
    "nominal bearing during the storm, and the calibration sheet from last month no longer "
    "matches the marked scale. Recalibrate before the next scheduled window and file the "
    "correction with the duty officer, then archive the superseded sheet in the cabinet "
    "upstairs before the audit. The supply clerk counted eleven crates of coaxial connectors "
    "instead of the fourteen the manifest claimed, and nobody could explain the discrepancy "
    "until the night shift found three crates wedged behind the cable spools where the "
    "forklift had pushed them. Meanwhile the weather station reported gusts above sixty "
    "knots at the ridge, which means the guy wires on the backup mast should be inspected "
    "before anyone climbs it."
)


def test_blob_whole_input_base64_decodes_for_xor_repeating() -> None:
    import base64

    plaintext = _BLOB_REPEATING_PLAINTEXT.encode("ascii")
    key = _BLOB_REPEATING_KEY
    ciphertext = bytes(b ^ key[i % len(key)] for i, b in enumerate(plaintext))
    text = base64.b64encode(ciphertext).decode()
    view = build_view(text.encode(), text)
    assert view.decoded == ciphertext

    plans, results = run_plans(view, None)
    assert any(p["name"] == "xor_repeating" for p in plans)
    row = next(r for r in results if r["strategy"] == "xor_repeating")
    assert row["ok"] is True
    assert row["flag"] == _BLOB_REPEATING_PLAINTEXT


def test_blob_embedded_hex_token_is_not_treated_as_the_whole_input() -> None:
    plaintext = b"the quick brown fox jumps over the lazy dog while the sun sets over the hills"
    hex_token = _xor_single(plaintext, 0x42).hex()
    text = f"blob: {hex_token}\n"
    view = build_view(text.encode(), text)
    assert view.decoded == b""
    assert any(s.startswith("hex:") for s in view.signals)


def test_blob_all_digit_or_all_letter_compact_strings_are_excluded() -> None:
    assert build_view(b"12345678901234567890", "12345678901234567890").decoded == b""
    letters = "abcdefghijklmnopqrstuvwxyzab"
    assert build_view(letters.encode(), letters).decoded == b""
