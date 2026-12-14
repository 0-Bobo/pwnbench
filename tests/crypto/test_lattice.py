# ruff: noqa: S311, S603

"""Lattice primitives: dense basis reduction and integer determinant."""

from __future__ import annotations

import random
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from triage_web import crypto
from triage_web.crypto.lattice import LLL_FALLBACK_MAX_DIM, LatticeRefused, lll_fallback, lll_reduce

# ---------------------------------------------------------------------------
# The lattice backbone: lll_reduce (sympy primary, lazy) +
# lll_fallback (Cohen Alg-2.6.7), the dim gates, and the permanent
# cross-check that pins the 6/6 backend-equivalence evidence
# ---------------------------------------------------------------------------


def _dense_basis(dim: int, seed: int) -> list[list[int]]:
    """A fixed seeded dense integer basis (deterministic per (dim, seed))."""
    rng = random.Random(seed)
    return [[rng.randrange(-50, 51) for _ in range(dim)] for _ in range(dim)]


def _det_int(matrix: list[list[int]]) -> int:
    """Exact integer determinant via Fraction Gaussian elimination (test
    side only: the runtime code never needs one)."""
    m = [[Fraction(x) for x in row] for row in matrix]
    size = len(m)
    det = Fraction(1)
    for col in range(size):
        pivot = next((r for r in range(col, size) if m[r][col] != 0), None)
        if pivot is None:
            return 0
        if pivot != col:
            m[col], m[pivot] = m[pivot], m[col]
            det = -det
        det *= m[col][col]
        for r in range(col + 1, size):
            factor = m[r][col] / m[col][col]
            m[r] = [m[r][c] - factor * m[col][c] for c in range(size)]
    return int(det)


def test_lll_backends_agree_on_a_dense_dim12_basis() -> None:
    # The 6/6 research equivalence made permanent: on a fixed seeded dense
    # dim-12 basis the sympy primary and the Cohen fallback produce reduced
    # bases with IDENTICAL shortest-vector norms, and both preserve the
    # lattice determinant.
    basis = _dense_basis(12, 20261121)
    primary = lll_reduce([row[:] for row in basis])
    fallback = lll_fallback([row[:] for row in basis])
    assert len(primary) == 12 and len(fallback) == 12
    assert min(sum(x * x for x in row) for row in primary) == min(sum(x * x for x in row) for row in fallback)
    assert _det_int(primary) == _det_int(fallback) == _det_int(basis)


def test_lll_reduce_dim_gate_refuses_before_any_work() -> None:
    # The cap at the gate layer: dim-33 refuses NAMING the cap; dim-32
    # is accepted (the gate admits it, the reduction itself is fast on
    # the sympy path).
    big = _dense_basis(33, 20261122)
    with pytest.raises(LatticeRefused) as exc:
        lll_reduce(big)
    assert "exceeds the 32-dimension cap" in str(exc.value)
    ok = lll_reduce(_dense_basis(32, 20261123))
    assert len(ok) == 32


def test_lll_fallback_envelope_refusal_when_sympy_is_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Above the fallback's measured envelope with HAS_SYMPY=False
    # the dispatcher refuses honestly NAMING the envelope instead of
    # computing for minutes.
    monkeypatch.setattr(crypto, "HAS_SYMPY", False)
    with pytest.raises(LatticeRefused) as exc:
        lll_reduce(_dense_basis(LLL_FALLBACK_MAX_DIM + 1, 20261124))
    assert "measured" in str(exc.value) and "HAS_SYMPY is False" in str(exc.value)
    assert f"~{LLL_FALLBACK_MAX_DIM} dims" in str(exc.value)


def test_lll_reduce_dispatches_to_the_fallback_on_sympy_importerror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The flag lied (HAS_SYMPY True but the import fails): the dispatcher
    # degrades to the fallback honestly instead of crashing.
    import builtins

    real_import = builtins.__import__

    def broken_import(name: str, *args, **kwargs):
        if name == "sympy" or name.startswith("sympy."):
            raise ImportError("blocked by the test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", broken_import)
    basis = _dense_basis(6, 20261125)
    assert lll_reduce([row[:] for row in basis]) == lll_fallback([row[:] for row in basis])


def test_lll_fallback_refuses_a_rank_deficient_basis() -> None:
    # Helper-direct shape: a rank-deficient basis never satisfies the
    # Lovász condition (zero-norm b*_k compares 0 >= positive forever), so
    # the fallback's step budget refuses it honestly, deterministic, no
    # infinite swap loop (caught live: the first committed run hung here).
    with pytest.raises(LatticeRefused) as exc:
        lll_fallback([[1, 2], [2, 4], [3, 6]])
    assert "rank-deficient" in str(exc.value)


def test_lattice_package_import_stays_lazy_without_sympy() -> None:
    # The laziness proof at subprocess strength (the 342 ms cold-import
    # rule): a fresh interpreter imports the lattice module and REDUCES a
    # small basis via the fallback with HAS_SYMPY forced False, and sympy
    # never enters sys.modules.
    code = (
        "import sys\n"
        "sys.path.insert(0, '.')\n"
        "import triage_web.crypto as _c\n"
        "_c.HAS_SYMPY = False\n"
        "from triage_web.crypto.lattice import lll_fallback\n"
        "lll_fallback([[1, 0, 3], [0, 1, 5], [2, 1, 9]])\n"
        "assert 'sympy' not in sys.modules, 'sympy got imported'\n"
        "print('lazy-ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        cwd=str(Path(__file__).resolve().parent.parent.parent),
    )
    assert "lazy-ok" in result.stdout
