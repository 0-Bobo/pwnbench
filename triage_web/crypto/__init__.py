"""triage_web.crypto: classify a crypto challenge and rank attack strategies.

Crypto tab backend package. The shape mirrors the committed pcap/archives
precedents: env-overridable cap consts (pcap.py's TRIAGE_PCAP_MAX_* block), a
session-independent uuid registry (the _CAPTURES/_ARCHIVES shape,
pcap.py, archives.py), and a try/except feature flag
(engine.py HAS_CAPSTONE / archives.py HAS_PY7ZR).

Package-level discipline (the thin-seam rule):
- The web framework never appears in this package, server.py owns every
  route and delegates here (the committed pcap thin-seam discipline).
- Heavy math is LAZY: ``import sympy`` may appear only inside strategy
  functions, never at module level of this package (sympy's cold import
  costs a measured 342 ms and must only be paid when a strategy actually
  runs). The optional fast-path lattice library is never
  imported anywhere in the package: sympy 1.14.0 (already present via
  angr) is the only heavy dependency.
- Parse, never execute: integers enter only via regex extraction + int()
  under PARSE_INT_MAX_BITS. Challenge text is data, never code: the
  package contains no dynamic-execution primitive, spawns no process, and
  shells out to no external crypto tool (pinned by a source-grep test).
"""

from __future__ import annotations

import importlib.util
import os
import uuid

# NOTE: the module-level constants below are defined BEFORE the classify
# import on purpose: classify.py pulls PARSE_INT_MAX_BITS from this
# package namespace, so the consts must exist while the package module is
# still partially initialized (the stdlib self-import ordering idiom).


def _sympy_available() -> bool:
    """Cheap sympy presence probe: importlib.util.find_spec locates the
    distribution WITHOUT executing it (a real ``import sympy`` costs a
    measured 342 ms cold and must only be paid when a strategy actually
    runs). The try/except ImportError shape
    mirrors engine.py's HAS_CAPSTONE and archives.py's HAS_PY7ZR flags;
    strategies branch on HAS_SYMPY (e.g. the factorint front door drops
    out when it is False while the stdlib-pure attacks keep running)."""
    try:
        return importlib.util.find_spec("sympy") is not None
    except (ImportError, ValueError):
        return False


HAS_SYMPY = _sympy_available()

# Caps: env-overridable module consts (the pcap.py caps-block pattern). Every
# default is a measured number, not a guess; budgets are pre-computed
# iteration/window/dimension/seed caps, never wall-clock threads, so
# cap-firing behavior is deterministic and testable.

# A crypto handout is KBs; 1 MB bounds the paste/upload input before parse.
TRIAGE_CRYPTO_MAX_INPUT_BYTES = int(os.environ.get("TRIAGE_CRYPTO_MAX_INPUT_BYTES", str(1024 * 1024)))
# Pollard rho measured 7-25 ms and sympy.factorint 108 ms at 64-bit balanced
# semiprimes: 65+-bit moduli refuse in score() and run() (honest refusal).
TRIAGE_CRYPTO_FACTOR_MAX_BITS = int(os.environ.get("TRIAGE_CRYPTO_FACTOR_MAX_BITS", "64"))
# Fermat near-square: 1 iteration for close-p up to 256-bit N; the cap bounds
# the far-prime worst case.
TRIAGE_CRYPTO_FERMAT_MAX_ITERS = int(os.environ.get("TRIAGE_CRYPTO_FERMAT_MAX_ITERS", "1000000"))
# Brent rho iteration budget: expected O(p^(1/2)) ≈ 2^16 iterations at 32-bit
# factors; 2^22 keeps the 64-bit worst case bounded and deterministic.
TRIAGE_CRYPTO_RHO_MAX_ITERS = int(os.environ.get("TRIAGE_CRYPTO_RHO_MAX_ITERS", str(4194304)))
# LLL dimension cap: knapsack dim ≤ 32 measured 20-420 ms via sympy's
# pure-Python DomainMatrix.lll.
TRIAGE_CRYPTO_LLL_MAX_DIM = int(os.environ.get("TRIAGE_CRYPTO_LLL_MAX_DIM", "32"))
# MT19937 seed space: ~245k seeds/s measured → 2^20 ≈ 4.4 s, inside the
# 10 s strategy budget (2^24 ≈ 35 s would need an operator-raised timeout).
TRIAGE_CRYPTO_MT_MAX_SEED = int(os.environ.get("TRIAGE_CRYPTO_MT_MAX_SEED", str(1048576)))
# Small-e wrap retry window: recovery measured at i ≈ 1500 for a 2^11-class
# overshoot; 2^16 is a budget, not a guarantee (exhaustion fails honestly).
TRIAGE_CRYPTO_SMALL_E_WINDOW = int(os.environ.get("TRIAGE_CRYPTO_SMALL_E_WINDOW", str(65536)))
# Per-strategy budget envelope (informational context for the caps above):
# enforced by the pre-computed budgets, never a wall-clock thread.
TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S = int(os.environ.get("TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S", "10"))

# HARD non-env const: the integer parse cap. A 10 MB digit run must never
# become a bigint: matches over PARSE_INT_MAX_BITS bits are recorded as
# ignored signals by classify.build_view and never converted.
PARSE_INT_MAX_BITS = 8192


# The analysis registry: the _CAPTURES/_ARCHIVES shape verbatim. Single-user,
# local tool: last-analyze-wins, a fresh uuid id per analyze (worst case is a
# superseded crypto_id, never a torn read: plain dict swap). Session-
# independent: analyses never live on server.Session, so loading a binary
# cannot kill the Crypto view. get_result raises KeyError on unknown ids:
# the server maps that to a 404 (the pcap get_capture discipline).

_CRYPTO_RESULTS: dict[str, dict] = {}


def register_result(analysis: dict) -> str:
    """Record a full analyze result under a fresh uuid4 hex id and return it."""
    crypto_id = uuid.uuid4().hex
    _CRYPTO_RESULTS[crypto_id] = analysis
    return crypto_id


def get_result(crypto_id: str) -> dict:
    """Return the stored analysis; KeyError for unknown ids (→ 404 upstream)."""
    return _CRYPTO_RESULTS[crypto_id]


from triage_web.crypto.classify import (  # noqa: E402 - consts must exist first (see note above)
    ChallengeView,
    StructureSignals,
    TextStats,
    Triple,
    build_view,
)
from triage_web.crypto.registry import (  # noqa: E402 - consts must exist first (see note above)
    STRATEGIES,
    Strategy,
    flag_matches,
    json_safe,
    plan,
    run_plans,
    run_strategy,
)

__all__ = [
    "HAS_SYMPY",
    "PARSE_INT_MAX_BITS",
    "STRATEGIES",
    "TRIAGE_CRYPTO_FACTOR_MAX_BITS",
    "TRIAGE_CRYPTO_FERMAT_MAX_ITERS",
    "TRIAGE_CRYPTO_LLL_MAX_DIM",
    "TRIAGE_CRYPTO_MAX_INPUT_BYTES",
    "TRIAGE_CRYPTO_MT_MAX_SEED",
    "TRIAGE_CRYPTO_RHO_MAX_ITERS",
    "TRIAGE_CRYPTO_SMALL_E_WINDOW",
    "TRIAGE_CRYPTO_STRATEGY_TIMEOUT_S",
    "ChallengeView",
    "Strategy",
    "StructureSignals",
    "TextStats",
    "Triple",
    "build_view",
    "flag_matches",
    "get_result",
    "json_safe",
    "plan",
    "register_result",
    "run_plans",
    "run_strategy",
]
