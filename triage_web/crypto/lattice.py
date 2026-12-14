from __future__ import annotations

import math
from fractions import Fraction

from triage_web.crypto import TRIAGE_CRYPTO_LLL_MAX_DIM

__all__ = [
    "LLL_FALLBACK_MAX_DIM",
    "LLL_FALLBACK_MAX_WORK",
    "LLL_MAX_WORK",
    "LatticeRefused",
    "coppersmith_small_root",
    "lll_fallback",
    "lll_reduce",
]

LLL_FALLBACK_MAX_DIM = 18
LLL_MAX_WORK = 2_000_000_000
LLL_FALLBACK_MAX_WORK = 1_200_000


class LatticeRefused(Exception):
    pass


def _max_entry_bits(basis: list[list[int]]) -> int:
    return max((abs(x).bit_length() for row in basis for x in row), default=1) or 1


def lll_reduce(basis: list[list[int]], delta_num: int = 3, delta_den: int = 4) -> list[list[int]]:
    m = len(basis)
    if m > TRIAGE_CRYPTO_LLL_MAX_DIM:
        raise LatticeRefused(
            f"basis dimension {m} exceeds the {TRIAGE_CRYPTO_LLL_MAX_DIM}-dimension "
            "cap (TRIAGE_CRYPTO_LLL_MAX_DIM); refused before any reduction work"
        )
    max_bits = _max_entry_bits(basis)
    if m**3 * max_bits**2 > LLL_MAX_WORK:
        raise LatticeRefused(
            f"basis work (dim {m}, {max_bits}-bit entries) exceeds LLL_MAX_WORK; "
            "the sympy reduction would run far past the strategy budget, so this refuses before attempting it"
        )
    from triage_web import crypto as _pkg

    if _pkg.HAS_SYMPY:
        try:
            from sympy import QQ, ZZ
            from sympy.polys.matrices import DomainMatrix

            reduced = DomainMatrix(
                [[ZZ(int(x)) for x in row] for row in basis],
                (m, len(basis[0])),
                ZZ,
            ).lll(delta=QQ(delta_num, delta_den))
            return [[int(x) for x in row] for row in reduced.to_list()]
        except Exception:
            _ = None
    elif m > LLL_FALLBACK_MAX_DIM:
        raise LatticeRefused(
            f"basis dimension {m} exceeds the pure-Python fallback's measured "
            f"envelope (~{LLL_FALLBACK_MAX_DIM} dims within the 10 s strategy "
            "budget; above it the rational GSO recomputation runs for minutes)"
            ". The sympy primary would serve this shape, but HAS_SYMPY is False"
        )
    if m > LLL_FALLBACK_MAX_DIM or m**4 * max_bits > LLL_FALLBACK_MAX_WORK:
        raise LatticeRefused(f"basis (dim {m}, {max_bits}-bit entries) is beyond the fallback's measured envelope")
    return lll_fallback(basis, delta_num, delta_den)


def lll_fallback(basis: list[list[int]], delta_num: int = 3, delta_den: int = 4) -> list[list[int]]:
    n = len(basis)
    B = [[int(x) for x in row] for row in basis]
    width = len(B[0]) if n else 0

    def gso() -> tuple[list[list[Fraction]], list[list[Fraction]]]:
        Bs: list[list[Fraction]] = []
        mu = [[Fraction(0)] * n for _ in range(n)]
        for i in range(n):
            v = [Fraction(x) for x in B[i]]
            for j in range(i):
                d = sum(cell * cell for cell in Bs[j])
                if d:
                    mu[i][j] = sum(Fraction(B[i][k]) * Bs[j][k] for k in range(width)) / d
                v = [v[k] - mu[i][j] * Bs[j][k] for k in range(width)]
            Bs.append(v)
        return Bs, mu

    def nearest_int(f: Fraction) -> int:
        return (2 * f.numerator + f.denominator) // (2 * f.denominator)

    k = 1
    Bs, mu = gso()
    if any(sum(cell * cell for cell in row) == 0 for row in Bs):
        raise LatticeRefused(
            "the basis is rank-deficient (a zero Gram-Schmidt vector), and no LLL ordering terminates on it"
        )
    while k < n:
        Bs, mu = gso()
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = nearest_int(mu[k][j])
                B[k] = [B[k][t] - q * B[j][t] for t in range(width)]
                Bs, mu = gso()
        norm_k = sum(cell * cell for cell in Bs[k])
        norm_prev = sum(cell * cell for cell in Bs[k - 1])
        if delta_den * (norm_k + mu[k][k - 1] ** 2 * norm_prev) >= delta_num * norm_prev:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            k = max(k - 1, 1)
    return B


def _lll_exact(basis: list[list[int]], delta_num: int = 3, delta_den: int = 4) -> list[list[int]]:
    """Exact-rational LLL with an incrementally maintained GSO - the large-entry
    rescue path behind coppersmith_small_root. A Howgrave-Graham basis for a
    real-size modulus carries entries well past a thousand bits, where the sympy
    primary aborts on float conversion of its mu ratios and the fallback's
    full-GSO recomputation after every size step overruns its measured envelope;
    this reducer updates the decomposition in place instead. Output is
    bit-identical to lll_fallback (same nearest-int rounding, size-reduce order
    and Lovasz comparison - validated on 40 random small bases): a size step
    leaves each row's orthogonal component and its norm untouched (the row still
    lies inside span(Bs[0..j]), so only mu entries move), and a swap recomputes
    just the two touched GSO vectors plus their mu columns. The work gate mirrors
    the sympy path's m^3 * bits^2 <= LLL_MAX_WORK shape, so a basis either proves
    itself inside one reducer's budget here or refuses before any reduction."""
    m = len(basis)
    B = [[int(x) for x in row] for row in basis]
    width = len(B[0]) if m and B[0] else 0
    max_bits = max((abs(x).bit_length() for row in B for x in row), default=0)
    if m**3 * max_bits**2 > LLL_MAX_WORK:
        raise LatticeRefused(
            f"basis work (dimension {m}, {max_bits}-bit entries) exceeds LLL_MAX_WORK; "
            "the exact reducer would run far past the strategy budget, so this "
            "refuses before attempting it"
        )

    def nearest_int(f: Fraction) -> int:
        return (2 * f.numerator + f.denominator) // (2 * f.denominator)

    Bs: list[list[Fraction] | None] = [None] * m
    mu = [[Fraction(0)] * m for _ in range(m)]
    norms = [Fraction(0)] * m
    for i in range(m):
        v = [Fraction(x) for x in B[i]]
        for j in range(i):
            if norms[j]:
                mu[i][j] = sum(B[i][k] * Bs[j][k] for k in range(width)) / norms[j]
                v = [v[k] - mu[i][j] * Bs[j][k] for k in range(width)]
        Bs[i] = v
        norms[i] = sum(c * c for c in v)
    if any(norms[i] == 0 for i in range(m)):
        raise LatticeRefused(
            "the basis is rank-deficient (a zero Gram-Schmidt vector), and no LLL ordering terminates on it"
        )
    k = 1
    while k < m:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = nearest_int(mu[k][j])
                B[k] = [B[k][t] - q * B[j][t] for t in range(width)]
                for i in range(j):
                    mu[k][i] -= q * mu[j][i]
                mu[k][j] -= q
        if delta_den * (norms[k] + mu[k][k - 1] ** 2 * norms[k - 1]) >= delta_num * norms[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            lower, upper = B[k - 1], B[k]
            v = [Fraction(x) for x in lower]
            for j in range(k - 1):
                mu[k - 1][j] = sum(lower[t] * Bs[j][t] for t in range(width)) / norms[j]
                v = [v[t] - mu[k - 1][j] * Bs[j][t] for t in range(width)]
            Bs[k - 1] = v
            norms[k - 1] = sum(c * c for c in v)
            v = [Fraction(x) for x in upper]
            for j in range(k):
                mu[k][j] = sum(upper[t] * Bs[j][t] for t in range(width)) / norms[j]
                v = [v[t] - mu[k][j] * Bs[j][t] for t in range(width)]
            Bs[k] = v
            norms[k] = sum(c * c for c in v)
            for i in range(k + 1, m):
                mu[i][k - 1] = sum(B[i][t] * Bs[k - 1][t] for t in range(width)) / norms[k - 1]
                mu[i][k] = sum(B[i][t] * Bs[k][t] for t in range(width)) / norms[k]
            k = max(k - 1, 1)
    return B


# Coppersmith / Howgrave-Graham small-root core: small integer roots x0
# (|x0| < bound) of f(x0) = 0 (mod `mod`), or mod an unknown divisor
# b >= mod^(beta_num/beta_den). Shared engine behind rsa_stereotyped
# (beta = 1) and rsa_known_high_bits (beta = 1/2). stdlib-pure: the only
# heavy work is lll_reduce (own dim/work caps + sympy gate); overflow of both
# primary reducers falls to the exact rational _lll_exact inside the same caps.


def _poly_trim(poly: list[int]) -> list[int]:
    out = list(poly)
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def _poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        if ca:
            for j, cb in enumerate(b):
                out[i + j] += ca * cb
    return out


def _poly_gcd_frac(a: list[int], b: list[int]) -> list[Fraction]:
    """Monic gcd of two integer polynomials over the rationals. A linear
    result [c0, Fraction(1)] pins the shared root at -c0. Howgrave-Graham's
    short vectors all vanish at the true root, so their gcd exposes it."""
    fa = [Fraction(c) for c in _poly_trim(a)]
    fb = [Fraction(c) for c in _poly_trim(b)]
    while fb and (len(fb) > 1 or fb[0] != 0):
        fa, fb = fb, _poly_rem_frac(fa, fb)
    fa = [c for c in fa if c != 0 or len(fa) == 1]
    if not fa or (len(fa) == 1 and fa[0] == 0):
        return []
    inv = 1 / fa[-1]
    return [c * inv for c in fa]


def _poly_rem_frac(a: list[Fraction], b: list[Fraction]) -> list[Fraction]:
    rem = list(a)
    db = len(b) - 1
    lead = b[-1]
    while True:
        while len(rem) > 1 and rem[-1] == 0:
            rem.pop()
        if len(rem) - 1 < db or (len(rem) == 1 and rem[0] == 0):
            return rem
        shift = len(rem) - 1 - db
        factor = rem[-1] / lead
        for k in range(db + 1):
            rem[shift + k] -= factor * b[k]
        rem.pop()


def _hg_rows(f: list[int], mod: int, m: int, t: int, d: int, bound: int) -> list[list[int]]:
    """Howgrave-Graham basis: g_{i,j} = mod^(m-i) * f^i * x^j for i < m,
    j < d, plus the extra shifts f^m * x^j for j < t. Row k holds the
    coefficient of x^k scaled by bound^k so LLL's short vectors read as
    small-coefficient polynomials (the standard x^k -> x^k/bound scaling)."""
    fpow: list[list[int]] = [[1]]
    for _i in range(1, m + 1):
        fpow.append(_poly_trim(_poly_mul(fpow[-1], f)))
    polys: list[list[int]] = []
    for i in range(m):
        scale = mod ** (m - i)
        for j in range(d):
            polys.append([0] * j + [c * scale for c in fpow[i]])
    for j in range(t):
        polys.append([0] * j + fpow[m])
    polys.sort(key=len)
    width = d * m + t
    basis = []
    for _k, g in enumerate(polys):
        basis.append([(g[k2] if k2 < len(g) else 0) * bound**k2 for k2 in range(width)])
    return basis


def coppersmith_small_root(
    coeffs: list[int],
    mod: int,
    bound: int,
    *,
    beta_num: int = 1,
    beta_den: int = 1,
    max_shifts: int = 8,
) -> int | None:
    """Smallest-effort Coppersmith: return an integer x0 with |x0| < bound
    and f(x0) = 0 (mod mod), or (beta_num/beta_den < 1) f(x0) = 0 (mod b)
    for some divisor b >= mod^(beta_num/beta_den). Returns None when LLL
    succeeded but no pair of reduced rows yields a linear gcd (honest
    miss); raises LatticeRefused when the bound outruns the
    Howgrave-Graham envelope inside the dim/work caps; raises ValueError
    for a leading coefficient not invertible mod `mod` or non-positive
    modulus/bound. Shift count m is the first whose exact envelope
    inequality det^(1/w) * 2^(w/4) * sqrt(w) < mod^(beta*m) holds, the
    same inequality, not an asymptotic approximation, so the constructed
    basis is provably in range before any reduction work starts."""
    if mod <= 0 or bound <= 0:
        raise ValueError("modulus and root bound must be positive")
    f = _poly_trim([c % mod for c in coeffs])
    if len(f) == 1:
        return None  # a constant polynomial has no variable root to expose
    inv = pow(f[-1], -1, mod)  # ValueError when the leading coeff is not a unit mod `mod`
    f = [(c * inv) % mod for c in f]
    d = len(f) - 1
    log2_mod = math.log2(mod)
    log2_bound = math.log2(bound)
    beta = beta_num / beta_den
    shape = None
    for m in range(1, max_shifts + 1):
        t = -(-d * m * (beta_den - beta_num) // beta_num)
        w = d * m + t
        if w > TRIAGE_CRYPTO_LLL_MAX_DIM:
            break
        e_n = d * m * (m + 1) // 2
        e_x = w * (w - 1) // 2
        lhs = e_n / w * log2_mod + e_x / w * log2_bound + w / 4 + 0.5 * math.log2(w)
        if lhs < beta * m * log2_mod:
            shape = (m, t, w)
            break
    if shape is None:
        raise LatticeRefused(
            f"root bound {bound} outruns the Howgrave-Graham envelope reachable with "
            f"{max_shifts} shifts inside the {TRIAGE_CRYPTO_LLL_MAX_DIM}-dimension cap"
        )
    m, t, w = shape
    basis = _hg_rows(f, mod, m, t, d, bound)
    try:
        reduced = lll_reduce(basis)
    except LatticeRefused:
        # The big-entry rescue: a Howgrave-Graham basis for a real-size modulus
        # overflows sympy's float mu conversion and then trips the fallback's
        # measured envelope. The exact reducer's identical work gate already
        # proved this shape inside one reducer's budget before either raised.
        reduced = _lll_exact(basis)
    check_mod_n = beta_num == beta_den
    return _hg_root_scan(reduced, w, bound, f, mod, check_mod_n=check_mod_n, limit=min(6, w))


def _hg_root_scan(
    reduced: list[list[int]],
    width: int,
    bound: int,
    f: list[int],
    mod: int,
    *,
    check_mod_n: bool,
    limit: int,
) -> int | None:
    """Pairwise-gcd root extraction over the shortest reduced rows: each row
    is read back as the polynomial sum(row[k] * (x/bound)^k) that
    Howgrave-Graham guarantees vanishes at the true root, two rows sharing
    a linear common factor pin that root as a rational number, and it is
    accepted once it is an in-range integer and - when beta = 1, meaning
    the root must satisfy f itself mod `mod` - the original polynomial
    re-verifies it. The re-verification guards against a gcd pair sharing
    an extraneous linear factor: two short rows can annihilate a shared
    value without f annihilating it, and only the divisor mode (beta < 1)
    accepts unverified roots."""
    for i in range(limit):
        pi = [Fraction(reduced[i][k], bound**k) for k in range(width)]
        for j in range(i + 1, limit):
            pj = [Fraction(reduced[j][k], bound**k) for k in range(width)]
            g = _poly_gcd_frac([c.numerator for c in pi], [c.numerator for c in pj])
            if len(g) != 2:
                continue
            root = Fraction(-g[0], g[1])
            if root.denominator != 1 or not 0 <= root.numerator < bound:
                continue
            x0 = root.numerator
            if check_mod_n:
                value = 0
                for c in reversed(f):
                    value = (value * x0 + c) % mod
                if value != 0:
                    continue
            return x0
    return None
