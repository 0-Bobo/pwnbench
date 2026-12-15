from __future__ import annotations

import math
import random
import secrets
from functools import lru_cache

from triage_web.crypto.toolkit import (
    ToolError,
    b_out,
    big_p,
    biglist_p,
    choice_p,
    int_p,
    parse_bigint,
    text_p,
    tool,
)

TRIAGE_CRYPTO_TOOL_RHO_ITERS = 1 << 20
TRIAGE_CRYPTO_TOOL_FERMAT_ITERS = 1 << 20
TRIAGE_CRYPTO_TOOL_PM1_BOUND = 1 << 18
TRIAGE_CRYPTO_TOOL_PRIME_BITS = 4096
TRIAGE_CRYPTO_TOOL_SIEVE_MAX = 2_000_000
TRIAGE_CRYPTO_TOOL_BSGS_MAX = 1 << 20
TRIAGE_CRYPTO_TOOL_ECC_BSGS_MAX = 1 << 16
TRIAGE_CRYPTO_TOOL_KEYGEN_MAX_BITS = 2048

_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)


def _num(n: int) -> dict:
    return {"decimal": str(n), "hex": hex(n)}


def _out(n: int, **extra) -> dict:
    return {"output": str(n), **_num(n), **extra}


@lru_cache(maxsize=1)
def _small_primes() -> tuple[int, ...]:
    return tuple(_sieve(10000))


def _sieve(limit: int) -> list[int]:
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\0\0"
    for i in range(2, math.isqrt(limit) + 1):
        if flags[i]:
            flags[i * i :: i] = bytes(len(range(i * i, limit + 1, i)))
    return [i for i, f in enumerate(flags) if f]


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in _small_primes()[:25]:
        if n % p == 0:
            return n == p
    d = n - 1
    s = (d & -d).bit_length() - 1
    d >>= s
    for a in _MR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _need_prime_size(n: int) -> None:
    if n.bit_length() > TRIAGE_CRYPTO_TOOL_PRIME_BITS:
        raise ToolError(f"integer exceeds {TRIAGE_CRYPTO_TOOL_PRIME_BITS} bits for primality testing")


def iroot(x: int, k: int) -> int:
    if x < 2:
        return x
    r = 1 << ((x.bit_length() + k - 1) // k)
    while True:
        nxt = ((k - 1) * r + x // r ** (k - 1)) // k
        if nxt >= r:
            break
        r = nxt
    return r


def egcd(a: int, b: int) -> tuple[int, int, int]:
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def _modinv(a: int, m: int) -> int:
    if m < 1:
        raise ToolError("modulus must be positive")
    try:
        return pow(a, -1, m)
    except ValueError:
        raise ToolError(f"{a} has no inverse modulo {m} (gcd is {math.gcd(a, m)})") from None


@tool(
    "gcd_lcm",
    "asymmetric",
    "GCD / LCM",
    "Greatest common divisor and least common multiple of two or more integers.",
    [biglist_p("numbers", "Integers (space or comma separated)")],
)
def gcd_lcm(numbers: list[int]) -> dict:
    if len(numbers) < 2:
        raise ToolError("provide at least two integers")
    g = 0
    lcm = 1
    for n in numbers:
        g = math.gcd(g, n)
        lcm = math.lcm(lcm, n)
    return {"output": f"gcd={g} lcm={lcm}", "gcd": str(g), "lcm": str(lcm), "coprime": g == 1}


@tool(
    "egcd",
    "asymmetric",
    "Extended Euclid / Bezout",
    "g = gcd(a, b) = a*x + b*y.",
    [big_p("a", "a"), big_p("b", "b")],
)
def egcd_tool(a: int, b: int) -> dict:
    g, x, y = egcd(a, b)
    if g < 0:
        g, x, y = -g, -x, -y
    return {"output": f"{g} = {a}*({x}) + {b}*({y})", "gcd": str(g), "x": str(x), "y": str(y)}


@tool(
    "modinv",
    "asymmetric",
    "Modular inverse",
    "Solve a * x = 1 (mod m).",
    [big_p("a", "a"), big_p("m", "Modulus")],
)
def modinv(a: int, m: int) -> dict:
    return _out(_modinv(a, m))


@tool(
    "modpow",
    "asymmetric",
    "Modular exponentiation",
    "base^exp mod m (negative exponents use the modular inverse).",
    [big_p("base", "Base"), big_p("exp", "Exponent"), big_p("mod", "Modulus")],
)
def modpow(base: int, exp: int, mod: int) -> dict:
    if mod < 1:
        raise ToolError("modulus must be positive")
    if exp < 0:
        base, exp = _modinv(base, mod), -exp
    return _out(pow(base, exp, mod))


def crt_combine(residues: list[int], moduli: list[int]) -> tuple[int, int]:
    x, m = 0, 1
    for r, n in zip(residues, moduli, strict=True):
        if n < 1:
            raise ToolError("moduli must be positive")
        g, p, _ = egcd(m, n)
        if (r - x) % g:
            raise ToolError("the congruences are inconsistent (no solution)")
        lcm = m // g * n
        x = (x + m * ((r - x) // g * p % (n // g))) % lcm
        m = lcm
    return x, m


@tool(
    "crt",
    "asymmetric",
    "Chinese remainder theorem",
    "Solve x = r_i (mod m_i); moduli need not be coprime.",
    [biglist_p("residues", "Remainders"), biglist_p("moduli", "Moduli")],
)
def crt(residues: list[int], moduli: list[int]) -> dict:
    if not residues or len(residues) != len(moduli):
        raise ToolError("residues and moduli must be non-empty lists of equal length")
    x, m = crt_combine(residues, moduli)
    return _out(x, modulus=str(m))


@tool(
    "is_prime",
    "asymmetric",
    "Primality test",
    "Miller-Rabin with 16 fixed bases (deterministic below 3.3e24).",
    [big_p("n", "n")],
)
def is_prime(n: int) -> dict:
    _need_prime_size(n)
    ok = is_probable_prime(n)
    return {"output": "prime" if ok else "composite", "prime": ok, "deterministic": n < 3317044064679887385961981}


@tool(
    "next_prime",
    "asymmetric",
    "Next / previous prime",
    "Closest prime above or below n.",
    [big_p("n", "n"), choice_p("direction", "Direction", ["next", "previous"])],
)
def next_prime(n: int, direction: str) -> dict:
    _need_prime_size(n)
    step = 1 if direction == "next" else -1
    cand = n + step
    for _ in range(100000):
        if cand < 2:
            raise ToolError("no prime in that direction")
        if is_probable_prime(cand):
            return _out(cand)
        cand += step
    raise ToolError("no prime found within 100000 candidates")


@tool(
    "primes_range",
    "asymmetric",
    "List primes",
    "All primes up to a limit (sieve), with the prime-counting value.",
    [
        int_p("limit", "Upper limit", 1000, 2, TRIAGE_CRYPTO_TOOL_SIEVE_MAX),
        int_p("show", "Max primes shown", 500, 1, 5000),
    ],
)
def primes_range(limit: int, show: int) -> dict:
    primes = _sieve(limit)
    return {"output": " ".join(map(str, primes[:show])), "count": len(primes), "truncated": len(primes) > show}


def _small_factors(n: int, factors: dict[int, int]) -> int:
    for p in _small_primes():
        if p * p > n:
            break
        while n % p == 0:
            factors[p] = factors.get(p, 0) + 1
            n //= p
    return n


def _rho_brent(n: int, iters: int) -> int | None:
    if n % 2 == 0:
        return 2
    spent = 0
    for c in range(1, 12):
        y, r, q, g = 2, 1, 1, 1
        x = ys = 2
        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(128, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = math.gcd(q, n)
                k += 128
            r *= 2
            spent += r
            if spent > iters:
                return None
        if g == n:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
        if g != n:
            return g
    return None


def _pollard_pm1(n: int, bound: int) -> int | None:
    a = 2
    for p in _sieve(bound):
        e = 1
        while e * p <= bound:
            e *= p
        a = pow(a, e, n)
        g = math.gcd(a - 1, n)
        if 1 < g < n:
            return g
        if g == n:
            return None
    return None


def _fermat(n: int, iters: int) -> int | None:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(iters):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b if a - b > 1 else None
        a += 1
    return None


def factor_int(n: int, method: str = "auto") -> tuple[dict[int, int], int]:
    factors: dict[int, int] = {}
    rest = _small_factors(n, factors) if method in ("auto", "trial") else n
    stack = [rest] if rest > 1 else []
    leftover = 1
    while stack:
        m = stack.pop()
        if is_probable_prime(m):
            factors[m] = factors.get(m, 0) + 1
            continue
        d = None
        if method in ("auto", "fermat"):
            d = _fermat(m, TRIAGE_CRYPTO_TOOL_FERMAT_ITERS if method == "fermat" else 1000)
        if d is None and method in ("auto", "pm1"):
            d = _pollard_pm1(m, TRIAGE_CRYPTO_TOOL_PM1_BOUND if method == "pm1" else 1 << 12)
        if d is None and method in ("auto", "rho"):
            d = _rho_brent(m, TRIAGE_CRYPTO_TOOL_RHO_ITERS)
        if d is None:
            leftover *= m
            continue
        stack += [d, m // d]
    return dict(sorted(factors.items())), leftover


def _format_factors(factors: dict[int, int]) -> str:
    return " * ".join(f"{p}^{e}" if e > 1 else str(p) for p, e in factors.items()) or "1"


@tool(
    "factorize",
    "asymmetric",
    "Integer factorisation",
    "Trial division, Fermat, Pollard p-1 and Pollard rho (Brent) under fixed iteration budgets; reports any unfactored cofactor.",
    [
        big_p("n", "n"),
        choice_p("method", "Method", ["auto", "trial", "fermat", "pm1", "rho"]),
    ],
)
def factorize(n: int, method: str) -> dict:
    if n < 2:
        raise ToolError("n must be at least 2")
    _need_prime_size(n)
    factors, leftover = factor_int(n, method)
    text = _format_factors(factors)
    if leftover > 1:
        text += f" * [unfactored {leftover}]"
    return {
        "output": text,
        "factors": {str(p): e for p, e in factors.items()},
        "complete": leftover == 1,
        "unfactored": str(leftover) if leftover > 1 else None,
    }


def _full_factors(n: int) -> dict[int, int]:
    _need_prime_size(n)
    factors, leftover = factor_int(n)
    if leftover > 1:
        raise ToolError("could not fully factor n within the compute budget")
    return factors


@tool(
    "number_functions",
    "asymmetric",
    "Euler phi and friends",
    "phi, Carmichael lambda, Moebius mu, divisor count and sum for n (needs a full factorisation).",
    [big_p("n", "n")],
)
def number_functions(n: int) -> dict:
    if n < 1:
        raise ToolError("n must be positive")
    f = _full_factors(n) if n > 1 else {}
    phi = math.prod(p ** (e - 1) * (p - 1) for p, e in f.items())
    lam = 1
    for p, e in f.items():
        part = p ** (e - 1) * (p - 1) if p > 2 or e < 3 else 2 ** (e - 2)
        lam = math.lcm(lam, part)
    mu = 0 if any(e > 1 for e in f.values()) else (-1) ** len(f)
    tau = math.prod(e + 1 for e in f.values())
    sigma = math.prod((p ** (e + 1) - 1) // (p - 1) for p, e in f.items())
    return {
        "output": f"phi={phi} lambda={lam} mu={mu} tau={tau} sigma={sigma}",
        "phi": str(phi),
        "carmichael_lambda": str(lam),
        "mobius": mu,
        "divisor_count": str(tau),
        "divisor_sum": str(sigma),
        "factors": {str(p): e for p, e in f.items()},
    }


def _bsgs(g: int, h: int, p: int, order: int) -> int | None:
    m = math.isqrt(order) + 1
    if m > TRIAGE_CRYPTO_TOOL_BSGS_MAX:
        raise ToolError("subgroup order too large for baby-step giant-step within the budget")
    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        table.setdefault(cur, j)
        cur = cur * g % p
    factor = pow(g, -m, p)
    gamma = h % p
    for i in range(m + 1):
        if gamma in table:
            x = i * m + table[gamma]
            if x < order:
                return x
        gamma = gamma * factor % p
    return None


@tool(
    "discrete_log",
    "asymmetric",
    "Discrete logarithm",
    "Solve g^x = h (mod p) for prime p with Pohlig-Hellman over baby-step giant-step.",
    [big_p("g", "Generator g"), big_p("h", "Target h"), big_p("p", "Prime modulus p")],
)
def discrete_log(g: int, h: int, p: int) -> dict:
    _need_prime_size(p)
    if p < 3 or not is_probable_prime(p):
        raise ToolError("p must be an odd prime")
    g %= p
    h %= p
    if g == 0 or h == 0:
        raise ToolError("g and h must be non-zero modulo p")
    n = p - 1
    residues, moduli = [], []
    for q, e in _full_factors(n).items():
        gq = pow(g, n // q, p)
        x = 0
        for k in range(e):
            hk = pow(pow(g, -x, p) * h, n // q ** (k + 1), p)
            d = _bsgs(gq, hk, p, q)
            if d is None:
                raise ToolError("no discrete logarithm exists (h is not in the subgroup generated by g)")
            x += d * q**k
        residues.append(x)
        moduli.append(q**e)
    x, _ = crt_combine(residues, moduli)
    return _out(x)


@tool(
    "quadratic_residue",
    "asymmetric",
    "Legendre symbol and modular square root",
    "Legendre/Jacobi symbol (a|n) and, for prime n, the square roots of a (Tonelli-Shanks).",
    [big_p("a", "a"), big_p("n", "n (odd)")],
)
def quadratic_residue(a: int, n: int) -> dict:
    if n < 3 or n % 2 == 0:
        raise ToolError("n must be an odd integer >= 3")
    a %= n
    jac = 1
    x, y = a, n
    while x:
        while x % 2 == 0:
            x //= 2
            if y % 8 in (3, 5):
                jac = -jac
        x, y = y, x
        if x % 4 == 3 and y % 4 == 3:
            jac = -jac
        x %= y
    jac = jac if y == 1 else 0
    result: dict = {"output": f"({a}|{n}) = {jac}", "symbol": jac}
    _need_prime_size(n)
    if is_probable_prime(n) and jac >= 0:
        root = _tonelli(a, n)
        result["roots"] = [str(root), str((n - root) % n)] if root else ["0"]
    return result


def _tonelli(a: int, p: int) -> int:
    if a == 0:
        return 0
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


@tool(
    "integer_root",
    "asymmetric",
    "Integer n-th root",
    "Floor of the k-th root of x, and whether it is exact.",
    [big_p("x", "x"), int_p("k", "k", 2, 2, 4096)],
)
def integer_root(x: int, k: int) -> dict:
    if x < 0:
        raise ToolError("x must be non-negative")
    r = iroot(x, k)
    return _out(r, exact=r**k == x)


_RADIX = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


@tool(
    "int_convert",
    "asymmetric",
    "Integer / bytes converter",
    "Convert a number between decimal, hex, binary, octal, big-endian bytes, text and base 2-62.",
    [
        text_p("value", "Value", "", True, False),
        choice_p("source", "Input is", ["decimal", "hex", "binary", "octal", "text", "radix"]),
        int_p("radix", "Radix (for radix input / extra output)", 36, 2, 62),
    ],
)
def int_convert(value: str, source: str, radix: int) -> dict:
    v = value.strip()
    try:
        if source == "decimal":
            n = int(v, 10)
        elif source == "hex":
            n = int(v, 16)
        elif source == "binary":
            n = int(v, 2)
        elif source == "octal":
            n = int(v, 8)
        elif source == "text":
            n = int.from_bytes(value.encode("utf-8"), "big")
        else:
            n = 0
            for c in v:
                d = _RADIX.index(c)
                if d >= radix:
                    raise ValueError
                n = n * radix + d
    except ValueError:
        raise ToolError(f"value is not valid {source}") from None
    parse_bigint("value", n)
    digits = []
    m = abs(n)
    while m:
        m, d = divmod(m, radix)
        digits.append(_RADIX[d])
    raw = abs(n).to_bytes((abs(n).bit_length() + 7) // 8, "big")
    return {
        **b_out(raw),
        "output": str(n),
        "decimal": str(n),
        "hex": hex(n),
        "binary": bin(n),
        "octal": oct(n),
        "radix": ("-" if n < 0 else "") + ("".join(reversed(digits)) or "0"),
        "bit_length": n.bit_length(),
    }


def _rng(seed: int | None):
    return random.Random(seed) if seed is not None else secrets.SystemRandom()


def _gen_prime(bits: int, rng) -> int:
    while True:
        cand = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if is_probable_prime(cand):
            return cand


@tool(
    "rsa_keygen",
    "asymmetric",
    "RSA key generation",
    "Generate an RSA key pair (CSPRNG unless a seed is given - a seed makes the key reproducible and INSECURE).",
    [
        int_p("bits", "Modulus bits", 1024, 64, TRIAGE_CRYPTO_TOOL_KEYGEN_MAX_BITS),
        big_p("e", "Public exponent", 65537, False),
        int_p("seed", "Deterministic seed (optional, insecure)", None, 0, 2**63),
    ],
)
def rsa_keygen(bits: int, e: int, seed: int | None) -> dict:
    if e < 3 or e % 2 == 0:
        raise ToolError("e must be an odd integer >= 3")
    rng = _rng(seed)
    half = bits // 2
    for _ in range(200):
        p = _gen_prime(bits - half, rng)
        q = _gen_prime(half, rng)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            n = p * q
            d = pow(e, -1, phi)
            return {
                "output": f"n={n}\ne={e}\nd={d}",
                "n": str(n),
                "e": str(e),
                "d": str(d),
                "p": str(p),
                "q": str(q),
                "phi": str(phi),
                "dp": str(d % (p - 1)),
                "dq": str(d % (q - 1)),
                "qinv": str(pow(q, -1, p)),
                "bits": n.bit_length(),
            }
    raise ToolError("could not generate a key for this exponent")


def _message_int(value: str, kind: str) -> int:
    try:
        if kind == "integer":
            return parse_bigint("message", value)
        if kind == "hex":
            return int(value.strip().removeprefix("0x"), 16)
        return int.from_bytes(value.encode("utf-8"), "big")
    except ValueError:
        raise ToolError(f"message is not valid {kind}") from None


def _int_bytes(m: int) -> bytes:
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


@tool(
    "rsa_from_factors",
    "asymmetric",
    "RSA private key from p, q",
    "Derive n, phi, d and CRT parameters from the primes and the public exponent.",
    [big_p("p", "p"), big_p("q", "q"), big_p("e", "e", 65537, False)],
)
def rsa_from_factors(p: int, q: int, e: int) -> dict:
    if p < 3 or q < 3 or p == q:
        raise ToolError("p and q must be distinct primes")
    phi = (p - 1) * (q - 1)
    lam = math.lcm(p - 1, q - 1)
    if math.gcd(e, lam) != 1:
        raise ToolError("e is not coprime with lambda(n)")
    d = pow(e, -1, lam)
    return {
        "output": f"d={d}",
        "n": str(p * q),
        "phi": str(phi),
        "lambda": str(lam),
        "d": str(d),
        "dp": str(d % (p - 1)),
        "dq": str(d % (q - 1)),
        "qinv": str(pow(q, -1, p)),
    }


@tool(
    "rsa_encrypt",
    "asymmetric",
    "RSA textbook encrypt",
    "c = m^e mod n (no padding).",
    [
        text_p("message", "Message"),
        choice_p("kind", "Message is", ["text", "integer", "hex"]),
        big_p("n", "n"),
        big_p("e", "e", 65537, False),
    ],
)
def rsa_encrypt(message: str, kind: str, n: int, e: int) -> dict:
    m = _message_int(message, kind)
    if n < 2 or not 0 <= m < n:
        raise ToolError("message must be an integer smaller than n")
    return _out(pow(m, e, n))


@tool(
    "rsa_decrypt",
    "asymmetric",
    "RSA textbook decrypt",
    "m = c^d mod n; supply d, or p and q with e.",
    [
        big_p("c", "Ciphertext (integer)"),
        big_p("n", "n", None, False),
        big_p("d", "d", None, False),
        big_p("p", "p", None, False),
        big_p("q", "q", None, False),
        big_p("e", "e", 65537, False),
    ],
)
def rsa_decrypt(c: int, n: int | None, d: int | None, p: int | None, q: int | None, e: int) -> dict:
    if p and q:
        n = n or p * q
        if n != p * q:
            raise ToolError("n does not equal p*q")
        d = d or pow(e, -1, math.lcm(p - 1, q - 1))
    if not n or not d:
        raise ToolError("provide n and d, or p and q")
    m = pow(c, d, n)
    return {**b_out(_int_bytes(m)), "integer": str(m), "hex": hex(m)}


def _recover(c: int | None, n: int, e: int, p: int) -> dict:
    q = n // p
    lam = math.lcm(p - 1, q - 1)
    result = {"p": str(p), "q": str(q), "output": f"p={p}\nq={q}"}
    if math.gcd(e, lam) == 1:
        d = pow(e, -1, lam)
        result["d"] = str(d)
        if c is not None:
            result.update({"plaintext": b_out(_int_bytes(pow(c, d, n)))})
    return result


@tool(
    "rsa_attack_fermat",
    "asymmetric",
    "RSA: Fermat factorisation",
    "Factor n when p and q are close together.",
    [big_p("n", "n"), big_p("e", "e", 65537, False), big_p("c", "Ciphertext (optional)", None, False)],
)
def rsa_attack_fermat(n: int, e: int, c: int | None) -> dict:
    p = _fermat(n, TRIAGE_CRYPTO_TOOL_FERMAT_ITERS) if n % 2 else 2
    if not p or p == n:
        raise ToolError("Fermat's method found no factor within the budget")
    return _recover(c, n, e, p)


@tool(
    "rsa_attack_wiener",
    "asymmetric",
    "RSA: Wiener",
    "Recover d from (n, e) when d < n^0.25 / 3 using continued fractions.",
    [big_p("n", "n"), big_p("e", "e"), big_p("c", "Ciphertext (optional)", None, False)],
)
def rsa_attack_wiener(n: int, e: int, c: int | None) -> dict:
    a, b = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    while b:
        q = a // b
        a, b = b, a - q * b
        k, d = h0 + q * h1, k0 + q * k1
        h0, h1, k0, k1 = h1, k, k1, d
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0 and math.isqrt(disc) ** 2 == disc:
            p = (s - math.isqrt(disc)) // 2
            if p > 1 and n % p == 0:
                return {**_recover(c, n, e, p), "d_found": str(d)}
    raise ToolError("Wiener's attack failed (d is not small enough)")


@tool(
    "rsa_attack_small_e",
    "asymmetric",
    "RSA: small exponent / cube root",
    "Recover m when m^e < n (plain e-th root), optionally trying c + i*n for i below a window.",
    [
        big_p("c", "Ciphertext"),
        int_p("e", "e", 3, 2, 4096),
        big_p("n", "n", None, False),
        int_p("window", "Wrap-around window (needs n)", 0, 0, 200000),
    ],
)
def rsa_attack_small_e(c: int, e: int, n: int | None, window: int) -> dict:
    tries = window if (n and window) else 0
    for i in range(tries + 1):
        value = c + i * (n or 0)
        r = iroot(value, e)
        if r**e == value:
            return {**b_out(_int_bytes(r)), "integer": str(r), "wraps": i}
    raise ToolError("no exact e-th root found")


@tool(
    "rsa_attack_common_modulus",
    "asymmetric",
    "RSA: common modulus",
    "Decrypt a message encrypted under the same n with two coprime exponents.",
    [
        big_p("n", "n"),
        big_p("e1", "e1"),
        big_p("e2", "e2"),
        big_p("c1", "c1"),
        big_p("c2", "c2"),
    ],
)
def rsa_attack_common_modulus(n: int, e1: int, e2: int, c1: int, c2: int) -> dict:
    g, a, b = egcd(e1, e2)
    if g != 1:
        raise ToolError(f"exponents are not coprime (gcd {g})")
    try:
        m = pow(c1, a, n) * pow(c2, b, n) % n
    except ValueError:
        raise ToolError("a ciphertext is not invertible modulo n (it shares a factor with n)") from None
    return {**b_out(_int_bytes(m)), "integer": str(m)}


@tool(
    "rsa_attack_hastad",
    "asymmetric",
    "RSA: Hastad broadcast",
    "Combine e ciphertexts of the same message under e different moduli with CRT, then take the e-th root.",
    [biglist_p("ciphertexts", "Ciphertexts"), biglist_p("moduli", "Moduli"), int_p("e", "e", 3, 2, 64)],
)
def rsa_attack_hastad(ciphertexts: list[int], moduli: list[int], e: int) -> dict:
    if len(ciphertexts) != len(moduli) or len(moduli) < e:
        raise ToolError("provide at least e ciphertext/modulus pairs, with matching counts")
    x, _ = crt_combine(ciphertexts, moduli)
    r = iroot(x, e)
    if r**e != x:
        raise ToolError("the combined value is not a perfect e-th power")
    return {**b_out(_int_bytes(r)), "integer": str(r)}


@tool(
    "rsa_attack_shared_prime",
    "asymmetric",
    "RSA: shared prime",
    "gcd of two moduli that share a prime factor.",
    [
        big_p("n1", "n1"),
        big_p("n2", "n2"),
        big_p("e", "e", 65537, False),
        big_p("c", "Ciphertext for n1 (optional)", None, False),
    ],
)
def rsa_attack_shared_prime(n1: int, n2: int, e: int, c: int | None) -> dict:
    g = math.gcd(n1, n2)
    if g in (1, n1) or g == n2:
        raise ToolError("the moduli share no proper prime factor")
    return _recover(c, n1, e, g)


@tool(
    "dh_exchange",
    "asymmetric",
    "Diffie-Hellman",
    "Compute public values and the shared secret; random private keys are drawn when omitted.",
    [
        big_p("p", "Prime p"),
        big_p("g", "Generator g", 2, False),
        big_p("a", "Alice private (optional)", None, False),
        big_p("b", "Bob private (optional)", None, False),
    ],
)
def dh_exchange(p: int, g: int, a: int | None, b: int | None) -> dict:
    _need_prime_size(p)
    if p < 5 or not is_probable_prime(p):
        raise ToolError("p must be a prime of at least 5")
    if not 1 < g < p - 1:
        raise ToolError("g must satisfy 1 < g < p-1")
    a = a if a is not None else 2 + secrets.randbelow(p - 3)
    b = b if b is not None else 2 + secrets.randbelow(p - 3)
    pub_a, pub_b = pow(g, a, p), pow(g, b, p)
    shared = pow(pub_b, a, p)
    return {
        "output": str(shared),
        "shared": str(shared),
        "alice_public": str(pub_a),
        "bob_public": str(pub_b),
        "alice_private": str(a),
        "bob_private": str(b),
        "safe_prime": is_probable_prime((p - 1) // 2),
    }


CURVES = {
    "secp256k1": (
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        0,
        7,
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
    "secp256r1": (
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        -3,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
}
Point = tuple[int, int] | None


def _curve_params(curve: str, p, a, b, gx, gy, n) -> tuple[int, int, int, Point, int | None]:
    if curve != "custom":
        cp, ca, cb, cgx, cgy, cn = CURVES[curve]
        return cp, ca % cp, cb, (cgx, cgy), cn
    if p is None or a is None or b is None:
        raise ToolError("custom curves need p, a and b")
    _need_prime_size(p)
    if p < 5 or not is_probable_prime(p):
        raise ToolError("p must be a prime of at least 5")
    if (4 * a**3 + 27 * b * b) % p == 0:
        raise ToolError("the curve is singular")
    return p, a % p, b % p, (gx % p, gy % p) if gx is not None and gy is not None else None, n


def _on_curve(pt: Point, p: int, a: int, b: int) -> bool:
    return pt is None or (pt[1] * pt[1] - pt[0] ** 3 - a * pt[0] - b) % p == 0


def _ec_add(p1: Point, p2: Point, p: int, a: int) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def _ec_mul(k: int, pt: Point, p: int, a: int) -> Point:
    if k < 0:
        pt, k = (None if pt is None else (pt[0], -pt[1] % p)), -k
    acc: Point = None
    while k:
        if k & 1:
            acc = _ec_add(acc, pt, p, a)
        pt = _ec_add(pt, pt, p, a)
        k >>= 1
    return acc


def _point(name: str, coords: list[int], p: int, a: int, b: int) -> Point:
    if not coords:
        return None
    if len(coords) != 2:
        raise ToolError(f"{name} must be two integers (x y), or empty for the point at infinity")
    pt = (coords[0] % p, coords[1] % p)
    if not _on_curve(pt, p, a, b):
        raise ToolError(f"{name} is not on the curve")
    return pt


def _fmt_point(pt: Point) -> dict:
    if pt is None:
        return {"output": "infinity", "infinity": True}
    return {
        "output": f"{pt[0]} {pt[1]}",
        "x": str(pt[0]),
        "y": str(pt[1]),
        "x_hex": hex(pt[0]),
        "y_hex": hex(pt[1]),
        "infinity": False,
    }


def _curve_params_list() -> list:
    return [
        choice_p("curve", "Curve", [*CURVES, "custom"], "secp256k1"),
        big_p("p", "p (custom)", None, False),
        big_p("a", "a (custom)", None, False),
        big_p("b", "b (custom)", None, False),
        big_p("gx", "Gx (custom)", None, False),
        big_p("gy", "Gy (custom)", None, False),
        big_p("order", "Group order (custom, optional)", None, False),
    ]


@tool(
    "ecc_add",
    "asymmetric",
    "ECC point addition",
    "Add two points on y^2 = x^3 + ax + b (mod p); leave a point empty for infinity.",
    [*_curve_params_list(), biglist_p("p1", "P (x y)", "", False), biglist_p("p2", "Q (x y)", "", False)],
)
def ecc_add(curve, p, a, b, gx, gy, order, p1, p2) -> dict:
    cp, ca, cb, _g, _n = _curve_params(curve, p, a, b, gx, gy, order)
    return _fmt_point(_ec_add(_point("P", p1, cp, ca, cb), _point("Q", p2, cp, ca, cb), cp, ca))


@tool(
    "ecc_mul",
    "asymmetric",
    "ECC scalar multiplication",
    "k * P (defaults to the generator): public keys and ECDH shared points.",
    [*_curve_params_list(), big_p("k", "Scalar k"), biglist_p("point", "P (x y; empty = generator)", "", False)],
)
def ecc_mul(curve, p, a, b, gx, gy, order, k, point) -> dict:
    cp, ca, cb, gen, _n = _curve_params(curve, p, a, b, gx, gy, order)
    pt = _point("P", point, cp, ca, cb) if point else gen
    if pt is None:
        raise ToolError("a point or a generator is required")
    return _fmt_point(_ec_mul(k, pt, cp, ca))


@tool(
    "ecc_dlog",
    "asymmetric",
    "ECC discrete log (small order)",
    "Find k with k*P = Q by baby-step giant-step; the group order must be at most 2^32.",
    [
        *_curve_params_list(),
        biglist_p("base", "P (x y; empty = generator)", "", False),
        biglist_p("target", "Q (x y)"),
        big_p("point_order", "Order of P (optional)", None, False),
    ],
)
def ecc_dlog(curve, p, a, b, gx, gy, order, base, target, point_order) -> dict:
    cp, ca, cb, gen, n = _curve_params(curve, p, a, b, gx, gy, order)
    pt = _point("P", base, cp, ca, cb) if base else gen
    q = _point("Q", target, cp, ca, cb)
    bound = point_order or n or cp + 1 + 2 * math.isqrt(cp) + 1
    if pt is None or q is None:
        raise ToolError("P and Q must be finite points")
    m = math.isqrt(bound) + 1
    if m > TRIAGE_CRYPTO_TOOL_ECC_BSGS_MAX:
        raise ToolError("group order too large for baby-step giant-step within the budget")
    baby: dict[Point, int] = {}
    cur: Point = None
    for j in range(m):
        baby.setdefault(cur, j)
        cur = _ec_add(cur, pt, cp, ca)
    step = _ec_mul(-m, pt, cp, ca)
    gamma: Point = q
    for i in range(m + 1):
        if gamma in baby:
            return _out(i * m + baby[gamma])
        gamma = _ec_add(gamma, step, cp, ca)
    raise ToolError("no discrete logarithm found within the group order")


@tool(
    "ecdsa_nonce_reuse",
    "asymmetric",
    "ECDSA nonce reuse",
    "Recover the nonce and private key from two signatures that share r (same k).",
    [
        big_p("n", "Group order n"),
        big_p("r", "r"),
        big_p("s1", "s1"),
        big_p("s2", "s2"),
        big_p("h1", "Hash 1 (integer)"),
        big_p("h2", "Hash 2 (integer)"),
    ],
)
def ecdsa_nonce_reuse(n: int, r: int, s1: int, s2: int, h1: int, h2: int) -> dict:
    ds = (s1 - s2) % n
    if ds == 0 or math.gcd(ds, n) != 1 or math.gcd(r, n) != 1:
        raise ToolError("signatures do not allow nonce recovery (s1 == s2, or values not invertible mod n)")
    k = (h1 - h2) * pow(ds, -1, n) % n
    d = (s1 * k - h1) * pow(r, -1, n) % n
    return {"output": f"k={k}\nd={d}", "k": str(k), "private_key": str(d), "private_key_hex": hex(d)}
