from __future__ import annotations

import math

import pytest

from triage_web.crypto import toolkit, tools_math
from triage_web.crypto.tools_math import CURVES, _pollard_pm1, _rho_brent, is_probable_prime


def run(tool: str, **params):
    return toolkit.run(tool, params)["result"]


def fails(tool: str, match: str, **params) -> None:
    with pytest.raises(toolkit.ToolError, match=match):
        toolkit.run(tool, params)


def nxt(n: int) -> int:
    return int(run("next_prime", n=str(n), direction="next")["decimal"])


def text_of(result: dict) -> str:
    return result["output"]


def test_gcd_egcd_modular_arithmetic() -> None:
    assert run("gcd_lcm", numbers="12 18 30") == {"output": "gcd=6 lcm=180", "gcd": "6", "lcm": "180", "coprime": False}
    assert run("gcd_lcm", numbers="9 28")["coprime"] is True
    eg = run("egcd", a="240", b="46")
    assert (eg["gcd"], eg["x"], eg["y"]) == ("2", "-9", "47")
    assert run("egcd", a="-4", b="0")["gcd"] == "4"
    assert run("modinv", a="3", m="11")["decimal"] == "4"
    fails("modinv", "no inverse", a="4", m="8")
    fails("modinv", "modulus must be positive", a="4", m="0")
    assert run("modpow", base="4", exp="13", mod="497")["decimal"] == "445"
    assert run("modpow", base="3", exp="-1", mod="11")["decimal"] == "4"
    fails("modpow", "positive", base="3", exp="2", mod="0")
    fails("modpow", "no inverse", base="4", exp="-1", mod="8")


def test_crt() -> None:
    assert run("crt", residues="2 3 2", moduli="3 5 7") == {
        "output": "23",
        "decimal": "23",
        "hex": "0x17",
        "modulus": "105",
    }
    assert run("crt", residues="2 8", moduli="6 10")["decimal"] == "8"
    fails("crt", "inconsistent", residues="1 2", moduli="4 6")
    fails("crt", "equal length", residues="1 2", moduli="4")
    fails("crt", "positive", residues="1", moduli="0")


def test_primality_and_prime_listing(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run("is_prime", n=str(2**127 - 1))["prime"] is True
    assert run("is_prime", n="561")["output"] == "composite"
    assert run("is_prime", n="-7")["prime"] is False
    assert run("is_prime", n="2")["prime"] is True
    assert run("is_prime", n="97")["deterministic"] is True
    assert not is_probable_prime(3215031751) and is_probable_prime(1000000007)
    fails("is_prime", "4096 bits", n=str(1 << 5000))
    assert run("next_prime", n="100", direction="next")["decimal"] == "101"
    assert run("next_prime", n="100", direction="previous")["decimal"] == "97"
    fails("next_prime", "no prime", n="2", direction="previous")
    monkeypatch.setattr(tools_math, "is_probable_prime", lambda _n: False)
    fails("next_prime", "within 100000", n="1000", direction="next")
    monkeypatch.undo()
    listing = run("primes_range", limit=30, show=500)
    assert listing["output"] == "2 3 5 7 11 13 17 19 23 29" and listing["count"] == 10 and listing["truncated"] is False
    short = run("primes_range", limit=100, show=5)
    assert short["output"] == "2 3 5 7 11" and short["count"] == 25 and short["truncated"] is True


def test_factorize_methods(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run("factorize", n="600851475143", method="auto")["output"] == "71 * 839 * 1471 * 6857"
    assert run("factorize", n=str(3**20), method="trial")["factors"] == {"3": 20}
    assert run("factorize", n="97", method="auto")["output"] == "97"
    big = nxt(10**10) * nxt(10**10 + 10**6)
    for method in ("auto", "rho"):
        assert run("factorize", n=str(big), method=method)["complete"] is True
    p = nxt(10**20)
    q = nxt(p + 1000)
    assert run("factorize", n=str(p * q), method="fermat")["complete"] is True
    unf = run("factorize", n=str(nxt(10**12) * nxt(10**13)), method="trial")
    assert unf["complete"] is False and unf["unfactored"] and "[unfactored" in unf["output"]
    smooth = 1
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        smooth *= prime
    k = 1
    while not is_probable_prime(k * smooth + 1):
        k += 1
    pm1_n = (k * smooth + 1) * nxt(10**9)
    assert run("factorize", n=str(pm1_n), method="pm1")["complete"] is True
    fails("factorize", "at least 2", n="1", method="auto")
    fails("factorize", "4096 bits", n=str(1 << 5000), method="auto")
    monkeypatch.setattr(tools_math, "TRIAGE_CRYPTO_TOOL_RHO_ITERS", 10)
    hard = nxt(2**63) * nxt(2**64)
    assert run("factorize", n=str(hard), method="rho")["complete"] is False
    assert _rho_brent(hard, 10) is None


def test_factorisation_primitives() -> None:
    assert _rho_brent(2 * 1000003, 1000) == 2
    for n in (8051, 10403, 91, 1022117, 455459, 29 * 31, 1000003 * 1000033):
        d = _rho_brent(n, 1 << 20)
        assert d is None or (1 < d < n and n % d == 0)
    assert _rho_brent(1000003, 1 << 20) is None
    assert _pollard_pm1(7 * 13, 100) is None
    assert _pollard_pm1(1000003 * 999983, 1 << 6) is None


def test_number_functions(monkeypatch: pytest.MonkeyPatch) -> None:
    full = run("number_functions", n="360")
    assert (full["phi"], full["carmichael_lambda"], full["mobius"], full["divisor_count"], full["divisor_sum"]) == (
        "96",
        "12",
        0,
        "24",
        "1170",
    )
    assert run("number_functions", n="30")["mobius"] == -1
    assert run("number_functions", n="1")["output"] == "phi=1 lambda=1 mu=1 tau=1 sigma=1"
    assert [run("number_functions", n=str(n))["carmichael_lambda"] for n in (2, 4, 32, 9)] == ["1", "2", "8", "6"]
    fails("number_functions", "positive", n="0")
    monkeypatch.setattr(tools_math, "TRIAGE_CRYPTO_TOOL_RHO_ITERS", 10)
    monkeypatch.setattr(tools_math, "TRIAGE_CRYPTO_TOOL_FERMAT_ITERS", 10)
    fails("number_functions", "fully factor", n=str(nxt(2**63) * nxt(2**64)))


def test_discrete_log(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run("discrete_log", g="2", h="22", p="29")["decimal"] == "26"
    p = 2**89 - 1
    assert run("discrete_log", g="3", h=str(pow(3, 123456789, p)), p=str(p))["decimal"] == "123456789"
    assert run("discrete_log", g="5", h="1", p="23")["decimal"] == "0"
    fails("discrete_log", "odd prime", g="2", h="3", p="15")
    fails("discrete_log", "odd prime", g="2", h="3", p="2")
    fails("discrete_log", "non-zero", g="0", h="3", p="23")
    fails("discrete_log", "no discrete logarithm exists", g="2", h="3", p="7")
    fails("discrete_log", "4096 bits", g="2", h="3", p=str(1 << 5000))
    solved = 0
    for prime in (13, 17, 19, 23, 29, 31, 37, 41):
        for g in range(2, prime):
            for h in range(1, prime):
                try:
                    x = int(run("discrete_log", g=str(g), h=str(h), p=str(prime))["decimal"])
                except toolkit.ToolError:
                    continue
                assert pow(g, x, prime) == h
                solved += 1
    assert solved > 500
    monkeypatch.setattr(tools_math, "TRIAGE_CRYPTO_TOOL_BSGS_MAX", 2)
    fails("discrete_log", "too large", g="2", h="22", p="1000003")


def test_quadratic_residues_and_roots() -> None:
    assert run("quadratic_residue", a="10", n="13") == {"output": "(10|13) = 1", "symbol": 1, "roots": ["7", "6"]}
    assert run("quadratic_residue", a="5", n="29")["roots"] == ["18", "11"]
    assert run("quadratic_residue", a="2", n="17")["roots"] == ["6", "11"]
    assert run("quadratic_residue", a="3", n="7") == {"output": "(3|7) = -1", "symbol": -1}
    assert (
        run("quadratic_residue", a="2", n="7")["symbol"] == 1 and run("quadratic_residue", a="2", n="3")["symbol"] == -1
    )
    assert run("quadratic_residue", a="0", n="7")["roots"] == ["0"]
    assert run("quadratic_residue", a="2", n="15")["symbol"] == 1 and "roots" not in run(
        "quadratic_residue", a="2", n="15"
    )
    assert run("quadratic_residue", a="3", n="9")["symbol"] == 0
    assert run("quadratic_residue", a="1", n=str(2**61 - 1))["roots"][0] in ("1", str(2**61 - 2))
    assert run("quadratic_residue", a="10", n="17")["symbol"] == -1
    fails("quadratic_residue", "odd integer", a="1", n="8")
    fails("quadratic_residue", "4096 bits", a="1", n=str((1 << 5000) + 1))


def test_integer_root_and_int_convert() -> None:
    assert run("integer_root", x="27", k=3)["exact"] is True
    r = run("integer_root", x="28", k=3)
    assert r["decimal"] == "3" and r["exact"] is False
    assert run("integer_root", x="0", k=2)["decimal"] == "0" and run("integer_root", x="1", k=9)["decimal"] == "1"
    fails("integer_root", "non-negative", x="-1", k=2)
    out = run("int_convert", value="255", source="decimal", radix=16)
    assert (out["hex"], out["binary"], out["octal"], out["radix"], out["bit_length"]) == (
        "0xff",
        "0b11111111",
        "0o377",
        "ff",
        8,
    )
    assert run("int_convert", value="ff", source="hex", radix=36)["decimal"] == "255"
    assert run("int_convert", value="101", source="binary", radix=2)["decimal"] == "5"
    assert run("int_convert", value="17", source="octal", radix=2)["decimal"] == "15"
    text = run("int_convert", value="hi", source="text", radix=16)
    assert text["hex"] == "0x6869" and text["decimal"] == "26729"
    assert run("int_convert", value="zz", source="radix", radix=36)["decimal"] == "1295"
    neg = run("int_convert", value="-255", source="decimal", radix=16)
    assert neg["radix"] == "-ff" and neg["decimal"] == "-255"
    assert run("int_convert", value="0", source="decimal", radix=8)["radix"] == "0"
    fails("int_convert", "not valid decimal", value="12a", source="decimal", radix=10)
    fails("int_convert", "not valid radix", value="9", source="radix", radix=8)
    fails("int_convert", "not valid radix", value="!", source="radix", radix=8)
    fails("int_convert", "exceeds 8192 bits", value="1" * 3000, source="hex", radix=10)


@pytest.fixture(scope="module")
def key() -> dict:
    return run("rsa_keygen", bits=512, e="65537", seed=7)


def test_rsa_keygen_and_basic_operations(key: dict) -> None:
    n, e, d, p, q = (int(key[k]) for k in ("n", "e", "d", "p", "q"))
    assert n == p * q and n.bit_length() == 512 and key["bits"] == 512
    assert e * d % math.lcm(p - 1, q - 1) == 1 and is_probable_prime(p) and is_probable_prime(q)
    assert run("rsa_keygen", bits=512, e="65537", seed=7)["n"] == key["n"]
    assert run("rsa_keygen", bits=64, e="3", seed=3)["bits"] >= 63
    secure = run("rsa_keygen", bits=64, e="65537")
    assert int(secure["n"]).bit_length() >= 63
    fails("rsa_keygen", "odd integer", bits=64, e="4")
    fails("rsa_keygen", "must be between", bits=32, e="65537")
    cipher = run("rsa_encrypt", message="hello", kind="text", n=key["n"], e="65537")
    assert run("rsa_decrypt", c=cipher["decimal"], n=key["n"], d=key["d"])["output"] == "hello"
    assert run("rsa_decrypt", c=cipher["decimal"], p=key["p"], q=key["q"], e="65537")["integer"] == str(
        int.from_bytes(b"hello", "big")
    )
    assert run("rsa_decrypt", c=cipher["decimal"], p=key["p"], q=key["q"], n=key["n"], d=key["d"])["output"] == "hello"
    assert run("rsa_encrypt", message="0x68656c6c6f", kind="hex", n=key["n"], e="65537")["decimal"] == cipher["decimal"]
    assert run("rsa_encrypt", message="5", kind="integer", n="33", e="3")["decimal"] == "26"
    fails("rsa_encrypt", "smaller than n", message="99", kind="integer", n="33", e="3")
    fails("rsa_encrypt", "not valid hex", message="zz", kind="hex", n="33", e="3")
    fails("rsa_encrypt", "not valid integer", message="zz", kind="integer", n="33", e="3")
    fails("rsa_decrypt", "provide n and d", c="5")
    fails("rsa_decrypt", "does not equal", c="5", p="7", q="11", n="78")
    pq = run("rsa_from_factors", p="61", q="53", e="17")
    assert (pq["n"], pq["phi"], pq["lambda"], pq["d"]) == ("3233", "3120", "780", "413")
    fails("rsa_from_factors", "distinct primes", p="7", q="7", e="3")
    fails("rsa_from_factors", "not coprime", p="7", q="11", e="3")


def test_rsa_keygen_retry_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    primes = iter([7, 11, 5, 11])
    monkeypatch.setattr(tools_math, "_gen_prime", lambda _bits, _rng: next(primes))
    assert run("rsa_keygen", bits=64, e="3", seed=1)["n"] == "55"
    monkeypatch.setattr(tools_math, "_gen_prime", lambda _bits, _rng: 11)
    fails("rsa_keygen", "could not generate", bits=64, e="65537", seed=1)


def test_rsa_attacks_fermat_wiener_shared_prime() -> None:
    p = nxt(10**30)
    q = nxt(p + 5000)
    n = p * q
    m = int.from_bytes(b"flag{fermat}", "big")
    c = pow(m, 65537, n)
    out = run("rsa_attack_fermat", n=str(n), e="65537", c=str(c))
    assert {out["p"], out["q"]} == {str(p), str(q)} and out["plaintext"]["output"] == "flag{fermat}"
    assert run("rsa_attack_fermat", n=str(2 * q), e="65537")["p"] == "2"
    fails("rsa_attack_fermat", "no factor", n="1000003", e="3")
    p2, q2 = nxt(2**255), nxt(2**255 + 10**9)
    n2 = p2 * q2
    d = nxt(2**100)
    e2 = pow(d, -1, (p2 - 1) * (q2 - 1))
    c2 = pow(int.from_bytes(b"wiener", "big"), e2, n2)
    w = run("rsa_attack_wiener", n=str(n2), e=str(e2), c=str(c2))
    assert w["d"] == str(d) and w["plaintext"]["output"] == "wiener" and w["d_found"] == str(d)
    fails("rsa_attack_wiener", "failed", n=str(n), e="65537")
    shared = nxt(10**20)
    n_a, n_b = shared * nxt(10**22), shared * nxt(10**23)
    ca = pow(12345, 65537, n_a)
    sp = run("rsa_attack_shared_prime", n1=str(n_a), n2=str(n_b), e="65537", c=str(ca))
    assert sp["p"] == str(shared) and sp["plaintext"]["hex"] == "3039"
    fails("rsa_attack_shared_prime", "share no", n1=str(n_a), n2=str(nxt(10**25) * nxt(10**26)))
    fails("rsa_attack_shared_prime", "share no", n1=str(n_a), n2=str(n_a))
    gcd_only = run("rsa_attack_shared_prime", n1=str(n_a), n2=str(n_b), e="4")
    assert "d" not in gcd_only


def test_rsa_attacks_small_e_common_modulus_hastad() -> None:
    m = int.from_bytes(b"cube", "big")
    assert run("rsa_attack_small_e", c=str(m**3), e=3)["output"] == "cube"
    n = nxt(2**70)
    m_big = nxt(2**25)
    c = pow(m_big, 3, n)
    wrapped = run("rsa_attack_small_e", c=str(c), e=3, n=str(n), window=100000)
    assert wrapped["integer"] == str(m_big) and wrapped["wraps"] > 0
    fails("rsa_attack_small_e", "no exact", c=str(c), e=3)
    fails("rsa_attack_small_e", "no exact", c=str(c), e=3, n=str(n), window=1)
    p, q = nxt(10**20), nxt(10**21)
    mod = p * q
    msg = int.from_bytes(b"common", "big")
    cm = run(
        "rsa_attack_common_modulus", n=str(mod), e1="3", e2="5", c1=str(pow(msg, 3, mod)), c2=str(pow(msg, 5, mod))
    )
    assert cm["output"] == "common"
    fails("rsa_attack_common_modulus", "not coprime", n=str(mod), e1="4", e2="6", c1="2", c2="3")
    fails("rsa_attack_common_modulus", "shares a factor", n=str(mod), e1="3", e2="5", c1="2", c2=str(p))
    moduli = [nxt(10**20) * nxt(10**21), nxt(10**22) * nxt(10**23), nxt(10**24) * nxt(10**25)]
    cts = [pow(msg, 3, k) for k in moduli]
    hs = run("rsa_attack_hastad", ciphertexts=" ".join(map(str, cts)), moduli=" ".join(map(str, moduli)), e=3)
    assert hs["output"] == "common"
    fails("rsa_attack_hastad", "at least e", ciphertexts="1 2", moduli="3 5", e=3)
    fails("rsa_attack_hastad", "perfect e-th power", ciphertexts="2 3 4", moduli="5 7 9", e=3)


def test_diffie_hellman() -> None:
    dh = run("dh_exchange", p="23", g="5", a="6", b="15")
    assert (dh["alice_public"], dh["bob_public"], dh["shared"], dh["safe_prime"]) == ("8", "19", "2", True)
    rnd = run("dh_exchange", p=str(2**61 - 1), g="3")
    a, b, p = int(rnd["alice_private"]), int(rnd["bob_private"]), 2**61 - 1
    assert pow(int(rnd["bob_public"]), a, p) == pow(int(rnd["alice_public"]), b, p) == int(rnd["shared"])
    assert run("dh_exchange", p="11")["safe_prime"] is True
    assert run("dh_exchange", p="31", g="2")["safe_prime"] is False
    fails("dh_exchange", "prime of at least 5", p="15")
    fails("dh_exchange", "1 < g", p="23", g="1")
    fails("dh_exchange", "4096 bits", p=str(1 << 5000))


def test_ecc_named_curves_and_custom_curve() -> None:
    for name, (_p, _a, _b, gx, gy, n) in CURVES.items():
        assert run("ecc_mul", curve=name, k=str(n))["infinity"] is True
        assert run("ecc_mul", curve=name, k="1")["x"] == str(gx) and run("ecc_mul", curve=name, k="1")["y"] == str(gy)
    assert (
        run("ecc_mul", curve="secp256k1", k="2")["x_hex"]
        == "0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    )
    assert (
        run("ecc_mul", curve="secp256k1", k="3")["x_hex"]
        == "0xf9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    )
    assert (
        run("ecc_mul", curve="secp256r1", k="2")["x_hex"]
        == "0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
    )
    custom = {"curve": "custom", "p": "17", "a": "2", "b": "2", "gx": "5", "gy": "1", "order": "19"}
    assert run("ecc_mul", k="2", **custom)["output"] == "6 3"
    assert run("ecc_mul", k="3", **custom)["output"] == "10 6"
    assert run("ecc_mul", k="19", **custom)["output"] == "infinity"
    assert run("ecc_mul", k="-1", **custom)["output"] == "5 16"
    assert run("ecc_mul", k="2", point="6 3", **custom)["output"] == run("ecc_mul", k="4", **custom)["output"]
    assert run("ecc_add", p1="5 1", p2="6 3", **custom)["output"] == "10 6"
    assert run("ecc_add", p1="5 1", p2="5 1", **custom)["output"] == "6 3"
    assert run("ecc_add", p1="5 1", p2="5 16", **custom)["output"] == "infinity"
    assert run("ecc_add", p1="", p2="5 1", **custom)["output"] == "5 1"
    assert run("ecc_add", p1="5 1", p2="", **custom)["output"] == "5 1"
    assert run("ecc_add", **custom)["infinity"] is True
    fails("ecc_add", "not on the curve", p1="1 1", **custom)
    fails("ecc_add", "two integers", p1="1 1 1", **custom)
    fails("ecc_mul", "custom curves need", curve="custom", k="2")
    fails("ecc_mul", "singular", curve="custom", p="17", a="0", b="0", gx="0", gy="0", k="2")
    fails("ecc_mul", "prime of at least 5", curve="custom", p="15", a="1", b="1", k="2")
    fails("ecc_mul", "4096 bits", curve="custom", p=str(1 << 5000), a="1", b="1", k="2")
    fails("ecc_mul", "point or a generator", curve="custom", p="17", a="2", b="2", k="2")
    assert run("ecc_mul", curve="custom", p="17", a="2", b="2", k="3", point="5 1")["output"] == "10 6"


def test_ecc_discrete_log(monkeypatch: pytest.MonkeyPatch) -> None:
    custom = {"curve": "custom", "p": "17", "a": "2", "b": "2", "gx": "5", "gy": "1", "order": "19"}
    for k in (1, 7, 18):
        target = run("ecc_mul", k=str(k), **custom)["output"]
        assert run("ecc_dlog", target=target, **custom)["decimal"] == str(k)
    assert run("ecc_dlog", target="10 6", base="5 1", point_order="19", **custom)["decimal"] == "3"
    no_order = {k: v for k, v in custom.items() if k != "order"}
    assert run("ecc_dlog", target="10 6", **no_order)["decimal"] == "3"
    fails(
        "ecc_dlog", "no discrete logarithm", target=run("ecc_mul", k="7", **custom)["output"], point_order="2", **custom
    )
    fails("ecc_dlog", "target: required", **custom)
    fails("ecc_dlog", "must be finite", target="5 1", base="", curve="custom", p="17", a="2", b="2")
    monkeypatch.setattr(tools_math, "TRIAGE_CRYPTO_TOOL_ECC_BSGS_MAX", 2)
    fails("ecc_dlog", "too large", target="10 6", **custom)


def test_ecdsa_nonce_reuse() -> None:
    n = 2**61 - 1
    d, k, r = 123456789, 987654321, 55555
    h1, h2 = 1111, 2222
    s1 = pow(k, -1, n) * (h1 + r * d) % n
    s2 = pow(k, -1, n) * (h2 + r * d) % n
    out = run("ecdsa_nonce_reuse", n=str(n), r=str(r), s1=str(s1), s2=str(s2), h1=str(h1), h2=str(h2))
    assert out["k"] == str(k) and out["private_key"] == str(d) and out["private_key_hex"] == hex(d)
    fails("ecdsa_nonce_reuse", "do not allow", n=str(n), r=str(r), s1=str(s1), s2=str(s1), h1="1", h2="2")
    fails("ecdsa_nonce_reuse", "do not allow", n=str(n), r=str(n), s1="3", s2="4", h1="1", h2="2")
