from __future__ import annotations

import base64
import dataclasses
import hashlib
import random

import pytest
from fastapi.testclient import TestClient

from triage_web import crypto, server
from triage_web.crypto import shapes, solvers, source_parse, tools_math, wordlists
from triage_web.crypto.classify import build_view

BACON_SAMPLE = "AAAABAAAAAAAABAABBBAABBABABAAABAABABAABAABBBABAABBAAAAABAABABAABBBBAAA"
VIGENERE_SAMPLE = "fzau{ncn_isors_cviovw_pwcqoze}"
PROGRESSIVE_SAMPLE = "xcqv{gvyavn_zvztv_etvtddlnxcgy}"


def analyze(text: str, source: str | None = None, flag_pattern: str | None = None, **hints: str):
    view, report = source_parse.build_combined_view(text.encode(), text, source)
    view = dataclasses.replace(view, **hints)
    plans, results = crypto.run_plans(view, flag_pattern)
    return plans, {r["strategy"]: r for r in results}, view, report


def bacon_encode(message: str, alphabet: str, invert: bool = False) -> str:
    bits = "".join(f"{alphabet.index(c.upper()):05b}" for c in message)
    out = bits.replace("0", "A").replace("1", "B")
    return out.translate(str.maketrans("AB", "BA")) if invert else out


def progressive_encrypt(plain: str, start: int, step: int) -> str:
    out = []
    index = 0
    for ch in plain:
        if ch.isalpha():
            out.append(chr(97 + (ord(ch) - 97 + start + step * index) % 26))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(plain: str, key: str) -> str:
    out = []
    index = 0
    for ch in plain:
        if ch.isalpha():
            out.append(chr(97 + (ord(ch) - 97 + ord(key[index % len(key)].lower()) - 97) % 26))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def test_bacon_sample_is_classified_planned_first_and_decoded() -> None:
    plans, results, view, _ = analyze(BACON_SAMPLE)
    assert "bacon" in view.families and any(s.startswith("bacon:") for s in view.signals)
    assert plans[0]["name"] == "bacon" and plans[0]["score"] == 94
    row = results["bacon"]
    assert row["ok"] is True and row["flag"] == "flag{baconissotasty}"
    assert row["params"]["words"] == "bacon is so tasty" and row["params"]["alphabet"] == "26"
    assert row["params"]["inverted"] is False and row["confidence"] == "shape-only"


def test_bacon_tries_24_letter_alphabet_inversion_and_italian() -> None:
    alpha24 = solvers.BACON_ALPHABETS["24"]
    italian = analyze(bacon_encode("ciaomondo", alpha24))[1]["bacon"]
    assert italian["ok"] and italian["flag"] == "flag{ciaomondo}" and italian["params"]["alphabet"] == "24"
    assert wordlists.language_of(italian["params"]["words"]) == "italian"
    inverted = analyze(bacon_encode("baconissotasty", solvers.BACON_ALPHABETS["26"], invert=True))[1]["bacon"]
    assert inverted["ok"] and inverted["params"]["inverted"] is True and inverted["flag"] == "flag{baconissotasty}"
    spaced = " ".join(BACON_SAMPLE[i : i + 5] for i in range(0, len(BACON_SAMPLE), 5))
    assert analyze(spaced)[1]["bacon"]["flag"] == "flag{baconissotasty}"
    verified = analyze(BACON_SAMPLE, flag_pattern="flag{baconissotasty}")[1]["bacon"]
    assert verified["confidence"] == "verified"


def test_bacon_refuses_gibberish_and_unmapped_groups() -> None:
    noise = bacon_encode("qxzjkvwqxzjk", solvers.BACON_ALPHABETS["26"])
    row = analyze(noise)[1]["bacon"]
    assert row["ok"] is False and "dictionary coverage" in row["detail"]
    assert analyze("BBBBB" * 4)[1]["bacon"]["ok"] is False
    plans = analyze("ABABAB")[0]
    assert all(p["name"] != "bacon" for p in plans)
    direct = solvers.attack_bacon(b"x", build_view(b"x", "x"), {})
    assert direct["ok"] is False


def test_vigenere_sample_is_cracked_with_the_flag_prefix_crib() -> None:
    plans, results, view, _ = analyze(VIGENERE_SAMPLE)
    assert "crib" in view.families and plans[0]["name"] == "vigenere_crib" and plans[0]["score"] == 92
    row = results["vigenere_crib"]
    assert row["ok"] and row["flag"] == "flag{non_usare_chiavi_piccole}"
    assert row["params"]["key"] == "AO" and row["params"]["keylen"] == 2 and row["params"]["crib"] == "flag"
    assert row["params"]["coverage"] == 1.0 and "italian" in row["detail"]
    assert results["progressive_caesar"]["ok"] is False


@pytest.mark.parametrize("key", ["SOLE", "AB", "LUNAS"])
def test_vigenere_crib_generated_fixtures(key: str) -> None:
    plain = "flag{il_messaggio_segreto_non_usare_la_chiave_debole}"
    row = analyze(vigenere_encrypt(plain, key))[1]["vigenere_crib"]
    assert row["ok"] and row["flag"] == plain


def test_vigenere_crib_refusals() -> None:
    row = analyze("flag{qxzjkvwq_xzjkvwqx_zjkvwqxz}".replace("flag", "abcd"))[1]["vigenere_crib"]
    assert row["ok"] is False and "dictionary coverage" in row["detail"]
    plans = analyze("flag{plain_text_here}")[0]
    assert all(p["name"] not in ("vigenere_crib", "progressive_caesar") for p in plans)
    assert analyze("zzzzzzzzzzzzzzzzzzzz{qxqxqxqxqxqxqxqx}")[0][0]["name"] != "vigenere_crib"
    assert all(p["name"] != "vigenere_crib" for p in analyze("zz{qxqxqxqxqxqxqxqx}")[0])
    empty = solvers.attack_vigenere_crib(b"x", build_view(b"x", "x"), {})
    assert empty["ok"] is False


def test_progressive_caesar_sample() -> None:
    plans, results, _, _ = analyze(PROGRESSIVE_SAMPLE)
    assert {p["name"] for p in plans} >= {"vigenere_crib", "progressive_caesar"}
    row = results["progressive_caesar"]
    assert row["ok"] and row["flag"] == "flag{simple_rotor_bruteforcing}"
    assert row["params"]["start"] == 18 and row["params"]["step"] == -1 and row["params"]["crib"] == "flag"
    assert results["vigenere_crib"]["ok"] is False


@pytest.mark.parametrize(("start", "step"), [(1, -1), (25, -1), (7, 1), (13, 2), (4, -3)])
def test_progressive_caesar_generated_fixtures(start: int, step: int) -> None:
    plain = "flag{simple_rotor_bruteforcing_is_easy}"
    row = analyze(progressive_encrypt(plain, start, step))[1]["progressive_caesar"]
    assert row["ok"] and row["flag"] == plain and row["params"]["start"] == start and row["params"]["step"] == step


def test_progressive_caesar_refusals() -> None:
    nonsense = progressive_encrypt("flag{qxzjkvwq_xzjkvwqx}", 3, -1)
    row = analyze(nonsense)[1]["progressive_caesar"]
    assert row["ok"] is False and "coverage" in row["detail"]
    no_crib = analyze("zzzz{abcdefgh}")[1]["progressive_caesar"]
    assert no_crib["ok"] is False and "reproduces the prefix crib" in no_crib["detail"]
    assert solvers.attack_progressive_caesar(b"x", build_view(b"x", "x"), {})["ok"] is False


def hash_lines(text: str, algo: str = "sha256") -> str:
    return "\n".join(hashlib.new(algo, c.encode()).hexdigest() for c in text)


def test_hash_charmap_sample_shape_and_generated_fixture() -> None:
    assert hashlib.sha256(b"a").hexdigest().startswith("ca978112ca1bbdca")
    assert hashlib.sha256(b"g").hexdigest().startswith("cd0aa985")
    flag = "flag{hash_each_char_one_by_one}"
    plans, results, view, _ = analyze(hash_lines(flag))
    assert "hashlist" in view.families and plans[0]["name"] == "hash_charmap" and plans[0]["score"] == 93
    row = results["hash_charmap"]
    assert row["ok"] and row["flag"] == flag and row["params"]["algorithm"] == "sha256"
    assert row["params"]["distinct"] == len(set(flag))


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha224", "sha384", "sha512", "sha3_256", "blake2s"])
def test_hash_charmap_other_algorithms(algo: str) -> None:
    flag = "flag{abc_abc}"
    row = analyze(hash_lines(flag, algo))[1]["hash_charmap"]
    assert row["ok"] and row["flag"] == flag and row["params"]["algorithm"] == algo


def test_hash_charmap_ntlm_and_comma_separated_lists() -> None:
    flag = "flag{ntlm}"
    ntlm = "\n".join(solvers.digest("ntlm", c.encode()).hex() for c in flag)
    assert analyze(ntlm)[1]["hash_charmap"]["flag"] == flag
    joined = ", ".join(f'"{h}"' for h in hash_lines(flag).splitlines())
    assert analyze(joined)[1]["hash_charmap"]["flag"] == flag


def test_hash_charmap_short_strings_dictionary_and_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = [hashlib.sha256(x.encode()).hexdigest() for x in ("a", "b", "ab", "bacon", "Hello", "a")]
    row = analyze("\n".join(lines))[1]["hash_charmap"]
    assert row["ok"] and row["params"]["plaintext"] == "ababbaconHelloa"
    monkeypatch.setattr(solvers, "HASH_CANDIDATE_BUDGET", 10)
    partial_lines = [hashlib.sha256(x.encode()).hexdigest() for x in ("a", "b", "zzzzzzzz", "b")]
    partial = analyze("\n".join(partial_lines))[1]["hash_charmap"]
    assert partial["ok"] is False and partial["params"]["plaintext"] == "ab?b" and partial["params"]["resolved"] == 2
    assert partial["flag"] is None


def test_hash_charmap_refusals() -> None:
    junk = "\n".join(hashlib.sha256(f"{i}x".encode()).hexdigest() for i in range(6))
    row = analyze(junk)[1]["hash_charmap"]
    assert row["ok"] is False and "matched the list" in row["detail"]
    assert all(p["name"] != "hash_charmap" for p in analyze("deadbeef\ncafebabe")[0])
    mixed = hashlib.sha256(b"a").hexdigest() + "\n" + "ab" * 20 + "\n" + "cd" * 32 + "\n" + "ef" * 32
    assert all(p["name"] != "hash_charmap" for p in analyze(mixed)[0])
    assert all(p["name"] != "hash_charmap" for p in analyze("\n".join(["zz" * 32] * 5))[0])
    assert solvers.attack_hash_charmap(b"x", build_view(b"x", "x"), {})["ok"] is False


def rsa_fixture(flag: str, e: int = 3, seed: int = 11) -> tuple[int, int]:
    rng = random.Random(seed)
    p = tools_math._gen_prime(512, rng)
    q = tools_math._gen_prime(512, rng)
    n = p * q
    m = int.from_bytes(flag.encode(), "big")
    assert m**e < n
    return n, pow(m, e, n)


def test_rsa_small_e_from_pasted_python_source() -> None:
    flag = "flag{cub3_r00t_n0_padding}"
    n, ct = rsa_fixture(flag)
    source = f"from Crypto.Util.number import bytes_to_long\n\nn = {n}\ne = 3\nct = {ct}\n"
    plans, results, view, _ = analyze(source)
    assert len(str(n)) >= 300 and len(str(ct)) < len(str(n))
    assert plans[0]["name"] == "rsa_small_e" and plans[0]["score"] == 80 and "rsa" in view.families
    row = results["rsa_small_e"]
    assert row["ok"] and row["flag"] == flag
    root = row["params"]["m"]
    assert root**3 == ct and root.to_bytes((root.bit_length() + 7) // 8, "big").decode().isprintable()


@pytest.mark.parametrize(
    "template",
    ["N={n}, E=3, C={ct}", "n: {n}\ne: 3\nc: {ct}", "N = {n}\nE = 3\nciphertext = {ct}", "n={n}\ne=3\nenc={ct}"],
)
def test_rsa_small_e_label_spellings(template: str) -> None:
    flag = "flag{label_spellings}"
    n, ct = rsa_fixture(flag, seed=12)
    row = analyze(template.format(n=n, ct=ct))[1]["rsa_small_e"]
    assert row["ok"] and row["flag"] == flag


def test_source_and_output_are_merged_for_rsa() -> None:
    flag = "flag{split_across_files}"
    n, ct = rsa_fixture(flag, seed=13)
    source = f"n = {n}\ne = 3\nflag = open('flag.txt').read()\nc = pow(int.from_bytes(flag.encode(), 'big'), e, n)\n"
    for output in (f"ct = {ct}", f"c = {ct}", str(ct), hex(ct)):
        plans, results, _view, report = analyze(output, source=source)
        assert plans[0]["name"] == "rsa_small_e", output
        assert results["rsa_small_e"]["flag"] == flag, output
        assert {s["kind"] for s in report["shapes"]} == {"rsa_modexp"}
    only_source = f"n = {n}\ne = 3\nct = {ct}\n"
    assert analyze("", source=only_source)[1]["rsa_small_e"]["flag"] == flag


def test_wrap_case_and_user_style_values_are_rejected_honestly() -> None:
    n = 2**521 - 1
    row = analyze(f"n = {n}\ne = 3\nct = {n - 5}\n")[1]["rsa_small_e"]
    assert row["ok"] is False


def test_non_standard_brace_formats_are_flag_shaped() -> None:
    assert build_view(VIGENERE_SAMPLE.encode(), VIGENERE_SAMPLE).flag_shaped is True
    assert build_view(b"x", "no braces here {at all}").flag_shaped is False
    assert shapes.extract_flag("see fzau{a_b} and more") == "fzau{a_b}"
    assert shapes.extract_flag("x ctf[abc_def] y") == "ctf[abc_def]"
    assert shapes.extract_flag("x ctf(abc_def) y") == "ctf(abc_def)"
    assert shapes.extract_flag("nothing") is None
    assert solvers._flag_of("no flag here") == "no flag here"


def test_shapes_helpers() -> None:
    assert shapes.bacon_compact("AB AB A") is None
    assert shapes.bacon_compact("ABABABABAB") == "ABABABABAB"
    assert shapes.bacon_compact("ABABABABAx") is None
    assert shapes.hash_lines("a b c") is None
    assert shapes.hash_lines("ab " * 8) is None
    assert shapes.crib_shape("flag{x}") == ("flag", "x") and shapes.crib_shape("plain text") is None
    assert shapes.crib_candidates("flag") == ["flag"] and shapes.crib_candidates("zz") == []
    assert shapes.is_plain_crib("FLAG") and not shapes.is_plain_crib("fzau")


def test_wordlists() -> None:
    assert wordlists.coverage("") == (0.0, 0)
    assert wordlists.coverage("bacon is so tasty") == (1.0, 4)
    assert wordlists.coverage("qxzjkv")[0] == 0.0
    assert wordlists.segment("baconissotasty") == ["bacon", "is", "so", "tasty"]
    assert wordlists.segment("xbaconx") == ["x", "bacon", "x"]
    assert wordlists.language_of("the bacon is tasty") == "english"
    assert wordlists.language_of("non usare chiavi piccole") == "italian"
    assert wordlists.language_of("zzz") == "unknown"


@pytest.fixture
def client() -> TestClient:
    return TestClient(server.app)


def test_analyze_route_solves_each_sample_end_to_end(client: TestClient) -> None:
    expected = {
        BACON_SAMPLE: ("bacon", "flag{baconissotasty}"),
        VIGENERE_SAMPLE: ("vigenere_crib", "flag{non_usare_chiavi_piccole}"),
        PROGRESSIVE_SAMPLE: ("progressive_caesar", "flag{simple_rotor_bruteforcing}"),
        hash_lines("flag{route_hash}"): ("hash_charmap", "flag{route_hash}"),
    }
    for text, (name, flag) in expected.items():
        body = client.post("/api/crypto/analyze", data={"text": text}).json()
        row = next(r for r in body["results"] if r["strategy"] == name)
        assert row["ok"] and row["flag"] == flag and any(p["name"] == name for p in body["plans"])
        assert "source" not in body


def test_analyze_route_source_and_output_fields(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    flag = "flag{route_source_output}"
    n, ct = rsa_fixture(flag, seed=14)
    source = f"n = {n}\ne = 3\nc = pow(m, e, n)\nkey = [1, 2, 3]\n"
    body = client.post("/api/crypto/analyze", data={"source": source, "text": f"ct = {ct}"}).json()
    row = next(r for r in body["results"] if r["strategy"] == "rsa_small_e")
    assert row["flag"] == flag
    assert body["source"]["parsed"] is True
    names = {c["name"] for c in body["source"]["constants"]}
    assert {"n", "e", "key"} <= names
    again = client.get(f"/api/crypto/result/{body['crypto_id']}").json()
    assert again["source"] == body["source"]
    upload = client.post(
        "/api/crypto/analyze",
        data={"text": f"ct = {ct}"},
        files={"source_file": ("chall.py", source.encode(), "text/plain")},
    ).json()
    assert upload["source_filename"] == "chall.py"
    assert next(r for r in upload["results"] if r["strategy"] == "rsa_small_e")["flag"] == flag
    source_only = client.post("/api/crypto/analyze", data={"source": f"n = {n}\ne = 3\nct = {ct}\n"}).json()
    assert next(r for r in source_only["results"] if r["strategy"] == "rsa_small_e")["flag"] == flag
    assert client.post("/api/crypto/analyze", data={}).status_code == 400
    both = client.post(
        "/api/crypto/analyze",
        data={"source": source},
        files={"source_file": ("a.py", b"x = 1", "text/plain")},
    )
    assert both.status_code == 400 and "source_file" in both.json()["detail"]
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MAX_INPUT_BYTES", 10)
    assert client.post("/api/crypto/analyze", data={"source": "x" * 50, "text": "a"}).status_code == 400
    big_upload = client.post(
        "/api/crypto/analyze",
        data={"text": "a"},
        files={"source_file": ("big.py", b"x = 1\n" * 10, "text/plain")},
    )
    assert big_upload.status_code == 400


def test_strategy_catalog_and_manual_strategy_run(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    names = client.get("/api/crypto/strategies").json()["strategies"]
    assert {"bacon", "hash_charmap", "vigenere_crib", "progressive_caesar", "caesar", "rsa_small_e"} <= set(names)
    body = client.post("/api/crypto/strategies/bacon", data={"text": BACON_SAMPLE}).json()
    assert body["status"] == "ok" and body["result"]["ok"] is True and body["result"]["score"] == 94
    assert body["result"]["flag"] == "flag{baconissotasty}" and "source" not in body
    refused = client.post("/api/crypto/strategies/bacon", data={"text": "hello world"}).json()["result"]
    assert refused["ok"] is False and refused["score"] == 0 and refused["confidence"] == "shape-only"
    graded = client.post(
        "/api/crypto/strategies/bacon", data={"text": BACON_SAMPLE, "flag_pattern": "flag{baconissotasty}"}
    ).json()["result"]
    assert graded["confidence"] == "verified"
    flag = "flag{manual_run}"
    n, ct = rsa_fixture(flag, seed=15)
    both = client.post(
        "/api/crypto/strategies/rsa_small_e", data={"text": f"ct = {ct}", "source": f"n = {n}\ne = 3\n"}
    ).json()
    assert both["result"]["flag"] == flag and both["source"]["parsed"] is True
    upload = client.post(
        "/api/crypto/strategies/bacon",
        files={
            "file": ("o.txt", BACON_SAMPLE.encode(), "text/plain"),
            "source_file": ("s.py", b"x = 1\n", "text/plain"),
        },
    ).json()
    assert upload["result"]["flag"] == "flag{baconissotasty}" and upload["source"]["constants"][0]["name"] == "x"
    assert client.post("/api/crypto/strategies/nope", data={"text": "a"}).status_code == 404
    assert client.post("/api/crypto/strategies/bacon", data={}).status_code == 400
    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MAX_INPUT_BYTES", 10)
    assert client.post("/api/crypto/strategies/bacon", data={"text": "x" * 50}).status_code == 400
    assert client.post("/api/crypto/strategies/bacon", data={"source": "x" * 50, "text": "a"}).status_code == 400
    too_big = client.post("/api/crypto/strategies/bacon", files={"file": ("o.txt", b"x" * 50, "text/plain")})
    assert too_big.status_code == 400


def test_json_safe_stringifies_only_integers_beyond_the_javascript_safe_range() -> None:
    big = 2**60
    safe = crypto.json_safe({"m": big, "small": 5, "flag": True, "nested": [big, (1, -big)], "text": "x", "none": None})
    assert safe == {
        "m": str(big),
        "small": 5,
        "flag": True,
        "nested": [str(big), [1, str(-big)]],
        "text": "x",
        "none": None,
    }


def test_analyze_route_returns_large_recovered_integers_as_strings(client: TestClient) -> None:
    flag = "flag{big_integer_params}"
    n, ct = rsa_fixture(flag, seed=16)
    body = client.post("/api/crypto/analyze", data={"text": f"n = {n}\ne = 3\nct = {ct}"}).json()
    row = next(r for r in body["results"] if r["strategy"] == "rsa_small_e")
    assert row["params"]["m"] == str(int.from_bytes(flag.encode(), "big"))
    run = client.post("/api/crypto/strategies/rsa_small_e", data={"text": f"n = {n}\ne = 3\nct = {ct}"}).json()
    assert run["result"]["params"]["m"] == row["params"]["m"]


def per_char_rsa(flag: str, listed: str = "c") -> str:
    n = (2**89 - 1) * (2**107 - 1)
    values = ", ".join(str(pow(byte, 65537, n)) for byte in flag.encode())
    return f"e = 65537\nn = {n}\n{listed} = [{values}]\n"


@pytest.mark.parametrize("label", ["c", "ct", "cipher", "enc"])
def test_rsa_encrypted_one_character_at_a_time_is_recovered(label: str) -> None:
    plans, rows, view, _ = analyze(per_char_rsa("flag{0ne_byt3_at_4_t1m3}", label))
    assert plans[0]["name"] == "rsa_per_char"
    assert rows["rsa_per_char"]["ok"] and rows["rsa_per_char"]["flag"] == "flag{0ne_byt3_at_4_t1m3}"
    assert not [line for line in view.ignored if line.startswith(("hex:", "c:", "ct:"))]


def test_rsa_per_char_refuses_values_that_are_not_single_bytes() -> None:
    text = per_char_rsa("flag").replace("c = [", "c = [12345, ")
    row = analyze(text)[1]["rsa_per_char"]
    assert row["ok"] is False and row["flag"] is None


FLAG34 = b"flag{kn0wn_pr3f1x_br34ks_x0r_k3y5}"
K6 = bytes([0x4F, 0xE5, 0x55, 0x3E, 0xBB, 0xF1])
LONG = b"flag{the_stream_cipher_reuses_a_short_key_so_every_column_is_a_caesar_shift_and_frequency_analysis_wins_again}"
KEY24 = bytes.fromhex("9c31e758b20da473ce16854a7d03f9b1c4e2a85f3b60d197")


def xor_bytes(plain: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))


def xor_text(flag: bytes, key: bytes) -> str:
    return "FLAG: " + xor_bytes(flag, key).hex()


@pytest.mark.parametrize("length", [1, 4, 5])
def test_repeating_xor_is_broken_from_the_flag_prefix_and_closing_brace(length: int) -> None:
    plans, rows, _, _ = analyze(xor_text(FLAG34, K6[:length]))
    assert plans[0]["name"] == "xor_known_prefix"
    assert rows["xor_known_prefix"]["flag"] == FLAG34.decode()
    assert rows["xor_known_prefix"]["params"]["key_hex"] == K6[:length].hex()


def test_an_open_key_byte_is_ranked_and_never_reported_as_recovered() -> None:
    plans, rows, _, _ = analyze(xor_text(FLAG34, K6))
    row = rows["xor_known_prefix"]
    params = row["params"]
    assert "xor_known_prefix" in [plan["name"] for plan in plans]
    assert (row["ok"], row["flag"], row["confidence"]) == (False, None, "shape-only")
    assert params["candidates"][0] == FLAG34.decode() and len(params["candidates"]) == 5
    assert (params["free_key_bytes"], params["min_depth"]) == (1, 5)
    assert 4 < params["ambiguity_bits"] < 6
    assert "ranked, not recovered" in row["detail"]


def test_a_long_flag_under_an_eight_byte_key_ranks_the_plaintext_first(client: TestClient) -> None:
    text = xor_text(LONG, KEY24[:8])
    row = analyze(text)[1]["xor_known_prefix"]
    params = row["params"]
    assert (row["ok"], row["flag"]) == (False, None)
    assert params["candidates"][0] == LONG.decode()
    assert (params["free_key_bytes"], params["min_depth"], params["key_length"]) == (2, 13, 8)
    assert (params["prefix"], params["closing"]) == ("flag{", "}")
    assert 7 < params["ambiguity_bits"] < 8
    assert "often missing" not in row["detail"]
    body = client.post("/api/crypto/analyze", data={"text": text}).json()
    served = next(r for r in body["results"] if r["strategy"] == "xor_known_prefix")
    assert served["params"]["candidates"] == params["candidates"]


def test_a_shallow_column_warns_that_the_plaintext_is_often_missing() -> None:
    row = analyze(xor_text(LONG, KEY24[:12]))[1]["xor_known_prefix"]
    params = row["params"]
    assert row["ok"] is False and LONG.decode() in params["candidates"]
    assert (params["free_key_bytes"], params["min_depth"]) == (7, 9)
    assert "often missing" in row["detail"]


def test_a_key_too_long_for_the_ciphertext_reports_only_the_fixed_positions() -> None:
    row = analyze(xor_text(LONG, KEY24))[1]["xor_known_prefix"]
    params = row["params"]
    assert (row["ok"], row["flag"]) == (False, None)
    assert "candidates" not in params
    assert (params["key_length"], params["free_key_bytes"]) == (24, 18)
    assert (params["min_depth"], params["max_depth"]) == (4, 5)
    partial = params["partial"]
    assert partial.startswith("flag{") and partial.endswith("}")
    assert (partial.count("?"), len(partial)) == (80, 110)
    assert "one-time pad" in row["detail"]


def test_a_key_longer_than_the_search_limit_is_refused() -> None:
    text = xor_text(FLAG34, bytes((i * 37 + 11) & 255 for i in range(40)))
    assert "xor_known_prefix" not in analyze(text)[1]
    run = crypto.run_strategy("xor_known_prefix", build_view(text.encode(), text), None)
    assert (run["ok"], run["flag"]) == (False, None)
    assert "no repeating key" in run["detail"]


@pytest.mark.parametrize("size", [13, 40, 200, 1000])
def test_random_bytes_never_produce_a_xor_row(size: int) -> None:
    assert "xor_known_prefix" not in analyze(random.Random(size).randbytes(size).hex())[1]


BODY41 = b"flag{abc_def_ghi_jkl_mno_pqr_stu_vwx_yz0"
PTM = b"ptm{" + LONG[5:]


def test_a_prefix_longer_than_the_ciphertext_yields_no_xor_row() -> None:
    assert "xor_known_prefix" not in analyze(xor_text(FLAG34, KEY24[:4]), flag_prefix="p" * 40)[1]


def test_a_column_no_key_byte_can_explain_rules_out_that_key_length() -> None:
    cipher = bytearray(xor_bytes(LONG, KEY24[:8]))
    cipher[14] ^= 0x80
    row = analyze("FLAG: " + cipher.hex())[1].get("xor_known_prefix")
    assert row is None or row["params"]["key_length"] != 8


@pytest.mark.parametrize("closing", [b"}", b"}\n", b"}\r\n", b"", b"\n"])
def test_every_closing_variant_is_recovered(closing: bytes) -> None:
    plain = BODY41 + closing
    row = analyze(xor_text(plain, KEY24[:4]))[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"]) == (True, plain.rstrip(b"\r\n").decode())
    assert row["params"]["closing"] == closing.decode()


def test_a_user_prefix_replaces_the_default_prefixes() -> None:
    assert "xor_known_prefix" not in analyze(xor_text(PTM, KEY24[:4]))[1]
    row = analyze(xor_text(PTM, KEY24[:4]), flag_prefix="ptm{")[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"], row["params"]["prefix"]) == (True, PTM.decode(), "ptm{")
    assert "xor_known_prefix" not in analyze(xor_text(LONG, KEY24[:5]), flag_prefix="ptm{")[1]
    params = analyze(xor_text(PTM, KEY24[:9]), flag_prefix="ptm{")[1]["xor_known_prefix"]["params"]
    assert params["candidates"][0] == PTM.decode()
    assert (params["free_key_bytes"], params["min_depth"]) == (5, 12)


def test_a_known_fragment_fixes_the_open_key_bytes() -> None:
    text = xor_text(LONG, KEY24[:12])
    assert analyze(text)[1]["xor_known_prefix"]["ok"] is False
    row = analyze(text, crib="stream_cipher_reuses")[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"], row["params"]["crib_offset"]) == (True, LONG.decode(), 9)
    assert "xor_known_prefix" not in analyze(text, crib="zzzzqqqq")[1]
    view = dataclasses.replace(build_view(text.encode(), text), crib="zzzzqqqq")
    run = crypto.run_strategy("xor_known_prefix", view, None)
    assert run["ok"] is False and "crib" in run["detail"]


def test_an_exhausted_work_budget_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    solvers._xor_outcome.cache_clear()
    monkeypatch.setattr(solvers, "XOR_WORK_BUDGET", 50)
    text = xor_text(LONG, KEY24[:12])
    view = dataclasses.replace(build_view(text.encode(), text), crib="stream_cipher_reuses")
    run = crypto.run_strategy("xor_known_prefix", view, None)
    solvers._xor_outcome.cache_clear()
    assert run["ok"] is False and "budget" in run["detail"]
    assert run["params"] == {"stopped_at_key_length": 1}


def test_the_hypothesis_count_is_bounded_by_the_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(solvers, "XOR_WORK_BUDGET", 20_000)
    monkeypatch.setattr(solvers, "_xor_hypothesis", lambda *args: calls.append(1))
    solvers._xor_outcome.cache_clear()
    noise = random.Random(3).randbytes(4096)
    outcome = solvers._xor_outcome((noise, noise), solvers.XOR_PREFIXES, b"secret")
    solvers._xor_outcome.cache_clear()
    assert (outcome["status"], len(calls)) == ("budget", 20_000)


def test_the_plan_gate_and_the_run_share_one_computation() -> None:
    solvers._xor_outcome.cache_clear()
    analyze(xor_text(LONG, KEY24[:8]))
    info = solvers._xor_outcome.cache_info()
    assert info.misses == 1 and info.hits >= 1


@pytest.mark.parametrize("first", [xor_bytes(LONG, KEY24[:8]), random.Random(5).randbytes(40)], ids=["ranked", "noise"])
def test_a_recovered_ciphertext_beats_an_earlier_weaker_one(first: bytes) -> None:
    text = f"a: {first.hex()}\nb: {xor_bytes(FLAG34, KEY24[:4]).hex()}"
    row = analyze(text)[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"]) == (True, FLAG34.decode())


@pytest.mark.parametrize("flag", [b"flag{pa55.w0rd@home+now=ok}", b"flag{this is a flag with spaces}"])
def test_punctuation_and_spaces_stay_inside_the_recovery_alphabet(flag: bytes) -> None:
    row = analyze(xor_text(flag, KEY24[:4]))[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"]) == (True, flag.decode())


def test_xor_known_prefix_refuses_random_bytes() -> None:
    noise = random.Random(7).randbytes(40).hex()
    assert "xor_known_prefix" not in analyze(noise)[1]
    run = crypto.run_strategy("xor_known_prefix", build_view(noise.encode(), noise), None)
    assert run["ok"] is False and run["flag"] is None


def test_bacon_letters_are_not_treated_as_hex_for_the_xor_crib() -> None:
    assert "xor_known_prefix" not in analyze(BACON_SAMPLE)[1]


def test_xor_single_does_not_report_unreadable_text_as_recovered() -> None:
    digits = "n = " + "7" * 200 + "\nvalues " + "1234567890" * 20
    row = analyze(digits)[1].get("xor_single")
    assert row is None or row["ok"] is False


def test_both_routes_pass_the_hints_to_the_xor_solver(client: TestClient) -> None:
    data = {"text": xor_text(PTM, KEY24[:4])}
    hinted = client.post("/api/crypto/analyze", data={**data, "flag_prefix": "ptm{"}).json()
    assert {r["flag"] for r in hinted["results"] if r["strategy"] == "xor_known_prefix"} == {PTM.decode()}
    plain = client.post("/api/crypto/analyze", data=data).json()
    assert not [r for r in plain["results"] if r["strategy"] == "xor_known_prefix"]
    url = "/api/crypto/strategies/xor_known_prefix"
    data = {"text": xor_text(LONG, KEY24[:12])}
    row = client.post(url, data={**data, "crib": "stream_cipher_reuses"}).json()["result"]
    assert (row["flag"], row["params"]["crib_offset"]) == (LONG.decode(), 9)
    row = client.post(url, data=data).json()["result"]
    assert row["ok"] is False and row["params"]["candidates"]


@pytest.mark.parametrize("path", ["/api/crypto/analyze", "/api/crypto/strategies/xor_known_prefix"])
@pytest.mark.parametrize(
    "hint", [{"flag_prefix": "a" * 65}, {"flag_prefix": "a\x01"}, {"crib": "ab"}, {"crib": "a" * 65}]
)
def test_both_routes_reject_a_malformed_hint(client: TestClient, path: str, hint: dict) -> None:
    assert client.post(path, data={"text": "deadbeef", **hint}).status_code == 422


@pytest.mark.parametrize("encode", [lambda raw: base64.b64encode(raw).decode(), bytes.hex], ids=["base64", "hex"])
def test_a_whole_input_blob_reaches_the_xor_solver(encode) -> None:
    row = analyze(encode(xor_bytes(FLAG34, KEY24[:4])))[1]["xor_known_prefix"]
    assert (row["ok"], row["flag"]) == (True, FLAG34.decode())
    row = analyze(encode(xor_bytes(LONG, KEY24[:8])))[1]["xor_known_prefix"]
    assert row["params"]["candidates"][0] == LONG.decode()


def test_a_short_blob_and_an_rsa_handout_produce_no_xor_row() -> None:
    assert "xor_known_prefix" not in analyze(base64.b64encode(b"\x9c1\xe7X\xb2\r\xa4s\xce").decode())[1]
    assert "xor_known_prefix" not in analyze("n = 3233\ne = 17\nc = 2790")[1]
