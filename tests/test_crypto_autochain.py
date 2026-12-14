from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import time

import pytest
from fastapi.testclient import TestClient

from triage_web import server
from triage_web.crypto import autochain, toolkit

FLAG = "flag{layered_decode_ok}"

SENTENCE = (
    "the quick brown fox and the lazy dog run happily together near the old river bank every single sunny morning"
)
NOSPACE_SENTENCE = (
    "the quick brown fox jumps over the lazy dog and runs into the field where the sun comes up every day"
)
LONG_SENTENCE = (
    "the quick brown fox jumps over the lazy dog while the clever cat watches "
    "from the window and the happy dog runs across the green field near the "
    "old house by the river under the bright sun during the warm afternoon "
    "when the children play games in the park and the birds sing songs in "
    "the trees beside the water where the fish swim quietly all day long"
)

READABLE_PHRASES = [
    "the quick brown fox and the lazy dog run happily together near the old river bank",
    "the cat and the dog sat on the small mat and did not want to play right now",
    "we went to buy some food and then came back home for a long rest this time",
    "the sun and the sky were bright and the small bird did fly over the green hill",
    "the king and the man did find a new way to make the people happy and free again",
    "she did say that the water was too cold to swim in this time of the year now",
    "the boy and the girl did play with the new toy all day long near the old house",
    "the team did win the big game and all the people were very happy that night",
    "the old man did take his dog for a walk by the river every single day this week",
    "the child did ask her mother for more food and then went out to play with friends",
    "the men did work hard all day and then went home to eat and rest for a while",
    "the two girls did find a small key under the old mat near the back door today",
    "the new car did run well and the man was happy to drive it all the way home",
    "the small boy did get a new toy and did not want to share it with his friend",
    "the old king did make a new law and all the people did come to see him speak",
    "the big dog did run fast and the small cat did try to get away from him now",
]

UNREADABLE_NEGATIVES = [
    "ldagiuntwcauomatmmtathnegtodo an",
    "LtowL*clOA{sutAtN+EsO+.tLO.iw*",
    "RWLFORWCEORWLBORWEDBORWMLORWAD",
    "OLALALAOLALOLOALOLANAOLALANALOOAOLAOLLAL",
    "tototototototototototoalalalal",
    "NuhR|*N^VMpKy*JhLLV[{tMoNL^BNtt+OsJKys)@",
    "abc[def]",
    bytes(range(256)).hex(),
]

DECODE_ID_SAMPLES = {
    "b64": base64.b64encode(FLAG.encode()).decode(),
    "b32": base64.b32encode(FLAG.encode()).decode(),
    "hex": FLAG.encode().hex(),
    "url": "hello%20world%21",
    "morse": "... --- ...",
    "a1z26": "8 5 12 12 15 23 15 18 12 4",
}


def _pseudo_bytes(seed: int, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        out.extend(hashlib.sha256(f"{seed}:{counter}".encode()).digest())
        counter += 1
    return bytes(out[:n])


def _toolkit_encode(tool_id: str, **params) -> str:
    return toolkit.run(tool_id, params)["result"]["output"]


def _replay_recipe(payload: bytes, recipe: list[dict]) -> bytes:
    data = payload
    for entry in recipe:
        raw = dict(entry["params"])
        field = entry["input"]
        if entry["input_fmt"] == "hex":
            raw[field] = data.hex()
            raw[field + "_fmt"] = "hex"
        else:
            raw[field] = autochain._decode_full(data)
        result = toolkit.run(entry["tool"], raw)["result"]
        if "hex" in result:
            data = bytes.fromhex(result["hex"])
        else:
            data = result["output"].encode("utf-8")
    return data


@pytest.fixture
def auto_client(monkeypatch):
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "127.0.0.1")
    return TestClient(server.app, base_url="http://127.0.0.1:8888")


def test_solve_decodes_a_single_base64_layer() -> None:
    payload = base64.b64encode(FLAG.encode())
    result = autochain.solve(payload)
    assert result["solved"] is True
    chain = result["chains"][0]
    assert chain["confidence"] == "flag-shaped"
    assert chain["flag"] == FLAG
    assert chain["recipe"] == [
        {
            "id": "b64",
            "tool": "base_decode",
            "params": {"scheme": "base64"},
            "input": "data",
            "input_fmt": None,
            "label": "Base64 decode",
            "found": {},
        }
    ]


def test_solve_decodes_base64_over_hex() -> None:
    hex_text = FLAG.encode().hex()
    payload = base64.b64encode(hex_text.encode())
    result = autochain.solve(payload)
    assert result["solved"] is True
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [step["id"] for step in chain["recipe"]] == ["b64", "hex"]


def test_route_accepts_pasted_text(auto_client) -> None:
    payload = base64.b64encode(FLAG.encode()).decode()
    r = auto_client.post("/api/crypto/autochain", data={"text": payload})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["solved"] is True
    assert body["chains"][0]["flag"] == FLAG


def test_route_accepts_an_uploaded_file(auto_client) -> None:
    payload = base64.b64encode(FLAG.encode())
    r = auto_client.post("/api/crypto/autochain", files={"file": ("out.txt", payload, "text/plain")})
    assert r.status_code == 200
    assert r.json()["chains"][0]["flag"] == FLAG


def test_route_rejects_no_text_and_no_file(auto_client) -> None:
    r = auto_client.post("/api/crypto/autochain", data={"text": ""})
    assert r.status_code == 400


def test_route_rejects_pasted_text_over_the_crypto_input_cap(auto_client, monkeypatch) -> None:
    from triage_web import crypto

    monkeypatch.setattr(crypto, "TRIAGE_CRYPTO_MAX_INPUT_BYTES", 8)
    r = auto_client.post("/api/crypto/autochain", data={"text": "a" * 9})
    assert r.status_code == 400


def test_route_rejects_input_over_the_autochain_byte_cap(auto_client, monkeypatch) -> None:
    monkeypatch.setattr(autochain, "AUTO_MAX_BYTES", 4)
    r = auto_client.post("/api/crypto/autochain", data={"text": "hello world"})
    assert r.status_code == 400


def test_route_returns_429_when_the_search_lock_is_held(auto_client) -> None:
    assert autochain._RUN.acquire(blocking=False)
    try:
        r = auto_client.post("/api/crypto/autochain", data={"text": "hello world"})
        assert r.status_code == 429
    finally:
        autochain._RUN.release()


def test_route_rejects_a_foreign_origin(auto_client) -> None:
    r = auto_client.post(
        "/api/crypto/autochain",
        data={"text": "hello world"},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403


def test_route_rejects_an_untrusted_host(auto_client) -> None:
    r = auto_client.post(
        "/api/crypto/autochain",
        data={"text": "hello world"},
        headers={"Host": "evil.example"},
    )
    assert r.status_code == 400


def test_route_accepts_a_same_origin_loopback_request(auto_client) -> None:
    r = auto_client.post(
        "/api/crypto/autochain",
        data={"text": "hello world"},
        headers={"Origin": "http://127.0.0.1:8888", "Host": "127.0.0.1:8888"},
    )
    assert r.status_code == 200


def test_route_runs_solve_off_the_event_loop(auto_client, monkeypatch) -> None:
    observed = {}

    def spy(data, flag_pattern=None, *, clock=time.monotonic):
        try:
            asyncio.get_running_loop()
            observed["had_loop"] = True
        except RuntimeError:
            observed["had_loop"] = False
        return {
            "solved": False,
            "stopped": "exhausted",
            "stats": {"nodes": 0, "depth": 0, "seconds": 0.0, "limits": {}},
            "chains": [],
            "partial": None,
            "notes": [],
        }

    monkeypatch.setattr(autochain, "solve", spy)
    r = auto_client.post("/api/crypto/autochain", data={"text": "hello world"})
    assert r.status_code == 200
    assert observed["had_loop"] is False


def test_solve_decodes_url_then_base64() -> None:
    import urllib.parse

    payload = urllib.parse.quote(base64.b64encode(FLAG.encode()).decode())
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["url", "b64"]


def test_solve_decodes_reverse_then_base64() -> None:
    payload = base64.b64encode(FLAG.encode()).decode()[::-1]
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["reverse", "b64"]


def test_solve_decodes_base64_rot13_then_hex() -> None:
    hex_text = FLAG.encode().hex()
    rotted = "".join(chr((ord(c) - 97 + 13) % 26 + 97) if c.islower() else c for c in hex_text)
    payload = base64.b64encode(rotted.encode())
    result = autochain.solve(payload)
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["b64", "rot13", "hex"]


def test_solve_decodes_base32() -> None:
    payload = base64.b32encode(FLAG.encode()).decode()
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["b32"]


def test_solve_decodes_four_layers_of_base64() -> None:
    payload = FLAG.encode()
    for _ in range(4):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["b64"] * 4


def test_solve_eight_layers_of_base64_hits_the_default_depth_limit() -> None:
    payload = FLAG.encode()
    for _ in range(8):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    assert result["solved"] is False
    assert result["stopped"] == "depth"


def test_solve_eight_layers_of_base64_succeeds_when_the_depth_limit_is_raised(monkeypatch) -> None:
    monkeypatch.setattr(autochain, "AUTO_MAX_DEPTH", 8)
    payload = FLAG.encode()
    for _ in range(8):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["b64"] * 8


def test_solve_recovers_a_flag_xored_with_a_single_byte() -> None:
    cipher = bytes(b ^ 0x5A for b in FLAG.encode())
    result = autochain.solve(cipher)
    chain = result["chains"][0]
    assert chain["flag"] == FLAG
    assert [s["id"] for s in chain["recipe"]] == ["xor1"]


def test_solve_recovers_a_sentence_from_hex_then_single_byte_xor() -> None:
    cipher = bytes(b ^ 0x42 for b in LONG_SENTENCE.encode())
    result = autochain.solve(cipher.hex().encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["hex", "xor1"]


def test_solve_recovers_a_sentence_via_caesar_bruteforce() -> None:
    payload = _toolkit_encode("caesar", text=LONG_SENTENCE, shift=5, mode="encrypt", keep=True)
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["caesar"]
    assert chain["recipe"][0]["found"]["best_shift"] == 5


def test_solve_recovers_a_sentence_via_vigenere() -> None:
    payload = _toolkit_encode(
        "polyalphabetic", text=LONG_SENTENCE, key="KEY", cipher="vigenere", mode="encrypt", keep=True
    )
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["vig"]
    assert chain["recipe"][0]["found"]["key"] == "KEY"


def test_solve_recovers_a_three_byte_repeating_xor_but_not_two_byte() -> None:
    key = bytes([0x11, 0x22, 0x33])
    cipher = bytes(b ^ key[i % 3] for i, b in enumerate(LONG_SENTENCE.encode()))
    result = autochain.solve(cipher)
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["xor_k3"]
    xor_k2 = next(s for s in autochain.STEPS if s.id == "xor_k2")
    ran = autochain._run_step(xor_k2, autochain._make_node(cipher, (), 0, None))
    assert autochain.score(ran[0], None)[1] == "none"


def test_solve_decodes_morse() -> None:
    payload = _toolkit_encode("morse", text=SENTENCE, mode="encode")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["morse"]


def test_solve_decodes_a1z26() -> None:
    payload = _toolkit_encode("a1z26", text=SENTENCE, mode="encode", sep="-")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["a1z26"]


def test_solve_decodes_html_entities_then_base64() -> None:
    b64_text = base64.b64encode(SENTENCE.encode()).decode()
    entity = "".join(f"&#{ord(c)};" for c in b64_text)
    result = autochain.solve(entity.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["html", "b64"]


def test_solve_decodes_unicode_escapes() -> None:
    payload = "".join(f"\\u{ord(c):04x}" for c in SENTENCE)
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["uni"]


def test_solve_decodes_bacon_without_spaces() -> None:
    bacon = _toolkit_encode("bacon", text=NOSPACE_SENTENCE.replace(" ", ""), mode="encode", variant="26")
    payload = bacon.replace(" ", "")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["bacon26"]


def test_solve_decodes_nato() -> None:
    payload = _toolkit_encode("nato", text=SENTENCE, mode="encode")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["nato"]


def test_solve_decodes_binary() -> None:
    payload = _toolkit_encode("base_encode", data=SENTENCE, scheme="base2")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["b2"]


def test_solve_decodes_decimal_bytes() -> None:
    payload = _toolkit_encode("base_encode", data=SENTENCE, scheme="base10")
    result = autochain.solve(payload.encode())
    chain = result["chains"][0]
    assert chain["confidence"] == "readable"
    assert [s["id"] for s in chain["recipe"]] == ["b10"]


def test_solve_with_a_matching_flag_pattern_scores_verified_and_keeps_the_recipe() -> None:
    payload = base64.b64encode(b"TESTCTF{synthetic_value}")
    with_pattern = autochain.solve(payload, r"^TESTCTF\{[a-z_]+\}$")
    without_pattern = autochain.solve(payload, None)
    chain_with = with_pattern["chains"][0]
    chain_without = without_pattern["chains"][0]
    assert chain_with["confidence"] == "verified"
    assert chain_with["score"] == 100
    assert chain_without["confidence"] == "flag-shaped"
    assert [s["id"] for s in chain_with["recipe"]] == [s["id"] for s in chain_without["recipe"]]


def test_solve_pattern_matches_a_non_brace_literal_value() -> None:
    payload = base64.b64encode(b"token-4421-ok")
    result = autochain.solve(payload, r"^token-\d+-ok$")
    assert result["chains"][0]["confidence"] == "verified"


@pytest.mark.parametrize("phrase", READABLE_PHRASES)
def test_score_marks_english_phrases_as_readable(phrase: str) -> None:
    result_score, label = autochain.score(phrase.encode(), None)
    assert label == "readable"
    assert result_score >= autochain.CHAIN_MIN_SCORE


@pytest.mark.parametrize("negative", UNREADABLE_NEGATIVES)
def test_score_marks_negative_fixtures_as_not_readable(negative: str) -> None:
    data = negative.encode() if isinstance(negative, str) else negative
    result_score, label = autochain.score(data, None)
    assert result_score < autochain.CHAIN_MIN_SCORE
    assert label != "readable"


def test_score_marks_a_crib_prefixed_flag_at_95() -> None:
    assert autochain.score(b"flag{xyz}", None) == (95, "flag-shaped")


def test_score_marks_a_non_crib_flag_shape_at_85() -> None:
    assert autochain.score(b"TESTCTF{synthetic_value}", None) == (85, "flag-shaped")


def test_score_rejects_xor_noise_that_coincidentally_contains_braces() -> None:
    payload = FLAG.encode()
    for _ in range(8):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    assert result["solved"] is False
    assert result["stopped"] == "depth"
    for chain in result["chains"]:
        assert "xor_k4" not in [s["id"] for s in chain["recipe"]]


@pytest.mark.parametrize("decode_id,sample", DECODE_ID_SAMPLES.items())
def test_decode_gate_fires_on_its_own_dedicated_sample(decode_id: str, sample: str) -> None:
    step = next(s for s in autochain.STEPS if s.id == decode_id)
    assert step.gate(sample) is True


def test_printable_text_ratio_of_empty_string_is_zero() -> None:
    assert autochain._printable_text_ratio("") == 0.0


def test_printable_ratio_of_empty_bytes_is_zero() -> None:
    assert autochain._printable_ratio(b"") == 0.0


def test_score_of_empty_bytes_is_zero_none() -> None:
    assert autochain.score(b"", None) == (0, "none")


def test_braille_gate_rejects_empty_text() -> None:
    assert autochain._braille_gate("") is False


def test_multitap_gate_rejects_a_token_with_mixed_digits() -> None:
    assert autochain._multitap_gate("22 33 23") is False
    assert autochain._multitap_gate("22 33 44") is True


def test_solve_short_circuits_when_the_root_is_already_solved() -> None:
    result = autochain.solve(b"flag{xyz}")
    assert result["solved"] is True
    assert result["stopped"] == "solved"
    assert result["stats"]["depth"] == 0


def test_english_prose_triggers_no_decode_gate() -> None:
    hits = [s.id for s in autochain.STEPS if s.kind == "decode" and s.gate(READABLE_PHRASES[0])]
    assert hits == []


def test_every_step_id_is_unique_and_every_tool_and_params_are_valid() -> None:
    ids = [step.id for step in autochain.STEPS]
    assert len(ids) == len(set(ids))
    for step in autochain.STEPS:
        tool = toolkit.get_tool(step.tool)
        raw = dict(step.params)
        if step.binary:
            raw[step.field] = b"sample data for validation"[: step.max_len].hex()
            raw[step.field + "_fmt"] = "hex"
        else:
            raw[step.field] = "sample text for validation purposes and nothing more than that"
        toolkit.validate(tool, raw)


def test_search_stops_at_the_node_limit_and_reports_it(monkeypatch) -> None:
    monkeypatch.setattr(autochain, "AUTO_MAX_NODES", 3)
    payload = FLAG.encode()
    for _ in range(4):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    assert result["solved"] is False
    assert result["stopped"] == "nodes"
    assert result["stats"]["nodes"] == 3


def test_search_honors_a_fake_clock_timeout() -> None:
    calls = {"n": 0}

    def fake_clock() -> float:
        calls["n"] += 1
        return 0.0 if calls["n"] == 1 else 1000.0

    result = autochain.solve(b"aGVsbG8gd29ybGQ=", clock=fake_clock)
    assert result["solved"] is False
    assert result["stopped"] == "timeout"


def test_search_still_solves_with_a_beam_of_one(monkeypatch) -> None:
    monkeypatch.setattr(autochain, "AUTO_BEAM", 1)
    payload = FLAG.encode()
    for _ in range(2):
        payload = base64.b64encode(payload)
    result = autochain.solve(payload)
    assert result["chains"][0]["flag"] == FLAG


def test_solve_rejects_empty_input() -> None:
    with pytest.raises(autochain.AutoChainError):
        autochain.solve(b"")


def test_solve_rejects_a_flag_pattern_over_the_character_cap() -> None:
    with pytest.raises(autochain.AutoChainError):
        autochain.solve(b"hello world", "a" * (autochain.MAX_PATTERN_CHARS + 1))


def test_search_notes_and_skips_an_oversized_unreadable_input() -> None:
    noise = _pseudo_bytes(42, 5000)
    printable_noise = bytes((b % 95) + 32 for b in noise)
    result = autochain.solve(printable_noise)
    assert result["solved"] is False
    assert result["stats"]["nodes"] <= autochain.AUTO_MAX_NODES
    assert len(result["notes"]) <= autochain.MAX_NOTES
    assert any("skipped" in note for note in result["notes"])


def test_search_truncates_a_long_readable_output() -> None:
    payload = (SENTENCE + " ").encode() * 200
    payload = payload[: 20 * 1024]
    result = autochain.solve(payload)
    chain = result["chains"][0]
    assert chain["truncated"] is True
    assert len(chain["output"]) == autochain.OUT_CHARS


_B64_ALPHABET_BYTES = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

_HOSTILE_INPUTS = [
    ("random_8kib", _pseudo_bytes(1, 8 * 1024)),
    ("random_64kib", _pseudo_bytes(2, 64 * 1024)),
    (
        "random_base64_alphabet_8kib",
        bytes(_B64_ALPHABET_BYTES[b % len(_B64_ALPHABET_BYTES)] for b in _pseudo_bytes(3, 8 * 1024)),
    ),
    ("sixtyfour_kib_of_a", b"A" * 64 * 1024),
    ("nul_bytes", b"\x00" * 1000),
    ("invalid_utf8", b"\xff\xfe\x00\x80" * 50),
    ("nested_percent25", b"%25" * 2000),
]


@pytest.mark.parametrize("name,data", _HOSTILE_INPUTS, ids=[item[0] for item in _HOSTILE_INPUTS])
def test_solve_never_raises_on_hostile_input_and_stays_bounded(name: str, data: bytes) -> None:
    result = autochain.solve(data)
    assert result["solved"] is False
    assert result["stats"]["nodes"] <= autochain.AUTO_MAX_NODES


def test_recipe_replay_via_toolkit_reproduces_the_chain_output() -> None:
    hex_text = FLAG.encode().hex()
    rotted = "".join(chr((ord(c) - 97 + 13) % 26 + 97) if c.islower() else c for c in hex_text)
    payload = base64.b64encode(rotted.encode())
    result = autochain.solve(payload)
    chain = result["chains"][0]
    assert chain["truncated"] is False
    replayed = _replay_recipe(payload, chain["recipe"])
    assert autochain._decode_full(replayed) == chain["output"]


def test_solve_raises_busy_when_the_lock_is_already_held() -> None:
    assert autochain._RUN.acquire(blocking=False)
    try:
        with pytest.raises(autochain.AutoChainBusy):
            autochain.solve(b"hello world")
    finally:
        autochain._RUN.release()


def test_solve_releases_the_lock_after_a_normal_run() -> None:
    autochain.solve(b"hello world")
    assert autochain._RUN.acquire(blocking=False)
    autochain._RUN.release()


def test_solve_releases_the_lock_after_an_error() -> None:
    with pytest.raises(autochain.AutoChainError):
        autochain.solve(b"")
    assert autochain._RUN.acquire(blocking=False)
    autochain._RUN.release()


def test_gate_regex_builders_stay_fast_on_adversarial_input() -> None:
    hostile = ("A" * 4000 + "=") * 4
    started = time.monotonic()
    for step in autochain.STEPS:
        step.gate(hostile)
    autochain.score(hostile.encode(), None)
    assert time.monotonic() - started < 1.0


def test_gate_and_score_stay_fast_on_a_wider_adversarial_corpus() -> None:
    hostile_samples = [
        ("A" * 4000 + "=") * 4,
        "1" * 20000,
        ("%25" * 3000),
        ("&#1234567;" * 1000),
        (r"A" * 4000),
        ("." * 4000 + "-" * 4000),
        ("12345 " * 4000),
        ("the " * 4000),
    ]
    started = time.monotonic()
    for hostile in hostile_samples:
        for step in autochain.STEPS:
            step.gate(hostile)
        autochain.score(hostile.encode(), None)
    assert time.monotonic() - started < 2.0


def test_index_crypto_auto_region_follows_the_theme_guard() -> None:
    import re as _re

    path = os.path.join(os.path.dirname(__file__), "..", "triage_web", "index.html")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("function cryptoAuto")
    end = text.index("async function onShowCrypto(")
    region = text[start:end]
    for token in ("//", "/*", "<!--", "aria-label"):
        assert token not in region
    assert not _re.search(r"#[0-9a-fA-F]{3,8}\b", region)
    assert "rgb(" not in region
    assert not _re.search(r"<(?:div|tr|td|th)\b[^<>]*\bonclick=", region)
    css_block = text[text.index("<style") : text.index("</style>")]
    classes_used = set(_re.findall(r'class="([^"]+)"', region))
    tokens = {tok for group in classes_used for tok in group.split()}
    for tok in tokens:
        assert _re.search(r"\." + _re.escape(tok) + r"[\s,{.:]", css_block), tok


def test_source_has_no_comment_or_docstring_tokens() -> None:
    import ast
    import tokenize

    base = os.path.join(os.path.dirname(__file__), "..")
    paths = [
        os.path.join(base, "triage_web", "crypto", "autochain.py"),
        os.path.join(base, "tests", "test_crypto_autochain.py"),
        os.path.join(base, "tests", "test_crypto_autochain_ui.py"),
    ]
    for path in paths:
        with open(path, "rb") as fh:
            for tok in tokenize.tokenize(fh.readline):
                assert tok.type != tokenize.COMMENT, (path, tok.line)
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assert ast.get_docstring(node) is None, path
