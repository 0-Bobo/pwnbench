from __future__ import annotations

import functools
import itertools
import math
import operator
import re

from triage_web.crypto import shapes, wordlists
from triage_web.crypto.classify import ChallengeView
from triage_web.crypto.strategies import _XOR_TABLES, result_row
from triage_web.crypto.textstats import ENGLISH_FREQ, TOP_BIGRAMS
from triage_web.crypto.tools_hashes import digest

LANGUAGE_ACCEPT = 0.7
BACON_ACCEPT = 0.8
VIGENERE_CRIB_MAX_KEYLEN = 16
VIGENERE_CRIB_MAX_UNKNOWN = 2
VIGENERE_ACCEPT = 0.9
PROGRESSIVE_STEPS = (-1, 1, -2, 2, -3, 3)
HASH_SHORT_MAX_LEN = 3
HASH_CANDIDATE_BUDGET = 1_000_000
HASH_ALGORITHMS = {
    32: ("md5", "md4", "ntlm"),
    40: ("sha1", "ripemd160"),
    56: ("sha224", "sha3_224"),
    64: ("sha256", "sha3_256", "blake2s"),
    96: ("sha384", "sha3_384"),
    128: ("sha512", "sha3_512", "blake2b"),
}
XOR_PREFIXES = (b"flag{", b"FLAG{", b"ctf{", b"CTF{", b"picoCTF{", b"HTB{")
XOR_MAX_CIPHER_BYTES = 4096
XOR_MIN_CIPHER_BYTES = 10
_HEX_CIPHER_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){10,4096}(?![0-9A-Za-z])")
XOR_TAILS = (b"}", b"}\n", b"}\r\n", b"\n", b"")
XOR_MAX_KEY_LENGTH = 32
XOR_MIN_COLUMN_DEPTH = 5
XOR_RELIABLE_DEPTH = 10
XOR_MIN_EVIDENCE = 24.0
XOR_BEAM_WIDTH = 24
XOR_COLUMN_CHOICES = 10
XOR_MAX_CANDIDATES = 5
XOR_WORK_BUDGET = 600_000
XOR_ALPHABET = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-!? .,:@+=/#$%&*()[]"
XOR_STATUS_ORDER = ("recovered", "ranked", "thin", "budget", "none")
PRINTABLE_CHARS = tuple(chr(c) for c in range(32, 127))
PRINTABLE = (*PRINTABLE_CHARS, chr(10), chr(9))
BACON_ALPHABETS = {"26": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "24": "ABCDEFGHIKLMNOPQRSTUWXYZ"}


def _text(view: ChallengeView) -> str:
    return view.data.decode("latin-1", errors="replace")


def _flag_of(plain: str) -> str:
    return shapes.extract_flag(plain) or plain


def _letters(text: str) -> list[int]:
    return [ord(c) - 97 for c in text.lower() if "a" <= c <= "z"]


def _render(text: str, shifts: list[int]) -> str:
    out = []
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr(base + (ord(ch) - base - shifts[i]) % 26))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def _xor_prior(byte: int) -> float:
    if byte not in XOR_ALPHABET:
        return -30.0
    char = chr(byte)
    if char.isalpha():
        return math.log(ENGLISH_FREQ[ord(char.lower()) - 97] / 100 * (0.8 if char.islower() else 0.06))
    if char == "_":
        return math.log(0.12)
    if char in "013457":
        return math.log(0.012)
    return math.log(0.01 if char == " " else 0.003)


_XOR_LOG_PRIOR = [_xor_prior(byte) for byte in range(256)]
_XOR_MEAN_PRIOR = sum(_XOR_LOG_PRIOR[byte] for byte in XOR_ALPHABET) / len(XOR_ALPHABET)
_XOR_BIGRAMS = frozenset(pair.lower() for pair in TOP_BIGRAMS)
_XOR_LEET = str.maketrans("013457_", "oieast ")


def _xor_ciphers(view: ChallengeView) -> list[bytes]:
    if view.decoded:
        found = [view.decoded]
    else:
        runs = [match.group(0) for match in _HEX_CIPHER_RE.finditer(_text(view))]
        found = [bytes.fromhex(run) for run in runs if not run.isdigit() and not run.isalpha()]
        binary = any(byte > 126 or byte < 9 for byte in view.data[:XOR_MAX_CIPHER_BYTES])
        if not found and binary:
            found = [view.data]
    return [cipher for cipher in found[:4] if XOR_MIN_CIPHER_BYTES <= len(cipher) <= XOR_MAX_CIPHER_BYTES]


def _xor_decrypt(cipher: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[i % len(key)] for i, byte in enumerate(cipher))


def _xor_known_slots(cipher: bytes, length: int, fixed: list[tuple[int, bytes]]) -> dict[int, int] | None:
    known: dict[int, int] = {}
    for offset, plain in fixed:
        if offset < 0 or offset + len(plain) > len(cipher):
            return None
        for position, byte in enumerate(plain, offset):
            value = cipher[position] ^ byte
            if known.setdefault(position % length, value) != value:
                return None
    return known


def _xor_survivors(cipher: bytes, length: int, slot: int, memo: dict) -> list[int]:
    if (length, slot) not in memo:
        column = cipher[slot::length]
        memo[length, slot] = [
            key for key in range(256) if not column.translate(_XOR_TABLES[key]).translate(None, XOR_ALPHABET)
        ]
    return memo[length, slot]


def _xor_beam(cipher: bytes, length: int, known: dict[int, int], free: list[int], memo: dict) -> list[bytes]:
    states: list[tuple[float, dict[int, int]]] = [(0.0, known)]
    for slot in free:
        column = cipher[slot::length]
        choices = sorted(
            (
                (sum(_XOR_LOG_PRIOR[byte] for byte in column.translate(_XOR_TABLES[key])), key)
                for key in _xor_survivors(cipher, length, slot, memo)
            ),
            reverse=True,
        )[:XOR_COLUMN_CHOICES]
        grown = [(score + gain, {**chosen, slot: key}) for score, chosen in states for gain, key in choices]
        states = sorted(grown, key=operator.itemgetter(0), reverse=True)[:XOR_BEAM_WIDTH]
    return [bytes(chosen[slot] for slot in range(length)) for _, chosen in states]


def _xor_hypothesis(cipher: bytes, length: int, fixed: list[tuple[int, bytes]], memo: dict) -> dict | None:
    known = _xor_known_slots(cipher, length, fixed)
    if known is None:
        return None
    exempt = {position for offset, plain in fixed for position in range(offset, offset + len(plain))}
    evidence = 0.0
    for slot, value in known.items():
        for position in range(slot, len(cipher), length):
            if position in exempt:
                continue
            byte = cipher[position] ^ value
            if byte not in XOR_ALPHABET:
                return None
            evidence += _XOR_LOG_PRIOR[byte] - _XOR_MEAN_PRIOR
    if evidence < XOR_MIN_EVIDENCE:
        return None
    free = [slot for slot in range(length) if slot not in known]
    depths = [len(range(slot, len(cipher), length)) for slot in free]
    hit = {
        "length": length,
        "free": len(free),
        "min_depth": min(depths, default=0),
        "max_depth": max(depths, default=0),
        "bits": 0.0,
        "plains": {},
        "partial": b"",
    }
    if depths and min(depths) < XOR_MIN_COLUMN_DEPTH:
        hit["partial"] = bytes(
            byte ^ known[i % length] if i % length in known else ord("?") for i, byte in enumerate(cipher)
        )
        return hit
    choices = [len(_xor_survivors(cipher, length, slot, memo)) for slot in free]
    if 0 in choices:
        return None
    hit["bits"] = sum(math.log2(count) for count in choices)
    hit["plains"] = {_xor_decrypt(cipher, key): key for key in _xor_beam(cipher, length, known, free, memo)}
    return hit


def _xor_plain_score(body: bytes) -> float:
    text = body.decode("latin-1").lower()
    bigrams = sum(text[i : i + 2] in _XOR_BIGRAMS for i in range(len(text) - 1))
    words = wordlists.coverage(text.translate(_XOR_LEET))[0]
    return sum(_XOR_LOG_PRIOR[byte] for byte in body) + 1.5 * bigrams + 2.0 * words * len(body)


def _xor_decide(hits: list[dict]) -> dict:
    merged = {plain: (key, hit) for hit in hits for plain, key in hit["plains"].items()}

    def score(plain: bytes) -> float:
        hit = merged[plain][1]
        return _xor_plain_score(plain[len(hit["prefix"]) : len(plain) - len(hit["tail"])])

    ordered = sorted(merged, key=score, reverse=True)
    best = merged[ordered[0]][1] if ordered else hits[0]
    if not ordered:
        status = "thin"
    elif len(merged) == 1 and best["free"] == 0 and all(hit["plains"] for hit in hits):
        status = "recovered"
    else:
        status = "ranked"
    candidates = [(plain, merged[plain][0]) for plain in ordered[:XOR_MAX_CANDIDATES]]
    return {**best, "status": status, "candidates": candidates}


def _xor_search(cipher: bytes, prefixes: tuple[bytes, ...], crib: bytes, budget: int) -> tuple[dict, int]:
    spent = 0
    memo: dict = {}
    offsets = range(len(cipher) - len(crib) + 1) if crib else (None,)
    for length in range(1, min(XOR_MAX_KEY_LENGTH, len(cipher) - 1) + 1):
        hits: list[dict] = []
        for tail in XOR_TAILS:
            for prefix, offset in itertools.product(prefixes, offsets):
                if spent >= budget:
                    return {"status": "budget", "length": length}, spent
                spent += 1
                fixed = [(0, prefix), (len(cipher) - len(tail), tail)]
                if offset is not None:
                    fixed.append((offset, crib))
                hit = _xor_hypothesis(cipher, length, fixed, memo)
                if hit:
                    hits.append({**hit, "prefix": prefix, "tail": tail, "offset": offset})
            if hits:
                return _xor_decide(hits), spent
    return {"status": "none"}, spent


def _xor_inputs(view: ChallengeView) -> tuple[tuple[bytes, ...], tuple[bytes, ...], bytes]:
    prefixes = (view.flag_prefix.encode("ascii"),) if view.flag_prefix else XOR_PREFIXES
    return tuple(_xor_ciphers(view)), prefixes, view.crib.encode("ascii")


@functools.lru_cache(maxsize=8)
def _xor_outcome(ciphers: tuple[bytes, ...], prefixes: tuple[bytes, ...], crib: bytes) -> dict:
    best = {"status": "none"}
    remaining = XOR_WORK_BUDGET
    for cipher in ciphers:
        outcome, spent = _xor_search(cipher, prefixes, crib, remaining)
        remaining -= spent
        if XOR_STATUS_ORDER.index(outcome["status"]) < XOR_STATUS_ORDER.index(best["status"]):
            best = outcome
    return best


def score_xor_known_prefix(view: ChallengeView) -> tuple[int, str] | None:
    if view.triples or view.int_list:
        return None
    return {
        "recovered": (85, "a repeating XOR key follows from the flag prefix and closing brace"),
        "ranked": (75, "a repeating XOR key fits the flag prefix, with some key bytes left to ranking"),
        "thin": (55, "a repeating XOR key fits the flag prefix, but the ciphertext is short for it"),
    }.get(_xor_outcome(*_xor_inputs(view))["status"])


def attack_xor_known_prefix(data: bytes, view: ChallengeView, caps: dict) -> dict:
    outcome = _xor_outcome(*_xor_inputs(view))
    status = outcome["status"]
    if status == "none":
        detail = (
            f"no repeating key of up to {XOR_MAX_KEY_LENGTH} bytes puts the known prefix and closing "
            f"into text made of the {len(XOR_ALPHABET)}-character flag alphabet"
        )
        if view.crib:
            detail += f" while placing the crib {view.crib!r} anywhere"
        return result_row("xor_known_prefix", False, detail)
    if status == "budget":
        detail = f"search budget of {XOR_WORK_BUDGET} hypotheses ran out at key length {outcome['length']}"
        return result_row("xor_known_prefix", False, detail, params={"stopped_at_key_length": outcome["length"]})
    length, free = outcome["length"], outcome["free"]
    params = {
        "key_length": length,
        "prefix": outcome["prefix"].decode("ascii"),
        "closing": outcome["tail"].decode("ascii"),
        "crib_offset": outcome["offset"],
    }
    if status == "recovered":
        plain, key = outcome["candidates"][0]
        detail = f"repeating {length}-byte key recovered: known plaintext fixes every key byte"
        flag = plain.rstrip(b"\r\n").decode("ascii")
        return result_row("xor_known_prefix", True, detail, flag=flag, params={"key_hex": key.hex(), **params})
    depths = f"column depth {outcome['min_depth']} to {outcome['max_depth']}"
    params.update(free_key_bytes=free, min_depth=outcome["min_depth"], max_depth=outcome["max_depth"])
    if status == "thin":
        detail = (
            f"{free} of {length} key bytes are not fixed and some are used fewer than {XOR_MIN_COLUMN_DEPTH} "
            f"times ({depths}); a byte used once is a one-time pad, so nothing is ranked"
        )
        params["partial"] = outcome["partial"].decode("ascii")
        return result_row("xor_known_prefix", False, detail, params=params)
    detail = (
        f"ranked, not recovered: {free} of {length} key bytes are not fixed by known plaintext ({depths}); "
        f"candidates are ordered by language inside the {len(XOR_ALPHABET)}-character flag alphabet"
    )
    if outcome["min_depth"] < XOR_RELIABLE_DEPTH:
        detail += f"; below {XOR_RELIABLE_DEPTH} uses per key byte the true text is often missing from the list"
    params.update(
        ambiguity_bits=round(outcome["bits"], 1),
        candidates=[plain.decode("ascii") for plain, _ in outcome["candidates"]],
        candidate_keys=[key.hex() for _, key in outcome["candidates"]],
    )
    return result_row("xor_known_prefix", False, detail, params=params)


def score_rsa_per_char(view: ChallengeView) -> tuple[int, str] | None:
    if view.int_list and view.ints.get("n", 0) > 255 and view.ints.get("e", 0) > 1:
        return 90, "a list of ciphertexts under one public key: encrypt every byte and look each one up"
    return None


def attack_rsa_per_char(data: bytes, view: ChallengeView, caps: dict) -> dict:
    if score_rsa_per_char(view) is None:
        return result_row("rsa_per_char", False, "needs n, e and a list of ciphertexts")
    n, e = view.ints["n"], view.ints["e"]
    table = {pow(byte, e, n): byte for byte in range(256)}
    missing = sum(value not in table for value in view.int_list)
    if missing:
        detail = f"{missing} of {len(view.int_list)} values are not an encrypted single byte"
        return result_row("rsa_per_char", False, detail)
    plain = bytes(table[value] for value in view.int_list).decode("latin-1")
    detail = f"recovered {len(plain)} characters by encrypting all 256 bytes"
    return result_row("rsa_per_char", True, detail, flag=_flag_of(plain))


def _crib_gate(view: ChallengeView) -> tuple[str, list[str]] | None:
    shape = shapes.crib_shape(_text(view))
    if shape is None or shapes.is_plain_crib(shape[0]):
        return None
    cribs = shapes.crib_candidates(shape[0])
    if not cribs:
        return None
    return shape[0], cribs


def score_bacon(view: ChallengeView) -> tuple[int, str] | None:
    compact = shapes.bacon_compact(_text(view))
    if compact is None:
        return None
    return (
        94,
        f"{len(compact)} A/B symbols in {len(compact) // 5} groups of five - Bacon, 24/26-letter and inverted variants ranked by word coverage",
    )


def _bacon_decode(compact: str, alphabet: str, invert: bool) -> str:
    bits = compact.translate(str.maketrans("AB", "BA")) if invert else compact
    out = []
    for i in range(0, len(bits), 5):
        idx = int(bits[i : i + 5].replace("A", "0").replace("B", "1"), 2)
        out.append(alphabet[idx] if idx < len(alphabet) else "?")
    return "".join(out)


def attack_bacon(data: bytes, view: ChallengeView, caps: dict) -> dict:
    compact = shapes.bacon_compact(_text(view))
    if compact is None:
        return result_row("bacon", False, "input is not an A/B-only string of whole five-symbol groups")
    best: tuple[float, int, str, str, bool] | None = None
    for name, alphabet in BACON_ALPHABETS.items():
        for invert in (False, True):
            plain = _bacon_decode(compact, alphabet, invert).lower()
            cover, words = wordlists.coverage(plain)
            if "?" in plain:
                cover = 0.0
            cand = (cover, words, plain, name, invert)
            if best is None or cand[:2] > best[:2]:
                best = cand
    assert best is not None
    cover, words, plain, name, invert = best
    if cover < BACON_ACCEPT or words < 2:
        return result_row(
            "bacon",
            False,
            f"no 24/26-letter or inverted decoding reached {BACON_ACCEPT:.0%} dictionary coverage (best {cover:.0%})",
        )
    spaced = " ".join(wordlists.segment(plain))
    return result_row(
        "bacon",
        True,
        f"{name}-letter alphabet{', A/B inverted' if invert else ''}; dictionary coverage {cover:.0%} ({wordlists.language_of(spaced)})",
        flag=f"flag{{{plain}}}",
        params={"alphabet": name, "inverted": invert, "message": plain, "words": spaced, "coverage": round(cover, 3)},
    )


def score_vigenere_crib(view: ChallengeView) -> tuple[int, str] | None:
    gate = _crib_gate(view)
    if gate is None:
        return None
    return (
        92,
        f"flag-shaped ciphertext '{gate[0]}{{...}}' - known-plaintext crib on the prefix, key period extended, language scored",
    )


def _fill_unknown(letters: list[int], key: list[int | None], text: str) -> list[int]:
    klen = len(key)
    resolved = [0 if k is None else k for k in key]
    unknown = [j for j, k in enumerate(key) if k is None]
    for _ in range(2):
        for j in unknown:
            best_k, best_score = 0, -1.0
            for k in range(26):
                resolved[j] = k
                plain = _render(text, [resolved[i % klen] for i in range(len(letters))])
                score = wordlists.coverage(plain)[0]
                if score > best_score:
                    best_k, best_score = k, score
            resolved[j] = best_k
    return resolved


def attack_vigenere_crib(data: bytes, view: ChallengeView, caps: dict) -> dict:
    gate = _crib_gate(view)
    if gate is None:
        return result_row("vigenere_crib", False, "no 'XXXX{...}' flag shape with a known prefix crib")
    cribs = gate[1]
    text = _text(view)
    letters = _letters(text)
    best: tuple[float, int, str, list[int], str] | None = None
    for crib in cribs:
        fragment = [(letters[i] - (ord(crib[i]) - 97)) % 26 for i in range(len(crib))]
        for klen in range(1, min(VIGENERE_CRIB_MAX_KEYLEN, len(letters)) + 1):
            key: list[int | None] = [None] * klen
            consistent = True
            for i, k in enumerate(fragment):
                j = i % klen
                if key[j] is None:
                    key[j] = k
                elif key[j] != k:
                    consistent = False
                    break
            if not consistent or key.count(None) > VIGENERE_CRIB_MAX_UNKNOWN:
                continue
            resolved = _fill_unknown(letters, key, text)
            plain = _render(text, [resolved[i % klen] for i in range(len(letters))])
            cover, words = wordlists.coverage(plain)
            cand = (cover, -klen, crib, resolved, plain)
            if words >= 2 and (best is None or cand[:2] > best[:2]):
                best = cand
    if best is None or best[0] < VIGENERE_ACCEPT:
        shown = 0.0 if best is None else best[0]
        return result_row(
            "vigenere_crib",
            False,
            f"no crib-consistent key period up to {VIGENERE_CRIB_MAX_KEYLEN} gave {VIGENERE_ACCEPT:.0%} dictionary coverage (best {shown:.0%})",
        )
    cover, neg_klen, crib, resolved, plain = best
    klen = -neg_klen
    key_text = "".join(chr(65 + k) for k in resolved)
    return result_row(
        "vigenere_crib",
        True,
        f"crib '{crib}' fixed {min(len(crib), klen)} of {klen} key letters; dictionary coverage {cover:.0%} ({wordlists.language_of(plain)})",
        flag=_flag_of(plain),
        params={"key": key_text, "keylen": klen, "crib": crib, "coverage": round(cover, 3), "plaintext": plain},
    )


def score_progressive_caesar(view: ChallengeView) -> tuple[int, str] | None:
    gate = _crib_gate(view)
    if gate is None:
        return None
    return (
        90,
        f"flag-shaped ciphertext '{gate[0]}{{...}}' - running-shift Caesar (start shift and step brute) with prefix crib",
    )


def attack_progressive_caesar(data: bytes, view: ChallengeView, caps: dict) -> dict:
    gate = _crib_gate(view)
    if gate is None:
        return result_row("progressive_caesar", False, "no 'XXXX{...}' flag shape with a known prefix crib")
    text = _text(view)
    letters = _letters(text)
    best: tuple[float, int, int, str, str, str] | None = None
    for crib in gate[1]:
        for step in PROGRESSIVE_STEPS:
            for start in range(26):
                shifts = [(start + step * i) % 26 for i in range(len(letters))]
                if any((letters[i] - shifts[i]) % 26 != ord(crib[i]) - 97 for i in range(len(crib))):
                    continue
                plain = _render(text, shifts)
                cover, words = wordlists.coverage(plain)
                cand = (cover, words, start, crib, plain, str(step))
                if best is None or cand[:2] > best[:2]:
                    best = cand
    if best is None:
        return result_row(
            "progressive_caesar", False, "no (start shift, step) in the brute set reproduces the prefix crib"
        )
    cover, words, start, crib, plain, step = best
    if cover < LANGUAGE_ACCEPT:
        return result_row(
            "progressive_caesar",
            False,
            f"crib matched but dictionary coverage {cover:.0%} is under {LANGUAGE_ACCEPT:.0%}",
        )
    return result_row(
        "progressive_caesar",
        True,
        f"start shift {start}, step {step} per letter, crib '{crib}'; dictionary coverage {cover:.0%} ({wordlists.language_of(plain)})",
        flag=_flag_of(plain),
        params={"start": start, "step": int(step), "crib": crib, "coverage": round(cover, 3), "plaintext": plain},
    )


def score_hash_charmap(view: ChallengeView) -> tuple[int, str] | None:
    found = shapes.hash_lines(_text(view))
    if found is None:
        return None
    lines, width = found
    return (
        93,
        f"{len(lines)} hex digests of {width} characters ({len(set(lines))} distinct) - per-character hash inversion",
    )


def _short_candidates(budget: int):
    produced = 0
    for length in range(2, HASH_SHORT_MAX_LEN + 1):
        for combo in itertools.product(PRINTABLE_CHARS, repeat=length):
            if produced >= budget:
                return
            produced += 1
            yield "".join(combo)


def attack_hash_charmap(data: bytes, view: ChallengeView, caps: dict) -> dict:
    found = shapes.hash_lines(_text(view))
    if found is None:
        return result_row("hash_charmap", False, "input is not a list of equal-length hex digests")
    lines, width = found
    distinct = set(lines)
    best_algo = ""
    best_map: dict[str, str] = {}
    for algo in HASH_ALGORITHMS[width]:
        table = {digest(algo, c.encode()).hex(): c for c in PRINTABLE}
        mapping = {h: table[h] for h in distinct if h in table}
        if len(mapping) > len(best_map):
            best_algo, best_map = algo, mapping
    if not best_map:
        return result_row(
            "hash_charmap",
            False,
            f"no {'/'.join(HASH_ALGORITHMS[width])} digest of a single printable character matched the list",
        )
    pending = distinct - set(best_map)
    for cand in _short_candidates(HASH_CANDIDATE_BUDGET):
        if not pending:
            break
        h = digest(best_algo, cand.encode()).hex()
        if h in pending:
            best_map[h] = cand
            pending.discard(h)
    if pending:
        for word in sorted(wordlists.vocabulary()):
            for variant in (word, word.capitalize(), word.upper()):
                h = digest(best_algo, variant.encode()).hex()
                if h in pending:
                    best_map[h] = variant
                    pending.discard(h)
    plain = "".join(best_map.get(h, "?") for h in lines)
    params = {
        "algorithm": best_algo,
        "distinct": len(distinct),
        "resolved": len(distinct) - len(pending),
        "plaintext": plain,
    }
    if pending:
        return result_row(
            "hash_charmap",
            False,
            f"{best_algo}: inverted {len(distinct) - len(pending)} of {len(distinct)} distinct digests; the rest need a bigger budget",
            params=params,
        )
    return result_row(
        "hash_charmap",
        True,
        f"{best_algo}: all {len(distinct)} distinct digests inverted ({len(lines)} in order)",
        flag=_flag_of(plain),
        params=params,
    )
