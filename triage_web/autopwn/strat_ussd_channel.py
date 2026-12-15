"""SS7 USSD covert-channel replay strategy (pcap + APK/DEX pair).

Ports the validated offline solver for the SMD-CC "whispers" challenge (pack
``scripts/whispers/solve_whispers.py``) into an autopwn strategy. The APK
companion carries the 10x10 Polybius table (DEX const-string pool) and the
pcap companion carries SCTP/M3UA/MTP3/SCCP/TCAP-MAP frames whose MAP USSD
payloads (DCS 0x0f, GSM 03.38 7-bit) encode the app's protocol::

    *147*1*<key>#                            rekey frame: next session key in clear
    *147*2*<msgId>*<idx>*<total>*<payload>#  data frame: table digits, Vigenere'd

Honesty gates (never fabricate): the strategy only uses the transcribed
reference table after the DEX string pool matches its rows exactly (exact
MUTF-8 via dex_pool, so NUL filler cells compare equal), and only returns a
flag when the per-message brute force also re-encrypts byte-for-byte to the
captured payloads (round-trip verification). Anything missing fails the
attempt with a why-text instead of guessing.
"""

from __future__ import annotations

import itertools
import re
import struct
import time
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from triage_web.autopwn.attempt import Attempt
from triage_web.autopwn.dex_pool import dex_strings
from triage_web.autopwn.runner import extract_flags
from triage_web.pcap_codecs import gsm7_unpack

if TYPE_CHECKING:
    from triage_web.autopwn.registry import RunCtx, StaticView

# ---------------------------------------------------------------- Cipher ---
# it.smd26.whispers.Cipher.ALPHABET_TABLE, transcribed 1:1 from the pack's
# classes.dex <clinit>. '\x00' cells are fillers no typeable char maps to.
TABLE: tuple[str, ...] = (
    "+?:t2m>7H6",
    "zok-\x00sxg45",
    "\x00_U<'q/0J9",
    "X8I]c\\aK.f",
    "^;n| \x00ePRr",
    'ZS#{&yE!i"',
    "`=$pBLdlAM",
    "3)u@~O[T}w",
    "bQY,h%jW\x00G",
    "\n*1D(vNCFV",
)

assert len(TABLE) == 10 and all(len(r) == 10 for r in TABLE)


def table_verified(strings: list[str]) -> bool:
    """Gate: every reference row must appear verbatim in the DEX pool.
    Exact MUTF-8 keeps NUL filler cells distinct, so the 10 exact strings
    are a strong APK fingerprint (the pool may hold other 10-char strings)."""
    return set(TABLE).issubset(strings)


def decrypt(digits: str, key: str) -> str:
    """Cipher.encrypt inverse: p = (c - k[i mod len(key)]) mod 10."""
    return "".join(chr((ord(c) - 48 - (ord(key[i % len(key)]) - 48)) % 10 + 48) for i, c in enumerate(digits))


def encrypt(digits: str, key: str) -> str:
    """Cipher.encrypt: c = (p + k[i mod len(key)]) mod 10."""
    return "".join(chr((ord(c) - 48 + (ord(key[i % len(key)]) - 48)) % 10 + 48) for i, c in enumerate(digits))


def encode_char(ch: str) -> str:
    """Cipher.coordinatesOf: (row, col) of ch in TABLE, as 2 digits."""
    for r, row in enumerate(TABLE):
        c = row.find(ch)
        if c >= 0:
            return f"{r}{c}"
    raise ValueError(f"character {ch!r} not in table")


def decode_pairs(digits: str) -> str:
    """Cipher.encode inverse: every 2 digits (r,c) -> TABLE[r][c]."""
    return "".join(TABLE[int(digits[i])][int(digits[i + 1])] for i in range(0, len(digits), 2))


def text_score(text: str) -> int:
    """Plausibility: letters/digits/common punctuation good, NUL cells bad."""
    return sum(1 for c in text if c.isalnum() or c in " ',.-!?;:()\"") - 4 * text.count("\x00")


# ------------------------------------------------------------- GSM 03.38 ---
def gsm7_text(octets: bytes) -> str:
    """pcap_codecs.gsm7_unpack plus the reference solver's control-char strip."""
    return "".join(c for c in gsm7_unpack(octets) if ord(c) >= 0x20)


# ------------------------------------------------------------------ SS7 ----
def sctp_chunks(payload: bytes):
    i = 0
    while i + 4 <= len(payload):
        ctype = payload[i]
        length = struct.unpack(">H", payload[i + 2 : i + 4])[0]
        if length < 4 or i + length > len(payload):
            return
        yield ctype, payload[i + 4 : i + length]
        i += length + ((-length) % 4)


def m3ua_pdata(msg: bytes) -> bytes | None:
    """M3UA Transfer (class 1, type 1) -> MTP3 protocol-data bytes."""
    if len(msg) < 12 or msg[2] != 1 or msg[3] != 1:
        return None
    mlen = struct.unpack(">I", msg[4:8])[0]
    body = msg[8 : 8 + mlen - 8]
    i = 0
    while i + 4 <= len(body):
        tag, ln = struct.unpack(">HH", body[i : i + 4])
        if ln < 4 or i + ln > len(body):
            return None
        if tag == 0x0210:  # Protocol Data
            return body[i + 4 : i + ln][8:]  # skip OPC/DPC/SI/NI/MP/SLS
        i += ln + ((-ln) % 4)
    return None


def walk_ber(buf: bytes):
    i = 0
    while i < len(buf):
        try:
            tag = buf[i]
            i += 1
            if tag & 0x1F == 0x1F:  # multi-byte tag: skip continuations + low byte
                while i < len(buf) and buf[i] & 0x80:
                    i += 1
                i += 1
            ln = buf[i]
            i += 1
            if ln & 0x80:
                nb = ln & 0x7F
                ln = int.from_bytes(buf[i : i + nb], "big")
                i += nb
            if ln > len(buf) - i:
                return
            yield tag, buf[i : i + ln]
            i += ln
        except IndexError:
            return


def rec_fields(buf: bytes) -> list[tuple[int, bytes]]:
    res: list[tuple[int, bytes]] = []
    for tag, val in walk_ber(buf):
        res += rec_fields(val) if tag & 0x20 else [(tag, val)]
    return res


def ussd_from_fields(fields: list[tuple[int, bytes]]) -> bytes | None:
    """USSD-Arg/Res shape: SEQUENCE { dcs OCTET STRING(0x0f), string OCTET STRING }."""
    for j, (t, v) in enumerate(fields):
        if t == 0x04 and len(v) == 1 and v[0] == 0x0F:
            if j + 1 < len(fields) and fields[j + 1][0] == 0x04 and len(fields[j + 1][1]) >= 2:
                return fields[j + 1][1]
            return None
    return None


def extract_ussd_events(pcap_path: str) -> list[tuple[float, int, str, str]]:
    """-> [(ts, pkt_idx, src_ip, ussd_string)] for every MAP USSD (DCS 0x0f)."""
    blob = Path(pcap_path).read_bytes()
    off, pkts = 24, []
    while off + 16 <= len(blob):
        ts_s, ts_us, incl, _ = struct.unpack("<IIII", blob[off : off + 16])
        pkts.append((ts_s + ts_us / 1e6, blob[off + 16 : off + 16 + incl]))
        off += 16 + incl

    events: list[tuple[float, int, str, str]] = []
    for idx, (ts, pkt) in enumerate(pkts, 1):
        if len(pkt) < 34 or pkt[23] != 132:  # IPv4 proto SCTP only
            continue
        ihl = (pkt[14] & 0xF) * 4
        sctp = pkt[14 + ihl :]
        src = ".".join(map(str, pkt[26:30]))
        for ctype, chunk in sctp_chunks(sctp[12:]):
            if ctype != 0 or len(chunk) < 12:  # DATA chunks only
                continue
            mtp3 = m3ua_pdata(chunk[12:])
            if mtp3 is None:
                continue
            tstart = next((s for s in range(len(mtp3)) if mtp3[s] in (0x62, 0x64, 0x65, 0x67, 0x69)), None)
            if tstart is None:
                continue
            ussd = ussd_from_fields(rec_fields(mtp3[tstart:]))
            if ussd is not None:
                events.append((ts, idx, src, gsm7_text(ussd)))
    return events


# --------------------------------------------------------- protocol replay --
PHONE = {"10.42.11.21": "SIM-A", "10.42.12.22": "SIM-B"}
SERVICE_CODE, CMD_REKEY, CMD_DATA = "147", "1", "2"


def parse_protocol(
    events: list[tuple[float, int, str, str]],
) -> tuple[dict[str, list[tuple[float, int, str]]], dict[str, list[tuple[float, int, str, int, int, str]]]]:
    rekeys: dict[str, list[tuple[float, int, str]]] = defaultdict(list)
    data: dict[str, list[tuple[float, int, str, int, int, str]]] = defaultdict(list)
    for ts, pidx, ip, s in events:
        ph = PHONE.get(ip, ip)
        if not s.startswith(f"*{SERVICE_CODE}*"):
            continue
        body = s[len(f"*{SERVICE_CODE}*") :]
        if body.startswith(f"{CMD_REKEY}*"):  # rekey frame
            key = body[2:].split("#")[0]
            rekeys[ph].append((ts, pidx, key))
        elif body.startswith(f"{CMD_DATA}*"):  # data frame
            msgid, cidx, total, payload = body[2:].split("*", 3)
            payload = payload.split("#")[0]
            data[ph].append((ts, pidx, msgid, int(cidx), int(total), payload))
    return rekeys, data


def solve_messages(
    rekeys: dict[str, list[tuple[float, int, str]]],
    data: dict[str, list[tuple[float, int, str, int, int, str]]],
) -> tuple[dict[tuple[str, str], dict[int, str]], list[tuple[str, str, tuple[str, ...], str]]]:
    """Reference brute force: score every observed key against every chunk of a
    message; ties prefer the send-time key (physical replay is the truth)."""
    all_keys = sorted({k for v in rekeys.values() for _, _, k in v})
    msgs: dict[tuple[str, str], dict[int, str]] = defaultdict(dict)
    for ph, lst in data.items():
        for _, _, msgid, cidx, _total, payload in lst:
            msgs[(ph, msgid)][cidx] = payload

    recovered: list[tuple[str, str, tuple[str, ...], str]] = []
    for (ph, msgid), chunks in msgs.items():
        total = max(chunks)
        order: dict[int, str] = {}
        for i in range(1, total + 1):
            ts_i = next((ts for ts, _, m, c, _, _ in data[ph] if m == msgid and c == i), None)
            cand = [k for ts, _, k in rekeys[ph] if ts_i is None or ts <= ts_i]
            order[i] = (cand[-1] if cand else all_keys[0]) if cand else (all_keys[0] if all_keys else "")
        best = None
        for combo in itertools.product(all_keys, repeat=total):
            text = "".join(
                decode_pairs(decrypt(chunks[i], combo[i - 1])) if i in chunks else "\x01" for i in range(1, total + 1)
            )
            sc = text_score(text)
            sendtime = tuple(order[i] for i in range(1, total + 1))
            tie = 1 if combo == sendtime else 0
            if best is None or (sc, tie) > (best[0], best[3]):
                best = (sc, combo, text, tie)
        if best is None:
            continue
        sc, combo, text, _ = best
        recovered.append((ph, msgid, combo, text))
    return msgs, recovered


def roundtrip_ok(
    msgs: dict[tuple[str, str], dict[int, str]],
    recovered: list[tuple[str, str, tuple[str, ...], str]],
) -> bool:
    """Cross-verify: re-encrypt every recovered message byte-for-byte."""
    for ph, msgid, combo, text in recovered:
        chunks = msgs[(ph, msgid)]
        try:
            digits = "".join(encode_char(c) for c in text)
        except ValueError:
            return False
        pos = 0
        for i in sorted(chunks):
            n = len(chunks[i])
            if encrypt(digits[pos : pos + n], combo[i - 1]) != chunks[i]:
                return False
            pos += n
    return bool(recovered)


# ------------------------------------------------------------------ flag ---
_SMDCC_RE = re.compile(r"SMDCC\{[^}\r\n]{1,160}\}")


def pick_flag(texts: list[str], flag_pattern: str | None = None) -> str | None:
    """Standard flag oracle (extract_flags defaults + the user's pattern) with
    SMDCC-shaped candidates preferred."""
    seen: list[str] = []
    for text in texts:
        for f in extract_flags(text, flag_pattern):
            if f not in seen:
                seen.append(f)
    smdcc = [f for f in seen if _SMDCC_RE.fullmatch(f)]
    return smdcc[0] if smdcc else (seen[0] if seen else None)


# ---------------------------------------------------------------- result ---
@dataclass
class UssdChannelResult:
    ok: bool
    flag: str | None = None
    messages: list[tuple[str, str, tuple[str, ...], str]] = field(default_factory=list)
    reason: str = ""
    events: int = 0
    keys: list[str] = field(default_factory=list)
    table_source: str = ""
    roundtrip: bool = False


def read_dex_bytes(path: str) -> tuple[bytes | None, str]:
    """Raw DEX bytes, or the first classes*.dex member of a zip/APK.
    Returns (None, why) instead of raising: the why-text surfaces in attempts."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError as exc:
        return None, f"{path}: unreadable ({exc})"
    if head == b"dex\n":
        return Path(path).read_bytes(), Path(path).name
    if head != b"PK\x03\x04":
        return None, f"{path}: not a DEX image or zip/APK (magic {head!r})"
    try:
        with zipfile.ZipFile(path) as zf:
            members = sorted(n for n in zf.namelist() if re.fullmatch(r"classes\d*\.dex", n))
            if not members:
                return None, f"{path}: zip has no classes*.dex member"
            return zf.read(members[0]), members[0]
    except zipfile.BadZipFile as exc:
        return None, f"{path}: bad zip ({exc})"


def solve_ussd_channel(pcap_path: str, companion_path: str, *, flag_pattern: str | None = None) -> UssdChannelResult:
    dex_bytes, dex_src = read_dex_bytes(companion_path)
    if dex_bytes is None:
        return UssdChannelResult(False, reason=f"no DEX available: {dex_src}")
    strings = dex_strings(dex_bytes)
    if not table_verified(strings):
        missing = len(set(TABLE) - set(strings))
        return UssdChannelResult(
            False,
            reason=(
                f"Polybius table rows not found in {dex_src} string pool: "
                f"{missing} of the 10 ALPHABET_TABLE rows missing"
            ),
        )

    events = extract_ussd_events(pcap_path)
    if not events:
        return UssdChannelResult(False, reason="pcap has no MAP USSD frames (DCS 0x0f over SCTP/M3UA)")
    rekeys, data = parse_protocol(events)
    if not data:
        return UssdChannelResult(
            False, reason=f"pcap has {len(events)} USSD frames but no *{SERVICE_CODE}* data frames", events=len(events)
        )
    keys = sorted({k for v in rekeys.values() for _, _, k in v})

    msgs, recovered = solve_messages(rekeys, data)
    rt = roundtrip_ok(msgs, recovered)
    texts = [t for _, _, _, t in recovered]
    flag = pick_flag(texts, flag_pattern)

    summary = (
        f"replayed {len(recovered)} messages over {len(keys)} session key(s) from {dex_src}; "
        f"round-trip re-encryption {'PASS' if rt else 'FAIL'}"
    )
    if flag is None:
        return UssdChannelResult(
            False,
            messages=recovered,
            reason=summary + "; no flag-pattern string decoded",
            events=len(events),
            keys=keys,
            table_source=dex_src,
            roundtrip=rt,
        )
    if not rt:
        return UssdChannelResult(
            False,
            flag=flag,
            messages=recovered,
            reason=summary + " (flag unverified)",
            events=len(events),
            keys=keys,
            table_source=dex_src,
            roundtrip=rt,
        )
    return UssdChannelResult(
        True,
        flag=flag,
        messages=recovered,
        reason=summary,
        events=len(events),
        keys=keys,
        table_source=dex_src,
        roundtrip=True,
    )


# --------------------------------------------------------- score/run glue ---
# Modest score: cheap offline decode with no dynamic analysis. Slots just under
# the emulation family (emulate 55, triton 46/58, angr 45/60, vm_lift 47, vm 88)
# and above brute (30).
_USSD_SCORE = 44

PCAP_MAGICS = (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")


def _head(path: str, n: int = 4) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def is_pcap(path: str) -> bool:
    return _head(path) in PCAP_MAGICS


def _path_values(companions: dict[str, object]) -> list[str]:
    """Companion values are heterogeneous (path strings plus structured
    entries such as the libdirs list); only path strings are file candidates."""
    return [v for v in companions.values() if isinstance(v, str)]


def dex_candidate(path: str) -> bool:
    """Cheap plan-time check: raw DEX magic or zip (APK) magic. The run does
    the honest verification (classes*.dex sentinel + table rows)."""
    head = _head(path)
    return head == b"dex\n" or head == b"PK\x03\x04"


def plan_score(view: StaticView) -> tuple[int, str] | None:
    """(score, why) when the target/companions pair a pcap with an APK/DEX."""
    target_pcap = bool(view.path) and is_pcap(view.path)
    target_dex = bool(view.path) and dex_candidate(view.path)
    paths = _path_values(view.companions)
    comp_pcap = [p for p in paths if is_pcap(p)]
    comp_dex = [p for p in paths if dex_candidate(p)]
    if target_pcap and comp_dex:
        return _USSD_SCORE, (
            f"pcap target with APK/DEX companion {Path(comp_dex[0]).name}: offline "
            "SS7 USSD covert-channel replay (below the emulation family)"
        )
    if target_dex and comp_pcap:
        return _USSD_SCORE, (
            f"APK/DEX target with pcap companion {Path(comp_pcap[0]).name}: offline "
            "SS7 USSD covert-channel replay (below the emulation family)"
        )
    return None


def run_ussd_channel(ctx: RunCtx) -> Attempt:
    started = time.monotonic()
    pcap = (
        ctx.path
        if ctx.path and is_pcap(ctx.path)
        else next((p for p in _path_values(ctx.companions) if is_pcap(p)), None)
    )
    dex = (
        ctx.path
        if ctx.path and dex_candidate(ctx.path)
        else next((p for p in _path_values(ctx.companions) if dex_candidate(p)), None)
    )
    if pcap is None or dex is None:
        return Attempt(
            "ussd_channel",
            False,
            round(time.monotonic() - started, 3),
            "need a pcap plus an APK/DEX (zip with classes*.dex) companion pair",
        )
    r = solve_ussd_channel(pcap, dex, flag_pattern=ctx.flag_pattern)
    if r.ok:
        return Attempt(
            "ussd_channel",
            True,
            round(time.monotonic() - started, 3),
            r.reason,
            r.flag,
            confidence="solved",
        )
    return Attempt("ussd_channel", False, round(time.monotonic() - started, 3), r.reason)
