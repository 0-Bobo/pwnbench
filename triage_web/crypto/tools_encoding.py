from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import urllib.parse

from triage_web.crypto.toolkit import (
    ToolError,
    b_out,
    bool_p,
    bytes_p,
    choice_p,
    int_p,
    text_p,
    tool,
)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
B91 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'


def _tokens(text: str, radix: int) -> bytes:
    out = bytearray()
    for tok in text.split():
        try:
            value = int(tok, radix)
        except ValueError:
            raise ToolError(f"invalid base-{radix} token {tok[:20]!r}") from None
        if not 0 <= value <= 255:
            raise ToolError(f"token {tok[:20]!r} is not a byte value")
        out.append(value)
    return bytes(out)


def _enc_base2(d: bytes) -> str:
    return " ".join(f"{b:08b}" for b in d)


def _dec_base2(s: str) -> bytes:
    bits = re.sub(r"\s+", "", s)
    if len(bits) % 8 or set(bits) - {"0", "1"}:
        raise ToolError("binary input must be a multiple of 8 bits")
    return int(bits or "0", 2).to_bytes(len(bits) // 8, "big")


def _enc_base8(d: bytes) -> str:
    return " ".join(f"{b:03o}" for b in d)


def _dec_base8(s: str) -> bytes:
    return _tokens(s, 8)


def _enc_base10(d: bytes) -> str:
    return " ".join(str(b) for b in d)


def _dec_base10(s: str) -> bytes:
    return _tokens(s, 10)


def _enc_base16(d: bytes) -> str:
    return d.hex()


def _dec_base16(s: str) -> bytes:
    try:
        return bytes.fromhex(re.sub(r"(?i)0x|[\s:,-]", "", s))
    except ValueError:
        raise ToolError("invalid hexadecimal input") from None


def _b32_pad(s: str) -> str:
    s = re.sub(r"\s+", "", s).upper()
    return s + "=" * (-len(s) % 8)


def _enc_base32(d: bytes) -> str:
    return base64.b32encode(d).decode("ascii")


def _dec_base32(s: str) -> bytes:
    return base64.b32decode(_b32_pad(s))


def _enc_base32hex(d: bytes) -> str:
    return base64.b32hexencode(d).decode("ascii")


def _dec_base32hex(s: str) -> bytes:
    return base64.b32hexdecode(_b32_pad(s))


def _enc_base45(d: bytes) -> str:
    out = []
    for i in range(0, len(d) - 1, 2):
        n = d[i] * 256 + d[i + 1]
        out.append(B45[n % 45] + B45[n // 45 % 45] + B45[n // 2025])
    if len(d) % 2:
        out.append(B45[d[-1] % 45] + B45[d[-1] // 45])
    return "".join(out)


def _dec_base45(s: str) -> bytes:
    try:
        vals = [B45.index(c) for c in s.strip()]
    except ValueError:
        raise ToolError("invalid base45 character") from None
    out = bytearray()
    for i in range(0, len(vals) - 2, 3):
        n = vals[i] + vals[i + 1] * 45 + vals[i + 2] * 2025
        if n > 0xFFFF:
            raise ToolError("base45 triplet out of range")
        out += n.to_bytes(2, "big")
    rest = len(vals) % 3
    if rest == 1:
        raise ToolError("invalid base45 length")
    if rest == 2:
        n = vals[-2] + vals[-1] * 45
        if n > 0xFF:
            raise ToolError("base45 pair out of range")
        out.append(n)
    return bytes(out)


def _enc_alpha(d: bytes, alphabet: str) -> str:
    base = len(alphabet)
    n = int.from_bytes(d, "big")
    digits = []
    while n:
        n, r = divmod(n, base)
        digits.append(alphabet[r])
    lead = len(d) - len(d.lstrip(b"\0"))
    return alphabet[0] * lead + "".join(reversed(digits))


def _dec_alpha(s: str, alphabet: str) -> bytes:
    s = s.strip()
    base = len(alphabet)
    n = 0
    for c in s:
        i = alphabet.find(c)
        if i < 0:
            raise ToolError(f"character {c!r} is not in the alphabet")
        n = n * base + i
    lead = len(s) - len(s.lstrip(alphabet[0]))
    return b"\0" * lead + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")


def _enc_base58(d: bytes) -> str:
    return _enc_alpha(d, B58)


def _dec_base58(s: str) -> bytes:
    return _dec_alpha(s, B58)


def _enc_base62(d: bytes) -> str:
    return _enc_alpha(d, B62)


def _dec_base62(s: str) -> bytes:
    return _dec_alpha(s, B62)


def _enc_base64(d: bytes) -> str:
    return base64.b64encode(d).decode("ascii")


def _dec_base64(s: str) -> bytes:
    s = re.sub(r"\s+", "", s)
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)


def _enc_base64url(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).decode("ascii")


def _dec_base64url(s: str) -> bytes:
    s = re.sub(r"\s+", "", s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _enc_ascii85(d: bytes) -> str:
    return base64.a85encode(d).decode("ascii")


def _dec_ascii85(s: str) -> bytes:
    return base64.a85decode(s.strip())


def _enc_base85(d: bytes) -> str:
    return base64.b85encode(d).decode("ascii")


def _dec_base85(s: str) -> bytes:
    return base64.b85decode(s.strip())


def _enc_base91(d: bytes) -> str:
    out = []
    acc = nbits = 0
    for byte in d:
        acc |= byte << nbits
        nbits += 8
        if nbits > 13:
            v = acc & 8191
            if v > 88:
                acc >>= 13
                nbits -= 13
            else:
                v = acc & 16383
                acc >>= 14
                nbits -= 14
            out.append(B91[v % 91] + B91[v // 91])
    if nbits:
        out.append(B91[acc % 91])
        if nbits > 7 or acc > 90:
            out.append(B91[acc // 91])
    return "".join(out)


def _dec_base91(s: str) -> bytes:
    out = bytearray()
    acc = nbits = 0
    v = -1
    for c in s.strip():
        i = B91.find(c)
        if i < 0:
            raise ToolError(f"character {c!r} is not base91")
        if v < 0:
            v = i
            continue
        v += i * 91
        acc |= v << nbits
        nbits += 13 if (v & 8191) > 88 else 14
        while nbits > 7:
            out.append(acc & 255)
            acc >>= 8
            nbits -= 8
        v = -1
    if v >= 0:
        out.append((acc | v << nbits) & 255)
    return bytes(out)


SCHEMES = {
    "base2": (_enc_base2, _dec_base2),
    "base8": (_enc_base8, _dec_base8),
    "base10": (_enc_base10, _dec_base10),
    "base16": (_enc_base16, _dec_base16),
    "base32": (_enc_base32, _dec_base32),
    "base32hex": (_enc_base32hex, _dec_base32hex),
    "base45": (_enc_base45, _dec_base45),
    "base58": (_enc_base58, _dec_base58),
    "base62": (_enc_base62, _dec_base62),
    "base64": (_enc_base64, _dec_base64),
    "base64url": (_enc_base64url, _dec_base64url),
    "ascii85": (_enc_ascii85, _dec_ascii85),
    "base85": (_enc_base85, _dec_base85),
    "base91": (_enc_base91, _dec_base91),
}


@tool(
    "base_encode",
    "encoding",
    "Base-N encode",
    "Encode bytes as base 2/8/10/16/32/32hex/45/58/62/64/64url/85/91.",
    [bytes_p("data", "Data"), choice_p("scheme", "Scheme", list(SCHEMES), "base64")],
)
def base_encode(data: bytes, scheme: str) -> dict:
    return {"output": SCHEMES[scheme][0](data), "scheme": scheme}


@tool(
    "base_decode",
    "encoding",
    "Base-N decode",
    "Decode base 2/8/10/16/32/32hex/45/58/62/64/64url/85/91 text back to bytes.",
    [text_p("data", "Encoded text"), choice_p("scheme", "Scheme", list(SCHEMES), "base64")],
)
def base_decode(data: str, scheme: str) -> dict:
    try:
        raw = SCHEMES[scheme][1](data)
    except (ValueError, binascii.Error) as exc:
        if isinstance(exc, ToolError):
            raise
        raise ToolError(f"not valid {scheme} data: {exc}") from None
    return {**b_out(raw), "scheme": scheme}


@tool(
    "url_codec",
    "encoding",
    "URL encode / decode",
    "Percent-encode or decode text (UTF-8).",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"]), bool_p("plus", "Use + for spaces")],
)
def url_codec(text: str, mode: str, plus: bool) -> dict:
    if mode == "encode":
        out = urllib.parse.quote_plus(text) if plus else urllib.parse.quote(text, safe="")
    else:
        out = urllib.parse.unquote_plus(text) if plus else urllib.parse.unquote(text)
    return {"output": out}


@tool(
    "html_entities",
    "encoding",
    "HTML entities",
    "Escape or unescape HTML entities; numeric mode escapes every non-alphanumeric character.",
    [
        text_p("text", "Text"),
        choice_p("mode", "Mode", ["encode", "decode"]),
        bool_p("numeric", "Numeric entities (encode)"),
    ],
)
def html_entities(text: str, mode: str, numeric: bool) -> dict:
    if mode == "decode":
        return {"output": html.unescape(text)}
    if numeric:
        return {"output": "".join(c if c.isascii() and c.isalnum() else f"&#{ord(c)};" for c in text)}
    return {"output": html.escape(text, quote=True)}


_UNICODE_STYLES = ("\\uXXXX", "U+XXXX", "\\x", "&#N;")


def _uni_enc(c: str, style: str) -> str:
    n = ord(c)
    if style == "U+XXXX":
        return f"U+{n:04X}"
    if style == "&#N;":
        return f"&#{n};"
    if style == "\\x" and n < 256:
        return f"\\x{n:02x}"
    if n > 0xFFFF:
        n -= 0x10000
        return f"\\u{0xD800 + (n >> 10):04x}\\u{0xDC00 + (n & 0x3FF):04x}"
    return f"\\u{n:04x}"


@tool(
    "unicode_escape",
    "encoding",
    "Unicode escapes",
    "Convert text to and from \\uXXXX, U+XXXX, \\xNN and &#N; escapes.",
    [
        text_p("text", "Text"),
        choice_p("mode", "Mode", ["encode", "decode"]),
        choice_p("style", "Style", list(_UNICODE_STYLES)),
    ],
)
def unicode_escape(text: str, mode: str, style: str) -> dict:
    if mode == "encode":
        return {
            "output": "".join(c if c == "\n" or (c.isascii() and c.isprintable()) else _uni_enc(c, style) for c in text)
        }
    text = re.sub(r"U\+([0-9A-Fa-f]{4,6})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"&#(\d{1,7});", lambda m: chr(int(m.group(1))) if int(m.group(1)) < 0x110000 else "?", text)
    text = re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), text)
    return {"output": text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")}


@tool(
    "punycode",
    "encoding",
    "Punycode",
    "Encode or decode Punycode (RFC 3492, label content only).",
    [text_p("text", "Text", multiline=False), choice_p("mode", "Mode", ["encode", "decode"])],
)
def punycode(text: str, mode: str) -> dict:
    try:
        if mode == "encode":
            return {"output": codecs.encode(text, "punycode").decode("ascii")}
        return {"output": codecs.decode(text.encode("ascii"), "punycode")}
    except (UnicodeError, ValueError):
        raise ToolError("invalid punycode input") from None


MORSE = {
    "A": ".-",
    "B": "-...",
    "C": "-.-.",
    "D": "-..",
    "E": ".",
    "F": "..-.",
    "G": "--.",
    "H": "....",
    "I": "..",
    "J": ".---",
    "K": "-.-",
    "L": ".-..",
    "M": "--",
    "N": "-.",
    "O": "---",
    "P": ".--.",
    "Q": "--.-",
    "R": ".-.",
    "S": "...",
    "T": "-",
    "U": "..-",
    "V": "...-",
    "W": ".--",
    "X": "-..-",
    "Y": "-.--",
    "Z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
    ".": ".-.-.-",
    ",": "--..--",
    "?": "..--..",
    "'": ".----.",
    "!": "-.-.--",
    "/": "-..-.",
    "(": "-.--.",
    ")": "-.--.-",
    "&": ".-...",
    ":": "---...",
    ";": "-.-.-.",
    "=": "-...-",
    "+": ".-.-.",
    "-": "-....-",
    "_": "..--.-",
    '"': ".-..-.",
    "$": "...-..-",
    "@": ".--.-.",
}
MORSE_REV = {v: k for k, v in MORSE.items()}


@tool(
    "morse",
    "encoding",
    "Morse code",
    "ITU Morse. Letters separated by a space, words by ' / '.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def morse(text: str, mode: str) -> dict:
    if mode == "encode":
        words = []
        for word in text.upper().split():
            try:
                words.append(" ".join(MORSE[c] for c in word))
            except KeyError as exc:
                raise ToolError(f"character {exc.args[0]!r} has no Morse code") from None
        return {"output": " / ".join(words)}
    words = re.split(r"\s*[/|]\s*|\s{3,}", text.strip())
    return {"output": " ".join("".join(MORSE_REV.get(sym, "?") for sym in w.split()) for w in words if w.strip())}


BRAILLE_LETTERS = dict(zip("abcdefghijklmnopqrstuvwxyz", "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵", strict=True))
BRAILLE_PUNCT = {" ": "⠀", ".": "⠲", ",": "⠂", ";": "⠆", ":": "⠒", "!": "⠖", "?": "⠦", "'": "⠄", "-": "⠤"}
BRAILLE_DIGITS = dict(zip("1234567890", "abcdefghij", strict=True))
BRAILLE_NUMBER = "⠼"
BRAILLE_REV = {v: k for k, v in {**BRAILLE_LETTERS, **BRAILLE_PUNCT}.items()}


@tool(
    "braille",
    "encoding",
    "Braille (grade 1)",
    "Unicode Braille cells for letters, digits (number sign) and basic punctuation.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def braille(text: str, mode: str) -> dict:
    out = []
    if mode == "encode":
        in_number = False
        for c in text.lower():
            if c in BRAILLE_DIGITS:
                if not in_number:
                    out.append(BRAILLE_NUMBER)
                    in_number = True
                out.append(BRAILLE_LETTERS[BRAILLE_DIGITS[c]])
                continue
            in_number = False
            cell = BRAILLE_LETTERS.get(c) or BRAILLE_PUNCT.get(c)
            if cell is None:
                raise ToolError(f"character {c!r} has no braille cell")
            out.append(cell)
        return {"output": "".join(out)}
    in_number = False
    rev_digit = {v: k for k, v in BRAILLE_DIGITS.items()}
    for c in text:
        if c == BRAILLE_NUMBER:
            in_number = True
            continue
        ch = BRAILLE_REV.get(c, "?")
        if in_number and ch in rev_digit:
            out.append(rev_digit[ch])
            continue
        in_number = False
        out.append(ch)
    return {"output": "".join(out)}


BACON_26 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
BACON_24 = "ABCDEFGHIKLMNOPQRSTUWXYZ"


@tool(
    "bacon",
    "encoding",
    "Bacon cipher",
    "Baconian cipher with the 24-letter (I=J, U=V) or 26-letter alphabet; groups of five A/B.",
    [
        text_p("text", "Text"),
        choice_p("mode", "Mode", ["encode", "decode"]),
        choice_p("variant", "Alphabet", ["26", "24"]),
    ],
)
def bacon(text: str, mode: str, variant: str) -> dict:
    alpha = BACON_26 if variant == "26" else BACON_24
    if mode == "encode":
        groups = []
        for c in text.upper():
            if not c.isalpha() or not c.isascii():
                continue
            if variant == "24":
                c = {"J": "I", "V": "U"}.get(c, c)
            groups.append(f"{alpha.index(c):05b}".replace("0", "A").replace("1", "B"))
        return {"output": " ".join(groups)}
    letters = re.sub(r"[^ABab01]", "", text).upper().replace("0", "A").replace("1", "B")
    if len(letters) % 5:
        raise ToolError("Bacon input must be a multiple of five A/B symbols")
    out = []
    for i in range(0, len(letters), 5):
        idx = int(letters[i : i + 5].replace("A", "0").replace("B", "1"), 2)
        out.append(alpha[idx] if idx < len(alpha) else "?")
    return {"output": "".join(out)}


TAP_SQUARE = "ABCDEFGHIJLMNOPQRSTUVWXYZ"


@tool(
    "tap_code",
    "encoding",
    "Tap code",
    "5x5 tap code (K merged into C). Dots style: 'row cols' per letter, ' | ' between letters, ' / ' between words.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def tap_code(text: str, mode: str) -> dict:
    if mode == "encode":
        words = []
        for word in text.upper().replace("K", "C").split():
            letters = []
            for c in word:
                if c not in TAP_SQUARE:
                    raise ToolError(f"character {c!r} cannot be tap-coded")
                r, col = divmod(TAP_SQUARE.index(c), 5)
                letters.append("." * (r + 1) + " " + "." * (col + 1))
            words.append(" | ".join(letters))
        return {"output": " / ".join(words)}
    words = []
    for word in text.split("/"):
        coords: list[tuple[int, int]] = []
        if re.fullmatch(r"[\s1-5]+", word):
            digits = re.sub(r"\s+", "", word)
            if len(digits) % 2:
                raise ToolError("odd number of tap digits")
            coords = [(int(digits[i]), int(digits[i + 1])) for i in range(0, len(digits), 2)]
        else:
            for tok in (t for t in word.split("|") if t.strip()):
                m = re.fullmatch(r"\s*(\.{1,5})\s+(\.{1,5})\s*", tok)
                if not m:
                    raise ToolError(f"bad tap token {tok.strip()[:20]!r}")
                coords.append((len(m.group(1)), len(m.group(2))))
        words.append("".join(TAP_SQUARE[(r - 1) * 5 + c - 1] for r, c in coords))
    return {"output": " ".join(w for w in words if w)}


NATO = dict(
    zip(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "Alfa Bravo Charlie Delta Echo Foxtrot Golf Hotel India Juliett Kilo Lima Mike November Oscar Papa Quebec Romeo "
        "Sierra Tango Uniform Victor Whiskey Xray Yankee Zulu Zero One Two Three Four Five Six Seven Eight Nine".split(),
        strict=True,
    )
)
NATO_REV = {v.upper(): k for k, v in NATO.items()} | {"ALPHA": "A", "JULIET": "J"}


@tool(
    "nato",
    "encoding",
    "NATO phonetic alphabet",
    "Spell text with the NATO alphabet or read it back.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def nato(text: str, mode: str) -> dict:
    if mode == "encode":
        words = []
        for word in text.upper().split():
            try:
                words.append(" ".join(NATO[c] for c in word))
            except KeyError as exc:
                raise ToolError(f"character {exc.args[0]!r} is not in the NATO alphabet") from None
        return {"output": " / ".join(words)}
    out = []
    for tok in re.split(r"\s+", text.strip()):
        if tok == "/":
            out.append(" ")
        elif tok:
            out.append(NATO_REV.get(tok.upper(), "?"))
    return {"output": "".join(out)}


@tool(
    "a1z26",
    "encoding",
    "A1Z26",
    "Letters to positions 1-26 and back.",
    [
        text_p("text", "Text"),
        choice_p("mode", "Mode", ["encode", "decode"]),
        text_p("sep", "Separator", "-", False, False),
    ],
)
def a1z26(text: str, mode: str, sep: str) -> dict:
    sep = sep or "-"
    if mode == "encode":
        words = []
        for word in text.upper().split():
            words.append(sep.join(str(ord(c) - 64) for c in word if "A" <= c <= "Z"))
        return {"output": " ".join(w for w in words if w)}
    words = []
    for word in text.split():
        nums = [t for t in re.split(r"[^0-9]+", word) if t]
        words.append("".join(chr(64 + int(n)) if 1 <= int(n) <= 26 else "?" for n in nums))
    return {"output": " ".join(words)}


MULTITAP = {
    "A": "2",
    "B": "22",
    "C": "222",
    "D": "3",
    "E": "33",
    "F": "333",
    "G": "4",
    "H": "44",
    "I": "444",
    "J": "5",
    "K": "55",
    "L": "555",
    "M": "6",
    "N": "66",
    "O": "666",
    "P": "7",
    "Q": "77",
    "R": "777",
    "S": "7777",
    "T": "8",
    "U": "88",
    "V": "888",
    "W": "9",
    "X": "99",
    "Y": "999",
    "Z": "9999",
    " ": "0",
}
MULTITAP_REV = {v: k for k, v in MULTITAP.items()}


@tool(
    "multitap",
    "encoding",
    "Phone keypad (multi-tap)",
    "Classic SMS multi-tap; letters separated by spaces, 0 is a space.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def multitap(text: str, mode: str) -> dict:
    if mode == "encode":
        try:
            return {"output": " ".join(MULTITAP[c] for c in text.upper())}
        except KeyError as exc:
            raise ToolError(f"character {exc.args[0]!r} is not on the keypad") from None
    return {"output": "".join(MULTITAP_REV.get(t, "?") for t in text.split())}


_LTRS = {
    1: "E",
    3: "A",
    4: " ",
    5: "S",
    6: "I",
    7: "U",
    9: "D",
    10: "R",
    11: "J",
    12: "N",
    13: "F",
    14: "C",
    15: "K",
    16: "T",
    17: "Z",
    18: "L",
    19: "W",
    20: "H",
    21: "Y",
    22: "P",
    23: "Q",
    24: "O",
    25: "B",
    26: "G",
    28: "M",
    29: "X",
    30: "V",
}
_FIGS = {
    1: "3",
    3: "-",
    4: " ",
    5: "'",
    6: "8",
    7: "7",
    9: "$",
    10: "4",
    12: ",",
    13: "!",
    14: ":",
    15: "(",
    16: "5",
    17: '"',
    18: ")",
    19: "2",
    20: "#",
    21: "6",
    22: "0",
    23: "1",
    24: "9",
    25: "?",
    26: "&",
    28: ".",
    29: "/",
    30: ";",
}
_LTRS_REV = {v: k for k, v in _LTRS.items()}
_FIGS_REV = {v: k for k, v in _FIGS.items() if v != " "}


@tool(
    "baudot",
    "encoding",
    "Baudot / ITA2",
    "5-bit ITA2 teleprinter code with LTRS/FIGS shifts, as space-separated bit groups.",
    [text_p("text", "Text"), choice_p("mode", "Mode", ["encode", "decode"])],
)
def baudot(text: str, mode: str) -> dict:
    if mode == "encode":
        codes: list[int] = []
        shift = "L"
        for c in text.upper():
            if c == " ":
                codes.append(4)
            elif c in _LTRS_REV:
                if shift != "L":
                    codes.append(31)
                    shift = "L"
                codes.append(_LTRS_REV[c])
            elif c in _FIGS_REV:
                if shift != "F":
                    codes.append(27)
                    shift = "F"
                codes.append(_FIGS_REV[c])
            else:
                raise ToolError(f"character {c!r} is not in ITA2")
        return {"output": " ".join(f"{n:05b}" for n in codes)}
    out = []
    shift = "L"
    for tok in text.split():
        if len(tok) != 5 or set(tok) - {"0", "1"}:
            raise ToolError(f"bad ITA2 group {tok[:10]!r}")
        n = int(tok, 2)
        if n == 31:
            shift = "L"
        elif n == 27:
            shift = "F"
        else:
            out.append((_LTRS if shift == "L" else _FIGS).get(n, "?"))
    return {"output": "".join(out)}


_ROMAN = (
    (1000, "M"),
    (900, "CM"),
    (500, "D"),
    (400, "CD"),
    (100, "C"),
    (90, "XC"),
    (50, "L"),
    (40, "XL"),
    (10, "X"),
    (9, "IX"),
    (5, "V"),
    (4, "IV"),
    (1, "I"),
)


@tool(
    "roman",
    "encoding",
    "Roman numerals",
    "Integers 1-3999 to Roman numerals and back.",
    [text_p("text", "Number or numeral", multiline=False), choice_p("mode", "Mode", ["encode", "decode"])],
)
def roman(text: str, mode: str) -> dict:
    text = text.strip()
    if mode == "encode":
        if not text.isdigit() or not 1 <= int(text) <= 3999:
            raise ToolError("enter an integer from 1 to 3999")
        n = int(text)
        out = []
        for value, sym in _ROMAN:
            while n >= value:
                out.append(sym)
                n -= value
        return {"output": "".join(out)}
    s = text.upper()
    pos = 0
    total = 0
    for value, sym in _ROMAN:
        while s.startswith(sym, pos):
            total += value
            pos += len(sym)
    if not s or pos != len(s):
        raise ToolError("not a canonical Roman numeral")
    return {"output": str(total)}


@tool(
    "text_transform",
    "encoding",
    "Text utilities",
    "Reverse, case-swap, strip, regroup or reverse words.",
    [
        text_p("text", "Text"),
        choice_p(
            "op",
            "Operation",
            ["reverse", "reverse_words", "upper", "lower", "swapcase", "strip_spaces", "letters_only", "group"],
        ),
        int_p("size", "Group size", 5, 1, 1000),
    ],
)
def text_transform(text: str, op: str, size: int) -> dict:
    if op == "reverse":
        out = text[::-1]
    elif op == "reverse_words":
        out = " ".join(text.split()[::-1])
    elif op == "upper":
        out = text.upper()
    elif op == "lower":
        out = text.lower()
    elif op == "swapcase":
        out = text.swapcase()
    elif op == "strip_spaces":
        out = re.sub(r"\s+", "", text)
    elif op == "letters_only":
        out = re.sub(r"[^A-Za-z]", "", text)
    else:
        flat = re.sub(r"\s+", "", text)
        out = " ".join(flat[i : i + size] for i in range(0, len(flat), size))
    return {"output": out}
