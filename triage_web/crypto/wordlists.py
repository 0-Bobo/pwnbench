from __future__ import annotations

import re
from functools import lru_cache

ENGLISH = """
the and for are but not you all any can had her was one our out day get has him his how man new now old see two way who boy
did its let put say she too use that with have this will your from they know want been good much some time very when come here
just like long make many more only over such take than them well were what word work year about after again also back because
before being below between both came could down each even every find first give going great hand help home into keep last life
little look made might most must name need never next only other over part people place right same should show small still
tell thing think three through under until water where which while world would write about above across against almost along
already always another around away bacon tasty simple rotor brute force forcing forced forces bruteforce bruteforcing shift
shifts cipher ciphers code codes crypto crack cracked decrypt decrypted encrypt encrypted flag key keys secret password hash
hashes hashing hacker hack hacking caesar vigenere rail fence xor base text plain message messages weak strong small large
prime primes modulus exponent number numbers cube root square random seed lock open door treasure hidden find found lost
winner win winning game games play player rock paper scissors python script server client network packet data file files
user users admin root login logged access token string strings bytes byte bit bits binary hex decimal letter letters word
words sentence sentences easy hard medium level challenge solve solved solution answer question this that these those there
their then than thus hello world welcome congratulations congrats good great nice well done try again maybe perhaps what
why who whom whose lazy quick brown fox jumps over dog apple banana cheese food eat eating drink coffee tea sugar salt pepper
cat mouse house tree river mountain sun moon star sky fire earth wind rain snow green blue red black white yellow orange
one two three four five six seven eight nine ten zero first second third fourth fifth time times
is it in on at as be by do he if me my no or up us we an to of so
""".split()

ITALIAN = """
non una uno che con per sono gli del dei della delle degli nel nella nelle dal dalla alle alla agli dello anche come dove
quando perch quindi sempre mai ogni tutto tutti tutta tutte molto poco poca poche pi meno solo ancora gi ora oggi ieri domani
casa cosa cose uomo donna bambino bambini ragazzo ragazza amico amica amici famiglia padre madre figlio figlia fratello
sorella giorno giorni notte sera mattina anno anni mese mesi tempo vita mondo citt paese strada acqua fuoco terra cielo sole
luna stella mare monte fiume albero fiore pane vino latte cibo mangiare bere dormire parlare dire fare andare venire vedere
sapere volere potere dovere stare essere avere usare usa usare usato usati chiave chiavi piccola piccole piccolo piccoli
grande grandi lunga lungo lunghe brevi breve corta corto forte forti debole deboli semplice semplici facile difficile
segreto segreta segreti messaggio messaggi testo parola parole lettera lettere numero numeri cifrario cifrare cifra cifrato
decifrare decifrato codice codici bandiera password sicurezza sicuro sicura attacco attacchi forza bruta primo primi numeri
modulo esponente cubo radice quadrato casuale seme porta aperta aperto chiusa chiuso tesoro nascosto trovare trovato perso
vincitore vincere gioco giochi giocare squadra sfida sfide soluzione risposta domanda bravo brava bene male buono buona
cattivo cattiva nuovo nuova nuovi vecchio vecchia ciao salve grazie prego scusa benvenuto benvenuti complimenti ancora
prova prove provare crittografia crittografico sistema sistemi rete reti dati file utente utenti accesso chiave pubblica
privata privato pubblico lavoro scuola libro libri carta penna gatto cane topo pesce uccello cavallo mucca pollo
uno due tre quattro cinque sei sette otto nove dieci zero primo secondo terzo
il lo la le un di da in su ma mi ne ci si se ti vi io tu lui lei noi voi loro
""".split()

ENGLISH_SET = frozenset(ENGLISH)
ITALIAN_SET = frozenset(ITALIAN)

TWO_LETTER = frozenset(
    {
        "is",
        "it",
        "in",
        "on",
        "at",
        "as",
        "be",
        "by",
        "do",
        "he",
        "if",
        "me",
        "my",
        "no",
        "or",
        "up",
        "us",
        "we",
        "an",
        "to",
        "of",
        "so",
    }
) | frozenset(
    {"il", "lo", "la", "le", "un", "di", "da", "su", "ma", "mi", "ne", "ci", "si", "se", "ti", "vi", "io", "tu"}
)

_TOKEN_RE = re.compile(r"[a-z]+")


@lru_cache(maxsize=1)
def vocabulary() -> frozenset[str]:
    words = {w for w in ENGLISH + ITALIAN if len(w) >= 3 or w in TWO_LETTER}
    return frozenset(words)


@lru_cache(maxsize=1)
def _longest() -> int:
    return max(len(w) for w in vocabulary())


def _token_cover(token: str, vocab: frozenset[str]) -> tuple[int, int]:
    n = len(token)
    best = [0] * (n + 1)
    count = [0] * (n + 1)
    longest = _longest()
    for i in range(n - 1, -1, -1):
        best[i], count[i] = best[i + 1], count[i + 1]
        for j in range(i + 2, min(n, i + longest) + 1):
            if token[i:j] in vocab:
                cand = best[j] + (j - i)
                if cand > best[i]:
                    best[i], count[i] = cand, count[j] + 1
    return best[0], count[0]


def segment(token: str) -> list[str]:
    vocab = vocabulary()
    longest = _longest()
    n = len(token)
    best = [0] * (n + 1)
    nxt = [1] * (n + 1)
    for i in range(n - 1, -1, -1):
        best[i] = best[i + 1]
        for j in range(i + 2, min(n, i + longest) + 1):
            if token[i:j] in vocab and best[j] + (j - i) > best[i]:
                best[i] = best[j] + (j - i)
                nxt[i] = j - i
    out: list[str] = []
    i = 0
    while i < n:
        out.append(token[i : i + nxt[i]])
        i += nxt[i]
    return out


def coverage(text: str) -> tuple[float, int]:
    vocab = vocabulary()
    letters = 0
    covered = 0
    words = 0
    for token in _TOKEN_RE.findall(text.lower()):
        letters += len(token)
        c, w = _token_cover(token, vocab)
        covered += c
        words += w
    if not letters:
        return 0.0, 0
    return covered / letters, words


def language_of(text: str) -> str:
    tokens = _TOKEN_RE.findall(text.lower())
    en = sum(1 for t in tokens if t in ENGLISH_SET)
    it = sum(1 for t in tokens if t in ITALIAN_SET)
    if en == it:
        return "unknown"
    return "english" if en > it else "italian"
