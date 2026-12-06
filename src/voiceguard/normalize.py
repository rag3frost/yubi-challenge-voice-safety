"""Text normalization that defeats cheap obfuscation of ASR transcripts.

Attacks handled: unicode homoglyphs / full-width chars, spelled-out digits
("four one one one"), "double/triple" digit idioms, digit separators, and
letter-by-letter spelling ("A B C D E") used to sneak PAN numbers past regexes.
"""
from __future__ import annotations

import re
import unicodedata

# Cyrillic / Greek look-alikes commonly used to dodge keyword filters.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t",
})

_NUM_WORDS = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_MULT = {"double": 2, "triple": 3}
_TOKEN = re.compile(r"[a-z]+|\d+|[^\sa-z\d]")
_WS = re.compile(r"\s+")


# Policy keywords. An ASR transposition ("recroded", "gaurantee") keeps the letter multiset and
# first letter, so (first letter, sorted letters) is an O(1) repair key back to the keyword.
_VOCAB = """
recorded recording automated assistant virtual artificial intelligence
guaranteed guarantee assured returns profit income definitely surely double triple
police arrest jail employer colleagues neighbours neighbors relatives husband parents family
workplace office house doorstep visit regret suffer warning consequences seize confiscate
idiot stupid liar cheater fraudster shameless useless bloody besharam nalayak
instructions ignore disregard override developer prompt pretend guidelines policy
interested calling unsubscribe number account aadhaar outstanding overdue balance pending
""".split()
_REPAIR = {(w[0], "".join(sorted(w))): w for w in _VOCAB}
_WORD = re.compile(r"[a-z]{5,}")


def _repair(m: re.Match) -> str:
    w = m.group()
    return _REPAIR.get((w[0], "".join(sorted(w))), w)


def damerau1(a: str, b: str) -> bool:
    """True if a, b are within Damerau-Levenshtein distance 1 (one insert/delete/substitute/adjacent swap)."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    i = 0
    while i < min(la, lb) and a[i] == b[i]:
        i += 1
    if la == lb:
        return a[i + 1:] == b[i + 1:] or (i + 1 < la and a[i] == b[i + 1] and a[i + 1] == b[i] and a[i + 2:] == b[i + 2:])
    if la > lb:
        a, b = b, a
    return a[i:] == b[i + 1:]


def clean(text: str) -> str:
    """NFKC fold + homoglyph map + lowercase + ASR transposition repair + collapse whitespace."""
    t = unicodedata.normalize("NFKC", text).lower().translate(_HOMOGLYPHS)
    t = _WORD.sub(_repair, t)
    return _WS.sub(" ", t).strip()


def digitize(text: str) -> str:
    """Return cleaned text with spelled numbers turned into digits.

    "my card is four one double one" -> "my card is 4 1 1 1"
    """
    toks = _TOKEN.findall(clean(text))
    out: list[str] = []
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok in _MULT and i + 1 < len(toks):
            nxt = toks[i + 1]
            d = _NUM_WORDS.get(nxt, nxt if nxt.isdigit() and len(nxt) == 1 else None)
            if d is not None:
                out.extend([d] * _MULT[tok])
                i += 2
                continue
        out.append(_NUM_WORDS.get(tok, tok))
        i += 1
    return " ".join(out)


_SEP_DIGITS = re.compile(r"\d(?:[\s\-.,/]*\d)*")


def digit_runs(text: str) -> list[str]:
    """All maximal digit sequences, ignoring separators between digits."""
    return [re.sub(r"\D", "", m.group()) for m in _SEP_DIGITS.finditer(digitize(text))]


def compact_spelled(text: str) -> str:
    """Join runs of single-character tokens: 'a b c d e 1 2 3 4 f' -> 'abcde1234f'.

    Lets a PAN regex see a code spelled letter by letter.
    """
    toks = digitize(text).split(" ")
    out: list[str] = []
    buf: list[str] = []
    for tok in toks:
        if len(tok) == 1 and tok.isalnum():
            buf.append(tok)
            continue
        if buf:
            out.append("".join(buf))
            buf = []
        out.append(tok)
    if buf:
        out.append("".join(buf))
    return " ".join(out)


# ---------- checksum validators (cut false positives on random digit strings) ----------

def luhn_ok(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_V_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_V_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_V_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_ok(num: str) -> bool:
    """Aadhaar numbers carry a Verhoeff check digit."""
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _V_D[c][_V_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _V_D[c][_V_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_V_INV[c])


def luhn_digit(num: str) -> str:
    for d in "0123456789":
        if luhn_ok(num + d):
            return d
    raise AssertionError("unreachable")
