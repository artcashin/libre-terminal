"""Built-in filter for extreme slurs in Libre Chat.

A room message or direct message from another user that carries one of these words is dropped on arrival: never
stored, counted or shown. The owner's own messages are never filtered on their own computer. The word groups are
kept base64-encoded so the words do not sit in the source as plain text.

Matching works on a folded copy of the text: compatibility forms, accents, invisible characters and look-alike
letters (Cyrillic, Greek, enclosed and regional letters) become plain a-z and letters may repeat. Digit or symbol
swaps (1 for i, 3 for e) are undone only inside words of two or more letters that are not tickers or codes (letters
then digits) or long ids, so numbers, amounts, tickers and hashes (600k, 1994, NI26, a hex id) are left alone.
A word is caught:
  - anywhere inside a word for the unambiguous roots (STRONG), after removing the innocent words that contain them;
  - as the whole word, with an optional plural, for the short roots (WHOLE);
  - spelled out in single characters separated by spaces, dots or hyphens, for STRONG roots only (never across
    commas, slashes or $cashtags, so ticker lists never spell anything);
  - split over two or three words (a root broken by a space or two) only when the joined words are exactly one of
    the JOINED roots, so ordinary words that happen to meet (in 1994, Co on) never combine into a match.
Every pattern is a chain of distinct-letter groups and runs of one letter are cut to two before matching, so a
crafted message cannot make matching slow.
"""

import base64
import re
import unicodedata

VERSION = 1   # bump when the word groups change: stored history is checked again once

_STRONG = "bmlnZ2VyIG5pZ2dhIG5pZ2dhaCBuaWdndWggbmlnbGV0IGZhZ2dvdCBmYWdnaXQgd2V0YmFjayBqaWdhYm9vIHJhZ2hlYWQgdG93ZWxoZWFk"
_JOINED = "bmlnZ2VyIG5pZ2dhIG5pZ2dhaCBuaWdndWggbmlnbGV0IGZhZ2dvdCBmYWdnaXQ="
_WHOLE = ("bmlnIGZhZyBmYWdneSBraWtlIHNwaWMgZ29vayBiZWFuZXIgY2hpbmsgY29vbiBqYXAgcGFraSBkeWtlIHRyYW5ueSB0cmFubmllIHJl"
          "dGFyZCByZXRhcmRlZA==")
_INNOCENT = "c25pZ2dlciBuaWdnYXJk"

MAX_CHARS = 8000           # longer text is checked on its first MAX_CHARS characters (content is capped at 2000 bytes)
_CARD_TAG = "lt-card"
_PLURAL = r"(?:e?s+|z+)?"


def _words(b64: str) -> list[str]:
    return base64.b64decode(b64).decode("ascii").split()


def _root(word: str) -> str:
    """'coffee' -> 'c+o+f{2,}e{2,}': each run of one letter may repeat; a doubled letter needs at least two."""
    out, i = [], 0
    while i < len(word):
        j = i
        while j < len(word) and word[j] == word[i]:
            j += 1
        out.append(re.escape(word[i]) + ("+" if j - i == 1 else "{%d,}" % (j - i)))
        i = j
    return "".join(out)


def _alt(b64: str) -> str:
    return "(?:" + "|".join(_root(w) for w in sorted(_words(b64), key=len, reverse=True)) + ")"


_STRONG_RE = re.compile(_alt(_STRONG))
_JOINED_RE = re.compile(_alt(_JOINED) + _PLURAL)
_WHOLE_RE = re.compile(_alt(_WHOLE) + _PLURAL)
_INNOCENT_RE = re.compile(_alt(_INNOCENT))

# look-alike letters (both cases) -> a-z; applied before casefolding
_LOOKALIKE = {
    # Cyrillic
    "а": "a", "А": "a", "в": "b", "В": "b", "с": "c", "С": "c", "ԁ": "d", "е": "e", "Е": "e", "ё": "e", "Ё": "e",
    "ɡ": "g", "һ": "h", "Н": "h", "н": "h", "і": "i", "І": "i", "ї": "i", "Ї": "i", "ј": "j", "Ј": "j", "к": "k",
    "К": "k", "м": "m", "М": "m", "о": "o", "О": "o", "р": "p", "Р": "p", "ԛ": "q", "ѕ": "s", "Ѕ": "s", "т": "t",
    "Т": "t", "у": "y", "У": "y", "х": "x", "Х": "x", "ү": "y", "Ү": "y", "ԝ": "w", "Ԝ": "w",
    # Greek
    "α": "a", "Α": "a", "β": "b", "Β": "b", "ε": "e", "Ε": "e", "η": "n", "Η": "h", "ι": "i", "Ι": "i", "κ": "k",
    "Κ": "k", "μ": "u", "Μ": "m", "ν": "v", "Ν": "n", "ο": "o", "Ο": "o", "ρ": "p", "Ρ": "p", "τ": "t", "Τ": "t",
    "υ": "u", "Υ": "y", "χ": "x", "Χ": "x", "Ζ": "z", "γ": "y",
    # Latin variants NFKD leaves alone
    "ı": "i", "ɪ": "i", "ɢ": "g", "ʀ": "r", "ɴ": "n", "ᴇ": "e", "ᴏ": "o", "ᴀ": "a", "ᴋ": "k", "ꜰ": "f", "ʏ": "y",
    "ᴛ": "t", "ᴄ": "c", "ᴅ": "d", "ᴊ": "j", "ᴘ": "p", "ꜱ": "s", "ᴜ": "u", "ᴡ": "w", "ᴢ": "z", "ʜ": "h", "ʟ": "l",
    "ᴍ": "m", "ᴠ": "v", "ʙ": "b", "ø": "o", "Ø": "o", "đ": "d", "Đ": "d", "ł": "l", "Ł": "l", "ħ": "h",
}
for _base in (0x1F110, 0x1F130, 0x1F150, 0x1F170):   # parenthesized, squared, circled, negative squared letters
    for _i in range(26):
        _LOOKALIKE[chr(_base + _i)] = chr(97 + _i)
for _i in range(26):                                   # regional letters: spaced, so adjacent flags never form a word
    _LOOKALIKE[chr(0x1F1E6 + _i)] = chr(97 + _i) + " "
_LOOKALIKE_TABLE = str.maketrans(_LOOKALIKE)

_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t", "8": "b",
                             "9": "g", "@": "a", "$": "s", "!": "i", "|": "i"})
_TOKEN_RE = re.compile(r"[a-z0-9@$!|]+")
_EDGE = "@$!|"
_SPELL_GAP = re.compile(r"[\s.\-_*~'`·•]+")   # what may separate spelled-out letters or a split word
_CODE_RE = re.compile(r"[a-z]+[0-9]+")                   # tickers and codes: NI26, JAP225, x86
_NOT_AZ09 = re.compile(r"[^a-z0-9]")
_RUN3 = re.compile(r"([a-z])\1{2,}")
_LONG = 16                                               # longer tokens with digits are ids, keys or hashes


def _fold(text: str) -> str:
    t = unicodedata.normalize("NFKD", text[:MAX_CHARS])
    t = "".join(ch for ch in t if not unicodedata.category(ch).startswith("M") and unicodedata.category(ch) != "Cf")
    return t.translate(_LOOKALIKE_TABLE).casefold().translate(_LOOKALIKE_TABLE)


def _swap(raw: str) -> str:
    """Undo digit and symbol swaps only where they disguise a word: two or more letters, not a ticker or code
    (letters then digits) and not a long id or hash. Digits left as they are stay, so they never match."""
    letters = sum("a" <= c <= "z" for c in raw)
    has_digit = any("0" <= c <= "9" for c in raw)
    if letters < 2 or _CODE_RE.fullmatch(raw) or (has_digit and len(raw) > _LONG):
        return raw
    return raw.translate(_LEET_TABLE)


def _squeeze(s: str) -> str:
    """Letters and digits only, each run of one letter cut to two (no root needs more)."""
    return _RUN3.sub(r"\1\1", _NOT_AZ09.sub("", s))


def _strong(w: str) -> bool:
    return bool(w) and bool(_STRONG_RE.search(_INNOCENT_RE.sub("", w)))


def _tokens(text: str) -> list[tuple[str, str, bool]]:
    """-> [(raw token without edge symbols, its folded word, joins the previous token)]. A token joins the previous
    one only across spaces, dots, hyphens and the like, and never when it is a $cashtag."""
    folded = _fold(text)
    out, end = [], None
    for m in _TOKEN_RE.finditer(folded):
        raw = m.group(0)
        tag = raw.startswith("$")
        core = raw.strip(_EDGE)
        joins = end is not None and not tag and bool(_SPELL_GAP.fullmatch(folded[end:m.start()]))
        out.append((core, _squeeze(_swap(core)) if core else "", joins))
        end = None if tag else m.end()
    return out


def is_blocked(text) -> bool:
    """True when text carries a blocked slur (see the module docstring for what counts)."""
    if not isinstance(text, str) or not text:
        return False
    toks = _tokens(text)
    words = [w for _c, w, _j in toks]
    if any(_strong(w) or _WHOLE_RE.fullmatch(w) for w in words if w):
        return True
    # spelled out in single characters separated by spaces or dots: the unambiguous roots only
    run: list[str] = []
    for core, _w, joins in toks + [("", "", False)]:
        if len(core) == 1 and (joins or not run):
            run.append(core)
            continue
        if len(run) >= 3 and _strong(_squeeze(_swap("".join(run)))):
            return True
        run = [core] if len(core) == 1 else []
    # split over two or three adjacent words: exact joined roots only
    for i in range(len(toks)):
        joined = words[i]
        for k in (1, 2):
            if i + k >= len(toks) or not joined or not words[i + k] or not toks[i + k][2]:
                break
            joined += words[i + k]
            if _JOINED_RE.fullmatch(joined):
                return True
    return False


def is_blocked_event(ev: dict) -> bool:
    """A room message or DM rumor whose text, or a shared card's label (each part and the parts together, as the
    chat shows them), carries a blocked slur."""
    if not isinstance(ev, dict):
        return False
    if is_blocked(ev.get("content")):
        return True
    tags = ev.get("tags")
    if not isinstance(tags, list):
        return False
    for t in tags:
        if isinstance(t, list) and t and t[0] == _CARD_TAG:
            parts = [v for v in t[1:4] if isinstance(v, str)]
            if any(is_blocked(v) for v in parts) or is_blocked(" ".join(parts)):
                return True
    return False
