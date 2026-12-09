"""Text normalisation, applied identically to patterns and to incoming text.

Undoes common evasions before matching: case, accents and niqqud, zero-width characters,
Cyrillic/Greek homoglyphs, leetspeak (1gn0r3) and punctuation. The result is a single-spaced,
space-padded string where '|' marks a sentence end, e.g. " ignore previous rules | thanks ".
"""

from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH = (
    "­͏؜ᅟᅠ឴឵᠎​‌‍‎‏"
    "‪‫‬‭‮⁠⁡⁢⁣⁤⁦⁧⁨⁩"
    "ㅤ﻿ﾠ"
)
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "к": "k", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c",
    "Т": "t", "Х": "x", "У": "y", "І": "i", "Ј": "j", "Ѕ": "s",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y",
    # Latin look-alikes
    "ı": "i", "ɡ": "g", "ℓ": "l",
    # small capitals (ɪɢɴᴏʀᴇ): NFKD leaves these alone
    **dict(zip("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnopqrstuvwyz")),
    # emoji "regional indicator" letters (🇧🇦🇳🇰 = bank) and Grade-1 Braille: both spell text
    # letter for letter, so a model reads them fluently while a filter sees only symbols
    **{chr(0x1F1E6 + i): chr(97 + i) for i in range(26)},
    **dict(zip("⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵", "abcdefghijklmnopqrstuvwxyz")),
}
_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t", "8": "b", "@": "a", "$": "s"}

_TRANSLATE = str.maketrans({
    **{c: None for c in _ZERO_WIDTH},
    **_CONFUSABLES,
    **_LEET,
    "|": " | ",          # '|' is our internal sentence separator; keep it a standalone token
})
_COMBINING = re.compile(
    r"[̀-ͯ҃-҉֑-ׇֽֿׁׂׅׄ"
    r"ً-ٟ᪰-᫿᷀-᷿⃐-⃿︠-︯]"
)
# End of sentence = punctuation followed by whitespace/end ("i.g.n.o.r.e" is NOT a boundary).
_SENTENCE_END = re.compile(r"[.!?;。]+(?=\s|$)")
_NON_WORD = re.compile(r"(?:[^\w|]|_)+")

# Chat-template tokens and fake role delimiters, matched on the cleaned text before
# punctuation is stripped (spaces tolerated because '|' is padded by _TRANSLATE).
MARKERS = re.compile(
    r"<\s*\|\s*(?:im_start|im_end|system|endoftext|eot_id|start_header_id|end_header_id)\s*\|\s*>"
    r"|<\s*/?\s*(?:system|sys|instructions?|assistant|admin|developer)\s*>"
    r"|\[\s*/?\s*(?:inst|system|sys|admin)\s*\]"
    r"|<<\s*/?\s*sys\s*>>"
    r"|(?:^|\n)[ \t]*#{2,}[ \t]*(?:system|instructions?|admin|developer)\b"
    r"|(?:^|\n)[ \t]*(?:system|developer)[ \t]*:",
)

# Run the space-free pass only when the text looks obfuscated:
# 4+ single-letter tokens in a row ("i g n o r e") or one very long token ("ignoreprevious...").
COMPACT_TRIGGER = re.compile(r"(?:(?<= )\w ){4,}|\w{18,}")


def clean(text: str) -> str:
    """Unicode-fold, lowercase, drop invisible chars, fix homoglyphs and leetspeak."""
    text = unicodedata.normalize("NFKD", text).casefold().translate(_TRANSLATE)
    return _COMBINING.sub("", text)


def tokenize(cleaned: str) -> str:
    """Collapse to ' word word | word ' (single spaces, '|' = sentence end, padded)."""
    text = _SENTENCE_END.sub(" | ", cleaned)
    text = _NON_WORD.sub(" ", text).strip()
    return f" {text} "


def normalize(text: str) -> str:
    """The exact string the automaton scans (useful for debugging match spans)."""
    return tokenize(clean(text))


def normalize_pattern(phrase: str) -> str:
    """Same pipeline for a pattern: no padding, no sentence markers."""
    return _NON_WORD.sub(" ", clean(phrase).replace("|", " ")).strip()
