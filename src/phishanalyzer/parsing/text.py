"""Code Created by: Eric Bertero

2026-12-27
* text.py
* Cleans up the words of an email so the phrase checks can't be fooled by odd characters.
"""

from __future__ import annotations

import re
import unicodedata

from phishanalyzer.models import Email
from phishanalyzer.parsing.urls import html_to_text

# Cyrillic and Greek letters that look the same as English ones
_LOOKALIKES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u03b1\u03b9\u03bd\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7",
    "aeopcyxijsdhqwABEKMHOPCTXIJSoaivABEHIKMNOPTX",
)
# Longest text that gets checked. The start and the end are kept when it's longer.
MAX_CHARS = 200_000


def normalise(text: str) -> str:
    """Plain letters only: no accents, no invisible characters, normal apostrophes."""
    # split accents from their letters and turn fancy letters into normal ones
    text = unicodedata.normalize("NFKD", text)
    # drop the accents (Mn) and invisible characters (Cf) that can hide inside a word
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    # swap lookalike letters for the normal ones
    text = text.translate(_LOOKALIKES)
    # use one kind of hyphen
    text = re.sub("[\u2010-\u2015\u2212]", "-", text)
    # use one kind of apostrophe, then squeeze runs of spaces but keep the line breaks
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"[^\S\n]+", " ", text)


def message_text(email: Email) -> str:
    """Subject plus everything the reader could see, cleaned up."""
    # check both versions of the body, since a harmless text part can hide a bad HTML part
    parts = [email.subject, email.text_body, html_to_text(email.html_body)]
    text = normalise(_cut("\n".join(p for p in parts if p)))
    # cut again, because a few rare characters turn into a whole sentence when cleaned up
    return _cut(text)


def _cut(text: str) -> str:
    # a huge message would only slow the checks down
    if len(text) <= MAX_CHARS:
        return text
    return text[: MAX_CHARS // 2] + "\n" + text[-MAX_CHARS // 2 :]
