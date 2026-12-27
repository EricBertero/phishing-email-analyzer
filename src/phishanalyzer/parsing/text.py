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


def normalise(text: str) -> str:
    """Plain letters only: no accents, no invisible characters, normal apostrophes."""
    # split accents from their letters and turn fancy letters into normal ones
    text = unicodedata.normalize("NFKD", text)
    # drop the accents (Mn) and invisible characters (Cf) that can hide inside a word
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    # use one kind of apostrophe, then squeeze runs of spaces but keep the line breaks
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"[^\S\n]+", " ", text)


def message_text(email: Email) -> str:
    """Subject plus everything the reader could see, cleaned up."""
    # check both versions of the body, since a harmless text part can hide a bad HTML part
    parts = [email.subject, email.text_body, html_to_text(email.html_body)]
    return normalise("\n".join(p for p in parts if p))
