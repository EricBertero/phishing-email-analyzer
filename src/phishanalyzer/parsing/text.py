"""Code Created by: Eric Bertero

2026-12-27
* text.py
* Cleans up the words of an email so the phrase checks can't be fooled by odd characters.
"""

from __future__ import annotations

import re
import unicodedata

from phishanalyzer.domains import LOOKALIKES
from phishanalyzer.models import Email
from phishanalyzer.parsing.urls import html_to_text

# Longest text that gets checked. The start and the end are kept when it's longer.
MAX_CHARS = 100_000


def normalise(text: str) -> str:
    """Plain letters only: no accents, no invisible characters, normal apostrophes."""
    # split accents from their letters and turn fancy letters into normal ones
    text = unicodedata.normalize("NFKD", text)
    # drop the accents (Mn) and invisible characters (Cf) that can hide inside a word
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    # swap lookalike letters for the normal ones
    text = text.translate(LOOKALIKES)
    # the Polish l with a line is a letter of its own, so it doesn't lose its line above
    text = text.replace("\u0142", "l").replace("\u0141", "L")
    # use one kind of hyphen
    text = re.sub("[\u2010-\u2015\u2212]", "-", text)
    # use one kind of apostrophe, then squeeze runs of spaces but keep the line breaks
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"[^\S\n]+", " ", text)


def hide_codes(phrase: str) -> str:
    """The phrase without anything that looks like a password, so it can be saved."""
    # Chinese has no spaces, so any Latin word or number in it could be one
    if re.search("[\u4e00-\u9fff]", phrase):
        return re.sub(r"[A-Za-z0-9]{4,}", "(hidden)", phrase)
    # the word after "password", when it has a digit or a symbol in it
    phrase = re.sub(
        r"\b((?:password|passwor[dt]|passcode|hasl\w{1,3}|senha|wachtwoord|contrasena|mot de passe"
        r"|kod\w{0,2}|codes?|codigo|pin)"
        r"(?: (?:is|to|est|es|ist|jest|e))?[ :]{1,3})(?=[^\s]{0,40}[\d#$%&*@!^])\S+",
        r"\1(hidden)",
        phrase,
        flags=re.I,
    )
    # letters and digits mixed in one word, but not the 365 in Office365
    return re.sub(
        r"\b(?=[a-z]*\d)(?=\d*[a-z])(?![a-z]+365\b)[a-z0-9]{5,}\b", "(hidden)", phrase, flags=re.I
    )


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
