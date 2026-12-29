"""Code Created by: Eric Bertero

2026-12-27
* people.py
* Finds emails that use the name of somebody in the company but come from another address.

The user lists the names and the real addresses under `people` in config.yaml. Nothing is
checked when the list is empty.
"""

from __future__ import annotations

import re
import unicodedata

from phishanalyzer.analyzers.lures import is_official
from phishanalyzer.config import Person
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import normalise

# Not part of a name, so nobody has to type them the same way
_TITLES = {
    "dr",
    "mr",
    "mrs",
    "ms",
    "miss",
    "prof",
    "sir",
    "ing",
    "me",
    "mme",
    "herr",
    "frau",
    "sig",
}
# Letters that don't lose their accent by themselves
_SPECIAL = str.maketrans(
    {"\u00f8": "o", "\u0142": "l", "\u0111": "d", "\u00e6": "ae", "\u0153": "oe"}
)
# Germans also write u with two dots as ue
_GERMAN = str.maketrans({"\u00e4": "ae", "\u00f6": "oe", "\u00fc": "ue"})
_DIGITS = str.maketrans("0134578", "oieastb")


def _split(text: str) -> list[str]:
    # small letters in any alphabet, with no accents or apostrophes
    text = unicodedata.normalize("NFKD", text[:300].casefold().translate(_SPECIAL))
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    words = re.findall(r"[^\W_]+", re.sub(r"['\u2019\u2018`]", "", text))
    return [w for w in words if w not in _TITLES]


def _versions(text: str) -> list[list[str]]:
    """The words of a name, in each way it can be written."""
    text = unicodedata.normalize("NFC", text[:300])
    # as it is, the German way, and with foreign lookalike letters and digits swapped
    plain = [_split(text), _split(text.casefold().translate(_GERMAN))]
    swapped = normalise(text).casefold()
    # a name in another alphabet would lose most of its letters
    if swapped.isascii():
        plain += [_split(swapped), _split(swapped.translate(_DIGITS))]
    return plain


def usable_name(name: str) -> bool:
    """True when two real words are left after titles and initials are dropped.

    With only one, everybody who shares that word would be flagged.
    """
    words = _split(name)
    long = [w for w in words if len(w) > 1 or not w.isascii()]
    # Chinese, Japanese and Korean names are often written as one word
    one_word = len(long) == 1 and len(long[0]) > 1 and long[0][0] >= "\u3040"
    return len(long) >= 2 or one_word


class _Name:
    """One listed person, ready to compare."""

    def __init__(self, person: Person) -> None:
        self.shown = person.name
        self.emails = {e.lower() for e in person.emails}
        # initials like the M in "Hannah M. Cole" are often left out
        self.words = []
        for words in (_split(person.name), _split(person.name.casefold().translate(_GERMAN))):
            long = [w for w in words if len(w) > 1 or not w.isascii()]
            self.words.append(set(long or words))
        # also written together, in both orders
        parts = _split(person.name)
        self.joined = {"".join(parts), "".join(reversed(parts))}

    def used_in(self, text: str) -> bool:
        for words in _versions(text):
            if any(name and name <= set(words) for name in self.words):
                return True
            if "".join(words) in self.joined or self.joined & set(words):
                return True
        return False


class PeopleAnalyzer:
    name = "people"

    def __init__(self, people: list[Person]) -> None:
        # the Settings page changes this same list, so new names count right away
        self.listed = people

    async def analyze(self, email: Email) -> list[Finding]:
        people = [_Name(p) for p in self.listed]
        senders = [("sender", email.from_display, email.from_addr)]
        # somebody may have forwarded the fake one to ask about it
        if email.forwarded:
            original = email.forwarded
            senders.append(("forwarded sender", original.from_display, original.from_addr))
        for role, display, address in senders:
            name = self._used_name(people, display, address)
            if not name:
                continue
            # "Hannah Cole via DocuSign" is fine when the email really is from DocuSign
            extra = len(_split(display or "")) > len(_split(name))
            if role == "sender" and extra and is_official(email):
                continue
            return [
                Finding(
                    signal="people.name_used",
                    points=40,
                    severity=Severity.HIGH,
                    message=f"The {role} uses the name {name}, but not one of their addresses.",
                    evidence={"person": name, "address": address},
                )
            ]
        return []

    def _used_name(
        self, people: list[_Name], display: str | None, address: str | None
    ) -> str | None:
        """The listed person whose name this sender uses from an address that isn't theirs."""
        address = (address or "").lower()
        # hannah.cole@... uses the name too, with or without numbers behind it
        local = re.sub(r"\d+", " ", address.split("@")[0])
        for person in people:
            if address in person.emails:
                continue
            if person.used_in(display or "") or person.used_in(local):
                return person.shown
        return None
