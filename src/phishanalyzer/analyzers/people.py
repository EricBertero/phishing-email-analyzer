"""Code Created by: Eric Bertero

2026-12-27
* people.py
* Finds emails that use the name of somebody in the company but come from another address.

The user lists the names and the real addresses under `people` in config.yaml. Nothing is
checked when the list is empty.
"""

from __future__ import annotations

import re

from phishanalyzer.analyzers.lures import is_official
from phishanalyzer.config import Person
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import normalise


def _words(text: str) -> list[str]:
    # plain small letters, so accents and lookalike letters make no difference
    return re.findall(r"[a-z0-9]+", normalise(text[:300]).lower())


class PeopleAnalyzer:
    name = "people"

    def __init__(self, people: list[Person]) -> None:
        # each person as the words of the name and the addresses they really use
        self.people = [(p.name, _words(p.name), {e.lower() for e in p.emails}) for p in people]

    async def analyze(self, email: Email) -> list[Finding]:
        senders = [("sender", email.from_display, email.from_addr)]
        # somebody may have forwarded the fake one to ask about it
        if email.forwarded:
            original = email.forwarded
            senders.append(("forwarded sender", original.from_display, original.from_addr))
        for role, display, address in senders:
            name = self._used_name(display, address)
            if not name:
                continue
            # "Hannah Cole via DocuSign" is fine when the email really is from DocuSign
            extra = len(_words(display or "")) > len(_words(name))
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

    def _used_name(self, display: str | None, address: str | None) -> str | None:
        """The listed person whose name this sender uses from an address that isn't theirs."""
        address = (address or "").lower()
        shown = set(_words(display or ""))
        # with no name to show, the mail app shows the address
        local = "" if shown else "".join(_words(address.split("@")[0]))
        for name, words, emails in self.people:
            if address in emails:
                continue
            if set(words) <= shown or (local and "".join(words) in local):
                return name
        return None
