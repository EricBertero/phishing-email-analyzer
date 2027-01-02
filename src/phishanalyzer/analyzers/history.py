"""Code Created by: Eric Bertero

2026-12-27
* history.py
* Notices when somebody writes to this mailbox for the first time. That's normal on its own,
  but a stranger who asks for money or a password deserves a closer look.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from phishanalyzer.domains import sender_domain
from phishanalyzer.models import Email, Finding, Severity

if TYPE_CHECKING:
    from phishanalyzer.storage import Store

# Everybody looks new when the app was just installed, so wait for this much history first
MIN_EMAILS = 50
MIN_DAYS = 7


class FirstTimeSenderAnalyzer:
    name = "history"

    def __init__(self, store: Store, provider: str):
        self.store = store
        self.provider = provider

    async def analyze(self, email: Email) -> list[Finding]:
        # a broken address gets its own warning in the header checks
        if not sender_domain(email.from_addr):
            return []
        if not self.store.has_history(self.provider, MIN_EMAILS, MIN_DAYS):
            return []
        if self.store.knows_sender(self.provider, email.from_addr, email.provider_id):
            return []
        return [
            Finding(
                signal="history.first_time_sender",
                points=5,
                severity=Severity.LOW,
                message=f"This mailbox doesn't know {email.from_addr} yet.",
                evidence={"address": email.from_addr},
            )
        ]


class TrustedSenderAnalyzer:
    """Notes that the person trusts this sender. scoring.py decides what that is worth."""

    name = "trusted_sender"

    def __init__(self, store: Store, provider: str):
        self.store = store  # where the rules are saved
        self.provider = provider  # which mailbox we're looking at

    async def analyze(self, email: Email) -> list[Finding]:
        if self.store.sender_rule(self.provider, email.from_addr) != "trusted":
            return []
        return [
            Finding(
                signal="history.trusted_sender",
                points=0,  # never makes the score go up
                severity=Severity.INFO,
                message=f"You trust {email.from_addr}.",
            )
        ]


class MarkedSenderAnalyzer:
    """Warns when the person already called an email from this address phishing."""

    name = "marked_sender"

    def __init__(self, store: Store, provider: str):
        self.store = store  # where their answers are saved
        self.provider = provider  # which mailbox we're looking at

    async def analyze(self, email: Email) -> list[Finding]:
        address = email.from_addr
        # no address, or they never said anything bad about it
        if not address or not self.store.sender_marked_phishing(
            self.provider, address, email.provider_id
        ):
            return []
        return [
            Finding(
                signal="history.marked_phishing",
                points=25,  # enough for "Be careful" by itself, since an address can be faked
                severity=Severity.MEDIUM,
                message=f"You marked an earlier email from {address} as phishing.",
                evidence={"address": address},
            )
        ]
