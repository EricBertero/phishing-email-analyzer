"""Code Created by: Eric Bertero

2026-12-27
* history.py
* Notices when somebody writes to this mailbox for the first time. That's normal on its own,
  but a stranger who asks for money or a password deserves a closer look.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from phishanalyzer.analyzers.fraud import WEBMAIL
from phishanalyzer.domains import domain_of_address, registrable_domain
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
        # nothing to compare without an address
        domain = registrable_domain(domain_of_address(email.from_addr))
        if not email.from_addr or not domain:
            return []
        if not self.store.has_history(self.provider, MIN_EMAILS, MIN_DAYS):
            return []
        # Anyone can use a free webmail domain, so there the whole address has to match. For
        # a company, anybody at the same company counts as known.
        known = self.store.knows_sender(
            self.provider,
            address=email.from_addr,
            domain=None if domain in WEBMAIL else domain,
            before=email.provider_id,
        )
        if known:
            return []
        return [
            Finding(
                signal="history.first_time_sender",
                points=5,
                severity=Severity.LOW,
                message=f"This is the first email from {email.from_addr}.",
                evidence={"address": email.from_addr},
            )
        ]
