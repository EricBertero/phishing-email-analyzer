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
