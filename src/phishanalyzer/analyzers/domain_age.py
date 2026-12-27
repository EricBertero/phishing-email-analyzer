# Code Created by: Eric Bertero
#
# 2026-12-27
# * domain_age.py
# * Adds points when the sender's or a link's domain was registered only days ago

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from phishanalyzer.analyzers.blocklists import browser_host, link_host
from phishanalyzer.analyzers.intel import gather_lookups, unavailable
from phishanalyzer.domains import domain_of_address
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.rdap import RdapClient, registered_name
from phishanalyzer.models import Email, Finding, Severity

# days since registration
BRAND_NEW = 7
NEW = 30
# more than this and the registries would be asked too much for one email
MAX_QUESTIONS = 10


def _names(hosts) -> list[str]:
    """Registered names of these hosts, each one once."""
    return list(dict.fromkeys(n for h in hosts if h and (n := registered_name(h))))


class DomainAgeAnalyzer:
    name = "domain_age"

    def __init__(
        self, client: RdapClient, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ):
        self.client = client
        self.clock = clock

    async def analyze(self, email: Email) -> list[Finding]:
        addresses = [email.from_addr, email.reply_to]
        if email.forwarded:
            addresses.append(email.forwarded.from_addr)
        senders = _names(browser_host(d) for a in addresses if (d := domain_of_address(a)))
        links = [n for n in _names(link_host(u.url) for u in email.urls) if n not in senders]

        # saved dates are free, so only the others count towards the limit
        names = senders + links
        saved = [n for n in names if self.client.is_known(n)]
        others = [n for n in names if n not in saved]
        asked = saved + others[:MAX_QUESTIONS]
        found, errors = await gather_lookups([(n, self.client.created(n)) for n in asked])
        left = len(others) - MAX_QUESTIONS
        if left > 0:
            # say so, or a scam link could hide behind many old ones. The next check has
            # these dates saved and gets to the rest.
            errors.append(IntelUnavailable(f"domain_age: {left} more domains to look up"))
        # an unknown date is left out, it is not a sign of anything
        ages = {name: max((self.clock() - date).days, 0) for name, date in found if date}

        findings = []
        for names, signal, what in (
            (senders, "reputation.sender_domain_new", "The sender's domain"),
            (links, "urls.domain_new", "A link goes to a site whose domain"),
        ):
            new = {n: ages[n] for n in names if n in ages and ages[n] <= NEW}
            if not new:
                continue
            youngest = min(new, key=new.__getitem__)
            days = new[youngest]
            # real companies rarely send mail in their first week, but a new business can be
            # a few weeks old, so that alone isn't enough
            brand_new = days <= BRAND_NEW
            when = "today" if days == 0 else f"{days} day{'s' if days > 1 else ''} ago"
            findings.append(
                Finding(
                    signal=signal,
                    points=40 if brand_new else 25,
                    severity=Severity.HIGH if brand_new else Severity.MEDIUM,
                    message=f"{what} {youngest} was registered {when}.",
                    evidence={
                        # the page shows the site for links and the domain for senders
                        **({"hosts": [youngest]} if names is links else {"domain": youngest}),
                        "age_in_days": new,
                    },
                )
            )
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings
