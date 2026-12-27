# Code Created by: Eric Bertero
#
# 2026-12-27
# * domain_age.py
# * Adds points when the sender's or a link's domain was registered only days ago

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime

from phishanalyzer.analyzers.blocklists import browser_host, link_host
from phishanalyzer.analyzers.intel import gather_lookups, unavailable
from phishanalyzer.domains import domain_of_address
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import Blocklists
from phishanalyzer.intel.new_domains import NewDomains
from phishanalyzer.intel.rdap import RdapClient, registered_name
from phishanalyzer.models import Email, Finding, Severity

# days since registration
BRAND_NEW = 7
NEW = 30
# more than this and the registries would be asked too much for one email
MAX_QUESTIONS = 10
# most new names per email that we compare with the popular list
MAX_POPULAR = 25


def _names(hosts) -> list[str]:
    """Registered names of these hosts, each one once."""
    return list(dict.fromkeys(n for h in hosts if h and (n := registered_name(h))))


class DomainAgeAnalyzer:
    name = "domain_age"

    def __init__(
        self,
        client: RdapClient | None = None,
        new_domains: NewDomains | None = None,
        lists: Blocklists | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        # both are optional: the registries know every age, the list only knows last week's
        self.client = client
        self.new_domains = new_domains
        self.lists = lists
        self.clock = clock

    async def analyze(self, email: Email) -> list[Finding]:
        addresses = [email.from_addr, email.reply_to]
        if email.forwarded:
            addresses.append(email.forwarded.from_addr)
        senders = _names(browser_host(d) for a in addresses if (d := domain_of_address(a)))
        links = [n for n in _names(link_host(u.url) for u in email.urls) if n not in senders]

        listed, errors = await self._listed(senders + links)
        asked_ages, more_errors = await self._asked([n for n in senders + links if n not in listed])
        ages = listed | asked_ages
        errors += more_errors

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
            # the list knows when a name first showed up, only a registry knows its real date
            did = "first showed up" if youngest in listed else "was registered"
            findings.append(
                Finding(
                    signal=signal,
                    points=40 if brand_new else 25,
                    severity=Severity.HIGH if brand_new else Severity.MEDIUM,
                    message=f"{what} {youngest} {did} {when}.",
                    evidence={
                        # the page shows the site for links and the domain for senders
                        **({"hosts": [youngest]} if names is links else {"domain": youngest}),
                        # the youngest ones, an email can have thousands
                        "age_in_days": dict(sorted(new.items(), key=lambda n: n[1])[:10]),
                    },
                )
            )
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings

    async def _listed(self, names: list[str]) -> tuple[dict[str, int], list[IntelUnavailable]]:
        """Ages from the list on this computer."""
        if not self.new_domains:
            return {}, []
        ages, error = await self.new_domains.ages(names)
        # an old site can show up on the list late, but a site a week old isn't popular yet
        if ages and self.lists:
            try:
                popular = await self.lists.entries("popular_sites")
                # each one takes a moment. The ones not looked at stay counted as new
                for name in list(ages)[:MAX_POPULAR]:
                    if await asyncio.to_thread(popular.covers, name):
                        del ages[name]
            except (IntelUnavailable, KeyError):
                # without that list the new names still count
                pass
        return ages, [error] if error else []

    async def _asked(self, names: list[str]) -> tuple[dict[str, int], list[IntelUnavailable]]:
        """Ages from the registries, for a limited number of names."""
        if not self.client:
            return {}, []
        # saved dates are free, so only the others count towards the limit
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
        now = self.clock()
        return {name: max((now - date).days, 0) for name, date in found if date}, errors
