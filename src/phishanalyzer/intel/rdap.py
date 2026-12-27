# Code Created by: Eric Bertero
#
# 2026-12-27
# * rdap.py
# * Asks the registry that runs a domain's ending when the domain was registered (RDAP)

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
import tldextract

from phishanalyzer.domains import is_ip
from phishanalyzer.intel.base import IntelCache, IntelClient, IntelUnavailable, RateLimiter
from phishanalyzer.intel.blocklists import DAY, Blocklists, ListSource

# Only real registry endings like co.uk count here. Shared sites like web.app don't, because
# the registry only knows the company that owns web.app.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# a registration date never changes while the domain exists, so keep it for a month
KNOWN_SECONDS = 30 * DAY


def registered_name(host: str) -> str | None:
    """The part of a host name that somebody registered, or None if there isn't one."""
    if is_ip(host):
        return None
    parts = _extract(host)
    if parts.domain and parts.suffix:
        return f"{parts.domain}.{parts.suffix}".lower()
    # an ending newer than our copy of the endings list: take the last two parts
    labels = host.lower().split(".")
    return ".".join(labels[-2:]) if len(labels) > 1 and not parts.suffix else None


def parse_servers(text: str) -> dict[str, str]:
    """IANA's file as {ending: address of the registry to ask}."""
    servers: dict[str, str] = {}
    try:
        services = json.loads(text)["services"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return servers
    for service in services if isinstance(services, list) else []:
        try:
            endings, urls = service
            # never ask over plain http, anyone on the network could read or change it
            url = next(u for u in urls if u.lower().startswith("https://"))
            servers.update({e.lower(): f"{url.rstrip('/')}/" for e in endings})
        except (ValueError, TypeError, AttributeError, StopIteration):
            # skip a broken entry and keep the others
            continue
    return servers


SERVERS = ListSource(
    name="rdap_servers",
    url="https://data.iana.org/rdap/dns.json",
    parse=parse_servers,
    min_entries=500,
    refresh_seconds=7 * DAY,
    max_age_seconds=90 * DAY,
    max_unchanged_seconds=365 * DAY,
    terms="https://www.iana.org/help/licensing-terms",
    credit="IANA",
)


class RdapClient(IntelClient):
    service = "domain_age"

    def __init__(self, http: httpx.AsyncClient, cache: IntelCache, servers: Blocklists):
        # Stay slow. Registries don't allow high volume automated lookups. Unknown domains are asked
        # again after 6 hours, because they may get registered in the meantime.
        super().__init__(http, cache, RateLimiter(per_minute=60, per_day=300, max_wait=10), 6 * 3600)
        self.servers = servers

    async def created(self, domain: str) -> datetime | None:
        """When this domain was registered, or None if nobody can say."""
        known_key = f"domain_age:known:{domain}"
        saved = self.cache.get(known_key)
        if saved is None:

            async def fetch() -> str | None:
                date = await self._ask(domain)
                if date:
                    self.cache.set(known_key, date, KNOWN_SECONDS)
                return date

            saved = await self.cached("domain", domain, fetch)
        return datetime.fromisoformat(saved) if saved else None

    async def _ask(self, domain: str) -> str | None:
        servers: Any = await self.servers.entries(SERVERS.name)
        server = servers.get(domain.rsplit(".", 1)[-1])
        if server is None:
            # some country endings have no lookup service
            return None
        response = await self.request("GET", f"{server}domain/{quote(domain, safe='')}")
        # 404 means the registry doesn't know the domain
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise IntelUnavailable(f"domain_age: HTTP {response.status_code}")
        return _registration(self.json(response))


def _registration(body: Any) -> str | None:
    """The registration date in an answer, as text in UTC."""
    events = body.get("events") if isinstance(body, dict) else None
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict) or event.get("eventAction") != "registration":
            continue
        try:
            date = datetime.fromisoformat(event["eventDate"])
        except (KeyError, TypeError, ValueError):
            continue
        # no time zone means UTC
        return (date if date.tzinfo else date.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
    return None
