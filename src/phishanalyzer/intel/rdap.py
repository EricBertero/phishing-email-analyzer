# Code Created by: Eric Bertero
#
# 2026-12-27
# * rdap.py
# * Asks the registry that runs a domain's ending when the domain was registered (RDAP)

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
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
# questions per day, all registries together
PER_DAY = 300
# most time and data one answer may take
ANSWER_SECONDS = 10
MAX_ANSWER_BYTES = 1_000_000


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
        # A domain the registry doesn't know is asked again soon. A scammer could mail first
        # and register the domain after that.
        super().__init__(http, cache, cache_seconds=10 * 60)
        self.servers = servers
        # one per registry, so a busy one doesn't stop the others
        self._limits: dict[str, RateLimiter] = {}

    @staticmethod
    def _known_key(domain: str) -> str:
        return f"domain_age:known:{domain}"

    def is_known(self, domain: str) -> bool:
        """True if the date is saved, so asking again costs nothing."""
        return self.cache.get(self._known_key(domain)) is not None

    async def created(self, domain: str) -> datetime | None:
        """When this domain was registered, or None if nobody can say."""
        saved = self.cache.get(self._known_key(domain))
        if saved is None:

            async def fetch() -> str | None:
                date = await self._ask(domain)
                if date:
                    self.cache.set(self._known_key(domain), date, KNOWN_SECONDS)
                return date

            saved = await self.cached("domain", domain, fetch)
        return datetime.fromisoformat(saved) if saved else None

    async def _ask(self, domain: str) -> str | None:
        servers: Any = await self.servers.entries(SERVERS.name)
        server = servers.get(domain.rsplit(".", 1)[-1])
        if server is None:
            # some country endings have no lookup service
            return None
        # stay slow, registries block computers that ask too much
        limit = self._limits.setdefault(server, RateLimiter(per_minute=60, max_wait=10))
        await limit.acquire()
        self._count_one()
        try:
            async with asyncio.timeout(ANSWER_SECONDS):
                status, body = await self._get(f"{server}domain/{quote(domain, safe='')}")
        except (httpx.HTTPError, TimeoutError) as exc:
            raise IntelUnavailable(f"domain_age: {type(exc).__name__}") from exc
        # 404 means the registry doesn't know the domain
        if status == 404:
            return None
        if status == 429:
            limit.penalize()
        if status != 200:
            raise IntelUnavailable(f"domain_age: the registry answered HTTP {status}")
        try:
            return _registration(json.loads(body))
        except (ValueError, RecursionError) as exc:
            raise IntelUnavailable("domain_age: unreadable answer") from exc

    async def _get(self, url: str) -> tuple[int, bytes]:
        """Status and content of an answer, stopping if it gets too large."""
        body = bytearray()
        async with self.http.stream("GET", url) as response:
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_ANSWER_BYTES:
                    raise IntelUnavailable("domain_age: answer too large")
        return response.status_code, bytes(body)

    def _count_one(self) -> None:
        """Count today's questions in the saved cache, so a restart doesn't reset them."""
        key = f"domain_age:count:{datetime.now(UTC).date()}"
        used = self.cache.get(key) or 0
        if used >= PER_DAY:
            raise IntelUnavailable("domain_age: daily limit reached")
        self.cache.set(key, used + 1, 2 * DAY)


def _registration(body: Any) -> str | None:
    """The newest registration date in an answer, as text in UTC."""
    events = body.get("events") if isinstance(body, dict) else None
    dates = []
    for event in events if isinstance(events, list) else []:
        # a domain that expired and was bought again counts as new
        if not isinstance(event, dict) or event.get("eventAction") not in (
            "registration",
            "reregistration",
        ):
            continue
        try:
            date = datetime.fromisoformat(event["eventDate"])
            # no time zone means UTC
            date = (date if date.tzinfo else date.replace(tzinfo=UTC)).astimezone(UTC)
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        # a date in the future is a mistake, one day is allowed for clocks that are off
        if date <= datetime.now(UTC) + timedelta(days=1):
            dates.append(date)
    return max(dates).isoformat() if dates else None
