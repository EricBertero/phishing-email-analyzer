# Code Created by: Eric Bertero
#
# 2026-12-27
# * blocklists.py
# * Downloads free threat lists and keeps a copy on this computer, so emails are
# * checked here and no link, IP or file hash is sent to anyone

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import os
import posixpath
import re
import time
import zlib
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from phishanalyzer.domains import hostname_of_url, split_url
from phishanalyzer.intel.base import IntelUnavailable

HOUR = 3600
DAY = 24 * HOUR
# wait this long before trying again after a failed download
RETRY_SECONDS = 15 * 60
# most time one download may take, shorter when there is a saved copy to use instead
FIRST_DOWNLOAD_SECONDS = 60
REFRESH_SECONDS = 20
# the widest network we accept, a wider one would flag a big part of the internet
MIN_PREFIX = {4: 8, 6: 16}

log = logging.getLogger(__name__)

SHA256 = re.compile(r"[0-9a-f]{64}")
EMPTY_FILE = hashlib.sha256(b"").hexdigest()


def _lines(text: str) -> Iterable[str]:
    """Lines with content, without comments."""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def parse_domains(text: str) -> set[str]:
    """One domain per line."""
    # a real domain has a dot and no spaces or tags, so an HTML error page gives nothing
    return {
        line.lower().rstrip(".")
        for line in _lines(text)
        if "." in line and not re.search(r"[\s<>/]", line)
    }


# %XX codes of letters, digits and - . _ ~ mean exactly the same as the character itself
PLAIN_CODE = re.compile(r"%(4[1-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9ae]|3[0-9]|2[de])", re.IGNORECASE)


def page_key(host: str, url: str) -> str:
    """Host, path and query of a link, the same for every way of writing the same page."""
    page = split_url(url)[1].partition("#")[0]
    path, _, query = page.partition("?")
    path = PLAIN_CODE.sub(lambda code: chr(int(code[1], 16)), path)
    # /./a, //a and /x/../a all open /a, and a slash at the end changes nothing
    path = posixpath.normpath("/" + path.lstrip("/")).rstrip("/")
    return f"{host}{path}" + (f"?{query}" if query else "")


def parse_pages(text: str) -> set[str]:
    """One full link per line."""
    links = (line for line in _lines(text) if re.match(r"https?://", line, re.IGNORECASE))
    return {page_key(host, link) for link in links if (host := hostname_of_url(link))}


class PopularSites:
    """The most visited websites, kept as one text because a set of a million names is big."""

    def __init__(self, text: str):
        # each line is `https://www.example.com,1000`
        self.text = text.lower()
        # only lines we can really search, so a new file format is noticed
        self.count = sum(1 for _ in re.finditer(r"^https?://[^,\s]+,\d+\s*$", self.text, re.M))
        # answers so far, reading the whole text takes a moment
        self._known: dict[str, bool] = {}

    def __len__(self) -> int:
        return self.count

    def covers(self, domain: str) -> bool:
        """True if this domain or any site below it is popular."""
        if domain not in self._known:
            self._known[domain] = f"//{domain}," in self.text or f".{domain}," in self.text
        return self._known[domain]

    def look_up(self, domains: Iterable[str]) -> None:
        """Answer `covers` for many domains by reading the text once instead of once each."""
        wanted = {d for d in domains if d not in self._known}
        if not wanted:
            return
        found = set()
        for match in re.finditer(r"//([^,\n]+),", self.text):
            host = match[1]
            # try www.big.example, then big.example, then example
            while host:
                if host in wanted:
                    found.add(host)
                host = host.partition(".")[2]
        self._known.update((d, d in found) for d in wanted)

    def has(self, host: str) -> bool:
        """True if this exact site is popular, with or without www."""
        return f"//{host}," in self.text or f"//www.{host}," in self.text


def parse_hashes(text: str) -> set[str]:
    """`<sha256> <name>` per line. Only the hash is kept."""
    first_words = (line.split()[0].lower() for line in _lines(text))
    # the hash of an empty file would match every empty attachment
    return {word for word in first_words if SHA256.fullmatch(word)} - {EMPTY_FILE}


def parse_networks(text: str) -> list[Any]:
    """One JSON object per line with a `cidr` field (the Spamhaus DROP format)."""
    networks = []
    for line in _lines(text):
        try:
            # the last line of the file is metadata and has no cidr
            cidr = json.loads(line).get("cidr")
            network = ipaddress.ip_network(cidr) if cidr else None
            if network and network.prefixlen >= MIN_PREFIX[network.version]:
                networks.append(network)
        except (ValueError, AttributeError, RecursionError):
            # skip a broken line, min_entries catches a file that is all broken
            continue
    return networks


@dataclass(frozen=True)
class ListSource:
    """One downloadable list and the rules for using it."""

    name: str
    url: str
    parse: Callable[[str], Collection[Any]]
    # fewer entries than this means the download is wrong, so the old copy stays
    min_entries: int
    # how often to look for a new version
    refresh_seconds: float
    # a copy older than this is not trusted any more
    max_age_seconds: float
    # a list that stays exactly the same for this long is probably abandoned
    max_unchanged_seconds: float = 90 * DAY
    terms: str = ""
    credit: str = ""
    max_bytes: int = 50_000_000
    # the file is a .gz, and this is the most it may unpack to
    gzipped: bool = False
    max_unpacked_bytes: int = 100_000_000


# Terms were read on 2026-12-27, see docs/THREAT_INTEL.md
SOURCES = [
    ListSource(
        name="cert_pl",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        parse=parse_domains,
        min_entries=5_000,
        refresh_seconds=HOUR,
        max_age_seconds=3 * DAY,
        max_unchanged_seconds=7 * DAY,
        terms="https://cert.pl/en/warning-list/",
        credit="Warning List, CERT Polska",
    ),
    ListSource(
        name="malware_hashes",
        url="https://raw.githubusercontent.com/MicroHealthLLC/threat-signatures/"
        "main/dist/product/sha256.txt",
        parse=parse_hashes,
        min_entries=5_000,
        refresh_seconds=DAY,
        max_age_seconds=30 * DAY,
        max_unchanged_seconds=180 * DAY,
        terms="https://github.com/MicroHealthLLC/threat-signatures/blob/main/dist/NOTICE.md",
        credit="Copyright (c) ESET spol. s r.o. (BSD-2-Clause); Cisco Talos (CC0-1.0); "
        "collected by MicroHealth, LLC",
    ),
    ListSource(
        name="spamhaus_drop",
        url="https://www.spamhaus.org/drop/drop_v4.json",
        parse=parse_networks,
        min_entries=300,
        # Spamhaus says once a day is enough and more than once an hour gets blocked
        refresh_seconds=DAY,
        max_age_seconds=14 * DAY,
        terms="https://www.spamhaus.org/drop/terms/",
        credit="The Spamhaus Project",
    ),
    ListSource(
        name="spamhaus_drop_v6",
        url="https://www.spamhaus.org/drop/drop_v6.json",
        parse=parse_networks,
        min_entries=10,
        refresh_seconds=DAY,
        max_age_seconds=14 * DAY,
        terms="https://www.spamhaus.org/drop/terms/",
        credit="The Spamhaus Project",
    ),
    # Weaker than CERT Polska: it also lists popular sites and small companies that were hacked
    ListSource(
        name="phishing_db",
        url="https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
        parse=parse_domains,
        min_entries=50_000,
        refresh_seconds=DAY,
        max_age_seconds=14 * DAY,
        max_unchanged_seconds=30 * DAY,
        terms="https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE",
        credit="Copyright (c) Mitchell Krog, Nissar Chababy and Phishing.Database "
        "Contributors (MIT)",
    ),
    ListSource(
        name="phishing_db_pages",
        url="https://phish.co.za/latest/phishing-links-ACTIVE.txt",
        parse=parse_pages,
        min_entries=5_000,
        refresh_seconds=DAY,
        max_age_seconds=14 * DAY,
        max_unchanged_seconds=30 * DAY,
        terms="https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE",
        credit="Copyright (c) Mitchell Krog, Nissar Chababy and Phishing.Database "
        "Contributors (MIT)",
    ),
    # Not a threat list: these sites are never flagged because of the list above
    ListSource(
        name="popular_sites",
        url="https://raw.githubusercontent.com/zakird/crux-top-lists/"
        "main/data/global/current.csv.gz",
        parse=PopularSites,
        min_entries=500_000,
        # Google publishes it once a month
        refresh_seconds=7 * DAY,
        max_age_seconds=60 * DAY,
        max_unchanged_seconds=120 * DAY,
        terms="https://developer.chrome.com/docs/crux/methodology",
        credit="Chrome UX Report by Google (CC BY 4.0), collected by zakird/crux-top-lists",
        gzipped=True,
    ),
]


@dataclass
class _Loaded:
    """What we know about one list right now."""

    entries: Collection[Any] | None = None
    # last time the server confirmed this copy is current
    confirmed_at: float = 0.0
    # last time the content was different from the copy before it
    changed_at: float = 0.0
    digest: str | None = None
    # do not contact the server before this time
    next_try: float = 0.0
    # headers that let the server answer "nothing changed"
    etag: str | None = None
    last_modified: str | None = None
    error: str = "not downloaded yet"


class Blocklists:
    """Keeps every list up to date and hands out its entries."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        folder: Path,
        sources: list[ListSource] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.http = http
        self.folder = Path(folder)
        self.sources = {s.name: s for s in (SOURCES if sources is None else sources)}
        self._clock = clock
        self._state: dict[str, _Loaded] = {}
        # one lock per list, so emails scanned together share one download
        self._locks = {name: asyncio.Lock() for name in self.sources}

    async def entries(self, name: str) -> Collection[Any]:
        """The entries of a list, downloading a new version first if it is time."""
        source = self.sources[name]
        async with self._locks[name]:
            state = self._state.get(name)
            if state is None:
                # first use since the app started: read the saved copy
                state = self._state[name] = await asyncio.to_thread(self._read, source)
            if self._clock() >= state.next_try:
                await self._refresh(source, state)
            if not self._recent(source, state):
                raise IntelUnavailable(f"{name}: no recent copy ({state.error})")
            if self._clock() - state.changed_at > source.max_unchanged_seconds:
                raise IntelUnavailable(f"{name}: the list has not been updated for too long")
            return state.entries

    def _recent(self, source: ListSource, state: _Loaded) -> bool:
        """True if we have a copy that is new enough to trust."""
        age = self._clock() - state.confirmed_at
        return state.entries is not None and age <= source.max_age_seconds

    async def _refresh(self, source: ListSource, state: _Loaded) -> None:
        """Get a new version. A failure keeps the copy we already have."""
        limit = REFRESH_SECONDS if self._recent(source, state) else FIRST_DOWNLOAD_SECONDS
        try:
            async with asyncio.timeout(limit):
                body = await self._download(source, state)
        except Exception as exc:
            # whatever is wrong with this list, the other checks must go on
            state.error = str(exc) or type(exc).__name__
            state.next_try = self._clock() + RETRY_SECONDS
            log.warning("Threat list %s was not refreshed: %s", source.name, state.error)
            # the server did answer, so remember to leave it alone even after a restart
            if isinstance(exc, IntelUnavailable):
                await asyncio.to_thread(self._save, source, state, None, state.next_try)
            return
        state.confirmed_at = self._clock()
        state.next_try = state.confirmed_at + source.refresh_seconds
        await asyncio.to_thread(self._save, source, state, body)

    async def _download(self, source: ListSource, state: _Loaded) -> bytes | None:
        """The new file, or None if the server says nothing changed."""
        headers = {}
        # only ask "did it change" when we have a copy to fall back on
        if state.entries is not None:
            if state.etag:
                headers["If-None-Match"] = state.etag
            if state.last_modified:
                headers["If-Modified-Since"] = state.last_modified
        async with self.http.stream("GET", source.url, headers=headers) as response:
            if response.status_code == 304 and state.entries is not None:
                return None
            if response.status_code != 200:
                raise IntelUnavailable(f"HTTP {response.status_code}")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                # stop early so a huge file can't fill the memory
                if len(body) > source.max_bytes:
                    raise IntelUnavailable("download too large")
        # reading a big list takes a moment, so do it outside the main loop
        entries = await asyncio.to_thread(self._parse, source, bytes(body))
        # half the list gone at once is a cut off file, not a real update
        if self._recent(source, state) and len(entries) < len(state.entries) / 2:
            raise IntelUnavailable(f"shrank from {len(state.entries)} to {len(entries)} entries")
        digest = hashlib.sha256(body).hexdigest()
        if digest != state.digest:
            state.digest, state.changed_at = digest, self._clock()
        state.entries = entries
        state.etag = response.headers.get("ETag")
        state.last_modified = response.headers.get("Last-Modified")
        return bytes(body)

    def _parse(self, source: ListSource, body: bytes) -> Collection[Any]:
        if source.gzipped:
            body = unpack(body, source.max_unpacked_bytes)
        entries = source.parse(body.decode("utf-8", errors="replace"))
        if len(entries) < source.min_entries:
            raise IntelUnavailable(f"only {len(entries)} entries, so the file looks wrong")
        return entries

    # --- The copy on disk -------------------------------------------------------------------

    def _paths(self, source: ListSource) -> tuple[Path, Path]:
        """The list itself and a small file with when and how we got it."""
        return self.folder / f"{source.name}.list", self.folder / f"{source.name}.json"

    def _read(self, source: ListSource) -> _Loaded:
        body_path, meta_path = self._paths(source)
        state = _Loaded()
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                return state
        except (OSError, ValueError, RecursionError):
            # no copy yet or a damaged one: start over with a download
            return state
        # the server refused us before the app was restarted, so keep waiting
        state.next_try = min(_past_time(meta, "retry_after"), self._clock() + RETRY_SECONDS)
        try:
            body = body_path.read_bytes()
            state.entries = self._parse(source, body)
        except (OSError, IntelUnavailable):
            return state
        state.digest = hashlib.sha256(body).hexdigest()
        # a time in the future means the clock was wrong or the file is damaged, so check again
        confirmed = _past_time(meta, "confirmed_at", self._clock())
        state.confirmed_at = confirmed
        state.changed_at = _past_time(meta, "changed_at", self._clock()) or confirmed
        state.next_try = max(state.next_try, confirmed + source.refresh_seconds)
        state.etag = _text(meta, "etag")
        state.last_modified = _text(meta, "last_modified")
        return state

    def _save(
        self, source: ListSource, state: _Loaded, body: bytes | None, retry_after: float = 0.0
    ) -> None:
        """Save the details, and the list too if there is a new one."""
        meta = {
            "url": source.url,
            "terms": source.terms,
            "credit": source.credit,
            "confirmed_at": state.confirmed_at,
            "changed_at": state.changed_at,
            "retry_after": retry_after,
            "etag": state.etag,
            "last_modified": state.last_modified,
        }
        body_path, meta_path = self._paths(source)
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            if body is not None:
                self._replace(body_path, body)
            self._replace(meta_path, json.dumps(meta, indent=2).encode())
        except OSError as exc:
            # the copy in memory still works until the app closes
            log.warning("Could not save threat list %s: %s", source.name, exc)

    @staticmethod
    def _replace(path: Path, data: bytes) -> None:
        """Write to a temp file first, so a crash never leaves half a list."""
        temp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temp.write_bytes(data)
        temp.replace(path)


def unpack(body: bytes, limit: int) -> bytes:
    """Unpack a .gz file, stopping at the limit so a small file can't fill the memory."""
    # 31 tells zlib to expect the gzip format
    unpacker = zlib.decompressobj(31)
    try:
        text = unpacker.decompress(body, limit)
    except zlib.error as exc:
        raise IntelUnavailable("the compressed file is damaged") from exc
    # not at the end means the file was cut off or is bigger than the limit
    if not unpacker.eof:
        raise IntelUnavailable("the compressed file is cut off or too large")
    return text


def _past_time(meta: dict[str, Any], key: str, now: float = math.inf) -> float:
    """A saved time, or 0 if it is missing, damaged or later than now."""
    value = meta.get(key)
    if not isinstance(value, int | float) or not math.isfinite(value) or value > now:
        return 0.0
    return float(value)


def _text(meta: dict[str, Any], key: str) -> str | None:
    value = meta.get(key)
    return value if isinstance(value, str) else None
