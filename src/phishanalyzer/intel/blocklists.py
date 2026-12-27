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
import os
import re
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from phishanalyzer.intel.base import IntelUnavailable

HOUR = 3600
DAY = 24 * HOUR
# wait this long before trying again after a failed download
RETRY_SECONDS = 15 * 60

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
            if cidr:
                networks.append(ipaddress.ip_network(cidr))
        except (ValueError, AttributeError):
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
    terms: str = ""
    credit: str = ""
    max_bytes: int = 50_000_000


# Terms were read on 2026-12-27, see docs/THREAT_INTEL.md
SOURCES = [
    ListSource(
        name="cert_pl",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        parse=parse_domains,
        min_entries=5_000,
        refresh_seconds=HOUR,
        max_age_seconds=3 * DAY,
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
]


@dataclass
class _Loaded:
    """What we know about one list right now."""

    entries: Collection[Any] | None = None
    # last time the server confirmed this copy is current
    confirmed_at: float = 0.0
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
            age = self._clock() - state.confirmed_at
            if state.entries is None or age > source.max_age_seconds:
                raise IntelUnavailable(f"{name}: no recent copy ({state.error})")
            return state.entries

    async def _refresh(self, source: ListSource, state: _Loaded) -> None:
        """Get a new version. A failure keeps the copy we already have."""
        try:
            await self._download(source, state)
        except (httpx.HTTPError, IntelUnavailable, OSError) as exc:
            state.error = str(exc) or type(exc).__name__
            state.next_try = self._clock() + RETRY_SECONDS
            return
        state.confirmed_at = self._clock()
        state.next_try = state.confirmed_at + source.refresh_seconds

    async def _download(self, source: ListSource, state: _Loaded) -> None:
        headers = {}
        # only ask "did it change" when we have a copy to fall back on
        if state.entries is not None:
            if state.etag:
                headers["If-None-Match"] = state.etag
            if state.last_modified:
                headers["If-Modified-Since"] = state.last_modified
        async with self.http.stream("GET", source.url, headers=headers) as response:
            if response.status_code == 304 and state.entries is not None:
                # nothing changed, so only write down that we checked
                await asyncio.to_thread(self._write_meta, source, state)
                return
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
        state.entries = entries
        state.etag = response.headers.get("ETag")
        state.last_modified = response.headers.get("Last-Modified")
        await asyncio.to_thread(self._write, source, state, bytes(body))

    def _parse(self, source: ListSource, body: bytes) -> Collection[Any]:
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
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            confirmed = float(meta["confirmed_at"])
            state = _Loaded(
                entries=self._parse(source, body_path.read_bytes()),
                confirmed_at=confirmed,
                next_try=confirmed + source.refresh_seconds,
                etag=meta.get("etag"),
                last_modified=meta.get("last_modified"),
            )
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IntelUnavailable):
            # no copy yet or a damaged one: start over with a download
            return _Loaded()
        # a time in the future means the computer clock was wrong, so check again now
        if confirmed > self._clock():
            state.confirmed_at = state.next_try = 0.0
        return state

    def _write(self, source: ListSource, state: _Loaded, body: bytes) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        self._replace(self._paths(source)[0], body)
        self._write_meta(source, state)

    def _write_meta(self, source: ListSource, state: _Loaded) -> None:
        meta = {
            "url": source.url,
            "terms": source.terms,
            "credit": source.credit,
            "confirmed_at": self._clock(),
            "etag": state.etag,
            "last_modified": state.last_modified,
        }
        self._replace(self._paths(source)[1], json.dumps(meta, indent=2).encode())

    @staticmethod
    def _replace(path: Path, data: bytes) -> None:
        """Write to a temp file first, so a crash never leaves half a list."""
        temp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temp.write_bytes(data)
        temp.replace(path)
