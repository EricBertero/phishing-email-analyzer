# Code Created by: Eric Bertero
#
# 2026-12-27
# * new_domains.py
# * Keeps a list of domains registered in the last week on this computer, so a brand new
# * domain is noticed without asking anyone about it

from __future__ import annotations

import asyncio
import logging
import mmap
import os
import time
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx

from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import FIRST_DOWNLOAD_SECONDS, RETRY_SECONDS, unpack

HOUR = 3600
# free for commercial use with credit to smet.cz (CC BY 4.0), see docs/THREAT_INTEL.md
URL = "https://smet.cz/nrd/data/daily/{day}.txt.gz"
CREDIT = "Newly registered domains by smet.cz (CC BY 4.0)"
# today plus the 7 days before it
DAYS = 8
# today's file keeps growing, so get it again after this long
REFRESH_SECONDS = 6 * HOUR
# a day's file gets its last domains a few hours after midnight UTC
CLOSED_AFTER_SECONDS = 6 * HOUR
# a finished day with fewer domains than this is a broken file, normal days have 400,000
MIN_CLOSED = 50_000
MAX_DOWNLOAD = 30_000_000
MAX_UNPACKED = 80_000_000

log = logging.getLogger(__name__)


def tidy(text: bytes) -> bytes:
    """One domain per line, sorted, so a name can be found without reading the whole file."""
    names = {line.strip().lower() for line in text.splitlines()}
    # a real name has a dot and no spaces or tags, so an error page gives nothing
    names = {n for n in names if b"." in n and not any(c in n for c in b" \t<>/")}
    return b"\n".join(sorted(names))


def contains(text: mmap.mmap | bytes, name: bytes) -> bool:
    """Look for one line in sorted text by cutting it in half again and again."""
    low, high = 0, len(text)
    while low < high:
        middle = (low + high) // 2
        # go back to the start of the line that the middle is in
        start = max(text.rfind(b"\n", low, middle) + 1, low)
        end = text.find(b"\n", start)
        end = len(text) if end < 0 else end
        line = text[start:end]
        if line == name:
            return True
        if line < name:
            low = end + 1
        else:
            high = start
    return False


class NewDomains:
    """One file per day on disk. Nothing stays in memory, a week has millions of names."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        folder: Path,
        clock: Callable[[], float] = time.time,
        min_closed: int = MIN_CLOSED,
    ):
        self.http = http
        self.folder = Path(folder) / "new-domains"
        self.min_closed = min_closed
        self._clock = clock
        self._next_try = 0.0
        self._error = "not downloaded yet"
        # emails scanned together share one download
        self._lock = asyncio.Lock()

    async def ages(self, names: Iterable[str]) -> tuple[dict[str, int], IntelUnavailable | None]:
        """Days since each new name appeared, and an error if some days couldn't be checked."""
        names = list(names)
        if not names:
            return {}, None
        async with self._lock:
            missing = await self._refresh()
        ages = await asyncio.to_thread(self._look_up, names)
        error = None
        if missing:
            error = IntelUnavailable(f"new_domains: {len(missing)} days missing ({self._error})")
        return ages, error

    def _days(self) -> list[date]:
        """Today first, by the clock in UTC because the files use it too."""
        today = datetime.fromtimestamp(self._clock(), UTC).date()
        return [today - timedelta(days=n) for n in range(DAYS)]

    def _path(self, day: date) -> Path:
        return self.folder / f"{day.isoformat()}.txt"

    def _is_due(self, day: date) -> bool:
        """True if this day's file is missing, or was saved while it was still growing."""
        try:
            saved = self._path(day).stat().st_mtime
        except OSError:
            return True
        midnight = datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)
        if saved >= midnight.timestamp() + CLOSED_AFTER_SECONDS:
            return False
        return self._clock() - saved > REFRESH_SECONDS

    async def _refresh(self) -> list[date]:
        """Download what is due and return the finished days we still don't have."""
        days = self._days()
        due = [day for day in days if self._is_due(day)]
        if due and self._clock() >= self._next_try:
            try:
                # days that did arrive are kept, so a slow connection gets there in a few tries
                async with asyncio.timeout(FIRST_DOWNLOAD_SECONDS):
                    for day in due:
                        await self._download(day, is_open=day == days[0])
                await asyncio.to_thread(self._remove_old, days)
            except Exception as exc:
                # whatever went wrong, the other checks must go on
                self._error = str(exc) or type(exc).__name__
                self._next_try = self._clock() + RETRY_SECONDS
                log.warning("New domains were not refreshed: %s", self._error)
        # today's file may not exist yet just after midnight, and that's normal
        return [day for day in days[1:] if not self._path(day).exists()]

    async def _download(self, day: date, is_open: bool) -> None:
        async with self.http.stream("GET", URL.format(day=day.isoformat())) as response:
            if response.status_code == 404 and is_open:
                # try again later without calling it an error
                self._next_try = self._clock() + RETRY_SECONDS
                return
            if response.status_code != 200:
                raise IntelUnavailable(f"HTTP {response.status_code}")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_DOWNLOAD:
                    raise IntelUnavailable("download too large")
        await asyncio.to_thread(self._save, day, bytes(body), 1 if is_open else self.min_closed)

    def _save(self, day: date, body: bytes, minimum: int) -> None:
        text = tidy(unpack(body, MAX_UNPACKED))
        count = text.count(b"\n") + 1 if text else 0
        if count < minimum:
            raise IntelUnavailable(f"only {count} domains on {day}, so the file looks wrong")
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self._path(day)
        # write to a temp file first, so a crash never leaves half a list
        temp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temp.write_bytes(text)
        # the file's own time says when we got it
        os.utime(temp, (self._clock(), self._clock()))
        temp.replace(path)

    def _remove_old(self, days: list[date]) -> None:
        keep = {self._path(day).name for day in days}
        for path in self.folder.glob("*.txt"):
            if path.name not in keep:
                path.unlink(missing_ok=True)

    def _look_up(self, names: list[str]) -> dict[str, int]:
        """{name: days ago} for the names that are on one of the lists."""
        ages: dict[str, int] = {}
        for days_ago, day in enumerate(self._days()):
            try:
                with (
                    self._path(day).open("rb") as file,
                    mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as text,
                ):
                    for name in names:
                        if name not in ages and contains(text, name.encode()):
                            ages[name] = days_ago
            except (OSError, ValueError):
                # missing or empty, which _refresh already reported
                continue
        return ages
