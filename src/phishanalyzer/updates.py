# Code Created by: Eric Bertero
#
# [2026-12-27]
# * updates.py
# * Asks GitHub once a day if there is a newer version of the app, so the user can be told.

from __future__ import annotations

import logging
import re
import threading
import time

import httpx

from phishanalyzer import __version__

log = logging.getLogger(__name__)

PROJECT = "EricBertero/phishing-email-analyzer"
LATEST = f"https://api.github.com/repos/{PROJECT}/releases/latest"
# The page with the download. It's written here and not taken from the answer, so a changed
# answer can't send the user somewhere else.
DOWNLOAD_PAGE = f"https://github.com/{PROJECT}/releases/latest"
CHECK_EVERY_SECONDS = 24 * 3600
# After a failure, e.g. because the Wi-Fi wasn't connected yet when Windows started
TRY_AGAIN_SECONDS = 15 * 60


def _numbers(version: str) -> tuple[int, ...] | None:
    """ "v1.2.3" as (1, 2, 3), so versions can be compared. None if it looks different."""
    match = re.fullmatch(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})", version, re.ASCII)
    return tuple(int(part) for part in match.groups()) if match else None


def ask_github() -> str | None:
    """The newest version, like "1.2.3", or None if this app is already up to date.

    Sends nothing about the user. GitHub only sees the internet address, like any website.
    """
    # The default name would tell GitHub which Python library asks, so use a plain one
    answer = httpx.get(LATEST, headers={"User-Agent": "update-check"}, timeout=10)
    if answer.status_code == 404:
        return None  # nothing was released yet
    answer.raise_for_status()
    data = answer.json()
    tag = data.get("tag_name") if isinstance(data, dict) else None
    newest = _numbers(tag) if isinstance(tag, str) else None
    if newest is None or newest <= _numbers(__version__):
        return None
    return ".".join(str(part) for part in newest)


class UpdateCheck:
    """Remembers the answer, and asks again in the background when it's a day old."""

    def __init__(self) -> None:
        self._newest: str | None = None
        self._ask_at = 0.0
        self._lock = threading.Lock()

    def newest(self) -> str | None:
        """The newer version if we know of one. Never waits for the internet."""
        with self._lock:
            now = time.monotonic()
            if now >= self._ask_at:
                self._ask_at = now + CHECK_EVERY_SECONDS
                threading.Thread(target=self._ask, daemon=True).start()
        return self._newest

    def _ask(self) -> None:
        try:
            self._newest = ask_github()
        except (httpx.HTTPError, ValueError) as exc:
            # Not a problem for the user, so only note it and try again soon
            self._ask_at = time.monotonic() + TRY_AGAIN_SECONDS
            log.info("Could not look for a new version: %s", type(exc).__name__)
