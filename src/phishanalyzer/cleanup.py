# Code Created by: Eric Bertero
#
# [2026-12-27]
# * cleanup.py
# * Deletes old results and reports, or everything the app has saved about the user's mail.

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from phishanalyzer.config import Settings
from phishanalyzer.storage import Store

log = logging.getLogger(__name__)

# Our own report names, like "gmail-1a2b3c4d-18f2.html"
_REPORT_NAME = re.compile(r"(?:gmail|outlook|upload|file)-[A-Za-z0-9_-]+\.html")
# Every report has this in its first lines
_REPORT_MARK = b"<title>Phishing report"


def delete_reports(directory: Path, before: datetime | None = None) -> int:
    """Delete our report files, only the ones older than `before` if it's given."""
    count = 0
    for html in directory.glob("*.html"):
        # The user could keep other files here, so check the name and what's inside
        if not _REPORT_NAME.fullmatch(html.name) or html.is_symlink():
            continue
        with html.open("rb") as file:
            ours = _REPORT_MARK in file.read(2000)
        if not ours or (before and html.stat().st_mtime >= before.timestamp()):
            continue
        # The PDF goes first. If that fails, the HTML is still there to find it next time.
        html.with_suffix(".pdf").unlink(missing_ok=True)
        html.unlink()
        count += 1
    return count


def delete_old(settings: Settings, store: Store, now: datetime | None = None) -> None:
    """Delete results and reports older than `keep_days`. 0 means keep them forever."""
    if not settings.keep_days:
        return
    before = (now or datetime.now(UTC)) - timedelta(days=settings.keep_days)
    results = store.delete_before(before)
    reports = delete_reports(settings.paths.reports, before)
    if results or reports:
        log.info("Deleted %d old results and %d old reports", results, reports)


def delete_everything(settings: Settings, store: Store) -> int:
    """Delete all results, reports and saved sign-ins. Returns how many reports there were."""
    store.delete_all()
    reports = delete_reports(settings.paths.reports)
    for token in (settings.paths.gmail_token, settings.paths.outlook_token):
        token.unlink(missing_ok=True)
    return reports
