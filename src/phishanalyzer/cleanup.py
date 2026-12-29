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

from sqlalchemy.exc import DatabaseError, OperationalError

from phishanalyzer.config import Settings, choices_file
from phishanalyzer.storage import NewerDatabase, Store

log = logging.getLogger(__name__)

# Our own report names, like "gmail-1a2b3c4d-18f2.html"
_REPORT_NAME = re.compile(r"(?:gmail|outlook|upload|file)-[A-Za-z0-9_-]+\.html")
# Every report has this in its first lines
_REPORT_MARK = b"<title>Phishing report"


def delete_reports(directory: Path, before: datetime | None = None) -> tuple[int, list[str]]:
    """Delete our report files, only the ones older than `before` if it's given.

    Returns how many were deleted, and a line for each one that couldn't be.
    """
    count, problems = 0, []
    for html in directory.glob("*.html"):
        # The user could keep other files here, so check the name and what's inside
        if not _REPORT_NAME.fullmatch(html.name) or html.is_symlink():
            continue
        try:
            with html.open("rb") as file:
                ours = _REPORT_MARK in file.read(2000)
            if not ours or (before and html.stat().st_mtime >= before.timestamp()):
                continue
            # The PDF goes first. If that fails, the HTML is still there to find it next time.
            html.with_suffix(".pdf").unlink(missing_ok=True)
            html.unlink()
            count += 1
        except OSError as exc:  # e.g. it's open in another program. Go on with the others.
            problems.append(f"{exc.filename or html}: {exc.strerror}")
    return count, problems


def delete_old(settings: Settings, store: Store, now: datetime | None = None) -> None:
    """Delete results and reports older than `keep_days`. 0 means keep them forever."""
    if not settings.keep_days:
        return
    before = (now or datetime.now(UTC)) - timedelta(days=settings.keep_days)
    results = store.delete_before(before)
    reports, problems = delete_reports(settings.paths.reports, before)
    if results or reports:
        log.info("Deleted %d old results and %d old reports", results, reports)
    for problem in problems:
        log.warning("Could not delete an old report, will try again tomorrow. %s", problem)


def saved_places(settings: Settings) -> list[Path]:
    """The files and folders with the user's data that exist right now."""
    paths = settings.paths
    places = [paths.gmail_token, paths.outlook_token, paths.reports, paths.db]
    places += _choices(settings)  # they can hold names and addresses
    return [place.resolve() for place in places if place.exists()]


def _choices(settings: Settings) -> list[Path]:
    """The saved choices, and the copy a crash can leave behind while saving."""
    path = choices_file(settings)
    return [path, path.with_name(path.name + ".new")]


def delete_everything(settings: Settings) -> tuple[int, list[str]]:
    """Delete saved sign-ins, reports and results. One problem doesn't stop the rest.

    Returns how many reports were deleted, and a line for everything that couldn't be.
    """
    problems = []
    # Sign-ins first, because they open the whole mailbox
    for token in (settings.paths.gmail_token, settings.paths.outlook_token):
        problems += _delete_file(token)
    for path in _choices(settings):  # the names typed in on the Settings page
        problems += _delete_file(path)
    reports, stuck = delete_reports(settings.paths.reports)
    problems += stuck
    db = settings.paths.db
    if db.exists():
        try:
            if not Store(db).delete_all():
                problems.append(f"{db}: another program is using it, so old text can remain")
        except OperationalError:
            problems.append(f"{db}: another program is using it")
        except (DatabaseError, NewerDatabase):
            # Damaged or from a newer version, so it can't be emptied. Remove it with the two
            # files SQLite keeps next to it.
            for name in (db.name, f"{db.name}-wal", f"{db.name}-shm"):
                problems += _delete_file(db.with_name(name))
    return reports, problems


def _delete_file(path: Path) -> list[str]:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        return [f"{path}: {exc.strerror}"]
    return []
