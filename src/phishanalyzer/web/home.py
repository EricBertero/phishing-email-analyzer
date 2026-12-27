"""Code Created by: Eric Bertero

[2026-12-27]
* home.py
* Picks what the Home page shows: the emails that need a look, and a short count of the rest.
"""

from __future__ import annotations

from dataclasses import dataclass  # makes a simple class that just holds values
from datetime import UTC, datetime, timedelta  # used to work out the last 14 days

from phishanalyzer.storage import ScannedEmail, Store  # one saved email, and the database
from phishanalyzer.web.explain import Explanation, clean, explain  # plain words for one email

# How far back the Home page looks
DAYS = 14
# Most emails we list in each group, so the page stays short
MAX_SHOWN = 5


@dataclass
class Item:
    """One email, ready to draw as a row."""

    id: int  # used to link to the email's own page
    subject: str  # already cleaned of hidden characters
    sender: str  # the name the sender picked, cleaned
    address: str  # the sender's email address, cleaned
    scanned_at: datetime  # when we checked it
    uploaded: bool  # True if it came from a file the user picked
    x: Explanation  # the verdict and the reasons in plain words

    @property
    def reason(self) -> str:
        """The first thing that gave the email away, or the general text if there is none."""
        if self.x.evidence and self.x.evidence[0].reasons:  # we found something specific
            return self.x.evidence[0].reasons[0]  # show only the first reason on the row
        return self.x.text  # otherwise use the general sentence


@dataclass
class Home:
    """Everything the Home page needs."""

    danger: list[Item]  # dangerous emails, newest first
    careful: list[Item]  # emails to be careful with, newest first
    unchecked: list[Item]  # emails we couldn't fully check, newest first
    counts: dict[str, int]  # how many emails got each verdict
    checked: int  # how many emails came in during the last 14 days
    older: bool  # True if we have any saved email at all
    has_scans: bool  # True if there is any attachment scan to look at

    @property
    def needs_look(self) -> int:
        """How many emails the person should look at."""
        return self.counts["danger"] + self.counts["careful"] + self.counts["unchecked"]


def make_item(row: ScannedEmail) -> Item:
    """Turn one saved email into a row for a list."""
    return Item(
        id=row.id or 0,  # saved emails always have an id
        subject=clean(row.subject),  # the subject comes from the sender, so clean it
        sender=clean(row.from_display),  # same for the sender's name
        address=clean(row.from_addr, keep_end=True),  # keep the end, it shows the real company
        scanned_at=row.scanned_at,  # when it was checked
        uploaded=row.provider == "upload",  # mark files the user uploaded
        x=explain(row),  # work out the verdict in plain words
    )


def newest_first(rows: list[ScannedEmail]) -> list[ScannedEmail]:
    """Sort emails so the latest one is on top."""
    return sorted(rows, key=lambda r: (r.scanned_at, r.id or 0), reverse=True)


def build_home(store: Store, now: datetime | None = None, mailbox: str | None = None) -> Home:
    """Sort the last two weeks of email into the three groups on the Home page."""
    now = now or datetime.now(UTC)  # tests can pass in a fixed time
    since = now - timedelta(days=DAYS)  # anything older than this is left out
    groups: dict[str, list[Item]] = {"danger": [], "careful": [], "unchecked": [], "fine": []}
    for row in newest_first(store.rows_since(since, mailbox)):  # go through the newest email first
        item = make_item(row)  # get its verdict
        groups[item.x.kind].append(item)  # put it in the matching group
    counts = {kind: len(items) for kind, items in groups.items()}  # count each group
    return Home(
        danger=groups["danger"][:MAX_SHOWN],  # only show the first few
        careful=groups["careful"][:MAX_SHOWN],  # same here
        unchecked=groups["unchecked"][:MAX_SHOWN],  # and here
        counts=counts,  # the full counts, even the ones not shown
        checked=sum(counts.values()),  # everything that came in
        older=store.search(limit=1, mailbox=mailbox)[1] > 0,  # any email, however old
        has_scans=bool(store.jobs(limit=1, mailbox=mailbox)),  # is there at least one scan
    )
