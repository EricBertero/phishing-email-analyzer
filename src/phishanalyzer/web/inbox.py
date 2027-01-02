"""Code Created by: Eric Bertero

[2027-01-02]
* inbox.py
* Picks the emails for each list on the My inbox page, and counts what still needs a look.
"""

from __future__ import annotations

from dataclasses import dataclass, field  # makes a simple class that just holds values
from datetime import UTC, datetime, timedelta  # used to work out the last 14 days

from phishanalyzer.storage import ScannedEmail, Store  # one saved email, and the database
from phishanalyzer.storage.db import SenderRule  # a sender the person trusts or blocks
from phishanalyzer.web.explain import Explanation, clean, explain  # plain words for one email

# The lists on the page, with the names used in the address
TABS = ("look", "out", "all", "senders")
# How far back "Needs a look" goes
DAYS = 14
# Emails on one page of a list
PAGE = 25


@dataclass
class Item:
    """One email, ready to draw as a row."""

    id: int  # used to link to the email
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
class Inbox:
    """Everything the lists on the page need."""

    look: int  # how many emails still need a look
    out: int  # how many emails are out of the inbox
    any: bool  # True if we have any saved email at all
    p: int  # which page of the list this is
    pages: int = 1  # how many pages the list has
    rows: list[ScannedEmail] = field(default_factory=list)  # the saved emails on this page
    items: list[Item] = field(default_factory=list)  # the same ones, ready to draw
    senders: list[SenderRule] = field(default_factory=list)  # only filled for My senders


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


def is_out(row: ScannedEmail) -> bool:
    """True when we moved this email out of the inbox and it's still out."""
    return row.quarantined and not row.restored


def build_inbox(
    store: Store, tab: str, p: int = 1, mailbox: str | None = None, now: datetime | None = None
) -> Inbox:
    """Fill one list, and count the emails for the buttons above it."""
    now = now or datetime.now(UTC)  # tests can pass in a fixed time
    since = now - timedelta(days=DAYS)  # older emails don't ask for attention anymore
    box = Inbox(
        look=store.count_place("look", mailbox, since),  # the number in the big heading
        out=store.count_place("out", mailbox),  # all of them, so none gets forgotten
        any=store.search(limit=1, mailbox=mailbox)[1] > 0,  # any email, however old
        p=p,
    )
    if tab == "senders":  # this list shows people, not emails
        box.senders = store.sender_rules(mailbox) if mailbox else []  # only this mailbox's
        return box
    box.rows, total = store.search(
        offset=(p - 1) * PAGE,  # skip the earlier pages
        limit=PAGE,
        mailbox=mailbox,
        since=since if tab == "look" else None,  # the other lists go back all the way
        place=None if tab == "all" else tab,
    )
    box.pages = max(1, -(-total // PAGE))  # divide and round up
    box.items = [make_item(row) for row in box.rows]  # work out the plain words
    return box
