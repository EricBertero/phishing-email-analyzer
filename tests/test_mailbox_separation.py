# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_mailbox_separation.py
# * Checks that two mailboxes never share results, bookmarks or report files.

from __future__ import annotations

import asyncio

from conftest import build_eml, make_email
from fake_gmail import FakeGmail
from sqlalchemy import text

from phishanalyzer.models import Level, Verdict
from phishanalyzer.providers.gmail import GmailProvider
from phishanalyzer.reporting.render import report_basename
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import JobStatus, Store


def scan(settings, gmail, store):
    return asyncio.run(Scanner(settings, GmailProvider(gmail), store).poll_once())


def test_switching_account_starts_from_the_new_mailbox(settings):
    store = Store(":memory:")
    first, second = FakeGmail("one@example.com"), FakeGmail("two@example.com")
    # The second account is far ahead, so the first one's bookmark would be wrong for it
    second.history_id = 90_000
    first.deliver("same-id", build_eml(subject="First"))
    second.deliver("same-id", build_eml(subject="Second"))
    assert scan(settings, first, store).scanned == 1
    assert scan(settings, second, store).scanned == 1
    assert store.get_row("gmail:one@example.com", "same-id").subject == "First"
    assert store.get_row("gmail:two@example.com", "same-id").subject == "Second"
    # Going back to the first account continues where it stopped
    assert scan(settings, first, store).scanned == 0


def test_results_from_an_older_version_are_kept(settings):
    store = Store(":memory:")
    verdict = Verdict(score=5, level=Level.CLEAN, findings=[])
    gmail = FakeGmail("one@example.com")
    gmail.deliver("m1", build_eml())
    email = make_email()
    email.provider_id = "m1"
    # This is how the version before this one saved things
    store.save_result("gmail", email, verdict)
    store.enqueue_job("gmail", "m1", "sha", "a.pdf", 10, JobStatus.AWAITING_APPROVAL)
    store.set_cursor("gmail", str(gmail.history_id))

    assert scan(settings, gmail, store).scanned == 0
    key = "gmail:one@example.com"
    assert store.get_row(key, "m1") and store.get_row("gmail", "m1") is None
    assert store.job_for(key, "m1", "sha")
    assert store.get_cursor("gmail") is None
    # Running it again when both exist doesn't break or overwrite the newer row
    store.save_result("gmail", email, verdict.model_copy(update={"score": 99}))
    store.claim_unowned("gmail", key)
    assert store.get_row(key, "m1").score == 5


def test_uploads_are_not_claimed():
    store = Store(":memory:")
    email = make_email()
    email.provider_id = "u1"
    store.save_result("upload", email, Verdict(score=5, level=Level.CLEAN, findings=[]))
    store.claim_unowned("gmail", "gmail:one@example.com")
    assert store.get_row("upload", "u1")


def test_report_files_never_overwrite_each_other():
    start = "AAkALgAAAAAAHYQDEapmEc2byACqAC-EWg0A" * 4  # Outlook ids share a long beginning
    names = {
        report_basename("outlook:a@example.com", start + "x").lower(),
        report_basename("outlook:a@example.com", start + "X").lower(),  # Windows ignores case
        report_basename("outlook:b@example.com", start + "x").lower(),
        report_basename("gmail:a@example.com", "18c2f0a9b1d3e4f5").lower(),
        report_basename("gmail:b@example.com", "18c2f0a9b1d3e4f5").lower(),
    }
    assert len(names) == 5
    # The address stays out of the file name
    assert not any("example" in name for name in names)


def test_known_senders_survive_the_upgrade(tmp_path):
    db = tmp_path / "old.db"
    store, email = Store(db), make_email()
    email.provider_id = "m1"
    store.save_result("gmail", email, Verdict(score=0, level=Level.CLEAN, findings=[]))
    with store.engine.begin() as conn:
        # Older versions had no sender history, and this email came in two days ago
        conn.execute(text("DROP TABLE sender_sightings"))
        conn.execute(text("UPDATE scanned_emails SET scanned_at = datetime('now', '-2 days')"))
    store = Store(db)
    store.claim_unowned("gmail", "gmail:me@example.com")
    assert store.knows_sender("gmail:me@example.com", email.from_addr)
    assert not store.knows_sender("gmail:other@example.com", email.from_addr)
