"""Code Created by: Eric Bertero

[2026-12-28]
* test_marks.py
* Checks the "It's safe" and "It's phishing" buttons that fix a wrong verdict.
"""

import asyncio  # runs the async parts of the scanner
from datetime import timedelta  # used to make some emails look old

from sqlmodel import Session  # to change saved rows in a test
from test_dashboard import MAILBOX, PHISH, csrf_of, deliver_and_scan, env  # noqa: F401

from phishanalyzer.analyzers.history import MarkedSenderAnalyzer  # warns about marked senders
from phishanalyzer.models import Email, Finding, Level, Severity, Verdict
from phishanalyzer.storage.db import Sighting, fingerprint, utcnow


def _verdict(level: Level, score: int, critical: str = "") -> Verdict:
    """A made-up verdict, with a force critical finding when asked for."""
    findings = []
    if critical:  # only some tests need a very bad finding
        findings.append(
            Finding(
                signal=critical,
                points=90,
                severity=Severity.CRITICAL,
                message="Bad.",
                force_critical=True,
            )
        )
    return Verdict(score=score, level=level, findings=findings)


def _proved(level: Level, score: int) -> Verdict:
    """A verdict for a sender that passed DMARC."""
    verdict = _verdict(level, score)
    verdict.findings.append(
        Finding(signal="auth.dmarc_pass", points=0, severity=Severity.INFO, message="Passed.")
    )
    return verdict


def _mail(message_id: str, sender: str = "ann@example.com") -> Email:
    """A tiny made-up email."""
    return Email(provider_id=message_id, from_addr=sender, subject="Hello")


def mark(env, row, choice: str, csrf: str | None = None):  # noqa: F811
    """Press one of the buttons on the email page."""
    seen = fingerprint(env.store.get_row_by_id(row.id))  # what the page would show
    return env.client.post(
        f"/emails/{row.id}/mark",
        data={"mark": choice, "seen": seen, "csrf": csrf_of(env) if csrf is None else csrf},
        follow_redirects=False,
    )


def fresh(env, row):  # noqa: F811
    """Read the row again from the database."""
    return env.store.get_row_by_id(row.id)


def test_safe_changes_what_the_app_shows(env):  # noqa: F811
    row = deliver_and_scan(env)  # a phishing email
    assert mark(env, row, "safe").headers["location"].endswith("notice=marked")
    after = fresh(env, row)
    assert after.marked == "safe"
    assert after.level == row.level  # what the checks said is kept
    page = env.client.get(f"/emails/{row.id}").text
    assert "You marked this as safe" in page
    assert "Likely phishing" not in page
    assert env.store.search(result="fine", mailbox=MAILBOX)[1] == 1
    assert env.store.search(result="danger", mailbox=MAILBOX)[1] == 0


def test_phishing_changes_what_the_app_shows(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m9"), _verdict(Level.CLEAN, 0))
    mark(env, row, "phishing")
    assert env.store.search(result="danger", mailbox=MAILBOX)[1] == 1
    assert "You marked this as phishing" in env.client.get(f"/emails/{row.id}").text


def test_undo_goes_back_to_what_the_checks_said(env):  # noqa: F811
    row = deliver_and_scan(env)
    mark(env, row, "safe")
    mark(env, row, "none")
    assert fresh(env, row).marked is None
    assert env.store.search(result="danger", mailbox=MAILBOX)[1] == 1


def test_bad_form_changes_nothing(env):  # noqa: F811
    row = deliver_and_scan(env)
    assert "bad-csrf" in mark(env, row, "safe", csrf="nope").headers["location"]
    assert mark(env, row, "banana").status_code == 400
    assert fresh(env, row).marked is None


def test_label_in_the_mailbox_follows_the_mark(env):  # noqa: F811
    env.settings.dry_run = False
    row = deliver_and_scan(env)
    mark(env, row, "safe")
    assert "Phish/Clean" in env.gmail.label_names_of("m1")
    mark(env, row, "phishing")
    assert "Phish/Critical" in env.gmail.label_names_of("m1")


def test_safe_brings_a_moved_email_back(env):  # noqa: F811
    env.settings.dry_run = False
    env.settings.quarantine_critical = True
    row = env.store.save_result(
        MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95, "urls.blocklisted")
    )
    env.gmail.deliver("m1", PHISH)
    asyncio.run(env.scanner.retry_labels())  # labels it and moves it out
    assert "INBOX" not in env.gmail.label_names_of("m1")
    mark(env, row, "safe")
    assert "INBOX" in env.gmail.label_names_of("m1")
    mark(env, row, "phishing")  # changed their mind, so it moves out again
    assert "INBOX" not in env.gmail.label_names_of("m1")


def test_taking_back_safe_moves_it_out_again(env):  # noqa: F811
    env.settings.dry_run = False
    env.settings.quarantine_critical = True
    row = env.store.save_result(
        MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95, "urls.blocklisted")
    )
    env.gmail.deliver("m1", PHISH)
    asyncio.run(env.scanner.retry_labels())
    mark(env, row, "safe")
    mark(env, row, "none")  # pressed it by mistake
    assert "INBOX" not in env.gmail.label_names_of("m1")


def test_a_worse_second_check_drops_the_safe_mark(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.SUSPICIOUS, 40))
    env.store.set_mark(row.id, "safe")
    again = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.SUSPICIOUS, 40))
    assert again.marked == "safe"  # nothing new, so the person's answer stays
    worse = _verdict(Level.CRITICAL, 95, "urls.blocklisted")
    assert env.store.save_result(MAILBOX, _mail("m1"), worse).marked is None


def test_safe_makes_a_proven_sender_known(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _proved(Level.SUSPICIOUS, 40))
    mark(env, row, "safe")
    with Session(env.store.engine) as s:
        seen = s.get(Sighting, (MAILBOX, "m1"))
        assert seen.fine
        seen.first_seen = utcnow() - timedelta(days=3)  # known senders must be a day old
        s.add(seen)
        s.commit()
    assert env.store.knows_sender(MAILBOX, "ann@example.com")


def test_safe_never_trusts_a_forged_sender(env):  # noqa: F811
    forged = _verdict(Level.SUSPICIOUS, 40)
    forged.findings.append(
        Finding(signal="auth.dmarc_fail", points=30, severity=Severity.HIGH, message="Forged.")
    )
    row = env.store.save_result(MAILBOX, _mail("m1"), forged)
    mark(env, row, "safe")
    with Session(env.store.engine) as s:
        assert not s.get(Sighting, (MAILBOX, "m1")).fine


def test_later_mail_from_a_marked_sender_is_warned_about(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CLEAN, 0))
    checker = MarkedSenderAnalyzer(env.store, MAILBOX)
    later = _mail("m2", "Ann@Example.com")  # capital letters don't matter
    assert asyncio.run(checker.analyze(later)) == []
    mark(env, row, "phishing")
    found = asyncio.run(checker.analyze(later))
    assert [f.signal for f in found] == ["history.marked_phishing"]
    assert asyncio.run(checker.analyze(_mail("m1"))) == []  # not about itself
    # "safe" on an email that proved nothing doesn't clear it, one that passed DMARC does
    other = env.store.save_result(MAILBOX, _mail("m3"), _verdict(Level.CLEAN, 0))
    mark(env, other, "safe")
    assert asyncio.run(checker.analyze(later))
    proven = env.store.save_result(MAILBOX, _mail("m4"), _proved(Level.CLEAN, 0))
    mark(env, proven, "safe")
    assert asyncio.run(checker.analyze(later)) == []


def test_an_old_page_cannot_approve_a_new_verdict(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.SUSPICIOUS, 40))
    old = fingerprint(row)  # what the person was looking at
    env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95, "urls.blocklisted"))
    form = {"mark": "safe", "seen": old, "csrf": csrf_of(env)}
    reply = env.client.post(f"/emails/{row.id}/mark", data=form, follow_redirects=False)
    assert "notice=changed" in reply.headers["location"]
    assert fresh(env, row).marked is None


def test_new_signs_drop_safe_even_on_a_partial_check(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95))
    env.store.set_mark(row.id, "safe")
    # lower score, but with a warning that wasn't there before
    new = _verdict(Level.CRITICAL, 90, "urls.blocklisted")
    new.partial = True
    assert env.store.save_result(MAILBOX, _mail("m1"), new).marked is None


def test_taking_back_phishing_returns_it_to_the_inbox(env):  # noqa: F811
    env.settings.dry_run = False
    env.settings.quarantine_critical = True
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CLEAN, 0))
    env.gmail.deliver("m1", PHISH)
    mark(env, row, "phishing")
    assert "INBOX" not in env.gmail.label_names_of("m1")
    mark(env, row, "none")
    assert "INBOX" in env.gmail.label_names_of("m1")


def test_taking_back_safe_keeps_an_email_the_person_moved_back(env):  # noqa: F811
    env.settings.dry_run = False
    env.settings.quarantine_critical = True
    row = env.store.save_result(
        MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95, "urls.blocklisted")
    )
    env.gmail.deliver("m1", PHISH)
    asyncio.run(env.scanner.retry_labels())
    env.client.post(f"/emails/{row.id}/restore", data={"csrf": csrf_of(env)})
    mark(env, row, "safe")
    mark(env, row, "none")
    assert "INBOX" in env.gmail.label_names_of("m1")


def test_uploads_and_foreign_letters_count_for_the_sender(env):  # noqa: F811
    row = env.store.save_result("upload", _mail("u1", "ÖMER@example.com"), _verdict(Level.LOW, 15))
    mark(env, row, "phishing")
    assert env.store.sender_marked_phishing(MAILBOX, "ömer@example.com", "m2")


def test_a_dropped_safe_stops_trusting_the_sender(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _proved(Level.CRITICAL, 95))
    env.store.set_mark(row.id, "safe")
    new = _proved(Level.CRITICAL, 90)
    new.partial = True
    new.findings.append(_verdict(Level.CRITICAL, 90, "urls.blocklisted").findings[0])
    env.store.save_result(MAILBOX, _mail("m1"), new)
    with Session(env.store.engine) as s:
        assert not s.get(Sighting, (MAILBOX, "m1")).fine


def test_an_uploaded_file_cannot_clear_a_warning(env):  # noqa: F811
    bad = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CLEAN, 0))
    env.store.set_mark(bad.id, "phishing")
    file = env.store.save_result("upload", _mail("u1"), _proved(Level.LOW, 15))
    env.store.set_mark(file.id, "safe")
    assert env.store.sender_marked_phishing(MAILBOX, "ann@example.com", "m2")
