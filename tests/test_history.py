"""Code Created by: Eric Bertero

2026-12-27
* test_history.py
* Checks the warning for people who never wrote to this mailbox before.
"""

import asyncio
from datetime import timedelta

import pytest
from conftest import make_email, run, signals
from sqlalchemy import text
from sqlmodel import Session, select

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.headers import HeaderAnalyzer
from phishanalyzer.analyzers.history import MIN_DAYS, MIN_EMAILS, FirstTimeSenderAnalyzer
from phishanalyzer.models import Finding, Level, Severity, Verdict
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.scoring import score_findings
from phishanalyzer.storage import Store
from phishanalyzer.storage.db import Sighting, utcnow

PASS = Finding(signal="auth.dmarc_pass", points=0, severity=Severity.INFO, message="ok")
FAIL = Finding(signal="auth.dmarc_fail", points=0, severity=Severity.HIGH, message="bad")


def finding(signal, points=15):
    return Finding(signal=signal, points=points, severity=Severity.LOW, message=signal)


def save(store, name, sender, level=Level.CLEAN, provider="gmail", days_ago=30, auth=PASS):
    # put one older email in the database
    email = make_email(from_=sender)
    email.provider_id = f"old-{name}"
    store.save_result(provider, email, Verdict(score=0, level=level, findings=[auth]))
    move(store, email.provider_id, days_ago)


def move(store, provider_id, days_ago):
    # pretend an email came in some days ago
    with Session(store.engine) as s:
        for sighting in s.exec(select(Sighting).where(Sighting.provider_id == provider_id)):
            sighting.first_seen = utcnow() - timedelta(days=days_ago)
            s.add(sighting)
        s.commit()


@pytest.fixture
def store():
    # a mailbox that has been watched long enough to know who writes to it
    store = Store(":memory:")
    for n in range(MIN_EMAILS):
        save(store, n, f"Person <p{n}@known{n}.example>")
    return store


def first_time(store, sender, provider="gmail") -> bool:
    email = make_email(from_=sender)
    email.provider_id = "new"
    return "history.first_time_sender" in signals(
        run(FirstTimeSenderAnalyzer(store, provider), email)
    )


def test_new_and_known_senders(store):
    assert first_time(store, "New <a@new.example>")
    assert not first_time(store, "Person <p1@known1.example>")
    # a colleague at the same company isn't a stranger
    assert not first_time(store, "Someone <else@known1.example>")
    assert not first_time(store, "Someone <else@mail.known1.example>")


def test_free_webmail_goes_by_the_whole_address(store):
    save(store, "g", "Friend <friend.example@gmail.com>")
    assert not first_time(store, "Friend <FRIEND.example@gmail.com>")
    assert first_time(store, "Stranger <stranger.example@gmail.com>")


def test_similar_domains_and_wildcards_are_not_the_same_sender(store):
    save(store, "s", "Shop <a@myshop.example>")
    assert first_time(store, "Shop <a@shop.example>")
    # % and _ mean "anything" in a database search
    assert first_time(store, "X <a@%.example>")
    assert first_time(store, "X <a@m_shop.example>")


def test_only_mail_that_looked_fine_makes_a_sender_known(store):
    save(store, "bad", "Scam <a@scam.example>", level=Level.SUSPICIOUS)
    assert first_time(store, "Scam <a@scam.example>")


def test_an_email_from_minutes_ago_is_not_enough(store):
    # a scammer could send a harmless email first and the real one right after
    save(store, "warmup", "Scam <a@scam.example>", days_ago=0)
    assert first_time(store, "Scam <a@scam.example>")


def test_mailboxes_do_not_share_history(store):
    save(store, "o", "Shop <a@shop.example>", provider="outlook")
    assert first_time(store, "Shop <a@shop.example>")


def check(store, provider_id, sender) -> bool:
    # check an email that is already in the database
    email = make_email(from_=sender)
    email.provider_id = provider_id
    found = run(FirstTimeSenderAnalyzer(store, "gmail"), email)
    return "history.first_time_sender" in signals(found)


def test_checking_an_email_again_gives_the_same_answer(store):
    # a harmless email, the scam an hour later, and another harmless one after that
    sender = "Scam <a@scam.example>"
    save(store, "before", sender, days_ago=5.04)
    save(store, "scam", sender, days_ago=5)
    save(store, "after", sender, days_ago=2)
    assert check(store, "old-scam", sender)
    # the last one really has an older email to compare with
    assert not check(store, "old-after", sender)


def test_saving_again_keeps_the_first_date(store):
    save(store, "shop", "Shop <a@shop.example>")
    email = make_email(from_="Shop <a@shop.example>")
    email.provider_id = "old-shop"
    store.save_result("gmail", email, Verdict(score=0, level=Level.CLEAN, findings=[PASS]))
    assert not first_time(store, "Shop <a@shop.example>")


def test_mail_that_could_be_forged_does_not_vouch_for_the_company(store):
    save(store, "none", "Shop <a@shop.example>", auth=finding("auth.dmarc_none"))
    # the same address is known, other people at the company are not
    assert not first_time(store, "Shop <a@shop.example>")
    assert first_time(store, "Boss <boss@shop.example>")
    save(store, "fail", "Bank <a@bank.example>", auth=FAIL)
    assert first_time(store, "Bank <a@bank.example>")


def test_history_is_filled_from_an_older_database(tmp_path):
    path = tmp_path / "old.db"
    old = Store(path)
    save(old, "shop", "Shop <a@shop.example>")
    with old.engine.begin() as connection:
        connection.execute(text("DROP TABLE sender_sightings"))
    with Session(Store(path).engine) as s:
        assert [x.address for x in s.exec(select(Sighting))] == ["a@shop.example"]


@pytest.mark.parametrize(
    "sender", ["Boss", "a@[192.0.2.1]", "a@com", "a@one.example, b@two.example", ""]
)
def test_unclear_sender_gets_its_own_warning(sender):
    raw = f"From: {sender}\r\nSubject: x\r\n\r\nhi".encode()
    assert "headers.unclear_sender" in signals(run(HeaderAnalyzer(), parse_message(raw)))


def test_two_from_lines():
    raw = b"From: a@one.example\r\nFrom: b@two.example\r\n\r\nhi"
    assert "headers.unclear_sender" in signals(run(HeaderAnalyzer(), parse_message(raw)))
    assert "headers.unclear_sender" not in signals(run(HeaderAnalyzer(), make_email()))


def test_very_long_address_does_not_break_the_check(store):
    email = make_email()
    email.from_addr = "a@" + "b" * 60_000 + ".example"
    email.provider_id = "long"
    assert run(FirstTimeSenderAnalyzer(store, "gmail"), email) == []
    store.save_result("gmail", email, Verdict(score=0, level=Level.CLEAN, findings=[]))


def test_quiet_until_the_mailbox_is_known():
    # everybody is new on the first day, so a warning would mean nothing
    assert not first_time(Store(":memory:"), "New <a@new.example>")
    busy = Store(":memory:")
    for n in range(MIN_EMAILS):
        save(busy, n, f"P <p@d{n}.example>", days_ago=MIN_DAYS - 1)
    assert not first_time(busy, "New <a@new.example>")


@pytest.mark.parametrize(
    ("signal", "extra"),
    [("fraud.bank_change", 10), ("content.payment_lure", 10), ("attachments.html", 10),
     ("headers.suspicious_tld", 0)],
)  # fmt: skip
def test_a_request_from_a_stranger_counts_for_more(settings, signal, extra):
    first = finding("history.first_time_sender", 5)
    assert score_findings([first, finding(signal)], settings).score == 20 + extra
    # the bonus needs both
    assert score_findings([finding(signal)], settings).score == 15


def test_bonus_can_be_turned_off(settings):
    settings.weights = {"combo.first_time_request": 0}
    found = [finding("history.first_time_sender", 5), finding("fraud.bank_change")]
    assert score_findings(found, settings).score == 20


def test_used_when_a_mailbox_is_watched(settings, store):
    analyzers = build_analyzers(settings, None, store, "gmail")
    email = make_email(from_="New <a@new.example>", text="We have an outstanding invoice.")
    email.provider_id = "new"
    verdict = asyncio.run(analyze_email(email, settings, analyzers))
    assert "combo.first_time_request" in {f.signal for f in verdict.findings}
    # one saved email on its own has no mailbox to compare with
    assert "history" not in {a.name for a in build_analyzers(settings, None)}
