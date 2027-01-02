"""Code Created by: Eric Bertero

[2027-01-02]
* test_inbox.py
* Checks the My inbox page: its lists, moving an email out, and trusting or blocking a sender.
"""

import asyncio  # runs the async parts of the scanner
import sqlite3  # to change a database the way an older version left it
from contextlib import closing  # closes the database after the test

import pytest  # runs one test with different values
from conftest import build_eml  # makes a made-up email
from fake_graph import FakeGraph, FakeSession  # a pretend Outlook mailbox
from test_dashboard import MAILBOX, PHISH, csrf_of, deliver_and_scan, env  # noqa: F401
from test_marks import _mail, _proved, _verdict, fresh

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.models import Finding, Level, Severity
from phishanalyzer.providers import ProviderError
from phishanalyzer.providers.outlook import OutlookProvider
from phishanalyzer.scoring import score_findings
from phishanalyzer.storage import Store
from phishanalyzer.storage.db import fingerprint

FINE = build_eml(subject="Team newsletter", from_="Ann <ann@example.com>")  # a harmless email


def press(env, row, path, tab="look", **data):  # noqa: F811
    """Press one of the buttons next to an email."""
    form = {"csrf": csrf_of(env), "tab": tab, "seen": fingerprint(fresh(env, row)), **data}
    return env.client.post(f"/emails/{row.id}/{path}", data=form, follow_redirects=False)


def sender(env, address, rule, **data):  # noqa: F811
    """Use the form on My senders."""
    form = {"csrf": csrf_of(env), "address": address, "rule": rule, **data}
    return env.client.post("/senders", data=form, follow_redirects=False)


def in_inbox(env, message_id):  # noqa: F811
    """Is this email still in the pretend Gmail inbox?"""
    return "INBOX" in env.gmail.label_names_of(message_id)


def test_moving_an_email_out_and_back(env):  # noqa: F811
    row = deliver_and_scan(env, "bad", PHISH)
    html = env.client.get("/").text
    assert "1 email needs a look" in html and "Move it out" in html
    assert in_inbox(env, "bad")  # nothing moves by itself, that setting is off
    answer = press(env, row, "move-out")
    assert answer.headers["location"] == "/?show=look&notice=moved-out"
    assert not in_inbox(env, "bad")
    # it's dealt with, so it's only on the other list now
    assert "up to date" in env.client.get("/").text
    out = env.client.get("/?show=out").text
    assert "Moved out (1)" in out and "You moved it out" in out and "put it back" in out
    press(env, row, "mark", tab="out", mark="safe")
    assert in_inbox(env, "bad")
    assert "Moved out (0)" in env.client.get("/?show=out").text


def test_email_moved_out_by_hand_stays_out_after_a_new_check(env):  # noqa: F811
    row = deliver_and_scan(env, "ok", FINE)
    press(env, row, "move-out")
    asyncio.run(env.scanner.scan_message("ok"))
    assert not in_inbox(env, "ok") and fresh(env, row).moved_out


def test_email_that_could_not_be_checked_can_be_moved_out_and_back(env):  # noqa: F811
    env.gmail.deliver("m1", FINE)
    row = env.store.save_error(MAILBOX, "m1", "ValueError: bad")
    press(env, row, "move-out")
    assert not in_inbox(env, "m1")
    assert "Put it back in my inbox" in env.client.get("/?show=out").text
    press(env, row, "restore", tab="out")
    assert in_inbox(env, "m1")


def test_a_move_that_fails_changes_nothing(env, monkeypatch):  # noqa: F811
    row = deliver_and_scan(env, "bad", PHISH)

    def offline(message_id):
        raise ProviderError("offline")

    monkeypatch.setattr(env.scanner.provider, "move_out", offline)
    answer = press(env, row, "move-out")
    assert "notice=mailbox" in answer.headers["location"]
    assert f"id={row.id}" in answer.headers["location"]  # the email stays open
    assert not fresh(env, row).quarantined and not fresh(env, row).handled
    # the rule is saved, but they're told that this email is still there
    ok = deliver_and_scan(env, "ok", FINE)
    answer = press(env, ok, "sender", rule="blocked")
    assert "notice=blocked-not-moved" in answer.headers["location"]
    assert not fresh(env, ok).quarantined


def test_test_mode_moves_nothing(env):  # noqa: F811
    row = deliver_and_scan(env, "bad", PHISH)
    env.settings.dry_run = True
    assert "notice=dry-run" in press(env, row, "move-out").headers["location"]
    assert in_inbox(env, "bad") and "Move it out" not in env.client.get("/").text


def test_buttons_need_the_form_token(env):  # noqa: F811
    row = deliver_and_scan(env, "ok", FINE)
    for path, extra in (("move-out", {}), ("done", {}), ("sender", {"rule": "blocked"})):
        answer = press(env, row, path, csrf="wrong", **extra)
        assert "bad-csrf" in answer.headers["location"]
    assert "bad-csrf" in sender(env, "a@example.com", "blocked", csrf="wrong").headers["location"]
    assert in_inbox(env, "ok") and not fresh(env, row).handled
    assert env.store.sender_rules() == []


def test_somebody_elses_email_cannot_be_opened_or_changed(env):  # noqa: F811
    theirs = env.store.save_result("gmail:boss@example.com", _mail("m1"), _verdict(Level.HIGH, 70))
    assert "ann@example.com" not in env.client.get(f"/?id={theirs.id}").text
    for path, extra in (("move-out", {}), ("done", {}), ("sender", {"rule": "blocked"})):
        assert press(env, theirs, path, **extra).status_code == 404
    env.store.set_sender_rule("gmail:boss@example.com", "secret@example.com", "blocked")
    assert "secret@example.com" not in env.client.get("/?show=senders").text


def test_odd_addresses_still_show_the_page(env):  # noqa: F811
    deliver_and_scan(env, "bad", PHISH)
    for query in ("show=bogus", "id=999", "id=-1", f"id={10**30}", "p=0", f"p={10**30}"):
        assert env.client.get(f"/?{query}").status_code == 200, query
    # a made-up list name must not end up in the address we send them to
    row = env.store.get_row(MAILBOX, "bad")
    assert press(env, row, "done", tab="//evil.example").headers["location"].startswith("/emails/")


def test_done_only_counts_for_the_verdict_they_saw(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.SUSPICIOUS, 40))
    assert "notice=changed" in press(env, row, "done", seen="old").headers["location"]
    assert "1 email needs" in env.client.get("/").text
    press(env, row, "done")
    assert "up to date" in env.client.get("/").text
    # a worse result brings it back on the list
    env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CRITICAL, 95))
    assert "1 email needs" in env.client.get("/").text


def test_scam_button_moves_it_out_and_taking_it_back_returns_it(env):  # noqa: F811
    row = deliver_and_scan(env, "ok", FINE)
    assert "This is a scam" in env.client.get("/?show=all").text
    press(env, row, "mark", tab="all", mark="phishing", move="1")
    assert not in_inbox(env, "ok")
    press(env, row, "mark", tab="all", mark="none")
    assert in_inbox(env, "ok")


def test_dangerous_emails_come_first(env):  # noqa: F811
    env.store.save_result(MAILBOX, _mail("m1", "bad@example.com"), _verdict(Level.HIGH, 70))
    env.store.save_result(MAILBOX, _mail("m2", "odd@example.com"), _verdict(Level.SUSPICIOUS, 40))
    html = env.client.get("/").text
    assert html.index("bad@example.com") < html.index("odd@example.com")


def test_blocking_moves_this_email_and_the_next_ones(env):  # noqa: F811
    row = deliver_and_scan(env, "one", FINE)
    press(env, row, "sender", rule="blocked")
    assert not in_inbox(env, "one")
    two = deliver_and_scan(env, "two", FINE)
    assert not in_inbox(env, "two") and two.quarantined and two.handled
    assert "You blocked this sender" in env.client.get("/?show=out").text
    # one they put back stays in the inbox, also after another check
    press(env, two, "restore", tab="out")
    asyncio.run(env.scanner.scan_message("two"))
    assert in_inbox(env, "two")
    # without the rule, new email stays in the inbox again
    sender(env, "ANN@example.com", "none")
    deliver_and_scan(env, "three", FINE)
    assert in_inbox(env, "three")


def test_a_forged_address_cannot_be_blocked_or_trusted(env):  # noqa: F811
    verdict = _verdict(Level.HIGH, 70)
    verdict.findings.append(
        Finding(signal="auth.dmarc_fail", points=30, severity=Severity.HIGH, message="Failed.")
    )
    row = env.store.save_result(MAILBOX, _mail("m1"), verdict)
    assert "Block this sender" not in env.client.get("/").text
    for rule in ("blocked", "trusted"):  # an old open page could still send it
        assert "notice=changed" in press(env, row, "sender", rule=rule).headers["location"]
    assert env.store.sender_rules() == []


def test_trust_is_only_offered_for_a_proven_address(env):  # noqa: F811
    row = env.store.save_result(MAILBOX, _mail("m1"), _verdict(Level.CLEAN, 0))
    assert "Trust this sender" not in env.client.get("/?show=all").text
    assert "notice=changed" in press(env, row, "sender", rule="trusted").headers["location"]
    row = env.store.save_result(MAILBOX, _mail("m2", "bob@example.com"), _proved(Level.CLEAN, 0))
    assert "Trust this sender" in env.client.get("/?show=all").text
    press(env, row, "sender", tab="all", rule="trusted")
    assert env.store.sender_rule(MAILBOX, "BOB@example.com") == "trusted"
    # calling one of their emails a scam ends the trust
    press(env, row, "mark", mark="phishing")
    assert env.store.sender_rule(MAILBOX, "bob@example.com") is None


@pytest.mark.parametrize(
    "address", ["@example.com", "example.com", "a b@example.com", "a@b@example.com", "", "a@b"]
)
def test_rules_need_one_whole_address(env, address):  # noqa: F811
    answer = sender(env, address, "trusted")
    assert answer.status_code == 422 or "bad-address" in answer.headers["location"]
    assert env.store.sender_rules() == []


def test_my_senders_list(env):  # noqa: F811
    sender(env, "News@Example.com ", "blocked")
    sender(env, "news@example.com", "trusted")  # replaces the first rule
    html = env.client.get("/?show=senders").text
    assert (
        "news@example.com" in html and "Trusted</strong>" in html and "Blocked</strong>" not in html
    )
    sender(env, "news@example.com", "none")
    assert "trusted or blocked anyone yet" in env.client.get("/?show=senders").text


def test_marking_an_uploaded_copy_also_ends_the_trust(env):  # noqa: F811
    sender(env, "ann@example.com", "trusted")
    sender(env, "bob@example.com", "trusted")
    file = env.store.save_result("upload", _mail("u1"), _verdict(Level.LOW, 15))
    env.store.set_mark(file.id, "phishing")
    assert [rule.address for rule in env.store.sender_rules()] == ["bob@example.com"]


def test_putting_it_back_does_not_call_it_safe(env):  # noqa: F811
    row = deliver_and_scan(env, "bad", PHISH)
    press(env, row, "move-out")
    assert "Put it back in my inbox" in env.client.get("/?show=out").text
    press(env, row, "restore", tab="out")
    assert in_inbox(env, "bad") and fresh(env, row).marked is None


def test_a_put_back_email_that_gets_worse_needs_a_look_again(env):  # noqa: F811
    env.gmail.deliver("m1", PHISH)
    row = env.store.save_error(MAILBOX, "m1", "ValueError: bad")
    press(env, row, "move-out")
    press(env, row, "restore", tab="out")
    assert "up to date" in env.client.get("/").text
    asyncio.run(env.scanner.scan_message("m1"))  # now the check works, and it's dangerous
    assert "1 email needs" in env.client.get("/").text


def test_upgrade_knows_what_they_already_put_back(tmp_path):
    path = tmp_path / "old.db"
    store = Store(path)
    for number in ("m1", "m2"):
        store.save_result(MAILBOX, _mail(number), _verdict(Level.CRITICAL, 95))
    store.mark_restored(1)
    store.engine.dispose()
    with closing(sqlite3.connect(path)) as conn, conn:  # the way the version before left it
        conn.execute("ALTER TABLE scanned_emails DROP COLUMN handled")
    store = Store(path)
    assert [row.provider_id for row in store.search(place="look")[0]] == ["m2"]
    store.engine.dispose()


def test_blocking_an_email_the_app_already_moved(env):  # noqa: F811
    env.settings.quarantine_critical = True
    row = deliver_and_scan(env, "bad", PHISH)
    assert fresh(env, row).quarantined and "1 email needs" in env.client.get("/").text
    press(env, row, "sender", rule="blocked")
    assert "up to date" in env.client.get("/").text


def test_blocking_only_promises_what_can_happen(env):  # noqa: F811
    env.settings.dry_run = True
    assert "blocked-dry-run" in sender(env, "a@example.com", "blocked").headers["location"]


def test_very_long_address_gets_no_rule(env):  # noqa: F811
    long = "a@" + "b" * 1500 + ".example.com"
    row = env.store.save_result(MAILBOX, _mail("m1", long), _verdict(Level.SUSPICIOUS, 40))
    press(env, row, "sender", rule="blocked")
    assert env.store.sender_rules() == []


def _finding(signal, points):
    """A made-up finding."""
    return Finding(signal=signal, points=points, severity=Severity.INFO, message="x")


def test_trust_drops_weak_signs_only_for_a_proven_address(settings):
    weak = [_finding("history.first_time_sender", 10), _finding("wording.like_phishing", 25)]
    strong = [
        _finding(signal, 30)
        for signal in ("attachments.password", "fraud.bank_change", "content.credential_request")
    ]
    trusted = _finding("history.trusted_sender", 0)
    proven = _finding("auth.dmarc_pass", 0)
    assert score_findings([*weak, trusted, proven], settings).score == 0
    # without proof the address could be forged, so the trust counts for nothing
    plain = score_findings(weak, settings).score
    assert plain > 0 and score_findings([*weak, trusted], settings).score == plain
    # with two From lines the proof may be about the other one
    two = _finding("headers.unclear_sender", 0)
    assert score_findings([*weak, two, trusted, proven], settings).score == plain
    # any other sign makes the whole email count as if nobody had trusted them
    for sign in strong:
        mail = [*weak, sign, proven]
        normal = score_findings(mail, settings)
        assert score_findings([*mail, trusted], settings).score == normal.score


def test_trusted_sender_is_checked_in_its_own_mailbox(settings):
    store = Store(":memory:")
    store.set_sender_rule(MAILBOX, "ann@example.com", "trusted")

    def signals(mailbox):
        found = []
        for analyzer in build_analyzers(settings, None, store, mailbox):
            if analyzer.name == "trusted_sender":  # the other checks don't matter here
                found += asyncio.run(analyzer.analyze(_mail("m1", "ANN@example.com")))
        return [f.signal for f in found]

    assert signals(MAILBOX) == ["history.trusted_sender"]
    assert signals("gmail:other@example.com") == []


def test_outlook_moves_out_only_what_is_in_the_inbox():
    graph = FakeGraph()
    provider = OutlookProvider(FakeSession(), graph.client())
    graph.deliver("a")
    provider.move_out("a")
    assert "Quarantine" in graph.folder_of("a")
    provider.restore("a")
    assert graph.folder_of("a") == "Inbox"
