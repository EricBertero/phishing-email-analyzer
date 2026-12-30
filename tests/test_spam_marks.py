"""Code Created by: Eric Bertero

2026-12-30
* test_spam_marks.py
* Checks that a sender can't give their own email the spam label with an X-Spam header.
"""

import pytest
from conftest import run

from phishanalyzer.analyzers.spam import SpamHeaderAnalyzer
from phishanalyzer.kinds import kind_of
from phishanalyzer.models import Kind, Level
from phishanalyzer.parsing import parse_message

OUTSIDE = "Received: from x.example (x.example [8.8.8.8]) by "
OWN = OUTSIDE + "mail.company.example with ESMTPS"
GMAIL = OUTSIDE + "mx.google.com with ESMTPS"
OUTLOOK = OUTSIDE + "a.mail.protection.outlook.com with SMTP"
MARKS = [
    "X-Spam-Flag: YES",
    "X-Spam-Status: Yes, score=9 required=5",
    "X-Spam-Score: 9",
]
FILTER = ("spam.filter_flagged", 20)
SENDER = ("reputation.spam_mark", 20)


def check(*lines):
    """The findings for an email that starts with these header lines."""
    text = "\r\n".join([*lines, "From: a@shop.example", "", "hi"])
    return run(SpamHeaderAnalyzer(), parse_message(text.encode()))


def found(*lines):
    return [(f.signal, f.points) for f in check(*lines)]


@pytest.mark.parametrize("mark", MARKS)
@pytest.mark.parametrize("received", [OWN, GMAIL, OUTLOOK])
def test_a_mark_from_the_sender_gives_points_but_no_label(received, mark):
    # each server adds its lines on top, so what's below was there when the email came in
    findings = check(received, mark)
    assert [(f.signal, f.points) for f in findings] == [SENDER]
    assert kind_of(findings, Level.LOW) is None


@pytest.mark.parametrize("mark", MARKS)
def test_a_mark_from_the_own_server_gives_the_label(mark):
    findings = check(mark, OWN)
    assert [(f.signal, f.points) for f in findings] == [FILTER]
    assert kind_of(findings, Level.LOW) is Kind.SPAM


def test_a_mark_added_after_the_email_was_passed_on_inside():
    inside = "Received: from gate.company.example (gate [10.0.0.5]) by mail.company.example"
    assert found(inside, MARKS[0], OWN) == [FILTER]
    assert found(MARKS[0], inside, OWN) == [FILTER]


@pytest.mark.parametrize("received", [GMAIL, OUTLOOK])
def test_gmail_and_outlook_never_write_these(received):
    assert found(MARKS[0], received) == [SENDER]


def test_without_a_server_line_nobody_knows_who_wrote_it():
    assert found(MARKS[0]) == [SENDER]


def test_a_clean_mark_does_not_hide_a_bad_one():
    for clean in ("X-Spam-Status: No, score=-2 required=5", "X-Spam-Score: 0"):
        assert found(OWN, clean, MARKS[1]) == [SENDER]
        assert found(OWN, clean, MARKS[2]) == [SENDER]


def test_it_counts_once():
    assert found(MARKS[0], OWN, *MARKS) == [FILTER]
    assert found(OWN, "X-Spam-Status: No, score=1 required=5") == []


def test_a_server_with_a_higher_limit():
    # the score alone is over the usual 5, but this server says 8
    assert found("X-Spam-Status: No, score=7 required=8", "X-Spam-Score: 7", OWN) == []
    # a limit that goes with another score doesn't hide this one
    assert found(OWN, "X-Spam-Status: No, score=1 required=99", "X-Spam-Score: 7") == [SENDER]


def test_an_endless_score_is_cut_short():
    [finding] = check(OWN, "X-Spam-Score: inf")
    assert finding.evidence["score"] == 1000
