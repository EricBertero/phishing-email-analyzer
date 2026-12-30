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


def test_the_own_servers_answer_beats_the_one_of_another_server():
    # a mailing list can leave its own marks in the emails it passes on
    assert found("X-Spam-Status: No, score=-1 required=5", OWN, MARKS[1]) == []


def test_it_counts_once():
    assert found(MARKS[0], OWN, *MARKS) == [FILTER]
    assert found(OWN, "X-Spam-Status: No, score=1 required=5") == []


@pytest.mark.parametrize(
    ("status", "score"),
    [
        ("No, score=7 required=8", "7"),
        # some servers round the score
        ("No, score=7.2 required=10.0", "7"),
        # and cPanel writes ten times the score there
        ("No, score=0.8", "8"),
    ],
)
def test_the_status_decides_over_the_plain_score(status, score):
    lines = [f"X-Spam-Status: {status}", f"X-Spam-Score: {score}"]
    assert found(*lines, OWN) == found(OWN, *lines) == []


@pytest.mark.parametrize(
    "line",
    [
        "from [8.8.8.8] (helo=[10.0.0.1]) by mail.company.example with esmtp",
        "from r.example ([8.8.8.8] helo=[IPv6:fe80::1]) by mail.company.example with esmtp",
        "from unknown (HELO 10.0.0.1) (8.8.8.8) by mail.company.example with SMTP",
        "from unknown (EHLO [10.0.0.1]) (8.8.8.8) by mail.company.example with SMTP",
    ],
)
def test_the_name_a_sender_gives_itself_is_not_its_address(line):
    # otherwise its line looks like one from inside, and the made up line below gets trusted
    fake = "Received: from a.example (a.example [9.9.9.9]) by b.example with SMTP"
    lines = [f"Received: {line}", MARKS[0], fake]
    assert found(*lines) == [SENDER]
    email = parse_message("\r\n".join([*lines, "From: a@shop.example", "", "hi"]).encode())
    assert email.sender_ip == "8.8.8.8"


def test_an_endless_score_is_cut_short():
    [finding] = check(OWN, "X-Spam-Score: inf")
    assert finding.evidence["score"] == 1000
