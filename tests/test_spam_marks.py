"""Code Created by: Eric Bertero

2026-12-30
* test_spam_marks.py
* Checks that a sender can't give their own email the spam label with an X-Spam header.
"""

import time

import pytest
from conftest import run

from phishanalyzer.analyzers.spam import SpamHeaderAnalyzer
from phishanalyzer.kinds import kind_of
from phishanalyzer.models import Kind, Level
from phishanalyzer.parsing import parse_message
from phishanalyzer.parsing.received import parse_hop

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


@pytest.mark.parametrize(
    "line",
    ["from h.example (r.example) by ", "from [10.0.0.1] (r.example port 25) by "],
)
def test_a_line_without_a_clear_address_gives_no_label(line):
    unclear = f"Received: {line}mail.company.example with SMTP"
    assert found(unclear, MARKS[0], OWN) == [SENDER]


@pytest.mark.parametrize(
    "line",
    [
        "from mail.company.example by mail.company.example with LMTP id abc",
        "by mail.company.example (Postfix, from userid 1000) id abc; Mon, 1 Jan 2024 (UTC)",
        "(qmail 1234 invoked from network); 1 Jan 2024 10:00:00 -0000",
        "from a.corp.example (fe80::a1b2%12) by b.corp.example (fe80::c3%12) with SMTP Server",
        "from mail.company.example ([unix socket]) by mail.company.example with LMTPA",
        "from localhost (localhost [127.0.0.1]) by mail.company.example with ESMTP",
    ],
)
def test_a_line_from_inside_keeps_the_label(line):
    assert found(f"Received: {line}", MARKS[0], OWN) == [FILTER]


@pytest.mark.parametrize("mark", MARKS)
def test_a_no_from_the_sender_cant_hide_a_yes(mark):
    # some servers add their mark at the bottom, below what the sender wrote
    name = mark.split(":")[0]
    no = {"X-Spam-Flag": "NO", "X-Spam-Status": "No, score=-1 required=5", "X-Spam-Score": "-1"}
    assert found(OWN, f"{name}: {no[name]}", mark) == [SENDER]


def test_a_no_at_the_bottom_cant_hide_the_top_one():
    assert found(OWN, "X-Spam-Score: 7", "X-Spam-Status: No", MARKS[1].replace("Yes", "No")) == [
        SENDER
    ]
    assert found("X-Spam-Score: 7", "X-Spam-Status: No", "X-Spam-Status: No, score=0", OWN) == [
        FILTER
    ]


def test_many_marks_are_read_quickly():
    lines = ["X-Spam-Status: No " + "s" * 100_000, *["X-Spam-Score: 0"] * 8_000]
    start = time.monotonic()
    assert found(OWN, *lines) == []
    assert time.monotonic() - start < 3


@pytest.mark.parametrize(
    "line",
    [
        "from unknown (HELO a 10.0.0.1) (8.8.8.8)",
        "from unknown (HELO (10.0.0.1)) (8.8.8.8)",
        "from r.example (helo = [10.0.0.1]) ([8.8.8.8])",
        # Sendmail adds this when the name and the address don't belong together
        "from h.example (r.example [8.8.8.8] (may be forged))",
        # Exim can write the port behind the address
        "from [8.8.8.8]:57914 (helo=h.example)",
        "from [8.8.8.8]:57914 (port=57914 helo=[10.0.0.1])",
        "from r.example ([8.8.8.8]:57914 helo=h.example)",
        # some servers ask the sender's computer for a user name and write that down too
        "from unknown (HELO h.example) (10.0.0.1@8.8.8.8)",
        "from r.example ([8.8.8.8] helo=foo.by ident=x)",
        # no round brackets at all
        "from h.example [8.8.8.8]",
        # a computer whose real name ends in helo
        "from h.example (x.helo [8.8.8.8])",
        "from h.example (IDENT:10.0.0.1@r.example [8.8.8.8])",
        # CommuniGate, when somebody logged in to send
        "from [8.8.8.8] (account u@x.example HELO [10.0.0.1])",
        "from [8.8.8.8] (HELO h.example)",
        "from r.example ([8.8.8.8] helo=h.example ident=a) by b with local (c)",
    ],
)
def test_the_address_is_found_in_the_layouts_of_many_servers(line):
    hop = parse_hop(f"{line} by mail.company.example with ESMTP")
    assert hop.from_ip == "8.8.8.8"


@pytest.mark.parametrize("line", ["from h.example (r.example)", "from h.example (HELO h.example)"])
def test_no_address_is_better_than_a_guess(line):
    unclear = f"Received: {line} by mail.company.example with SMTP"
    email = parse_message("\r\n".join([unclear, OWN, "", "hi"]).encode())
    assert email.sender_ip is None


def test_headers_from_servers_are_kept_as_written():
    text = "Received: from =?utf-8?q?caf=C3=A9?= (x [8.8.8.8])\r\n by b.example\r\n"
    email = parse_message(f"{text}Subject: =?utf-8?q?caf=C3=A9?=\r\n\r\nhi".encode())
    assert email.header("Received") == "from =?utf-8?q?caf=C3=A9?= (x [8.8.8.8]) by b.example"
    assert email.subject == "caf\u00e9"


@pytest.mark.parametrize(
    "line",
    [
        # picked up from another mailbox, so this is not where the sender connected
        "from pop.isp.example [9.9.9.9] by mail.company.example with POP3 (fetchmail-6.4)",
        "from imap.isp.example [9.9.9.9] by mail.company.example with IMAP",
        # handed over on the same computer
        "from apache (uid 33) by mail.company.example with local",
        "from mail (helo=h.example) by mail.company.example with local-bsmtp (Exim 4.96)",
        # Exchange 2010
        "from a.corp.example ([fe80::1d0c:5c7c%14]) by b.corp.example with mapi",
    ],
)
def test_the_app_looks_past_lines_from_inside(line):
    lines = [f"Received: {line}", MARKS[0], OWN]
    email = parse_message("\r\n".join([*lines, "", "hi"]).encode())
    assert email.sender_ip == "8.8.8.8"
    assert found(*lines) == [FILTER]
