"""Code Created by: Eric Bertero

2026-12-27
* test_microsoft_verdict.py
* Checks that the answer Microsoft writes into an email is read as spam or phishing.
"""

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.spam import SpamHeaderAnalyzer
from phishanalyzer.kinds import kind_of
from phishanalyzer.models import Kind, Level

spam = SpamHeaderAnalyzer()
EDGE = "from x.example (8.8.8.8) by a.mail.protection.outlook.com with Microsoft SMTP Server"
GMAIL = "from x.example (x.example. [8.8.8.8]) by mx.google.com with ESMTPS"
PHISHING = "reputation.microsoft_phishing"


def check(*reports, received=EDGE, bcl=None):
    """The findings for an email that carries these reports."""
    headers = [("Received", received)]
    headers += [("X-Forefront-Antispam-Report", report) for report in reports]
    if bcl is not None:
        headers.append(("X-Microsoft-Antispam", f"BCL:{bcl};ARA:13230040;"))
    return run(spam, make_email(headers=headers, authenticated=False))


@pytest.mark.parametrize(
    ("category", "points"),
    [
        ("HPHSH", 40),
        ("HPHISH", 40),
        ("MALW", 40),
        ("PHSH", 25),
        ("UIMP", 25),
        ("INTOS", 25),
        ("SPOOF", 10),
    ],
)
def test_phishing_replaces_the_spam_number(category, points):
    # Microsoft gives phishing a high spam number too, and that must not make it "spam"
    [finding] = check(f"CIP:8.8.8.8;SCL:9;SFV:SPM;CAT:{category};DIR:INB;")
    assert (finding.signal, finding.points) == (PHISHING, points)


def test_high_confidence_phishing_is_called_phishing():
    assert kind_of(check("SCL:9;CAT:HPHSH;"), Level.SUSPICIOUS) is Kind.PHISHING


@pytest.mark.parametrize("category", ["SPM", "HSPM"])
def test_spam_counts_without_the_number(category):
    findings = check(f"SCL:1;CAT:{category};")
    assert signals(findings) == {"spam.exchange_scl"}
    assert kind_of(findings, Level.LOW) is Kind.SPAM


@pytest.mark.parametrize("category", ["NONE", "", "OSPM", "FTBP", "SOMETHINGNEW"])
def test_other_answers_say_nothing(category):
    assert check(f"SCL:1;SFV:NSPM;CAT:{category};", bcl=0) == []


@pytest.mark.parametrize(("bcl", "points"), [(3, 0), (4, 5), (7, 5), (8, 10), (9, 10), (55, 0)])
def test_bulk_mail_with_complaints(bcl, points):
    assert sum(f.points for f in check("SCL:1;CAT:NONE;", bcl=bcl)) == points


def test_spam_and_bulk_count_once():
    assert signals(check("SCL:6;CAT:BULK;", bcl=9)) == {"spam.exchange_scl"}
    assert signals(check("SCL:9;CAT:PHSH;", bcl=9)) == {PHISHING}


def test_a_scammer_cannot_call_their_own_email_spam():
    # in a Gmail mailbox nobody at Microsoft wrote these
    assert check("SCL:1;CAT:SPM;", received=GMAIL, bcl=9) == []
    # two reports mean that one of them may be the sender's
    assert check("SCL:1;CAT:SPM;", "SCL:1;CAT:NONE;") == []


def test_a_fake_clean_report_does_not_hide_the_real_one():
    for reports in (("CAT:NONE;", "CAT:PHSH;"), ("CAT:PHSH;", "CAT:NONE;")):
        assert signals(check(*reports)) == {PHISHING}


def test_phishing_counts_in_a_forwarded_email():
    assert signals(check("CAT:PHSH;", received=GMAIL)) == {PHISHING}


@pytest.mark.parametrize("allowed", ["SFE", "SKA", "SKI", "SKN", "SKQ"])
def test_a_sender_the_user_allowed_is_not_spam(allowed):
    assert check(f"SCL:-1;SFV:{allowed};CAT:SPM;", bcl=6) == []
    # but phishing still counts, because a trusted address can be faked
    assert signals(check(f"SCL:-1;SFV:{allowed};CAT:PHSH;")) == {PHISHING}


def test_values_inside_other_words_are_ignored():
    # the sender picks the H: name, so it can't bring its own CAT
    assert check("CIP:8.8.8.8;H:CAT:PHSH.example;PTR:XCAT:SPM;CAT:NONE;") == []
