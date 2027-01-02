"""Code Created by: Eric Bertero

2026-12-27
* test_microsoft_verdict.py
* Checks that the answer Microsoft writes into an email is read as spam or phishing.
"""

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.spam import SpamHeaderAnalyzer
from phishanalyzer.kinds import kind_of
from phishanalyzer.models import Finding, Kind, Level, Severity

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
    # in a Gmail mailbox nobody at Microsoft wrote these, so they add points but no label
    for findings in (
        check("SCL:9;CAT:SPM;", received=GMAIL, bcl=9),
        # two answers mean that one of them may be the sender's
        check("SCL:1;CAT:SPM;", "SCL:1;CAT:NONE;"),
        check("SCL:9;H:x;CAT:SPM;CAT:NONE;"),
    ):
        assert [(f.signal, f.points) for f in findings] == [("reputation.exchange_spam", 20)]
        assert kind_of(findings, Level.LOW) is None


@pytest.mark.parametrize(
    "reports",
    [
        ("SCL:9;CAT:SPM;", "CAT:SPOOF;"),
        ("CAT:SPOOF;", "SCL:9;CAT:SPM;"),
        ("SCL:1;CAT:SPM;", "SFV:SKA;"),
        ("SCL:5;SFV:SPM;CAT:SPOOF;",),
    ],
)
def test_no_answer_takes_points_away(reports):
    # Microsoft's spam number alone was always worth 20
    assert sum(f.points for f in check(*reports)) == 20


def test_a_faked_sender():
    [finding] = check("SCL:1;CAT:SPOOF;")
    assert (finding.signal, finding.points) == ("auth.microsoft_spoof", 10)
    # like other sender problems, it doesn't turn an advert into phishing by itself
    advert = Finding(signal="spam.advert", points=20, severity=Severity.LOW, message="x")
    failed = Finding(signal="auth.dmarc_fail", points=30, severity=Severity.HIGH, message="x")
    findings = [*check("SCL:9;CAT:SPOOF;"), advert, failed]
    assert kind_of(findings, Level.HIGH) is Kind.UNSURE
    # forwarded mail looks faked too, so a sender the user allowed gets nothing
    assert check("SFV:SKA;CAT:SPOOF;") == []
    assert check("SCL:1;CAT:SPOOF;", received=GMAIL) == []


def test_the_sender_cannot_hide_the_answer_inside_the_report():
    # the sender picks the text after H:
    assert signals(check("SCL:9;H:x;CAT:NONE;PTR:y;CAT:HPHSH;")) == {PHISHING}


def test_a_very_long_number_does_not_break_the_check():
    assert len(check("SCL:" + "9" * 5000 + ";")) == 1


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


@pytest.mark.parametrize("extra", ["CAT:NONE;", "SFV:SKA;", "SCL:-1;CAT:NONE;SFV:SFE;"])
def test_an_extra_report_does_not_hide_a_faked_sender(extra):
    real = "SCL:1;CAT:SPOOF;"
    for reports in ((real, extra), (extra, real)):
        assert signals(check(*reports)) == {"auth.microsoft_spoof"}


def test_allowed_needs_a_single_answer():
    # the sender picks the text after H:, so one of these two can be theirs
    assert signals(check("H:x;SFV:SKA;PTR:y;SFV:NSPM;CAT:SPOOF;")) == {"auth.microsoft_spoof"}
    assert signals(check("H:x;SFV:SKA;PTR:y;SFV:SPM;CAT:SPM;")) == {"spam.exchange_scl"}


def test_an_extra_answer_does_not_hide_complaints():
    def both(*bcls, reports=1, received=EDGE):
        headers = [("Received", received)]
        headers += [("X-Forefront-Antispam-Report", "SCL:1;CAT:NONE;")] * reports
        headers += [("X-Microsoft-Antispam", f"BCL:{bcl};") for bcl in bcls]
        findings = run(spam, make_email(headers=headers, authenticated=False))
        return [(f.signal, f.points) for f in findings]

    # the points stay, but it's not used for the spam label
    unsure = [("reputation.exchange_spam", 10)]
    assert both(0, 9) == both(9, 0) == both(9, reports=2) == unsure
    assert both(9) == [("spam.bulk_complaints", 10)]
    # a newsletter that went through Microsoft on its way to Gmail isn't marked for it
    assert both(9, received=GMAIL) == []


@pytest.mark.parametrize("numbers", [("-1", "9"), ("9", "-1")])
def test_the_highest_spam_number_counts(numbers):
    headers = [("X-MS-Exchange-Organization-SCL", number) for number in numbers]
    assert sum(f.points for f in run(spam, make_email(headers=headers))) == 20
    # and two different numbers aren't used for the spam label
    headers.append(("Received", EDGE))
    findings = run(spam, make_email(headers=headers, authenticated=False))
    assert signals(findings) == {"reputation.exchange_spam"}
    # a fake number in one header doesn't hide the one in the other
    headers = [("X-MS-Exchange-Organization-SCL", numbers[0])]
    headers.append(("X-Forefront-Antispam-Report", f"SCL:{numbers[1]};"))
    assert sum(f.points for f in run(spam, make_email(headers=headers))) == 20


def with_number(report, number):
    headers = [("Received", EDGE), ("X-Forefront-Antispam-Report", report)]
    headers.append(("X-MS-Exchange-Organization-SCL", number))
    return run(spam, make_email(headers=headers, authenticated=False))


def test_two_spam_numbers_that_agree_keep_the_label():
    assert signals(with_number("SCL:5;SFV:SPM;CAT:SPM;", "9")) == {"spam.exchange_scl"}


def test_an_allowed_sender_stays_allowed():
    # an admin rule let it in, so the number inside the report doesn't count
    assert with_number("SCL:5;SFV:SKN;CAT:NONE;", "-1") == []
    # the same with two reports, when both say it's allowed
    assert check("SCL:-1;SFV:SKN;", "SCL:-1;SFV:SKN;", bcl=8) == []


def test_an_allowed_sender_never_gets_the_label():
    # Microsoft said it's allowed, so a high number next to it may be the sender's
    assert signals(with_number("SCL:-1;SFV:SKN;CAT:NONE;", "9")) == {"reputation.exchange_spam"}
