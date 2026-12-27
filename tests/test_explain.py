"""Code Created by: Eric Bertero

[2026-12-27]
* test_explain.py
* Checks the plain words on the email page: right verdict, right advice, no unsafe text.
"""

import asyncio

import pytest
from conftest import build_eml

from phishanalyzer.models import Level
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.storage import ScannedEmail, Store
from phishanalyzer.web.explain import MAX_VALUE, clean, explain


def finding(signal, points=20, message="Raw text", **extra):
    # One finding the way the database stores it
    return {"signal": signal, "points": points, "message": message, "evidence": {}, **extra}


def row(level, *findings, **fields):
    # One scanned email that was never saved
    defaults = {"from_addr": "billing@shop.example", "from_display": "Accounts"}
    return ScannedEmail(
        provider="t",
        provider_id="1",
        level=level,
        score=50,
        findings=list(findings),
        **{**defaults, **fields},
    )


@pytest.mark.parametrize(
    ("level", "kind"),
    [
        (Level.CLEAN, "fine"),
        (Level.LOW, "fine"),
        (Level.SUSPICIOUS, "careful"),
        (Level.HIGH, "danger"),
        (Level.CRITICAL, "danger"),
    ],
)
def test_five_levels_become_three_verdicts(level, kind):
    assert explain(row(level, finding("auth.dmarc_fail"))).kind == kind


def test_unfinished_or_failed_checks_never_look_fine():
    assert explain(row(Level.CLEAN, partial=True)).kind == "unchecked"
    assert explain(row(Level.LOW, partial=True)).kind == "unchecked"
    assert explain(row(None, error="boom")).kind == "unchecked"
    # A bad verdict stays bad, even if some checks didn't finish
    assert explain(row(Level.HIGH, finding("auth.dmarc_fail"), partial=True)).kind == "danger"


@pytest.mark.parametrize(
    ("signals", "title"),
    [
        (["attachments.macro"], "Don't open the attachment"),
        (["urls.ip_address"], "Don't click the links"),
        (["attachments.macro", "urls.ip_address"], "Don't open or click anything"),
        (["content.payment_lure"], "Don't pay anything"),
        (["auth.dmarc_fail"], "Don't reply or do what it asks"),
        (["attachments.some_new_check"], "Don't open the attachment"),
    ],
)
def test_title_says_what_not_to_do(signals, title):
    assert explain(row(Level.CRITICAL, *map(finding, signals))).title == title


def test_program_ending_is_highlighted():
    file = finding("attachments.dangerous_type", evidence={"filename": "Invoice.pdf.exe"})
    disguise = finding("attachments.double_extension", evidence={"filename": "Invoice.pdf.exe"})
    x = explain(row(Level.CRITICAL, file, disguise))
    # Both findings are about the same file, so they share one row
    assert [(e.value, e.mark) for e in x.evidence] == [("Invoice.pdf", ".exe")]
    assert len(x.evidence[0].reasons) == 2 and x.has_file


def test_hidden_direction_characters_are_removed():
    # Shown as is, this name would look like "invoiceexe.pdf"
    assert clean("invoice\u202efdp.exe") == "invoicefdp.exe"
    assert clean("a\r\nb\x00") == "a  b"


def test_long_text_is_cut_but_the_file_type_stays():
    assert len(clean("a" * 5000)) == MAX_VALUE + 1
    assert clean("a" * 5000 + ".exe", keep_end=True).endswith(".exe")


def test_same_meaning_is_said_once_and_weak_signs_are_left_out():
    x = explain(
        row(
            Level.HIGH,
            finding("auth.dmarc_fail", 30),
            finding("auth.dkim_fail", 15),
            finding("content.urgency", 8),
        )
    )
    assert len(x.evidence) == 1 and len(x.evidence[0].reasons) == 1


def test_unknown_signal_falls_back_to_its_own_message():
    x = explain(row(Level.HIGH, finding("future.check", message="Something new.")))
    assert x.evidence[0].reasons == ["Something new."]


def test_odd_evidence_does_not_break_the_page():
    # Rows from an older version can have evidence in another shape
    bad = [None, "text", {"urls": [5]}, {"links": ["x"]}, {"phrases": 7}, {"filename": 3}]
    for evidence in bad:
        for signal in ("urls.ip_address", "content.payment_lure", "attachments.macro"):
            explain(row(Level.HIGH, finding(signal, evidence=evidence)))


def test_link_row_shows_where_the_link_really_goes():
    links = [{"shown": "https://bank.example", "actual": "http://evil.example/login"}]
    x = explain(row(Level.HIGH, finding("urls.text_mismatch", evidence={"links": links})))
    assert x.evidence[0].mark == "evil.example"


def test_forwarder_is_not_blamed_for_the_first_sender():
    x = explain(
        row(
            Level.HIGH,
            finding(
                "headers.brand_impersonation",
                message="The original sender calls itself 'PayPal'.",
                evidence={"display": "PayPal", "domain": "evil.example"},
            ),
            from_addr="colleague@shop.example",
        )
    )
    assert (x.evidence[0].place, x.evidence[0].mark) == ("First sender", "evil.example")


def test_real_analyzer_output_is_explained(settings):
    # Run the real checks, so a change in how they store evidence shows up here
    raw = build_eml(
        from_="PayPal Security <alert@paypal-secure-login.com>",
        subject="Your account has been suspended",
        html='<a href="http://185.12.4.9/login">https://www.paypal.com/signin</a>',
    )
    email = parse_message(raw, provider_id="1")
    verdict = asyncio.run(analyze_email(email, settings))
    x = explain(Store(":memory:").save_result("gmail", email, verdict))
    assert x.kind in ("danger", "careful")
    assert "185.12.4.9" in [e.mark for e in x.evidence]
    text = " ".join([x.title, x.text, *x.steps, *(r for e in x.evidence for r in e.reasons)])
    assert not any(word in text for word in ("DMARC", "SPF", "DKIM", "HTML", " IP "))
