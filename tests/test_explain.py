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
    assert explain(row(level, finding("headers.dynamic_ip", 10))).kind == kind


@pytest.mark.parametrize("partial", [False, True])
def test_low_score_with_a_serious_finding_is_not_fine(partial):
    # A program in a zip scores low if the rest of the email is normal
    hidden = finding("attachments.archive_dangerous", 35, evidence={"filename": "Invoice.zip"})
    x = explain(row(Level.LOW, hidden, partial=partial))
    assert x.kind == "careful" and x.evidence[0].value == "Invoice.zip"
    # Never tell someone to open a program, even after asking the sender
    assert x.title == "Don't open the attachment"
    assert "Don't open the program" in x.steps[2]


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


def test_long_or_tricky_links_still_show_the_real_website():
    long = "http://www.bank.example." + "a" * 150 + ".evil.example/x"
    slash = "http://evil.example\\@www.bank.example/x"
    for url in (long, slash):
        x = explain(row(Level.HIGH, finding("urls.ip_address", evidence={"urls": [url]})))
        assert x.evidence[0].mark.endswith("evil.example")


def test_a_harmless_first_link_does_not_hide_the_others():
    urls = [f"http://site{n}.example/" for n in range(8)]
    x = explain(row(Level.HIGH, finding("urls.ip_address", evidence={"urls": urls})))
    assert (
        x.evidence[0].mark
        == "site0.example, site1.example, site2.example, site3.example, site4.example and 3 more"
    )


def test_blank_looking_and_stacked_characters_are_removed():
    assert clean("\u3164\u2800\u115f\u2028") == ""
    assert len(clean("a" + "\u0301" * 200)) == 5


def test_many_attachments_do_not_bury_the_advice():
    files = [finding("attachments.html", evidence={"filename": f"{n}.html"}) for n in range(500)]
    x = explain(row(Level.CRITICAL, *files))
    assert len(x.evidence) == 11 and x.evidence[-1].place == "More"


FORWARDED = {
    "signal": "headers.forwarded",
    "points": 0,
    "message": "Forwarded message",
    "evidence": {"original_from": "bill@evil.example"},
}


def test_forwarded_email_points_at_the_person_who_wrote_it():
    x = explain(row(Level.SUSPICIOUS, FORWARDED, finding("attachments.macro", 30)))
    assert x.first_sender == "bill@evil.example" and "wrote it first" in x.steps[0]
    # Don't tell people to report their colleague
    x = explain(row(Level.CRITICAL, FORWARDED, finding("attachments.macro", 30)))
    assert "Report" not in " ".join(x.steps) and "warn the person who forwarded" in x.steps[2]


def test_sender_can_not_pretend_the_email_was_forwarded():
    message = "The sender calls itself 'PayPal original sender' but sends from evil.example."
    for extra in ([], [FORWARDED]):
        x = explain(
            row(Level.HIGH, *extra, finding("headers.brand_impersonation", message=message))
        )
        assert x.evidence[0].place == "Sender"


def test_forwarder_is_not_blamed_for_the_first_sender():
    x = explain(
        row(
            Level.HIGH,
            FORWARDED,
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


@pytest.mark.parametrize(
    ("signal", "evidence", "title", "shown"),
    [
        ("fraud.bank_change", {"phrase": "new bank details"}, "Don't pay anything", "new bank"),
        ("fraud.gift_card", {"phrase": "gift cards"}, "Don't pay anything", "gift cards"),
        ("fraud.qr_login", {"hosts": ["evil.example"]}, "Don't scan the code", "evil.example"),
        (
            "urls.phishing_list",
            {"hosts": [{"host": "evil.example"}]},
            "Don't click",
            "evil.example",
        ),
        (
            "attachments.malware_list",
            {"files": [{"filename": "a.zip"}]},
            "Don't open the attachment",
            "a.zip",
        ),
    ],
)
def test_newer_checks_are_explained_in_plain_words(signal, evidence, title, shown):
    x = explain(row(Level.HIGH, finding(signal, 40, message="Raw DMARC text", evidence=evidence)))
    assert x.title.startswith(title)
    assert shown in x.evidence[0].value + x.evidence[0].mark
    assert "DMARC" not in " ".join(x.evidence[0].reasons)


def test_a_secret_payment_shows_the_amount_and_the_secrecy():
    saved = {"phrase": "a wire ... of 48,500 EUR", "pressure": "keep this confidential"}
    x = explain(row(Level.HIGH, finding("fraud.secret_payment", 40, evidence=saved)))
    assert "48,500 EUR" in x.evidence[0].value
    assert "keep this confidential" in x.evidence[0].value
    saved = {"phrase": "parcel", "amount": "$2.95"}
    x = explain(row(Level.HIGH, finding("fraud.small_fee", 30, evidence=saved)))
    assert "$2.95" in x.evidence[0].value


@pytest.mark.parametrize(
    "signal",
    [
        "fraud.blackmail",
        "fraud.fake_renewal",
        "fraud.qr_login",
        "urls.phishing_list",
        "reputation.sender_phishing_list",
    ],
)
def test_known_scams_never_say_to_check_with_the_sender(signal):
    # the scammer would just say yes, so this advice would be unsafe
    x = explain(row(Level.SUSPICIOUS, finding(signal, 40)))
    everything = " ".join([x.title, x.text, *x.steps])
    assert x.kind == "careful"
    assert "checked with the sender" not in everything and "Go ahead" not in everything


def test_code_warning_stays_when_there_is_also_a_link():
    x = explain(row(Level.HIGH, finding("fraud.qr_login"), finding("urls.ip_address")))
    assert x.title == "Don't scan the code or click anything"


def test_listed_reply_address_does_not_blame_the_sender():
    # only the reply address is on the list, so the row shows that website
    listed = finding(
        "reputation.sender_phishing_list", evidence={"domains": [{"domain": "evil.example.org"}]}
    )
    x = explain(row(Level.HIGH, listed))
    assert x.evidence[0].mark == "evil.example.org" and x.evidence[0].value == ""


def test_forwarder_is_not_accused_of_using_free_webmail():
    forward = finding("headers.forwarded", 0, evidence={"original_from": "boss@gmail.com"})
    role = finding("fraud.role_from_webmail")
    x = explain(row(Level.HIGH, role, forward))
    assert x.evidence[0].place == "First sender"


def test_a_bad_email_says_if_it_looks_like_phishing():
    bad = finding("content.credential_request", 60, severity="high")
    x = explain(row(Level.HIGH, bad))
    assert x.threat == "Likely phishing"
    # a clean email gets no label
    assert explain(row(Level.CLEAN)).threat == ""
    assert explain(row(None, error="boom")).threat == ""


@pytest.mark.parametrize(
    "name",
    [
        "person_in_a_hurry",
        "mailbox_problem",
        "mail_password",
        "meeting_install",
        "open_web_page",
        "enable_content",
        "file_password",
        "order_on_credit",
        "odd_payment",
        "asks_code",
        "bank_callback",
        "shared_document",
        "odd_link_domain",
        "foreign_sign_in",
        "sender_name_in_link",
        "hacked_site",
        "card_failed",
        "security_alert",
    ],
)
def test_latest_checks_have_plain_words(name):
    x = explain(row(Level.HIGH, finding(f"fraud.{name}", message="Raw technical text")))
    assert x.evidence and "Raw technical text" not in x.evidence[0].reasons


def test_bank_callback_says_not_to_call():
    x = explain(row(Level.SUSPICIOUS, finding("fraud.bank_callback", 30)))
    assert "call their number" in x.title and "Go ahead" not in " ".join(x.steps)
