"""Code Created by: Eric Bertero

[2026-12-31]
* test_careful.py
* Checks that odd headers don't stall the scan and don't hide what's in an email.
"""

from __future__ import annotations

import base64
import time
from email.policy import default

import pytest

from phishanalyzer.parsing import parse_message
from phishanalyzer.parsing.careful import MAX_NORMAL, read_long, safe_charset

PAGE = '<p>Pay now <a href="https://bad.example/x">here</a></p>'


def email_with(*lines: str, body: str = "hi") -> bytes:
    return "\r\n".join([*lines, "", body]).encode()


# ------------------------------------------------------------------ slow headers
@pytest.mark.parametrize(
    "header",
    [
        "Subject: " + "=?utf-8?q?x?= " * 4000,
        "To: " + "(a)" * 15000,
        "From: " + "(a)" * 15000 + " <a@b.example>",
        "From: " + "a." * 20000 + " <a@b.example>",
        "Content-Type: text/plain; name=" + "(a)" * 15000,
        "Content-Disposition: attachment; filename=" + "(a)" * 15000,
        "Content-Transfer-Encoding: " + "<" * 40000,
        "Content-Type: " + "(" * 40000,
    ],
    ids=lambda header: header[:16],
)
def test_long_odd_header_is_read_quickly(header):
    start = time.monotonic()
    parse_message(email_with(header))
    # each takes well under a second, and some took minutes before
    assert time.monotonic() - start < 5


def test_many_short_odd_headers_are_read_quickly():
    lines = [f"From: {n} " + "(a)" * 300 for n in range(600)]
    start = time.monotonic()
    parse_message(email_with(*lines))
    assert time.monotonic() - start < 5


def test_slow_charset_is_not_used():
    # Python takes minutes to undo this one when the text is long
    body = "a" * 1_000_000 + "-" + "9a" * 500_000
    start = time.monotonic()
    email = parse_message(email_with("Content-Type: text/plain; charset=punycode", body=body))
    assert time.monotonic() - start < 5
    assert email.text_body.startswith("aaa")


@pytest.mark.parametrize("name", ["punycode", "IDNA", "unicode_escape", "nonsense", "a\0b", None])
def test_strange_charsets_become_utf8(name):
    assert safe_charset(name) == "utf-8"


def test_normal_charset_stays():
    assert safe_charset("iso-8859-1") == "iso-8859-1"


# ------------------------------------------------------------------ nothing gets lost
def test_end_of_a_long_subject_is_kept():
    email = parse_message(email_with("Subject: " + "word " * 5000 + "=?utf-8?q?gift_card?="))
    assert email.subject.endswith("gift card")


def test_long_sender_keeps_name_and_address():
    name = "=?utf-8?q?PayPal=2C_Inc?= " + "x" * MAX_NORMAL
    email = parse_message(email_with(f"From: {name} <Boss@Evil.example>"))
    assert email.from_addr == "boss@evil.example"
    assert email.from_display.startswith("PayPal, Inc")


def test_address_after_thousands_of_groups_is_found():
    email = parse_message(email_with("From: " + "a:" * 5000 + " <boss@evil.example>"))
    assert email.from_addr == "boss@evil.example"


def test_long_list_of_receivers_is_kept():
    people = ", ".join(f'"Last{n}, First" <p{n}@example.com>' for n in range(300))
    email = parse_message(email_with(f"To: {people}"))
    assert email.to == [f"p{n}@example.com" for n in range(300)]


def test_file_name_after_a_long_setting_is_found():
    filler = "x=" + "y" * MAX_NORMAL
    email = parse_message(
        email_with(f'Content-Disposition: attachment; {filler}; filename="bill (1);a.exe"')
    )
    assert email.attachments[0].filename == "bill (1);a.exe"


# ------------------------------------------------------------------ a web page stays a web page
@pytest.mark.parametrize(
    "kind",
    [
        "text/html; charset=utf-8",
        "text/html (a note); charset=utf-8",
        "text/html (one; two) ; charset=utf-8",
        "(a note) text/html",
        "text/html ((two) notes)",
        "text / html",
        "TEXT/HTML",
        "text/html charset=utf-8",
        "text/html, charset=utf-8",
        "text/html (never closed",
    ],
)
def test_notes_do_not_hide_the_message(kind):
    email = parse_message(email_with(f"Content-Type: {kind}", body=PAGE))
    assert "Pay now" in email.html_body
    assert [url.url for url in email.urls] == ["https://bad.example/x"]


@pytest.mark.parametrize("packing", ["base64", "Base64 (a note)", "base64;", "base64 x"])
def test_packed_message_is_unpacked(packing):
    body = base64.b64encode(PAGE.encode()).decode()
    email = parse_message(
        email_with("Content-Type: text/html", f"Content-Transfer-Encoding: {packing}", body=body)
    )
    assert email.html_body == PAGE


# ------------------------------------------------------------------ both ways read the same
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("Subject", "Hello world"),
        ("Subject", "=?utf-8?B?SGk=?= =?utf-8?B?IHlvdQ==?= plain =?iso-8859-1?q?caf=E9?="),
        ("Subject", "=?utf-8?q?=C3?= =?utf-8?q?=A9?="),  # one letter split over two words
        ("Subject", "=?utf-8?q?never_closed"),
        ("From", "=?utf-8?q?Bob=2C_Ann?= <bob@x.example>"),
        ("From", '"PayPal \\"x\\"" <a@b.example>'),
        ("From", "=?utf-8?q?=3Ca=40bank=2Eexample=3E?= <bob@x.example>"),
        ("From", "bob@x.example"),
        ("Date", "Thu, 31 Dec 2026 00:00:00 +0000"),
        ("Message-ID", "<a.b@c.example>"),
    ],
)
def test_simple_way_gives_the_normal_text(name, value):
    assert read_long(name, value) == str(default.header_fetch_parse(name, value))


def test_damaged_packed_word_stays_as_it_is():
    assert read_long("Subject", "=?utf-8?b?w?= Pay now") == "=?utf-8?b?w?= Pay now"


def test_sender_without_an_address_keeps_its_text():
    assert read_long("From", "=?utf-8?q?Caf=C3=A9?=") == "Café"
