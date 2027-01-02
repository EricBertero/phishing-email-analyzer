"""Code Created by: Eric Bertero

[2026-12-31]
* test_careful.py
* Checks that odd headers don't stall the scan and don't hide what's in an email.
"""

from __future__ import annotations

import asyncio
import base64
import time
from email.policy import default

import pytest

from phishanalyzer.config import Settings
from phishanalyzer.parsing import parse_message
from phishanalyzer.parsing.careful import MAX_NORMAL, read_long, safe_charset
from phishanalyzer.pipeline import analyze_email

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


@pytest.mark.parametrize(("name", "count"), [("To", 800), ("MIME-Version", 3000)])
def test_many_short_odd_headers_are_read_quickly(name, count):
    # the library alone needs 7 seconds or more for this many
    lines = [f"{name}: {n} " + "(a)" * 320 for n in range(count)]
    start = time.monotonic()
    parse_message(email_with(*lines))
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("charset", ["punycode", '"punycode€"', "'punycode'"])
def test_slow_charset_is_not_used(charset):
    # Python takes minutes to undo this one when the text is long
    body = "a" * 1_000_000 + "-" + "9a" * 500_000
    start = time.monotonic()
    email = parse_message(email_with(f"Content-Type: text/plain; charset={charset}", body=body))
    assert time.monotonic() - start < 5
    assert email.text_body.startswith("aaa")


@pytest.mark.parametrize(
    "name", ["punycode", "IDNA", "unicode_escape", "hex", "zip", "rot13", "nonsense", "a\0b", None]
)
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


@pytest.mark.parametrize(
    "packing",
    ["base64", "Base64 (a note)", "base64;", "base64 x", "base64/x", "base64 / x", "base64,"],
)
def test_packed_message_is_unpacked(packing):
    body = base64.b64encode(PAGE.encode()).decode()
    email = parse_message(
        email_with("Content-Type: text/html", f"Content-Transfer-Encoding: {packing}", body=body)
    )
    assert email.html_body == PAGE


@pytest.mark.parametrize("gap", ["  ", "\t", " ", ";", "/", ":", "=", "(x)"])
def test_odd_boundary_does_not_hide_the_message(gap):
    line = f"a{gap}b"
    email = parse_message(
        email_with(
            f'Content-Type: multipart/mixed; name="x\\\\"; boundary="{line}"',
            body=f"--{line}\r\nContent-Type: text/html\r\n\r\n{PAGE}\r\n--{line}--\r\n",
        )
    )
    assert [url.url for url in email.urls] == ["https://bad.example/x"]


@pytest.mark.parametrize(
    "kind",
    [
        "multipart/mixed; boundary*000000=ab",
        'multipart/"mixed"; boundary=ab',
        "'multipart/mixed'; boundary=ab",
        "=?utf-8?q?multipart/mixed?=; boundary=ab",
        "multipart/mixed; boundary*0=a; boundary*1=b",
    ],
)
def test_odd_type_is_still_split(kind):
    body = f"--ab\r\nContent-Type: text/html\r\n\r\n{PAGE}\r\n--ab--\r\n"
    email = parse_message(email_with(f"Content-Type: {kind}", body=body))
    assert [url.url for url in email.urls] == ["https://bad.example/x"]
    assert not email.parts_unclear


@pytest.mark.parametrize(
    ("boundary", "line"),
    [
        ("; boundary=zz", "ab"),
        ("", "ab"),
        ("; boundary=ab/x", "ab"),
        ("; boundary=ab==", "ab=="),
        ('; boundary="<ab>"', "<ab>"),
        ("; boundary='ab'", "'ab'"),
        ('; boundary="=?utf-8?q?x?="', "=?utf-8?q?x?="),
        ("; boundary=ab; boundary=zz", "zz"),
        ("; boundary=zz; charset=punycode", "ab"),
    ],
)
def test_wrong_boundary_is_never_fine(boundary, line):
    packed = base64.b64encode(PAGE.encode()).decode()
    body = (
        f"--{line}\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        f"{packed}\r\n--{line}--\r\n"
    )
    email = parse_message(email_with(f"Content-Type: multipart/mixed{boundary}", body=body))
    assert [url.url for url in email.urls] == ["https://bad.example/x"]
    verdict = asyncio.run(analyze_email(email, Settings()))
    assert verdict.partial or email.html_body == PAGE


@pytest.mark.parametrize("boundary", ["ab:", "ab/x", "ab=c", "ab?", "ab(x)", "ab@x", "ab[", "ab<"])
def test_two_sets_of_parts_are_never_fine(boundary):
    body = (
        f"--ab\r\nContent-Type: text/html\r\n\r\n{PAGE}\r\n--ab--\r\n"
        f"--{boundary}\r\n\r\nHello\r\n--{boundary}--\r\n"
    )
    email = parse_message(
        email_with(f"Content-Type: multipart/mixed; boundary={boundary}", body=body)
    )
    assert email.parts_unclear


def test_filler_does_not_push_out_the_other_boundary():
    filler = "boundary*3=zz:b; " * 60
    body = (
        f"--ab\r\nContent-Type: text/html\r\n\r\n{PAGE}\r\n--ab--\r\n"
        "--ab:\r\n\r\nHello\r\n--ab:--\r\n"
    )
    email = parse_message(
        email_with(f"Content-Type: multipart/mixed; {filler}boundary=ab:", body=body)
    )
    assert email.parts_unclear


def test_text_of_messages_inside_each_other_is_read_once():
    inner = "https://bad.example/x\r\n" * 100
    for n in range(6):
        kind = "Content-Type: multipart/mixed; boundary=zz"
        inner = f"--{n}\r\n{kind}\r\n\r\n{inner}\r\n--{n}--\r\n"
    email = parse_message(email_with("Content-Type: multipart/mixed; boundary=zz", body=inner))
    # once for the outer message, and once for the innermost one
    assert email.text_body.count("bad.example") == 200


def test_unsplit_message_with_accents_is_read():
    body = f"--ab\r\nContent-Type: text/html\r\n\r\ncafé {PAGE}\r\n--ab--\r\n"
    email = parse_message(email_with("Content-Type: multipart/mixed; boundary=zz", body=body))
    assert "café" in email.html_body
    assert email.parts_unclear


def test_unsplit_message_with_a_slow_charset_is_quick():
    kind = "Content-Type: multipart/mixed; charset=punycode; boundary=zz"
    start = time.monotonic()
    parse_message(email_with(kind, body="é" + "a" * 1_000_000 + "-" + "9a" * 500_000))
    assert time.monotonic() - start < 5


def test_text_around_a_line_of_dashes_is_kept():
    body = "Pay now: https://bad.example/x\r\n\r\n----------\r\nCustomer service\r\n"
    email = parse_message(email_with("Content-Type: multipart/alternative", body=body))
    assert "https://bad.example/x" in [url.url for url in email.urls]
    assert "Customer service" in email.text_body


def test_space_after_a_boundary_is_fine():
    body = "--ab\r\n\r\nHello\r\n--ab--\r\n"
    email = parse_message(email_with('Content-Type: multipart/mixed; boundary="ab "', body=body))
    assert not email.parts_unclear


@pytest.mark.parametrize("body", ["", "\r\n", "--ab--\r\n", "--ab\r\n"])
def test_empty_message_is_not_called_unclear(body):
    email = parse_message(email_with('Content-Type: multipart/mixed; boundary="ab"', body=body))
    assert not email.parts_unclear


def test_attached_headers_of_another_message_are_not_unclear():
    body = (
        "--ab\r\nContent-Type: message/rfc822\r\n\r\nSubject: Hi\r\n"
        'Content-Type: multipart/mixed; boundary="other"\r\n\r\n--ab--\r\n'
    )
    email = parse_message(email_with('Content-Type: multipart/report; boundary="ab"', body=body))
    assert not email.parts_unclear


def test_two_boundaries_mark_the_result_as_not_fully_checked():
    body = "--ab\r\n\r\nHello\r\n--ab--\r\n--zz\r\n\r\nPay now\r\n--zz--\r\n"
    email = parse_message(
        email_with("Content-Type: multipart/mixed; boundary=ab; boundary=zz", body=body)
    )
    assert email.parts_unclear
    assert asyncio.run(analyze_email(email, Settings())).partial


@pytest.mark.parametrize("line", ["ab", "----=_Part_1.2", "=_abc"])
@pytest.mark.parametrize("quote", ["", '"'])
def test_normal_email_with_parts_is_clear(line, quote):
    body = f"--{line}\r\n\r\nHello\r\n--{line}--\r\n"
    kind = f"Content-Type: multipart/mixed; boundary={quote}{line}{quote}"
    email = parse_message(email_with(kind, body=body))
    assert not email.parts_unclear


# ------------------------------------------------------------------ names of files
@pytest.mark.parametrize(
    ("setting", "name"),
    [
        ('filename="a  b.exe"', "a  b.exe"),
        ('filename="a;b.exe"', "a;b.exe"),
        ('filename="a \\"b\\".exe"', 'a "b".exe'),
        ('filename="=?utf-8?q?bill=22=3B_x=3D?=.exe"', 'bill"; x=.exe'),
        ("filename==?utf-8?q?bill_1.exe?=", "bill 1.exe"),
        ('filename="a.exe",', "a.exe"),
        ('filename="a.exe"x', "a.exe"),
        ('filename="a.exe" x; size=3', "a.exe"),
        ('filename="a.exe\\\\"; size=3', "a.exe"),
        ("filename=a.exe,", "a.exe"),
        ("filename=a.exe=", "a.exe"),
        ("filename=a.exe)", "a.exe"),
        ("filename='a.exe'", "a.exe"),
        ("filename=a(1).exe", "a(1).exe"),
        ("filename=a.exe (a note)", "a.exe"),
        ("filename = a.exe", "a.exe"),
        ("filename=a:b=c.exe", "a:b=c.exe"),
        ("size=3 filename=a.exe", "a.exe"),
        ("filename*=utf-8''r%C3%A9.exe", "ré.exe"),
        ("filename*=hex''a%20b.exe", "a b.exe"),
        ('filename*000000="a.exe"', "a.exe"),
        ('filename*0="a"; filename*000001=".exe"', "a.exe"),
        ("filename=a.exe*0", "a.exe"),
        ("filename=請求書\u3000明細.exe", "請求書\u3000明細.exe"),
        ("filename=Facture\u00a0mars.exe", "Facture\u00a0mars.exe"),
        ('filename*1=".exe"; filename*0="bill"', "bill.exe"),
        ("filename*0*=utf-8''r%C3; filename*1*=%A9.exe", "ré.exe"),
        ('filename="a.exe"; filename*1=".txt"', "a.exe"),
        ('filename="=?hex?q?a?=.exe"', "a.exe"),
    ],
)
@pytest.mark.parametrize("padding", ["", "x=" + "y" * MAX_NORMAL + "; "], ids=["short", "long"])
def test_file_name_is_read(setting, name, padding):
    email = parse_message(email_with(f"Content-Disposition: attachment; {padding}{setting}"))
    assert email.attachments[0].filename == name


@pytest.mark.parametrize(
    "setting",
    [
        'filename="a.txt"; filename="a.exe"',
        'filename="a.txt"; filename*0="a.exe"',
        'filename*0="a.txt"; filename="a.exe"',
        "filename=\"a.txt\"; filename*=utf-8''a.exe",
        "filename=my bill.exe",
        "filename=a.exe:x",
        "filename=a.exe=x",
        "filename=a.exe[1]",
        "filename=a.exe(x)y",
        "filename=a.exe=?utf-8?q?b?=",
        'filename="a.exe\0"',
        "filename*3=a:b; " * 60 + "filename=a.exe:x",
        'filename="a.exe ; size=3',
        "filename=Bob's file.exe",
    ],
)
def test_worst_name_of_a_file_counts(setting):
    raw = email_with("From: a@b.example", f"Content-Disposition: attachment; {setting}")
    verdict = asyncio.run(analyze_email(parse_message(raw), Settings()))
    assert "attachments.dangerous_type" in {finding.signal for finding in verdict.findings}


def test_name_in_the_other_header_counts_too():
    email = parse_message(
        email_with(
            'Content-Type: application/pdf; name="a.exe"',
            'Content-Disposition: attachment; filename="a.pdf"',
        )
    )
    assert email.attachments[0].filename == "a.pdf"
    assert email.attachments[0].other_names == ["a.exe"]


def test_file_name_without_the_word_attachment():
    email = parse_message(email_with("Content-Disposition: filename=bill.exe"))
    assert email.attachments[0].filename == "bill.exe"


BAD_PAGE = base64.b64encode(b'<a href="https://bad.example/login">x</a>').decode()
BAD_PART = f"Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n{BAD_PAGE}\r\n"
GOOD_PART = "Content-Type: text/plain\r\n\r\nhello\r\n"


def multipart(boundary, body):
    header = f'Content-Type: multipart/mixed; boundary="{boundary}"'
    return parse_message(email_with("From: a@b.example", header, body=body))


@pytest.mark.parametrize(
    "body",
    [
        f"-- b1\r\n{GOOD_PART}-- b1--\r\n--b1\r\n{BAD_PART}--b1--\r\n",
        f"--b1\r\n{BAD_PART}--b1--\r\n-- b1\r\n{GOOD_PART}-- b1--\r\n",
    ],
    ids=["after", "before"],
)
@pytest.mark.parametrize("boundary", [" b1", "b1", "  b1"])
def test_same_line_with_and_without_a_space_is_unclear(boundary, body):
    assert multipart(boundary, body).parts_unclear


GOOD_SET = f"--b1\r\n{GOOD_PART}--b1--\r\n"
BAD_SET = f"--b1\r\n{BAD_PART}--b1--\r\n"


@pytest.mark.parametrize("end", ["\r\n", "\n", "\r", "\r\r\n"])
@pytest.mark.parametrize(
    "body",
    [
        GOOD_SET + BAD_SET,
        GOOD_SET * 50 + BAD_SET,
        GOOD_SET + "--next-part--\r\n" + BAD_SET,
        "--b1--\r\n" + BAD_SET,
        GOOD_SET.replace("--b1--\r\n", f"--b1\x0c\r\n{BAD_PART}--b1--\r\n"),
        GOOD_SET.replace("--b1--\r\n", f"--b1\0\r\n{BAD_PART}--b1--\r\n"),
        GOOD_SET + "--b 1\r\n" + BAD_PART,
    ],
)
def test_skipped_parts_are_unclear(body, end):
    header = 'Content-Type: multipart/mixed; boundary="b1"'
    raw = email_with("From: a@b.example", header, body=body.replace("\r\n", end))
    assert parse_message(raw).parts_unclear


def test_line_of_hidden_characters_is_unclear():
    body = (GOOD_SET + BAD_SET).replace("b1", "\x01")
    assert multipart("\x01", body).parts_unclear


def test_skipped_parts_of_an_inner_set_are_unclear():
    inner = f'Content-Type: multipart/mixed; boundary="b2"\r\n\r\n--b2\r\n{GOOD_PART}--b2--\r\n'
    assert not multipart("b1", f"--b1\r\n{inner}--b1--\r\n").parts_unclear
    assert multipart("b1", f"--b1\r\n{inner}--b1--\r\n--b2\r\n{BAD_PART}").parts_unclear


def test_second_header_with_another_line_is_unclear():
    headers = [f'Content-Type: multipart/mixed; boundary="{name}"' for name in ("b1", "b2")]
    body = GOOD_SET + BAD_SET.replace("b1", "b2")
    assert parse_message(email_with("From: a@b.example", *headers, body=body)).parts_unclear


def test_skipped_parts_do_not_push_out_the_real_ones():
    links = "".join(f"https://ok{n}.example/ " for n in range(300))
    body = BAD_SET + f"--b1\r\nContent-Type: text/plain\r\n\r\n{links}\r\n--b1--\r\n"
    assert multipart("b1", body).urls[0].url == "https://bad.example/login"


@pytest.mark.parametrize("setting", ["", '; boundary=""', '; boundary="   "'])
@pytest.mark.parametrize(
    "line", ["--" + " " * 300_000 + "x", "-- \t" * 100_000, "--\r\n" * 100_000]
)
def test_lines_full_of_spaces_are_read_quickly(setting, line):
    start = time.monotonic()
    parse_message(email_with(f"Content-Type: multipart/mixed{setting}", body=line))
    assert time.monotonic() - start < 5


def test_text_after_the_last_line_is_normal():
    # mailing lists add a few lines there
    email = multipart("b1", f"--b1\r\n{GOOD_PART}--b1--\r\n-- \r\nYour list\r\n")
    assert not email.parts_unclear


def test_text_in_a_line_with_dashes_is_not_missed():
    assert multipart("b1", f"--{BAD_PAGE}\r\n").parts_unclear
    assert not multipart("b1", "--b1--\r\n").parts_unclear


@pytest.mark.parametrize(
    "setting",
    [
        '"a.txt" b.exe',
        '"a.txt"b.exe',
        '"a.txt" ".exe"',
        '"a.txt" (note) .exe',
        '"a.txt" .exe; x=1',
        '"a.txt" .exe\0',
        '"a.txt" =?utf-8?q?.exe?=',
        '"a.txt"' + " " * 1100 + ".exe",
        '"a.txt" ";.exe"',
        '"a.txt" ".exe',
    ],
)
def test_text_behind_a_quoted_name_counts_too(setting):
    raw = email_with("From: a@b.example", f"Content-Disposition: attachment; filename={setting}")
    email = parse_message(raw)
    assert email.attachments[0].filename == "a.txt"
    verdict = asyncio.run(analyze_email(email, Settings()))
    assert "attachments.dangerous_type" in {finding.signal for finding in verdict.findings}


@pytest.mark.parametrize(
    "settings",
    ['filename="a" b; ' * 60 + "filename=my bill.exe", 'filename="a" b; filename="bill.exe;zz'],
)
def test_other_names_do_not_hide_a_program(settings):
    raw = email_with("From: a@b.example", f"Content-Disposition: attachment; {settings}")
    verdict = asyncio.run(analyze_email(parse_message(raw), Settings()))
    assert "attachments.dangerous_type" in {finding.signal for finding in verdict.findings}


@pytest.mark.parametrize(
    "setting",
    [
        '"a.txt" ' + "x " * 200 + ".exe",
        "a.txt" + " " * 1100 + ".exe",
        '"a" b; filename=' * 60,
        '"a"; filename=' * 60 + '"bill.exe"',
        "a; filename=" * 60 + "my bill.exe",
        '"a.txt" ";' + "x" * 201 + '.exe"',
        '"a.txt".exe:x',
        '"a.txt" .exe, x',
    ],
)
def test_names_that_are_too_long_are_unclear(setting):
    raw = email_with("From: a@b.example", f"Content-Disposition: attachment; filename={setting}")
    assert parse_message(raw).parts_unclear


def test_honest_name_with_quotes_in_it_is_no_program():
    name = '"The "Best.com" deal.pdf"'
    raw = email_with("From: a@b.example", f"Content-Disposition: attachment; filename={name}")
    verdict = asyncio.run(analyze_email(parse_message(raw), Settings()))
    assert "attachments.dangerous_type" not in {finding.signal for finding in verdict.findings}


# ------------------------------------------------------------------ parts programs disagree on
HELLO = base64.b64encode(b"<p>hello</p>").decode()
LINK = base64.b64encode(b'<a href="https://bad.example/login">x</a> ').decode()


@pytest.mark.parametrize(
    "headers",
    [
        ['boundary="bbbb"; boundary="cccc"'],
        ['boundary="bbbb"; boundary*0="cc"; boundary*1="cc"'],
        ['boundary="bbbb"', 'boundary="cccc"'],
    ],
)
def test_second_line_used_by_a_real_inner_set_is_unclear(headers, other="cccc"):
    inner = "Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    body = (
        '--bbbb\r\nContent-Type: multipart/mixed; boundary="' + other + '"\r\n\r\n'
        f"--{other}\r\n{inner}{HELLO}\r\n--bbbb\r\n\r\n{LINK}\r\n--{other}--\r\n"
    )
    lines = [f"Content-Type: multipart/mixed; {header}" for header in headers]
    assert parse_message(email_with("From: a@b.example", *lines, body=body)).parts_unclear


@pytest.mark.parametrize("other", [" bbbb", "'bbbb", "bb bb"])
def test_second_line_that_differs_by_one_character_is_unclear(other):
    test_second_line_used_by_a_real_inner_set_is_unclear(
        [f'boundary="bbbb"; boundary="{other}"'], other
    )


@pytest.mark.parametrize(
    ("boundary", "line"), [("b1", "b1x"), ("b1", "b1 x"), ("b\\\\1", "b1"), ("'b1'", "b1")]
)
def test_line_that_only_looks_like_the_right_one_is_unclear(boundary, line):
    shown = boundary.replace("\\\\", "\\")
    body = f"--{shown}\r\n{GOOD_PART}--{line}\r\n{BAD_PART}--{shown}--\r\n"
    assert multipart(boundary, body).parts_unclear


def test_inner_line_that_starts_like_the_outer_one_is_normal():
    inner = f'Content-Type: multipart/mixed; boundary="b12"\r\n\r\n--b12\r\n{GOOD_PART}--b12--\r\n'
    assert not multipart("b1", f"--b1\r\n{inner}--b1--\r\n").parts_unclear


PACKED = "Content-Transfer-Encoding: base64"


def test_one_letter_too_many_does_not_hide_a_link():
    raw = email_with("From: a@b.example", "Content-Type: text/html", PACKED, body=f"{LINK}\r\nA")
    assert parse_message(raw).urls[0].url == "https://bad.example/login"


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        (["Content-Type: text/html", PACKED], f"PHA+aGVsbG88L3A+IA==\r\n{LINK}"),
        (["Content-Type: text/html", "Content-Transfer-Encoding: 7bit", PACKED], LINK),
        (["Content-Type: text/html", "Content-Transfer-Encoding : base64"], LINK),
        (["Content-Type: image/png", "Content-Type: text/html", PACKED], LINK),
        (["X-Foo : a", "Content-Type : text/html", "Content-Transfer-Encoding : base64"], LINK),
        (["junk", "Content-Type: text/html", PACKED], LINK),
        (["Content-Type: message/rfc822", PACKED], BAD_PAGE),
        (
            [
                "Content-Disposition: attachment; filename=a.txt",
                "Content-Disposition: attachment; filename=bill.exe",
            ],
            "hi",
        ),
        (
            [
                "Content-Disposition: attachment; filename=a.txt",
                "Content-Disposition: attachment; filename=a.txt; filename=bill.exe",
            ],
            "hi",
        ),
    ],
)
def test_part_that_programs_read_differently_is_unclear(headers, body):
    assert parse_message(email_with("From: a@b.example", *headers, body=body)).parts_unclear


@pytest.mark.parametrize(("file", "more"), [(b"MZ bad!", "xxx"), (b"MZ bad!!", "xx")])
def test_letters_behind_the_end_do_not_change_a_file(file, more):
    # Python 3.13 gives up here and 3.12 doesn't
    body = base64.b64encode(file).decode() + more
    raw = email_with("Content-Disposition: attachment; filename=a.bin", PACKED, body=body)
    email = parse_message(raw)
    assert email.attachments[0].data == file
    assert email.parts_unclear


def test_readable_words_that_say_they_are_packed():
    body = "Your account is locked verify your password now or it will be suspended"
    for more in ("", "x", "xx", "xxx"):
        raw = email_with("Content-Type: text/plain", PACKED, body=body + more)
        assert parse_message(raw).parts_unclear


@pytest.mark.parametrize("more", ["", "x", "xx", "xxx"])
def test_readable_text_that_says_it_is_packed(more):
    # one of these four has the length where the library hands over the text as it is
    body = f"Your account is locked. Go to https://bad.example/login now{more}"
    email = parse_message(email_with("Content-Type: text/plain", PACKED, body=body))
    assert email.parts_unclear
    letters = sum(c.isascii() and (c.isalnum() or c in "+/") for c in body)
    assert letters % 4 != 1 or email.urls[0].url == "https://bad.example/login"


def test_row_of_dashes_is_normal_text():
    header = "Content-Type: multipart/mixed; boundary=----=_Part_1_2.3"
    text = "Content-Type: text/plain\r\n\r\n---------- Forwarded message ---------\r\nhello\r\n"
    body = f"------=_Part_1_2.3\r\n{text}------=_Part_1_2.3--\r\n"
    assert not parse_message(email_with(header, body=body)).parts_unclear


def test_ordinary_packed_part_is_clear():
    body = base64.encodebytes(b"<p>hello you</p>" * 20).decode()
    assert "=" in body
    raw = email_with("From: a@b.example", "Content-Type: text/html", PACKED, body=body)
    assert not parse_message(raw).parts_unclear


# ------------------------------------------------------------------ who sent it
@pytest.mark.parametrize("padding", ["", " " * MAX_NORMAL + "(x)"], ids=["short", "long"])
@pytest.mark.parametrize(
    "sender",
    [
        "service@bank.example <evil@bad.example>",
        "service@bank.example <>",
        "<service@bank.example> <evil@bad.example>",
        "service@bank.example =?utf-8?q?=3Cevil=40bad.example=3E?=",
    ],
)
def test_unclear_sender_is_not_guessed(sender, padding):
    email = parse_message(email_with(f"From: {sender}{padding}"))
    assert email.from_addr != "service@bank.example"


@pytest.mark.parametrize("padding", ["", " " * MAX_NORMAL], ids=["short", "long"])
@pytest.mark.parametrize(
    "sender",
    [
        # unpacked, the first one has the real address inside a note
        "=?utf-8?q?Bank_=3Cservice@bank.example=3E_=28?= <evil@bad.example>PAD(=?utf-8?q?=29?=)",
        "=?utf-8?q?Bank_service@bank.example?=PAD<evil@bad.example>",
        "=?utf-8?q?Bank service@bank.example?=PAD<evil@bad.example>",
        # the marks we use ourselves
        "\ue0000\ue001 =?utf-8?q?service@bank.example?=PAD<evil@bad.example>",
        "Bank <@a.example,@b.example:evil@bad.example>PAD",
        "evil@bad.example(PAD",
        ",evil@bad.examplePAD",
        '"evil"@bad.examplePAD',
        "evil@bad.example <Evil@bad.example>PAD",
        "'evil@bad.example' <evil@bad.example>PAD",
        "Ann @ Shop Inc. <evil@bad.example>PAD",
        "(Bank <service@bank.example>) evil@bad.examplePAD",
        '"Bank <service@bank.example>" <evil@bad.example>PAD',
    ],
)
def test_real_address_is_found(sender, padding):
    sender = sender.replace("PAD", padding or " ")
    email = parse_message(email_with(f"From: {sender}", f"Reply-To: {sender}"))
    assert (email.from_addr, email.reply_to) == ("evil@bad.example", "evil@bad.example")


@pytest.mark.parametrize(
    "sender",
    [
        "a@=?utf-8?q?bank.example=3E_=28?= <evil@bad.example>",
        "a@=?utf-8?q?bank.example=2C?=",
        "a@=?utf-8?q?b=40bank.example?=",
        "=?utf-8?q?service@bank.example?=",
        "=?utf-8?q?Bank_=3Cservice@bank.example=3E?=",
        "=?utf-8?q?<evil@bad.example>?= <service@bank.example>",
    ],
)
def test_packed_address_is_not_a_sender(sender):
    assert parse_message(email_with(f"From: {sender}")).from_addr is None


NOTE = "=?utf-8?q?Bank_<service=40bank.example>_=28?= <evil@bad.example> (=?utf-8?q?=29?=)"


@pytest.mark.parametrize("padding", ["", " " * MAX_NORMAL], ids=["short", "long"])
@pytest.mark.parametrize(
    "sender",
    [
        # a strange space at the end once made the second look at the line see something else
        NOTE + " =?utf-8?q?=C2=A0?=",
        NOTE + "\x0c",
        NOTE + "\u00a0",
        "a:" * 985 + "=?utf-8?q?Bank_=3Cservice@bank.example=3E?=",
        "=?utf-8?q?Bank_<service@bank.example>?= <evil@bad.example>",
        '"evil"@bad.example <service@bank.example>',
        "evil @ bad.example <service@bank.example>",
        "evil@=?utf-8?q?bad.example?= <service@bank.example>",
        "(evil@bad.example <service@bank.example>",
        "evil@bad.example, <service@bank.example>",
        "evil @ bad .example <service@bank.example>",
        "evil @ bad(x).example <service@bank.example>",
        "evil @ bad\u3002example <service@bank.example>",
        "service@bank.example (<evil@bad.example>",
        "Bank <@evil@bad.example:service@bank.example>",
        'Bank <"["@bad.example>',
        "<evil@bad.example> <service@bank.example>",
    ],
)
def test_unclear_sender_has_no_address(sender, padding):
    email = parse_message(email_with(f"From: {sender}{padding}", f"Reply-To: {sender}{padding}"))
    assert (email.from_addr, email.reply_to) == (None, None)
    # the checks still get to see the name
    assert email.from_display


def test_unclear_sender_with_a_brand_is_still_checked():
    raw = email_with("From: =?utf-8?q?PayPal_<service@paypal.com>?= <evil@bad.example>")
    verdict = asyncio.run(analyze_email(parse_message(raw), Settings()))
    signals = {finding.signal for finding in verdict.findings}
    assert {"headers.unclear_sender", "headers.brand_impersonation"} <= signals


@pytest.mark.parametrize("start", ["x" * 65, "reply+" + "a" * 300, '"ann lee"', '"a, b"'])
def test_unusual_start_of_an_address_is_kept(start):
    address = f"{start}@shop.example"
    email = parse_message(email_with(f"From: Ann <{address}>", f"To: {address}, b@d.example"))
    assert (email.from_addr, email.from_display) == (address, "Ann")
    assert email.to == [address, "b@d.example"]


@pytest.mark.parametrize("name", ["", "Bob "])
def test_packed_domain_is_read(name):
    # Python's own library writes domains with accents this way
    sender = f"{name}<a@=?utf-8?q?b=C3=BCcher?=.example>"
    email = parse_message(
        email_with(f"From: {sender}", f"Reply-To: {sender}", f"To: {sender}, c@d.example")
    )
    assert (email.from_addr, email.reply_to) == ("a@bücher.example", "a@bücher.example")
    assert email.to == ["a@bücher.example", "c@d.example"]


def test_packed_names_do_not_change_the_list():
    line = "To: =?utf-8?q?a@b.example_=28?= <me@shop.example> (=?utf-8?q?=29?=)"
    email = parse_message(email_with(line + ', "ann.lee"@shop.example'))
    assert email.to == ["me@shop.example", "ann.lee@shop.example"]


def test_name_in_a_note_is_shown():
    # an old way to write a sender that some mail still uses
    email = parse_message(email_with("From: ann@shop.example (Ann Lee)"))
    assert (email.from_addr, email.from_display) == ("ann@shop.example", "Ann Lee")


def test_packed_name_in_a_note_is_shown():
    email = parse_message(email_with("From: ann@shop.example (=?utf-8?q?Ann_L=C3=A9e?=)"))
    assert (email.from_addr, email.from_display) == ("ann@shop.example", "Ann Lée")


def test_unclear_sender_stays_unclear_after_many_headers():
    filler = [f"X-{n}: " + "y" * 990 for n in range(70)]
    email = parse_message(email_with(*filler, "From: service@bank.example <evil@bad.example>"))
    assert email.from_addr is None


def test_one_odd_receiver_does_not_drop_the_others():
    people = ", ".join(f"p{n}@example.com" for n in range(100))
    email = parse_message(email_with(f"To: {people}, Sales <sales@example.com> (x) y"))
    assert len(email.to) == 101


@pytest.mark.parametrize("header", ["From", "To", "Reply-To", "Return-Path"])
def test_thousands_of_groups_do_not_crash(header):
    parse_message(email_with(f"{header}: " + "a:" * 5000))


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
    email = parse_message(email_with("From: =?utf-8?q?Caf=C3=A9_Rosa?="))
    assert (email.from_addr, email.from_display) == (None, "Café Rosa")


def test_half_characters_are_replaced():
    setting = "filename*=utf-7''%2b2AA-.exe"
    email = parse_message(
        email_with("Subject: =?utf-7?q?+2AA-?=", f"Content-Disposition: attachment; {setting}")
    )
    names = [email.subject, email.attachments[0].filename, *email.attachments[0].other_names]
    "".join(name or "" for name in names).encode()  # fails on half a character
    assert email.attachments[0].filename.endswith(".exe")


@pytest.mark.parametrize("domain", ["paypal=?utf-7?q?+2AA-?=.com", "pay=?utf-7?q?+2AA-?=pal.com"])
def test_half_character_does_not_hide_a_lookalike(domain):
    raw = email_with(f"From: Support <a@{domain}>")
    verdict = asyncio.run(analyze_email(parse_message(raw), Settings()))
    assert "headers.lookalike_domain" in {finding.signal for finding in verdict.findings}
