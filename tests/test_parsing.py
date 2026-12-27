import hashlib
import time

import pytest
from conftest import FIXTURES, build_eml, make_email

from phishanalyzer.domains import hostname_of_url
from phishanalyzer.parsing import parse_file, parse_message
from phishanalyzer.parsing.forwarded import parse_forwarded
from phishanalyzer.parsing.received import origin_hop, parse_hop, parse_received
from phishanalyzer.parsing.urls import extract_urls, html_to_text, urls_from_text


def test_parse_basic_fields():
    email = make_email(
        from_='"PayPal Service" <Service@PayPal.com>',
        headers=[("Reply-To", "help <x@other.net>"), ("Return-Path", "<bounce@paypal.com>")],
    )
    assert email.from_display == "PayPal Service"
    assert email.from_addr == "service@paypal.com"
    assert email.reply_to == "x@other.net"
    assert email.return_path == "bounce@paypal.com"
    assert email.to == ["me@gmail.com"]
    assert email.message_id == "<abc123@example.com>"
    assert email.date is not None and email.date.year == 2025
    assert email.sender_ip == "52.10.20.30"


def test_attachments_are_extracted_and_hashed():
    email = make_email(attachments=[("invoice.pdf", b"%PDF-1.7 hello")])
    [att] = email.attachments
    assert att.filename == "invoice.pdf"
    assert att.size == 14
    assert att.sha256 == hashlib.sha256(b"%PDF-1.7 hello").hexdigest()
    assert att.data == b"%PDF-1.7 hello"
    assert "invoice" not in email.text_body


def test_bad_charset_does_not_lose_body():
    raw = (
        b"From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n"
        b"Content-Type: text/plain; charset=made-up-charset\r\n\r\nHello caf\xc3\xa9\r\n"
    )
    assert "Hello" in parse_message(raw).text_body


def test_malformed_date_is_ignored():
    raw = b"From: a@example.com\r\nDate: not a date\r\nSubject: x\r\n\r\nbody\r\n"
    assert parse_message(raw).date is None


def test_html_links_keep_anchor_text_and_dedupe():
    html = """
      <style>.a{background:url(https://css.example/bg.png)}</style>
      <a href="https://evil.example/login">https://www.paypal.com</a>
      <a href="https://evil.example/login">again</a>
      <p>Visit www.example.org/page.</p>
      <form action="https://harvest.example/post"><input name=p></form>
    """
    urls = extract_urls("", html)
    by_url = {u.url: u for u in urls if u.source != "form"}
    assert by_url["https://evil.example/login"].display_text == "https://www.paypal.com"
    assert "http://www.example.org/page" in by_url
    assert [u.url for u in urls if u.source == "form"] == ["https://harvest.example/post"]
    # Style/script content is not visible text.
    assert "css.example" not in html_to_text(html)


@pytest.mark.parametrize(
    ("text", "link"),
    [
        ("go to http://a.example/x?y=1#z now", "http://a.example/x?y=1#z"),
        ("HTTPS://A.EXAMPLE", "HTTPS://A.EXAMPLE"),
        ("(www.a.example/login)", "http://www.a.example/login"),
        ("ftp://files.example/a.exe", "ftp://files.example/a.exe"),
        ('<"http://a.example">', "http://a.example"),
        ("http://192.0.2.7:8080/x", "http://192.0.2.7:8080/x"),
        ("http://[2001:db8::1]/login", "http://[2001:db8::1]/login"),
        ("http://user@a.example/", "http://user@a.example/"),
        ("http://'.a.example/x", "http://'.a.example/x"),
    ],
)
def test_links_in_plain_text(text, link):
    assert [url.url for url in urls_from_text(text)] == [link]


@pytest.mark.parametrize(
    ("text", "site"),
    [
        # browsers accept quotes and brackets in the user name, and open the part after the @
        ("http://'@192.0.2.7/login", "192.0.2.7"),
        ("http://a'b@192.0.2.7/login", "192.0.2.7"),
        ("http://bank<x>[y]@a.example/", "a.example"),
        ('http://bank"@[2001:db8::1]/', "2001:db8::1"),
        # and a mail app opens the part before the bracket
        ("<http://a.example>me@shop.example", "a.example"),
    ],
)
def test_odd_user_names_do_not_hide_the_site(text, site):
    assert site in {hostname_of_url(url.url) for url in urls_from_text(text)}


@pytest.mark.parametrize("text", ["www.", "http://", "http:// a", "https://..."])
def test_text_without_a_link(text):
    assert urls_from_text(text) == []


def test_text_urls_strip_trailing_punctuation():
    urls = extract_urls("See (https://example.com/a?b=1). Or https://x.example/path, ok", "")
    assert [u.url for u in urls] == ["https://example.com/a?b=1", "https://x.example/path"]


def test_received_hop_variants():
    hop = parse_hop(
        "from sfdfasdwdew.com (syn-051-210-183-120.res.spectrum.com. [51.210.183.120]) "
        "by mx.google.com with ESMTPS id x"
    )
    assert hop.from_helo == "sfdfasdwdew.com"
    assert hop.from_rdns == "syn-051-210-183-120.res.spectrum.com"
    assert hop.from_ip == "51.210.183.120"
    assert hop.by_host == "mx.google.com"

    assert parse_hop("from unknown (HELO x) ([198.51.100.7]) by mx").from_ip == "198.51.100.7"
    assert parse_hop("from efianalytics.com (efianalytics.com. 216.244.76.116)").from_ip == (
        "216.244.76.116"
    )
    v6 = parse_hop("from mail.example.org (mail.example.org [IPv6:2001:db8::1]) by mx")
    assert v6.from_ip == "2001:db8::1"
    assert parse_hop("by 2002:adf:f18d:0:b0:390 with SMTP id h13; Sat").from_ip is None


def test_origin_hop_skips_internal_and_uses_topmost_public():
    hops = parse_received(
        [
            "by mx.google.com with SMTP id x",
            "from relay.internal (relay.internal [10.1.2.3]) by mx.corp.example",
            "from mta.sender.example (mta.sender.example. [52.1.2.3]) by relay.internal",
            # Below the trusted hop: written by the sender, possibly forged.
            "from forged.example (forged.example. [8.8.8.8]) by mta.sender.example",
        ]
    )
    origin = origin_hop(hops)
    assert origin is not None and origin.from_ip == "52.1.2.3"


def test_forwarded_gmail_english_and_italian():
    gmail = (
        "FYI\n---------- Forwarded message ---------\n"
        "From: Microsoft Rewards <MicrosoftRewards@customermail.microsoft.com>\n"
        "Date: Sat, Mar 29, 2025\nSubject: You won\nTo: <me@gmail.com>\n"
    )
    info = parse_forwarded(gmail)
    assert info.from_addr == "microsoftrewards@customermail.microsoft.com"
    assert info.from_display == "Microsoft Rewards"
    assert info.subject == "You won"

    italian = "---------- Messaggio inoltrato ---------\nDa: *Poste* <avviso@poste-it.xyz>\n"
    assert parse_forwarded(italian).from_addr == "avviso@poste-it.xyz"
    assert parse_forwarded("no forward here\nFrom: someone <a@b.com>") is None


def test_parse_real_fixtures():
    test1 = parse_file(FIXTURES / "test1.eml")
    assert test1.sender_ip == "51.210.183.120"
    assert test1.sender_rdns == "syn-051-210-183-120.res.spectrum.com"
    # every link to click goes there, and the other address is decoy text nobody can see
    hosts = {hostname_of_url(u.url) for u in test1.urls if u.source == "html"}
    assert hosts == {"storage.googleapis.com"}

    test4 = parse_file(FIXTURES / "test4.eml")
    assert test4.forwarded is not None
    assert test4.forwarded.from_addr == "mvmsutrw@mzpffvewq.us"


def test_non_ascii_subject_roundtrip():
    subject = "Ciao — àèìòù"  # em dash + Italian accents
    assert parse_message(build_eml(subject=subject)).subject == subject


@pytest.mark.parametrize(
    ("html", "url"),
    [
        ('<a href="https:/bad.example/a">x</a>', "https://bad.example/a"),
        ('<a href=" ht\ntps://bad.example/">x</a>', "https://bad.example/"),
        ('<a href="https:\\\\bad.example/">x</a>', "https://bad.example/"),
        ('<a href="//bad.example/a">x</a>', "https://bad.example/a"),
        ('<map><area href="https://bad.example/"></map>', "https://bad.example/"),
        ('<head><base href="https://bad.example/"></head><a href="in">x</a>',
         "https://bad.example/in"),
        # the first base in a comment isn't real
        ('<!-- <base href="https://good.example/"> --><base href=" https://bad.example/">'
         '<a href="in">x</a>', "https://bad.example/in"),
        # the same kind as the base and no slashes, so this stays on the base's site
        ('<base href="https://bad.example/"><a href="https:good.example/x">x</a>',
         "https://bad.example/good.example/x"),
    ],
)  # fmt: skip
def test_links_a_browser_would_open(html, url):
    assert url in [u.url for u in extract_urls("", html)]


@pytest.mark.parametrize("href", ["mailto:a@example.com", "#top", "page.html", "tel:123", ""])
def test_other_hrefs_are_not_web_links(href):
    assert extract_urls("", f'<a href="{href}">x</a>') == []


@pytest.mark.parametrize(
    "tag", ["<a href=x>", "<a href=//e.example>", "<a href=https://e.example>"]
)
def test_thousands_of_open_links_do_not_freeze_the_parser(tag):
    start = time.monotonic()
    extract_urls("", '<base href="https://b.example/">' + tag * 8000)
    assert time.monotonic() - start < 6


@pytest.mark.parametrize(
    ("html", "text"),
    [
        # tiny pieces in front can't push the real words out of reach
        ('<a href="https://bad.example/">' + "<b>.</b>" * 150 + "bank.example</a>", "bank.example"),
        # an anchor without an address isn't a link, so its words belong to the one around it
        ('<a href="https://bad.example/"><a name="x">bank.example</a></a>', "bank.example"),
    ],
)
def test_all_the_words_of_a_link_are_read(html, text):
    assert text in extract_urls("", html)[0].display_text


def test_a_link_inside_another_keeps_its_own_words():
    # browsers never put a link in a link, the second one ends the first
    html = '<a href="https://a.example/">one <a href="https://b.example/">two</a>'
    assert [u.display_text for u in extract_urls("", html)] == ["one", "two"]


@pytest.mark.parametrize(
    "base",
    [
        "www.(a+)+$",
        "www.(",
        "javascript:x",
        "https://",
        "https://[x",
        "https://b.example/" + "a" * 50_000,
    ],
)
def test_a_strange_base_tag_cannot_break_or_slow_the_parser(base):
    start = time.monotonic()
    links = "".join(f'<a href="wwwx{"a" * 28}{i}!">x</a>' for i in range(500))
    urls = extract_urls("", f'<base href="{base}">{links}')
    assert time.monotonic() - start < 3
    assert sum(len(u.url) for u in urls) < 500_000


def test_a_long_user_part_in_the_base_does_not_hide_the_site():
    html = f'<base href="https://{"a" * 5000}@bad.example/x/"><a href="in">x</a>'
    assert hostname_of_url(extract_urls("", html)[0].url) == "bad.example"


@pytest.mark.parametrize(
    "html",
    [
        # browsers keep the first address of a link that has two
        '<a href="https://bad.example/" href="https://bank.example/">x</a>',
        '<a href="///bad.example/">x</a>',
        '<base href="https://bank.example/"><a href="///bad.example/">x</a>',
        '<base href="https://bank.example/"><a href="/\\bad.example/">x</a>',
        '<a href="\x0ehttps://bad.example/">x</a>',
        # a head that never closes doesn't hide the page
        '<html><head><title>Hi</title><body><a href="https://bad.example/">x</a>',
    ],
)
def test_the_site_a_browser_opens(html):
    assert [hostname_of_url(u.url) for u in extract_urls("", html)] == ["bad.example"]


@pytest.mark.parametrize(
    "inside",
    [
        "www.ba<b>nk.exa</b>mple",
        "www.ba\u200bnk.example",
        '<i style="display:none">x</i>www.bank.example',
    ],
)
def test_link_text_is_read_the_way_it_looks(inside):
    html = f'<a href="https://bad.example/">{inside}</a>'
    assert extract_urls("", html)[0].display_text == "www.bank.example"


@pytest.mark.parametrize(
    "end", ["\u201d", "\u201c.", "\u00bb", "\u300d", "\u00ae", "\u2019s", "\u2705", "\u2192"]
)
def test_symbols_after_a_written_link_are_not_part_of_it(end):
    urls = extract_urls(f"Visit \u201chttps://www.shop.example{end} today", "")
    assert urls[0].url == "https://www.shop.example"


def test_a_fake_slash_is_not_cut_off():
    # that isn't a real slash, so the browser opens bad.example
    url = "https://bank.example\u2044login.bad.example"
    assert extract_urls(url, "")[0].url == url


@pytest.mark.parametrize("filler", ["\u00ad" * 400, "%62" * 60])
def test_a_padded_base_is_read_to_its_end(filler):
    html = f'<base href="https://bank.example{filler}.evil.example/"><a href="login">x</a>'
    assert hostname_of_url(extract_urls("", html)[0].url).endswith(".evil.example")


def test_a_link_with_a_million_dots_is_quick():
    start = time.monotonic()
    extract_urls("https://evil.example/" + "." * 1_000_000, "")
    assert time.monotonic() - start < 3


def test_a_base_keeps_its_port():
    html = '<base href="https://user@bad.example:8443/a/"><a href="login">x</a>'
    assert extract_urls("", html)[0].url == "https://bad.example:8443/a/login"
