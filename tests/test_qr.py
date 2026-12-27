"""Code Created by: Eric Bertero

2026-12-27
* test_qr.py
* Checks that links inside QR codes are found, and that broken files don't crash the parser.
"""

import base64
from email.message import EmailMessage

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.parsing import parse_message
from phishanalyzer.parsing import qr as qr_module
from tests.benchmark.runner import qr_pdf, qr_png

LINK = "https://bit.ly/abc"


def test_qr_link_goes_through_the_normal_link_checks():
    email = make_email(attachments=[("code.png", qr_png(LINK))])
    assert [(u.url, u.source) for u in email.urls] == [(LINK, "qr")]
    assert "urls.shortener" in signals(run(UrlAnalyzer(), email))


def test_qr_link_in_pdf():
    email = make_email(attachments=[("doc.pdf", qr_pdf(LINK))])
    assert [u.url for u in email.urls] == [LINK]


def test_inline_image_without_a_name():
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("hi")
    msg.add_related(qr_png(LINK), maintype="image", subtype="png", cid="<x>")
    assert [u.url for u in parse_message(msg.as_bytes()).urls] == [LINK]


def test_image_written_inside_the_html():
    data = base64.b64encode(qr_png(LINK)).decode()
    email = make_email(html=f'<img src="data:image/png;base64,{data}">')
    assert LINK in [u.url for u in email.urls]


def test_link_without_http():
    email = make_email(attachments=[("code.png", qr_png("evil.example/login"))])
    assert [u.url for u in email.urls] == ["http://evil.example/login"]


@pytest.mark.parametrize("data", [b"", b"%PDF-1.7 broken", b"\x89PNG broken", qr_png(LINK)[:60]])
def test_broken_files_are_ignored(data):
    assert make_email(attachments=[("x.pdf", data)]).urls == []


def test_huge_image_is_skipped(monkeypatch):
    # a tiny file can unpack to a huge picture, so the size is checked before reading it
    monkeypatch.setattr(qr_module, "MAX_PIXELS", 100)
    assert make_email(attachments=[("code.png", qr_png(LINK))]).urls == []
    assert make_email(attachments=[("doc.pdf", qr_pdf(LINK))]).urls == []


def test_qr_text_is_never_saved():
    # setup codes for authenticator apps contain a secret
    email = make_email(attachments=[("code.png", qr_png("otpauth://totp/x?secret=ABC"))])
    assert email.qr_codes == ["otpauth://totp/x?secret=ABC"]
    assert "secret=ABC" not in email.model_dump_json()
