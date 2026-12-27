"""Code Created by: Eric Bertero

[2026-12-27]
* test_report_fonts.py
* Checks that the PDF report can show other alphabets and reads nothing it shouldn't.
"""

import io

import pytest
from conftest import make_email
from pypdf import PdfReader

from phishanalyzer.models import Level, Verdict
from phishanalyzer.reporting import fonts
from phishanalyzer.reporting.render import build_context, render_html, render_pdf


def report(subject, sender="Ann"):
    email = make_email(subject="x")
    email.subject = subject
    email.from_display = sender
    verdict = Verdict(score=90, level=Level.CRITICAL, findings=[])
    return render_html(build_context(email, verdict, "file", "t1", None, None))


def read(pdf):
    """The text of the PDF and the names of its fonts."""
    pages = PdfReader(io.BytesIO(pdf)).pages
    names = {
        str(font.get_object()["/BaseFont"])
        for page in pages
        for font in page["/Resources"]["/Font"].values()
    }
    return "\n".join(page.extract_text() for page in pages), names


def needs_font_for(text):
    """Skip on a computer that has no font for these letters."""
    if fonts.prepare(text)[2]:
        pytest.skip("this computer has no font for it")


@pytest.mark.parametrize(
    "subject",
    ["Zażółć gęślą", "Ваш счёт", "λογαριασμός σας", "您的账户", "アカウント", "계정이 정지"],
)
def test_pdf_shows_other_alphabets(subject):
    needs_font_for(subject)
    text, names = read(render_pdf(report(subject)))
    # the PDF may break the line, so compare without the spaces
    assert subject.replace(" ", "") in "".join(text.split())
    assert "no font for some" not in text
    assert any("+" in name for name in names)  # a "+" means the font is inside the PDF


def test_arabic_and_hebrew_have_a_font():
    needs_font_for("حساب שלום")
    text, names = read(render_pdf(report("تم تعليق حسابك", "שלום")))
    assert "no font for some" not in text
    assert any("+" in name for name in names)


def test_plain_reports_carry_no_extra_font():
    _, names = read(render_pdf(report("Café 10 €")))
    assert not any("+" in name for name in names)


def test_letters_without_a_font_are_marked(monkeypatch):
    monkeypatch.setattr(fonts, "candidates", list)
    text, _ = read(render_pdf(report("Pay 您的 now")))
    assert "Pay ?? now" in text
    assert "no font for some" in text


def test_broken_font_does_not_stop_the_report(monkeypatch, tmp_path):
    broken = tmp_path / "broken.ttf"
    broken.write_bytes(b"not a font")
    monkeypatch.setattr(fonts, "candidates", lambda: [broken])
    text, _ = read(render_pdf(report("Ваш")))
    assert "???" in text


def test_reversed_file_name_shows_its_real_order():
    text, _ = read(render_pdf(report("invoice\u202efdp.exe")))
    assert "invoicefdp.exe" in text


def test_long_text_without_spaces_stays_on_the_page():
    needs_font_for("账")
    positions = []

    def note(text, _cm, tm, _font, size):
        if "账" in text:
            positions.append(tm[4] + len(text.strip()) * size)

    pdf = render_pdf(report("账" * 150, "账" * 150))
    for page in PdfReader(io.BytesIO(pdf)).pages:
        page.extract_text(visitor_text=note)
    assert positions and max(positions) < 600  # an A4 page is 595 wide


def test_bold_font_is_only_used_when_it_has_every_letter(monkeypatch, tmp_path):
    normal, bold = tmp_path / "arial.ttf", tmp_path / "arialbd.ttf"
    normal.touch()
    bold.touch()
    have = {normal: frozenset(map(ord, "ЖЯ")), bold: frozenset(map(ord, "Ж"))}
    monkeypatch.setattr(fonts, "letters_in", have.__getitem__)
    monkeypatch.setattr(fonts, "candidates", lambda: [normal])
    assert fonts.prepare("Ж")[1] == [fonts.Font(normal, bold)]
    assert fonts.prepare("ЖЯ")[1] == [fonts.Font(normal)]


def test_pdf_cannot_read_files_or_go_online(monkeypatch, tmp_path):
    # Email text is escaped, so this can't happen today. This is the second lock.
    import socket

    from PIL import Image

    calls = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: calls.append(a) or [])
    picture = tmp_path / "private.png"
    Image.new("RGB", (9, 9), "red").save(picture)
    html = f'<p>hi Ж</p><img src="{picture.as_uri()}"><img src="http://example.com/a.png">'
    pdf = render_pdf(f"<html><head><style></style></head><body>{html}</body></html>")
    assert calls == []
    assert not any(page.images for page in PdfReader(io.BytesIO(pdf)).pages)
