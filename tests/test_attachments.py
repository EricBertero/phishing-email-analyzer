import base64
import io
import time
import zipfile

import pytest
from conftest import build_eml, make_email, run, signals

from phishanalyzer.analyzers.attachments import AttachmentAnalyzer, sniff
from phishanalyzer.models import Email
from phishanalyzer.parsing import parse_message
from tests.benchmark.runner import plain_pdf

attachments = AttachmentAnalyzer()

PE = b"MZ\x90\x00" + b"\x00" * 60
PDF = b"%PDF-1.7\n1 0 obj\n"
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64


def zip_bytes(entries: dict[str, bytes], encrypted: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    raw = bytearray(buf.getvalue())
    if encrypted:
        # zipfile can't write encrypted archives; set the "encrypted" general-purpose flag
        # in the local and central headers instead. Content is irrelevant to the check.
        for sig, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            pos = raw.find(sig)
            while pos != -1:
                raw[pos + flag_offset] |= 0x1
                pos = raw.find(sig, pos + 4)
    return bytes(raw)


def scan(filename: str, data: bytes) -> set[str]:
    return signals(run(attachments, make_email(attachments=[(filename, data)])))


def test_sniff():
    assert sniff(PE) == "pe"
    assert sniff(PDF) == "pdf"
    assert sniff(OLE) == "ole"
    assert sniff(b"hello") is None


def test_clean_pdf():
    assert scan("invoice.pdf", plain_pdf()) == set()


@pytest.mark.parametrize("name", ["setup.exe", "run.JS", "photo.scr", "doc.iso", "x.lnk"])
def test_dangerous_extensions(name):
    assert "attachments.dangerous_type" in scan(name, b"whatever")


def test_executable_content_under_innocent_name():
    found = scan("invoice.pdf", PE)
    assert {"attachments.dangerous_type", "attachments.type_mismatch"} <= found


def test_double_extension():
    assert {"attachments.double_extension", "attachments.dangerous_type"} <= scan(
        "Invoice.PDF.exe", PE
    )
    assert "attachments.double_extension" not in scan("report.final.pdf", PDF)


def test_macros():
    assert "attachments.macro" in scan("orders.xlsm", zip_bytes({"[Content_Types].xml": b""}))
    docx_with_vba = zip_bytes({"word/document.xml": b"", "word/vbaProject.bin": b"x"})
    assert "attachments.macro" in scan("letter.docx", docx_with_vba)
    ole_with_vba = OLE + "_VBA_PROJECT".encode("utf-16-le")
    assert "attachments.macro" in scan("old.doc", ole_with_vba)
    assert "attachments.macro" not in scan("plain.docx", zip_bytes({"word/document.xml": b""}))


def test_html_and_svg_attachments():
    assert "attachments.html" in scan("Secure_Message.html", b"<html></html>")
    assert "attachments.html" in scan("voicemail.svg", b"<svg></svg>")


def test_zip_with_executable_inside():
    assert "attachments.archive_dangerous" in scan("docs.zip", zip_bytes({"a/invoice.exe": PE}))
    assert scan("photos.zip", zip_bytes({"a.jpg": b"\xff\xd8\xff"})) == set()


def test_encrypted_zip():
    assert "attachments.encrypted_archive" in scan("secure.zip", zip_bytes({"a.txt": b"x"}, True))


def test_other_archives_are_uninspectable():
    assert "attachments.archive_uninspectable" in scan("files.rar", b"Rar!\x1a\x07\x00")


def test_corrupt_zip_does_not_crash():
    assert "attachments.type_mismatch" not in scan("broken.zip", b"PK\x03\x04garbage")


ISO = b"\x00" * 0x8001 + b"CD001" + b"\x00" * 100
LNK = b"L\x00\x00\x00\x01\x14\x02\x00" + b"\x00" * 60


def bare_part(content_type: str, data: bytes, headers: str = "") -> Email:
    """An email with one part that has no file name and isn't marked as an attachment."""
    body = base64.encodebytes(data).decode()
    raw = (
        "From: a@example.com\r\nMIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        "--b\r\nContent-Type: text/plain\r\n\r\nsee the file\r\n"
        f"--b\r\nContent-Type: {content_type}\r\nContent-Transfer-Encoding: base64\r\n"
        f"{headers}\r\n"
        f"{body}\r\n--b--\r\n"
    )
    return parse_message(raw.encode())


@pytest.mark.parametrize(
    ("content_type", "data", "signal"),
    [
        ("application/x-msdownload", PE, "attachments.dangerous_type"),
        ("application/octet-stream", PE, "attachments.dangerous_type"),
        # the type is a lie, so look at the content too
        ("image/png", PE, "attachments.dangerous_type"),
        ("text/x-note", PE, "attachments.dangerous_type"),
        # nothing in a script's content gives it away, but its type does
        ("text/javascript", b"alert(1)", "attachments.dangerous_type"),
        ("application/hta", b"<script>", "attachments.dangerous_type"),
        ("text/x-powershell", b"Get-Item", "attachments.dangerous_type"),
        ("application/x-bat", b"echo hi", "attachments.dangerous_type"),
        ("application/x-vbscript", b"MsgBox 1", "attachments.dangerous_type"),
        ("text/plain", PE, "attachments.dangerous_type"),
        ("application/x-cd-image", ISO, "attachments.dangerous_type"),
        ("application/octet-stream", ISO, "attachments.dangerous_type"),
        ("application/octet-stream", LNK, "attachments.dangerous_type"),
    ],
)
def test_files_without_a_name_are_checked(content_type, data, signal):
    email = bare_part(content_type, data)
    assert len(email.attachments) == 1
    assert signal in signals(run(AttachmentAnalyzer(), email))


@pytest.mark.parametrize(
    ("content_type", "data"),
    [
        ("image/png", b"\x89PNG\r\n\x1a\n"),  # a logo shown in the message
        ("image/webp", b"RIFF1234WEBP"),
        ("text/calendar", b"BEGIN:VCALENDAR"),  # a meeting invite
        ("text/x-amp-html", b"<html>"),  # another version of the message
    ],
)
def test_parts_of_the_message_are_not_attachments(content_type, data):
    assert bare_part(content_type, data).attachments == []


def test_a_signed_email_gets_no_points():
    assert signals(run(AttachmentAnalyzer(), bare_part("application/pgp-signature", b"x"))) == set()


def test_type_counts_when_the_name_has_no_ending():
    raw = build_eml(attachments=[("invoice", b"alert(1)")])
    raw = raw.replace(b"application/octet-stream", b"application/javascript")
    hits = signals(run(AttachmentAnalyzer(), parse_message(raw)))
    assert "attachments.dangerous_type" in hits


@pytest.mark.parametrize(
    ("svg", "bad"),
    [
        (b'<svg><use xlink:href="#logo"/></svg>', False),
        (b"<svg><script>x</script></svg>", True),
        (b'<svg><a href="https://evil.example">x</a></svg>', True),
        # what drawing programs really write
        (b'<svg><image xlink:href="data:image/png;base64,iVBO"/></svg>', False),
        (b'<!DOCTYPE svg [<!ENTITY ns "http://www.w3.org/2000/svg">]><svg xmlns="&ns;"/>', False),
        (b'<?xml version="1.0" encoding="UTF-8"?><svg><style>.a{fill:red}</style></svg>', False),
        # ways to hide something that runs
        ("<svg><script>x</script></svg>".encode("utf-16"), True),
        (b'<?xml version="1.0" encoding="UTF-7"?><svg/>', True),
        (b'<svg><set attributeName="href" to="https://evil.example"/></svg>', True),
        (b"<svg><a.b:script>x</a.b:script></svg>", True),
        (b'<svg onload="x()"/>', True),
        (b'<svg id=">" onload="x()"/>', True),
        # the browser drops the odd bytes in the middle of the tag
        (
            b'<?xml version="1.0"'
            + b" " * 200
            + b'encoding="iso-2022-jp"?><svg><scr\x1b(Bipt/></svg>',
            True,
        ),
        (b"<svg><scr\x1b(Bipt/></svg>", True),
        # a whole web page that only says it's a drawing
        (b'<html xmlns="http://www.w3.org/1999/xhtml"><form action="x"/></html>', True),
        (b"<title/><svg/>", True),
        (b"<svg><unknown/></svg>", True),
        (b'\xef\xbb\xbf<?xml version="1.0" encoding="utf-7"?><svg/>', True),
        (b"<svg><flowRoot><flowRegion/><flowPara>x</flowPara></flowRoot></svg>", False),
        (b'<svg><image href="data:image/png;base64,iV+onAB="/></svg>', False),
        (
            b'<svg xmlns:sodipodi="x"><sodipodi:namedview/><metadata><rdf:RDF><cc:Work><dc:format>'
            b"image/svg+xml</dc:format></cc:Work></rdf:RDF></metadata><linearGradient><stop/>"
            b"</linearGradient><feGaussianBlur/></svg>",
            False,
        ),
        (b'<!DOCTYPE svg [<!ATTLIST svg fill CDATA "red">]><svg/>', True),
        (b'<?xml-stylesheet type="text/xsl" href="#s"?><svg/>', True),
        (b'<?xml version="1.0" encoding="iso-8859-1"?><svg/>', False),
        (b'<!DOCTYPE svg [<!ENTITY a "<script>x</script>">]><svg>&a;</svg>', True),
        (b'<!DOCTYPE svg [<!ENTITY a "javascript:x">]><svg><use href="&a;"/></svg>', True),
        (b'<svg><use href="data:image/svg+xml,x"/></svg>', True),
    ],
)
def test_a_drawing_shown_in_the_message(svg, bad):
    email = bare_part("image/svg+xml", svg, "Content-ID: <logo>\r\n")
    assert ("attachments.html" in signals(run(AttachmentAnalyzer(), email))) is bad


@pytest.mark.parametrize(
    "piece",
    [
        b"<svg href=" + b" " * 300_000 + b"#",
        b"<" * 300_000,
        b" on" * 100_000,
        b"<!entity " * 40_000,
        b"<a" + b'"' * 300_000,
        b"href" * 80_000,
        b"<!--" * 80_000,
    ],
)
def test_a_strange_drawing_or_page_is_quick(piece):
    start = time.monotonic()
    bare_part("image/svg+xml", piece, "Content-ID: <logo>\r\n")
    page = b"--b\r\nContent-Type: text/html\r\n\r\n" + piece + b"\r\n"
    parse_message(
        b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n' + page + page + b"--b--\r\n"
    )
    assert time.monotonic() - start < 5


def test_a_text_that_starts_like_a_program_stays_a_text():
    email = bare_part("text/plain", b"MZ Bakery sends you its new menu")
    assert email.attachments == [] and "MZ Bakery" in email.text_body


def test_a_number_in_the_name_is_not_an_ending():
    raw = build_eml(attachments=[("Inv no.4471", b"alert(1)")])
    raw = raw.replace(b"application/octet-stream", b"text/javascript")
    hits = signals(run(AttachmentAnalyzer(), parse_message(raw)))
    assert "attachments.dangerous_type" in hits


@pytest.mark.parametrize("kind", ["multipart/alternative", 'multipart/mixed; boundary="AAA"'])
def test_a_message_with_broken_parts_is_read_as_text(kind):
    raw = f"From: a@example.com\r\nContent-Type: {kind}\r\n\r\n--BBB\r\n\r\nmy secret\r\n"
    email = parse_message(raw.encode())
    assert email.attachments == [] and "my secret" in email.text_body


@pytest.mark.parametrize(
    ("first", "page", "bad"),
    [
        ("text/html", "<script>location='x'</script>", True),
        ("text/html", "<img src=x onerror=go()>", True),
        ("text/html", "<img/onerror=go() src=x>", True),
        ("text/html", '<meta http-equiv="refresh" content="0;url=https://evil.example">', True),
        # facts for the mail program about an order or a flight, nothing runs
        ("text/html", '<script type="application/ld+json">{}</script>', False),
        ("text/html", "<p>This list is run by example.com, online=yes</p>", False),
        # the only web page is just the message
        ("text/plain", "<script>location='x'</script>", False),
    ],
)
def test_a_second_web_page_that_runs_something_is_a_file(first, page, bad):
    # Outlook shows it as a file to open
    raw = (
        'From: a@example.com\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
        f"--b\r\nContent-Type: {first}\r\n\r\nhello\r\n"
        f"--b\r\nContent-Type: text/html\r\n\r\n{page}\r\n--b--\r\n"
    )
    hits = signals(run(AttachmentAnalyzer(), parse_message(raw.encode())))
    assert ("attachments.html" in hits) is bad


def test_an_xhtml_message_is_read_like_html():
    email = bare_part(
        "application/xhtml+xml", b'<p>my secret <a href="https://a.example">x</a></p>'
    )
    assert email.attachments == [] and "my secret" in email.html_body
    assert [u.url for u in email.urls] == ["https://a.example"]


def test_a_disk_image_that_starts_like_a_picture():
    assert sniff(b"GIF89a" + ISO[6:]) == "iso"
