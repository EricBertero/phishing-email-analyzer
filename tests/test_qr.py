"""Code Created by: Eric Bertero

2026-12-27
* test_qr.py
* Checks that links inside QR codes are found, and that broken files don't crash the parser.
"""

import base64
import io
import time
import zlib
from email.message import EmailMessage

import pytest
from conftest import make_email, run, signals
from PIL import Image
from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    StreamObject,
)

from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.parsing import parse_message
from phishanalyzer.parsing import qr as qr_module
from phishanalyzer.parsing.pdf import MAX_ODD_PICTURE, picture_limit
from phishanalyzer.parsing.qr import QrReader, as_link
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


@pytest.mark.parametrize(
    ("text", "link"),
    [
        ("evil.example/login", "http://evil.example/login"),
        ("evil.example:8080/login", "http://evil.example:8080/login"),
        ("evil.example?u=1", "http://evil.example?u=1"),
        ("192.0.2.9/login", "http://192.0.2.9/login"),
        ("URL:https://evil.example/", "https://evil.example/"),
        ("LT-20261219-ROWF-12", None),
        ("WIFI:T:WPA;S:Guest;P:x;;", None),
        ("A1.22", None),
    ],
)
def test_which_qr_texts_are_links(text, link):
    assert as_link(text) == link


def test_later_frame_of_a_gif():
    # the first picture is empty and the second one has the code
    code = Image.open(io.BytesIO(qr_png(LINK))).convert("L")
    buffer = io.BytesIO()
    blank = Image.new("L", code.size, 255)
    blank.save(buffer, "GIF", save_all=True, append_images=[code])
    email = make_email(attachments=[("code.gif", buffer.getvalue())])
    assert [u.url for u in email.urls] == [LINK]


def test_too_many_pictures_are_reported(monkeypatch):
    monkeypatch.setattr(qr_module, "MAX_PICTURES", 1)
    files = [("a.png", qr_png("one")), ("b.png", qr_png(LINK))]
    email = make_email(attachments=files)
    assert email.qr_codes == ["one"] and email.qr_skipped


def test_other_picture_formats_are_not_opened():
    # an EPS file would make Pillow start another program
    email = make_email(attachments=[("code.png", b"%!PS-Adobe-3.0 EPSF-3.0\n")])
    assert email.qr_codes == []


def busy_picture() -> Image.Image:
    # a picture full of QR corner patterns is the slowest kind to search
    corner = Image.new("L", (9, 9), 255)
    corner.paste(0, (1, 1, 8, 8))
    corner.paste(255, (2, 2, 7, 7))
    corner.paste(0, (3, 3, 6, 6))
    page = Image.new("L", (4995, 4995), 255)
    row = Image.new("L", (4995, 9), 255)
    for x in range(0, 4995, 9):
        row.paste(corner, (x, 0))
    for y in range(0, 4995, 9):
        page.paste(row, (0, y))
    return page


def test_slow_pictures_stop_at_the_time_limit():
    buffer = io.BytesIO()
    busy_picture().save(buffer, "PNG")
    start = time.monotonic()
    make_email(attachments=[(f"{n}.png", buffer.getvalue()) for n in range(15)])
    # about 4 seconds for one email plus one last picture
    assert time.monotonic() - start < 15


def test_slow_gif_stops_at_the_time_limit():
    # each frame is a bit different, otherwise the GIF would keep only one
    frames = [busy_picture().rotate(90 * n).crop((n, 0, 4000 + n, 4000)) for n in range(10)]
    buffer = io.BytesIO()
    frames[0].save(buffer, "GIF", save_all=True, append_images=frames[1:])
    start = time.monotonic()
    make_email(attachments=[("a.gif", buffer.getvalue())])
    assert time.monotonic() - start < 12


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


@pytest.mark.parametrize("hidden", ["mask", "colours"])
def test_a_mask_or_a_list_of_colours_cannot_waste_time(hidden):
    writer = PdfWriter()
    page = writer.add_blank_page(100, 100)
    # 60 MB of zeros, packed in the way that is slowest to undo
    slow = StreamObject()
    slow._data = zlib.compress((b"\4" + bytes(5000)) * 12_000, 9)
    slow[NameObject("/Filter")] = NameObject("/FlateDecode")
    slow[NameObject("/DecodeParms")] = DictionaryObject(
        {NameObject("/Predictor"): NumberObject(15), NameObject("/Columns"): NumberObject(5000)}
    )
    grey = NameObject("/DeviceGray")
    facts = {"/Subtype": NameObject("/Image"), "/BitsPerComponent": NumberObject(8)}
    for key, value in facts.items():
        slow[NameObject(key)] = value
    slow[NameObject("/ColorSpace")] = grey
    slow[NameObject("/Width")] = NumberObject(5000)
    slow[NameObject("/Height")] = NumberObject(12_000)
    place = writer._add_object(slow)
    picture = StreamObject()
    picture._data = bytes(10_000)
    for key, value in facts.items():
        picture[NameObject(key)] = value
    picture[NameObject("/Width")] = picture[NameObject("/Height")] = NumberObject(100)
    colours = [NameObject("/Indexed"), NameObject("/DeviceRGB"), NumberObject(255), place]
    picture[NameObject("/ColorSpace")] = ArrayObject(colours) if hidden == "colours" else grey
    if hidden == "mask":
        picture[NameObject("/SMask")] = place
    pictures = DictionaryObject({NameObject("/a"): writer._add_object(picture)})
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/XObject"): pictures})
    file = io.BytesIO()
    writer.write(file)
    reader = QrReader()
    start = time.perf_counter()
    reader.read(file.getvalue())
    assert reader.skipped
    assert time.perf_counter() - start < 3


def scan(pixels: Image.Image, code: int, space=None, cut: int = 0, **more) -> bytes:
    """A PDF with one scanned page, packed the way most scanners do it."""
    colours = len(pixels.getbands())
    raw, row = pixels.tobytes(), pixels.width * colours
    lines = [raw[at : at + row] for at in range(0, len(raw), row)]
    if code == 2:
        # every line is saved as the difference with the one above it
        above = [bytes(row), *lines]
        lines = [
            bytes((a - b) % 256 for a, b in zip(line, up, strict=True))
            if line != up
            else bytes(row)
            for line, up in zip(lines, above, strict=False)
        ]
    writer = PdfWriter()
    paper = writer.add_blank_page(100, 100)
    picture = StreamObject()
    packed = zlib.compress(b"".join(bytes([code]) + line for line in lines))
    # the last 4 bytes are the check number
    picture._data = packed[: len(packed) - cut] + bytes(cut)
    normal = NameObject("/DeviceRGB" if colours == 3 else "/DeviceGray")
    picture[NameObject("/ColorSpace")] = space or normal
    names = {"/Subtype": "/Image", "/Filter": "/FlateDecode"}
    numbers = {"/Width": pixels.width, "/Height": pixels.height, "/BitsPerComponent": 8}
    for key, value in names.items():
        picture[NameObject(key)] = NameObject(value)
    for key, value in numbers.items():
        picture[NameObject(key)] = NumberObject(value)
    facts = {"/Predictor": 15, "/Colors": colours, "/Columns": pixels.width} | more
    picture[NameObject("/DecodeParms")] = DictionaryObject(
        {NameObject(key): NumberObject(value) for key, value in facts.items()}
    )
    pictures = DictionaryObject({NameObject("/a"): writer._add_object(picture)})
    paper[NameObject("/Resources")] = DictionaryObject({NameObject("/XObject"): pictures})
    file = io.BytesIO()
    writer.write(file)
    return file.getvalue()


@pytest.mark.parametrize(("mode", "code"), [("RGB", 0), ("RGB", 2), ("L", 0)])
def test_a_code_on_a_very_sharp_scan_is_read(mode, code):
    # a whole page at 300 dots per inch, 26 MB in colour
    page = Image.new(mode, (2550, 3300), "white")
    page.paste(Image.open(io.BytesIO(qr_png(LINK))).convert(mode), (300, 300))
    reader = QrReader()
    start = time.perf_counter()
    reader.read(scan(page, code))
    assert reader.texts == [LINK]
    assert time.perf_counter() - start < 3


def test_other_ways_to_name_the_colours_of_a_scan():
    page = Image.new("RGB", (600, 600), "white")
    page.paste(Image.open(io.BytesIO(qr_png(LINK))).convert("RGB"), (100, 100))
    profile = StreamObject()
    profile[NameObject("/N")] = NumberObject(3)
    space = ArrayObject([NameObject("/ICCBased"), profile])
    # one number for each point and a list that says which colour it is
    indexed = page.convert("L").point(lambda grey: grey > 128 and 1)
    table = ArrayObject(
        [
            NameObject("/Indexed"),
            NameObject("/DeviceGray"),
            NumberObject(1),
            ByteStringObject(b"\0\xff"),
        ]
    )
    for pixels, colours in ((page, space), (indexed, table)):
        reader = QrReader()
        reader.read(scan(pixels, 0, space=colours))
        assert reader.texts == [LINK]


def test_a_scan_with_a_wrong_check_number_is_read():
    # PDF programs show it anyway
    page = Image.new("L", (600, 600), "white")
    page.paste(Image.open(io.BytesIO(qr_png(LINK))).convert("L"), (100, 100))
    reader = QrReader()
    reader.read(scan(page, 0, cut=4))
    assert reader.texts == [LINK]


def test_a_scan_with_wrong_facts_is_skipped():
    reader = QrReader()
    reader.read(scan(Image.new("L", (100, 100), "white"), 0, **{"/Columns": 90}))
    reader.read(scan(Image.new("L", (100, 100), "white"), 9))
    assert reader.skipped and not reader.texts


def test_the_colours_of_a_mask_cannot_waste_time():
    slow, mask, picture = StreamObject(), StreamObject(), StreamObject()
    slow[NameObject("/DecodeParms")] = DictionaryObject()
    colours = [NameObject("/Indexed"), NameObject("/DeviceRGB"), NumberObject(255), slow]
    mask[NameObject("/ColorSpace")] = ArrayObject(colours)
    assert picture_limit(picture) is None
    picture[NameObject("/SMask")] = mask
    assert picture_limit(picture) == MAX_ODD_PICTURE
