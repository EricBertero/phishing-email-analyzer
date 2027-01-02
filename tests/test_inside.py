"""Code Created by: Eric Bertero

2026-12-28
* test_inside.py
* Tests for looking inside attached PDFs, Office files and disk images.

All files are made here. None of them does anything, the macros are only text.
"""

import io
import re
import struct
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import make_email, run, signals
from pypdf import PdfWriter
from pypdf.annotations import Link
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    NameObject,
    StreamObject,
    TextStringObject,
)

from phishanalyzer.analyzers.attachments import AttachmentAnalyzer
from phishanalyzer.models import FileContents
from phishanalyzer.parsing import inside
from phishanalyzer.parsing.inside import FileReader
from phishanalyzer.parsing.pdf import TimedPdf
from phishanalyzer.parsing.qr import QrReader

LINK = "https://pages.other.example/login"
ATTACK = 'Sub AutoOpen()\r\nCreateObject("WScript.Shell").Run "powershell -c x"\r\nEnd Sub\r\n'


def scan(filename: str, data: bytes) -> set[str]:
    return signals(run(AttachmentAnalyzer(), make_email(attachments=[(filename, data)])))


# ------------------------------------------------------------------ small file makers
def pdf(link=None, script=None, action=None, opens="cmd.exe", packed=None, password=None) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    if link:
        writer.add_annotation(0, Link(rect=(0, 0, 50, 50), url=link))
    if script:
        writer.root_object[NameObject("/OpenAction")] = DictionaryObject(
            {
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject(script),
            }
        )
    if action:
        writer.root_object[NameObject("/OpenAction")] = DictionaryObject(
            {NameObject("/S"): NameObject(action), NameObject("/F"): TextStringObject(opens)}
        )
    if packed:
        writer.add_attachment(packed, b"content")
    if password is not None:
        writer.encrypt(password, "owner", algorithm="AES-256")
    file = io.BytesIO()
    writer.write(file)
    return file.getvalue()


def pack(code: str) -> bytes:
    """Macro code in the packed form of Office, without using any copies."""
    out, raw = b"\x01", code.encode("latin-1")
    for start in range(0, len(raw), 3000):
        piece = raw[start : start + 3000]
        body = b"".join(b"\x00" + piece[i : i + 8] for i in range(0, len(piece), 8))
        out += struct.pack("<H", 0xB000 | (len(body) + 2 - 3)) + body
    return out


def ole(streams: dict[str, bytes]) -> bytes:
    """The smallest file of the old Office kind that holds these streams."""
    free, end = 0xFFFFFFFF, 0xFFFFFFFE
    # block 0 is the map of blocks, then the list of names, then the streams
    names = 1 + (len(streams) + 4) // 4
    table, body, entries = [0xFFFFFFFD], b"", []
    table += [n + 1 for n in range(1, names - 1)] + [end]
    for name, data in streams.items():
        # shorter streams would need a second map
        data = data.ljust(4096, b"\x00")
        data += b"\x00" * (-len(data) % 512)
        first, count = len(table), len(data) // 512
        table += [*range(first + 1, first + count), end]
        entries.append((name, 2, first, len(data)))
        body += data
    entries.insert(0, ("Root Entry", 5, end, 0))
    listing = b""
    for number, (name, kind, first, size) in enumerate(entries):
        wide = (name + "\0").encode("utf-16-le")
        right = number + 1 if 0 < number < len(entries) - 1 else free
        child = 1 if number == 0 else free
        listing += wide.ljust(64, b"\0") + struct.pack(
            "<HBBIII", len(wide), kind, 1, free, right, child
        )
        listing += b"\0" * 36 + struct.pack("<IQ", first, size)
    listing = listing.ljust((names - 1) * 512, b"\0")
    table += [free] * (128 - len(table))
    head = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16
    head += struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    head += struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, end, 0, end, 0)
    head += struct.pack("<109I", 0, *[free] * 108)
    return head + struct.pack("<128I", *table) + listing + body


def macro_file(code: str) -> bytes:
    start = 'Attribute VB_Name = "ThisDocument"\r\n'
    return ole({"_VBA_PROJECT": b"\xcc\x61", "ThisDocument": b"junk" * 9 + pack(start + code)})


def office(**parts: bytes) -> bytes:
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        for name, data in parts.items():
            archive.writestr(name, data)
    return file.getvalue()


def relation(kind: str, target: str) -> bytes:
    return (
        '<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/'
        f'officeDocument/2006/relationships/{kind}" Target="{target}" TargetMode="External"/>'
        "</Relationships>"
    ).encode()


def image(names: list[str], long: bool = False) -> bytes:
    """A disk image with these files, listed in short or in long names."""
    encoding = "utf-16-be" if long else "latin-1"

    def record(name: bytes, block: int, folder: bool) -> bytes:
        size = 33 + len(name) + (len(name) + 1) % 2
        out = bytes([size, 0]) + struct.pack("<I", block) + b"\0" * 4 + struct.pack("<I", 2048)
        return (out.ljust(25, b"\0") + bytes([2 if folder else 0])).ljust(32, b"\0") + (
            bytes([len(name)]) + name
        ).ljust(size - 32, b"\0")

    listing = record(b"\0", 18, True) + record(b"\1", 18, True)
    listing += b"".join(record(f"{n};1".encode(encoding), 19, False) for n in names)
    head = (bytes([2 if long else 1]) + b"CD001\1").ljust(156, b"\0") + record(b"\0", 18, True)
    last = b"\xffCD001\1"
    return b"\0" * 32768 + b"".join(p.ljust(2048, b"\0") for p in (head, last, listing, b"x"))


# ------------------------------------------------------------------ PDF
def test_a_link_in_a_pdf_is_checked_like_any_other():
    email = make_email(attachments=[("invoice.pdf", pdf(link=LINK))])
    assert [(u.url, u.source) for u in email.urls] == [(LINK, "file")]
    # links inside links are found too
    wrapped = f"https://www.google.com/url?q={LINK}"
    email = make_email(attachments=[("invoice.pdf", pdf(link=wrapped))])
    assert LINK in {u.url for u in email.urls}


def test_a_link_to_write_an_email_is_not_a_web_link():
    email = make_email(attachments=[("a.pdf", pdf(link="mailto:lena@greenacre.example"))])
    assert email.urls == []


@pytest.mark.parametrize(
    ("made", "signal"),
    [
        ({"script": "app.launchURL('https://other.example')"}, "attachments.pdf_script"),
        ({"action": "/Launch"}, "attachments.pdf_starts_program"),
        ({"action": "/Launch", "opens": r"\\203.0.113.9\a.pdf"}, "attachments.pdf_starts_program"),
        ({"packed": "invoice.pdf.exe"}, "attachments.hidden_program"),
        ({"packed": "macro.docm"}, "attachments.hidden_program"),
        ({"password": "secret"}, "attachments.locked"),
        ({"script": "event.value=1;app.launchURL('x')"}, "attachments.pdf_script"),
    ],
)
def test_bad_things_in_a_pdf(made, signal):
    assert scan("invoice.pdf", pdf(**made)) == {signal}


@pytest.mark.parametrize(
    "made",
    [
        {"link": LINK},
        # a form that adds up its boxes, an electronic invoice, and a PDF locked against changes
        {"script": 'AFSimple_Calculate("SUM", new Array("a", "b"));'},
        {"script": "this.print(true);"},
        {"script": "if (event.value < 1) app.alert('Too low');"},
        {"action": "/Launch", "opens": "annex 2.pdf"},
        {"action": "/Launch", "opens": "annexes/price-list.xlsx"},
        {"packed": "factur-x.xml"},
        {"password": ""},
    ],
)
def test_normal_pdfs_get_no_points(made):
    assert scan("invoice.pdf", pdf(**made)) == set()


def test_a_pdf_locked_against_changes_is_still_read():
    assert FileReader().read(pdf(link=LINK, password="")).links == [LINK]


# ------------------------------------------------------------------ Office files
def test_macros_that_start_by_themselves():
    for name, data in [
        ("order.doc", macro_file(ATTACK)),
        ("order.docm", office(**{"word/vbaProject.bin": macro_file(ATTACK)})),
    ]:
        assert scan(name, data) == {"attachments.macro", "attachments.macro_attack"}


@pytest.mark.parametrize(
    "code",
    [
        # starts by itself but only shows a message
        'Sub Workbook_Open()\r\nMsgBox "Welcome"\r\nEnd Sub\r\n',
        # a dictionary is a normal tool in Excel
        'Sub Workbook_Open()\r\nSet d = CreateObject("Scripting.Dictionary")\r\nEnd Sub\r\n',
        # starts a program, but only when somebody asks for it
        'Sub MakeReport()\r\nShell "notepad.exe"\r\nEnd Sub\r\n',
        # opens a folder from a button, and the part that starts by itself doesn't use it
        "Sub Workbook_Open()\r\nSheets(1).Activate\r\nEnd Sub\r\n"
        'Sub OpenFolder()\r\nShell "explorer.exe"\r\nEnd Sub\r\n',
        # gets the exchange rates
        'Sub Workbook_Open()\r\nSet x = CreateObject("MSXML2.XMLHTTP")\r\nEnd Sub\r\n',
        # only in a comment
        'Sub Workbook_Open()\r\n\' Shell "x"\r\nEnd Sub\r\n',
    ],
)
def test_normal_macros_get_only_the_macro_points(code):
    assert scan("sheet.xls", macro_file(code)) == {"attachments.macro"}


def test_code_with_copies_and_split_lines_is_read():
    # the example from Microsoft's own description of the format
    packed = bytes.fromhex(
        "012fb00023616161626364658266007061676869"
        "6a013808616b6c00306d6e6f7006710270041072"
        "7374757610777879"
        "7a003c"
    )
    assert inside._decompress(packed) == "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
    split = 'Sub Document_Open()\r\nCreateObject _\r\n("WScript.Shell").Run "x"\r\nEnd Sub\r\n'
    assert "attachments.macro_attack" in scan("a.doc", macro_file(split))


def test_macros_that_call_the_bad_part():
    code = "Sub AutoOpen()\r\nStepOne\r\nEnd Sub\r\nSub StepOne()\r\nStepTwo\r\nEnd Sub\r\n"
    code += 'Private Function StepTwo()\r\nShell "x.exe"\r\nEnd Function\r\n'
    assert "attachments.macro_attack" in scan("a.doc", macro_file(code))


def test_macros_that_call_windows_directly():
    code = 'Private Declare PtrSafe Function Go Lib "kernel32" Alias "WinExec" (x)\r\n'
    assert "attachments.macro_attack" not in scan("a.doc", macro_file(code))
    code += 'Sub AutoOpen()\r\nGo "x"\r\nEnd Sub\r\n'
    assert "attachments.macro_attack" in scan("a.doc", macro_file(code))


def test_macros_under_another_name():
    link = b'<R><Relationship Type="http://x/vbaProject" Target="notes.bin"/></R>'
    data = office(**{"word/notes.bin": macro_file(ATTACK), "word/_rels/a.rels": link})
    assert "attachments.macro_attack" in scan("a.docm", data)


def test_old_macros_in_a_hidden_sheet():
    assert scan("a.xlsx", office(**{"xl/macrosheets/sheet1.xml": b"<x/>"})) == {"attachments.macro"}


@pytest.mark.parametrize(
    ("kind", "target", "bad"),
    [
        ("attachedTemplate", "https://other.example/t.dotm", True),
        ("attachedTemplate", "&#104;ttps://other.example/t.dotm", True),
        ("oleObject", "mhtml:https://other.example/x.html", True),
        ("attachedTemplate", r"\\203.0.113.9\share\t.dotm", True),
        # valid in XML, and easy to miss
        ("attachedTemplate", "https://other.example/t.dotm?a>b", True),
        ("attachedTemplate", r"file:///\\OFFICE-SERVER\Templates\letter.dotx", False),
        ("oleObject", r"file:///\\192.168.1.5\Finance\figures.xlsx!Sheet1", False),
        ("attachedTemplate", "file:///C:/Users/lena/Templates/letter.dotx", False),
        ("image", "https://greenacre.example/logo.png", False),
    ],
)
def test_parts_loaded_from_somewhere_else(kind, target, bad):
    data = office(**{"word/_rels/settings.xml.rels": relation(kind, target)})
    assert scan("letter.docx", data) == ({"attachments.loads_from_outside"} if bad else set())


def test_a_template_of_the_senders_own_company():
    # make_email writes from example.com
    hosts = {"docs.example.com": 10, "example.sharepoint.com": 10, "other.sharepoint.com": 25}
    files = []
    for host, points in hosts.items():
        link = f"https://{host}/t.dotx"
        files.append(("a.docx", office(**{"a.rels": relation("attachedTemplate", link)})))
        email = make_email(attachments=files[-1:])
        assert [f.points for f in run(AttachmentAnalyzer(), email)] == [points]
        # the sender picks their own site, so its address is looked up like any other link
        assert [u.url for u in email.urls] == [link]
    # a weak sign in the first file doesn't hide the strong one in the last
    assert [f.points for f in run(AttachmentAnalyzer(), make_email(attachments=files))] == [25]


def test_a_template_on_a_shared_folder_is_looked_up():
    data = office(**{"a.rels": relation("attachedTemplate", r"\\files.other.example@SSL\s\t.dotm")})
    email = make_email(attachments=[("a.docx", data)])
    assert [u.url for u in email.urls] == ["https://files.other.example/"]


@pytest.mark.parametrize(
    ("server", "outside"),
    [
        ("OFFICE-SERVER", False),
        ("files.local", False),
        ("10.1.2.3", False),
        ("172.16.0.9", False),
        ("127.0.0.1", False),
        ("10.evil.example", True),
        ("192.168.evil.example", True),
        ("172.16.evil.example", True),
        ("127.evil.example", True),
        ("172.32.0.9", True),
        # 203.0.113.9 written as one number
        ("3405803785", True),
        ("0xCB007109", True),
    ],
)
def test_only_real_office_addresses_are_skipped(server, outside):
    assert bool(inside._outside(rf"\\{server}\share\t.dotm")) is outside


def test_padding_in_front_of_a_link_makes_the_result_partial():
    data = office(**{"a.rels": b" " * 1_100_000 + relation("attachedTemplate", LINK)})
    email = make_email(attachments=[("a.docx", data)])
    findings = run(AttachmentAnalyzer(), email)
    assert [(f.signal, f.unavailable) for f in findings] == [("attachments.unread", True)]


def test_a_link_in_a_word_file_is_checked():
    data = office(**{"word/_rels/document.xml.rels": relation("hyperlink", LINK)})
    email = make_email(attachments=[("letter.docx", data)])
    assert [u.url for u in email.urls] == [LINK]


# ------------------------------------------------------------------ disk images
@pytest.mark.parametrize("long", [False, True])
def test_programs_in_a_disk_image(long):
    data = image(["readme.txt", "Invoice 4471.pdf.exe"], long)
    assert FileReader().read(data).files == ["readme.txt", "Invoice 4471.pdf.exe"]
    assert "attachments.hidden_program" in scan("invoice.iso", data)
    assert "attachments.hidden_program" not in scan("disc.iso", image(["readme.txt"], long))


# ------------------------------------------------------------------ hostile files
@pytest.mark.parametrize(
    "data",
    [
        b"%PDF-1.7\n" + b"1 0 obj << /A [ " * 50_000,
        b"%PDF-1.7\n" + b"[" * 200_000,
        ole({"_VBA_PROJECT": b"x", "a": b"\x01\xff\xb0\x00Attribut" + b"\xff" * 40_000}),
        ole({"a": b"x"})[:700],
        b"\0" * 32768 + b"\1CD001\1" + b"\xff" * 300_000,
        office(**{f"{n}.rels": b"<Relationship " * 50_000 for n in range(20)}),
        office(**{"word/vbaProject.bin": b"\0" * 30_000_000}),
    ],
)
def test_strange_files_are_quick_and_do_not_crash(data):
    start = time.perf_counter()
    FileReader().read(data)
    assert time.perf_counter() - start < 6


def test_code_that_unpacks_to_a_huge_text_is_quick():
    # one letter and then copies of it, over and over
    chunk = b"\x00" + b"a" * 8 + (b"\xff" + b"\xff\x0f" * 8) * 200
    packed = b"\x01" + (struct.pack("<H", 0xB000 | (len(chunk) - 1)) + chunk) * 3000
    start = time.perf_counter()
    assert len(inside._decompress(packed)) <= inside.MAX_CODE + 5_000_000
    assert time.perf_counter() - start < 6


def test_a_folder_that_holds_itself_ends():
    data = bytearray(image(["a.txt"]))
    # turn the file into a folder that points back to the list it's in
    place = data.index(b"a.txt;1") - 33
    data[place + 2 : place + 6] = struct.pack("<I", 18)
    data[place + 25] = 2
    assert FileReader().read(bytes(data)).files == []


def test_an_image_of_empty_folders_stops_in_time():
    # every folder is a full block of records that stand for the folder itself
    data = bytearray(image([]))
    empty = (data[18 * 2048 : 18 * 2048 + 34] * 60).ljust(2048, b"\0")
    blocks, folders = 3000, b""
    for number in range(blocks):
        entry = bytearray(34)
        entry[0], entry[25], entry[32], entry[33] = 34, 2, 1, 97
        entry[2:6] = struct.pack("<I", 200 + number)
        entry[10:14] = struct.pack("<I", 488 * 2048)
        folders += entry
        if len(folders) % 2048 > 2048 - 34:
            folders = folders.ljust(-(-len(folders) // 2048) * 2048, b"\0")
    # the main folder is bigger than one block, so its size changes too
    data[16 * 2048 + 156 + 10 : 16 * 2048 + 156 + 14] = struct.pack("<I", len(folders))
    data = bytes(data[: 18 * 2048]) + folders.ljust(182 * 2048, b"\0") + bytes(empty) * blocks
    start = time.perf_counter()
    assert FileReader().read(data).unread
    assert time.perf_counter() - start < 3


def test_many_macros_with_one_name_are_quick():
    start = time.perf_counter()
    assert not inside._is_attack("sub a\nxxxx\n" * 180_000)
    assert time.perf_counter() - start < 3
    # and the pieces still count together
    assert inside._is_attack('sub autoopen\nend sub\nsub autoopen\nshell "x"\nend sub')


def test_macros_that_take_too_long_make_the_result_partial():
    def stop():
        raise TimeoutError

    with pytest.raises(TimeoutError):
        inside._is_attack("sub a\nend sub", stop)


def test_a_pdf_without_a_start_is_unread():
    whole = pdf(action="/Launch")
    broken = re.sub(rb"/Root \d+ 0 R", b"/Root 99 0 R", whole)
    assert broken != whole
    assert FileReader().read(broken).unread


def packed_pdf(piece: bytes, facts: bytes = b"") -> bytes:
    """A PDF whose first page is packed together with this piece."""
    page = b"<< /Type /Catalog /A 2 0 R >> "
    pack = b"1 0 2 %d " % len(page)
    raw = zlib.compress(pack + page + piece, 9)
    out = b"%PDF-1.7\n"
    first = len(out)
    out += b"10 0 obj\n<< /Type /ObjStm /N 2 /First %d /Filter /FlateDecode %s /Length %d >>" % (
        len(pack), facts, len(raw),
    ) + b"\nstream\n" + raw + b"\nendstream\nendobj\n"  # fmt: skip
    # which pack a piece is in, or where it starts
    rows = [(0, 0, 0), (2, 10, 0), (2, 10, 1), *[(0, 0, 0)] * 7, (1, first, 0), (1, len(out), 0)]
    table = b"".join(struct.pack(">BIB", *row) for row in rows)
    return out + (
        b"11 0 obj\n<< /Type /XRef /Size 12 /W [1 4 1] /Root 1 0 R /Length %d >>\nstream\n%s"
        b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % (len(table), table, len(out))
    )


def test_a_small_pdf_that_unpacks_to_millions_of_numbers_is_quick():
    launch = b"<< /S /Launch /F (cmd.exe) >>"
    assert FileReader().read(packed_pdf(launch)).starts_program
    data = packed_pdf(b"[" + (b"[" + b"1 " * 90_000 + b"]") * 60 + b"]")
    assert len(data) < 20_000
    start = time.perf_counter()
    assert FileReader().read(data).unread
    pictures = QrReader()
    pictures.read(data)
    assert pictures.skipped
    assert time.perf_counter() - start < 3


def test_pieces_inside_each_other_are_not_read_over_and_over():
    page = b"<< /Type /Catalog /A 2 0 R >> "
    places = [0, *(len(page) + n for n in range(40))]
    pack = (
        b" ".join(b"%d %d" % (n + 1 if n < 9 else n + 20, p) for n, p in enumerate(places)) + b" "
    )
    raw = zlib.compress(pack + page + b"[" * 40 + b"1 " * 90_000 + b"]" * 40, 9)
    normal = packed_pdf(b"null")
    start = normal.index(b"10 0 obj")
    end = normal.index(b"11 0 obj")
    head = (
        b"10 0 obj\n<< /Type /ObjStm /N 41 /First %d /Filter /FlateDecode /Length %d >>\nstream\n"
    )
    data = normal[:start] + head % (len(pack), len(raw)) + raw + b"\nendstream\nendobj\n"
    # the last pieces moved, so the two places written at the end move too
    table = normal[end:].replace(struct.pack(">BI", 1, end), struct.pack(">BI", 1, len(data)))
    data += table.replace(b"startxref\n%d" % end, b"startxref\n%d" % len(data))
    began = time.perf_counter()
    assert FileReader().read(data).unread
    assert time.perf_counter() - began < 3


def updated_pdf(update: bytes, space: bytes = b" ", twice: bool = False, big: int = 0) -> bytes:
    """A PDF with its pieces in a pack, where piece 4 was replaced by a later update."""
    pieces = [
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 99 99] >>",
        b"<< /S /URI /URI (https://old.example/) >>",
    ]
    places, body = b"", b""
    for number, piece in enumerate(pieces, 1):
        places += b"%d %d " % (number, len(body))
        body += space + piece

    if twice:
        # piece 3 again, with something else in it
        places += b"3 %d " % len(body)
        body += b" << /S /Launch /F (cmd.exe) >>"

    def table(number: int, rows: list[tuple], facts: bytes) -> bytes:
        data = b"".join(struct.pack(">BIB", *row) for row in rows)
        if big:
            data = zlib.compress(data)
            facts += b" /Filter /FlateDecode"
        head = b"%d 0 obj\n<< /Type /XRef /W [1 4 1] %s /Root 1 0 R /Length %d >>\nstream\n"
        return head % (number, facts, len(data)) + data + b"\nendstream\nendobj\n"

    out = b"%PDF-1.5\n"
    pack = b"5 0 obj\n<< /Type /ObjStm /N %d /First %d /Length %d >>\nstream\n"
    out += (
        pack % (4 + twice, len(places), len(places + body))
        + places
        + body
        + b"\nendstream\nendobj\n"
    )
    first = len(out)
    rows = [(0, 0, 0), *[(2, 5, n) for n in range(4)], (1, 9, 0), (1, first, 0)]
    if big:
        # lots of empty lines after the real ones
        rows += [(0, 0, 0)] * big
    out += table(6, rows, b"/Size 7") + b"startxref\n%d\n%%%%EOF\n" % first
    new = len(out)
    out += b"4 0 obj\n" + update + b"\nendobj\n"
    last = len(out)
    facts = b"/Size 8 /Index [4 1 7 1] /Prev %d" % first
    out += table(7, [(1, new, 0), (1, last, 0)], facts)
    return out + b"startxref\n%d\n%%%%EOF\n" % last


def test_the_newest_version_of_an_updated_pdf_is_read():
    assert FileReader().read(updated_pdf(b"<< /S /Launch /F (cmd.exe) >>")).starts_program
    found = FileReader().read(updated_pdf(b"<< /S /URI /URI (https://new.example/) >>"))
    assert (found.links, found.unread) == (["https://new.example/"], False)


def test_a_repaired_pdf_is_only_partly_checked():
    data = updated_pdf(b"<< /S /Launch /F (cmd.exe) >>")
    good = struct.pack(">BIB", 1, data.rindex(b"4 0 obj"), 0)
    assert data.count(good) == 1
    # the list points to the wrong place, so the library has to search
    wrong = data.replace(good, struct.pack(">BIB", 1, 20, 0))
    assert FileReader().read(wrong).unread
    # the way to the newest list is damaged, so an older one gets used
    end = data.rindex(b"startxref")
    found = FileReader().read(data[:end] + b"xtartxref" + data[end + 9 :])
    assert found.unread and not found.starts_program
    # the list itself isn't there
    assert FileReader().read(data[:end] + b"startxref\n3\n%%EOF\n").unread


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # the last line is missing or wrong, so the library uses the version before the update
        (b"%%EOF\n", b""),
        (b"%%EOF\n", b"%%EOX\n"),
        # a comment in the number of a piece, so the library throws its place away
        (b"4 0 obj", b"4%x\n0 obj"),
        # the same name twice, where programs can pick another one
        (b"/S /URI", b"/S /Launch /S /URI"),
    ],
)
def test_a_pdf_that_can_be_read_in_two_ways_is_only_partly_checked(old, new):
    data = updated_pdf(b"<< /S /URI /URI (https://new.example/) >>")
    start = data.rindex(old)
    longer = data[:start] + new + data[start + len(old) :]
    # the last list moved, so its place has to be corrected
    table = longer.rindex(b"8 0 obj") if b"8 0 obj" in longer else longer.rindex(b"7 0 obj")
    line = longer.rindex(b"startxref\n") + 10
    end = longer.index(b"\n", line)
    longer = longer[:line] + b"%d" % table + longer[end:]
    assert FileReader().read(longer).unread


def listed_pdf(
    row: bytes = b"%010d 00000 n \n",
    end: bytes = b"",
    head: bytes = b"3 0 obj",
    start: bytes = b"%PDF-1.4\n",
) -> bytes:
    """A PDF with the older kind of list, where piece 3 was replaced by a later update."""
    out, places = start, []
    for number, piece in enumerate(
        [
            b"<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
            b"<< /S /URI /URI (https://old.example/) >>",
        ],
        1,
    ):
        places.append(len(out))
        out += b"%d 0 obj\n" % number + piece + b"\nendobj\n"
    first = len(out)
    out += b"xref\n0 4\n0000000000 65535 f \n"
    out += b"".join(b"%010d 00000 n \n" % place for place in places)
    out += b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % first
    new = len(out)
    out += head + b"\n<< /S /URI /URI (https://new.example/) >>\nendobj\n"
    last = len(out)
    out += b"xref\n3 1\n" + row % new
    out += b"trailer\n<< /Size 4 /Root 1 0 R /Prev %d >>\n" % first
    return out + (end or b"startxref\n%d\n%%%%EOF\n") % last


@pytest.mark.parametrize(
    "odd",
    [
        # rows the library skips
        {"row": b"%010d 00000  n\n"},
        {"row": b"%010d 00000 N \n"},
        # the last line is odd, so the library uses the older list
        {"end": b"%%%%EOF startxref %d\n"},
        {"end": b"startxref %d %%\n"},
        # the update isn't mentioned at all
        {"end": b"%% %d\n"},
        {"end": b"%% %d\n", "head": b"000000000003 0 obj"},
        {"end": b"%% %d\n", "head": b"3" + b" " * 300 + b"0 obj"},
        # the places are counted from the second start by other programs
        {"start": b"%PDF\n" + b"%" * 400 + b"\n%PDF-1.4\n"},
    ],
)
def test_an_update_the_library_misses_is_noticed(odd):
    good = FileReader().read(listed_pdf())
    assert (good.links, good.unread) == (["https://new.example/"], False)
    assert FileReader().read(listed_pdf(**odd)).unread


@pytest.mark.parametrize("data", [listed_pdf(), updated_pdf(b"<< /X 1 >>"), pdf(link=LINK)])
def test_a_pdf_that_was_edited_and_saved_again_is_normal(data):
    # three times, like a form that goes around the office
    for name in "abc":
        writer = PdfWriter(io.BytesIO(data), incremental=True)
        writer.add_metadata({"/Title": name, "/Subject": "All 5 0 objections and 7 0 objects"})
        file = io.BytesIO()
        writer.write(file)
        assert len(file.getvalue()) > len(data)
        data = file.getvalue()
        assert not FileReader().read(data).unread


def test_a_list_with_the_same_number_as_a_piece_does_not_hide_it():
    data = updated_pdf(b"<< /S /Launch /F (cmd.exe) >>").replace(b"7 0 obj", b"4 0 obj")
    assert FileReader().read(data).starts_program


def test_a_list_that_is_too_big_is_only_partly_checked():
    link = b"<< /S /URI /URI (https://new.example/) >>"
    assert not TimedPdf(updated_pdf(link, big=1000), lambda: None).damaged
    # the older list can't be unpacked, so the pieces in it look like they don't exist
    assert TimedPdf(updated_pdf(link, big=520_000), lambda: None).damaged


def test_nothing_from_a_damaged_pdf_gets_into_the_log(caplog):
    data = updated_pdf(b"<< /S /URI /URI (https://new.example/) >>")
    with caplog.at_level(0):
        assert FileReader().read(data[: data.rindex(b"%%EOF")]).unread
    assert "startxref" not in caplog.text


def test_two_pdfs_at_the_same_time_are_kept_apart():
    data = updated_pdf(b"<< /S /URI /URI (https://new.example/) >>")
    files = [data, data[: data.rindex(b"%%EOF")]] * 20
    with ThreadPoolExecutor(4) as pool:
        found = list(pool.map(lambda file: FileReader().read(file).unread, files))
    assert found == [False, True] * 20


def test_a_number_that_is_twice_in_a_pack_is_reported():
    link = b"<< /S /URI /URI (https://new.example/) >>"
    assert not FileReader().read(updated_pdf(link)).unread
    assert FileReader().read(updated_pdf(link, twice=True)).unread


def test_a_link_to_a_missing_piece_is_normal():
    # many honest PDFs have one, and every reader treats it as empty
    data = updated_pdf(b"<< /S /URI /URI (https://new.example/) /X 99 0 R >>")
    assert not FileReader().read(data).unread


def test_spaces_in_front_of_a_piece_are_fine():
    found = FileReader().read(updated_pdf(b"<< /S /Launch /F (cmd.exe) >>", b" \0\r\n  "))
    assert (found.starts_program, found.unread) == (True, False)


def test_a_pack_that_is_slow_to_undo_is_not_read():
    data = packed_pdf(b"null", b"/DecodeParms << /Predictor 1 >>")
    assert FileReader().read(data).unread


def test_a_script_in_wide_letters_is_cut_out_loud():
    code = StreamObject()
    code._data = b"\xff\xfe" + (" " * 600_000 + "app.launchURL('x')").encode("utf-16-le")
    found = FileContents()
    inside._script(code, found)
    assert found.unread


def test_a_huge_list_of_contents_is_not_unpacked():
    rows = zlib.compress((b"\4" + bytes(1000)) * 30_000, 9)
    data = b"%%PDF-1.7\n11 0 obj\n<< /Type /XRef /Size 12 /W [1 4 1] /Root 1 0 R /Length %d" % len(
        rows
    )
    data += b" /Filter /FlateDecode /DecodeParms << /Predictor 14 /Columns 1000 >> >>\nstream\n"
    data += rows + b"\nendstream\nendobj\nstartxref\n9\n%%EOF\n"
    start = time.perf_counter()
    assert FileReader().read(data).unread
    assert time.perf_counter() - start < 3


def test_a_macro_longer_than_the_limit_is_partial(monkeypatch):
    monkeypatch.setattr(inside, "MAX_CODE", 100)
    data = macro_file("' only a comment\n" * 20 + "sub autoopen()")
    assert FileReader().read(data).unread


def test_a_pdf_with_long_lists_stops_in_time():
    lists = (b"[" + b"1 " * 90_000 + b"]") * 60
    data = pdf().replace(b"/Type /Catalog", b"/Type /Catalog /A [" + lists + b"]", 1)
    assert len(data) > 10_000_000
    start = time.perf_counter()
    assert FileReader().read(data).unread
    assert time.perf_counter() - start < 4


def test_what_comes_after_a_limit_makes_the_result_partial():
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    code = StreamObject()
    code._data = zlib.compress(b" " * inside.MAX_LIST + b"app.launchURL('https://x.example')")
    code[NameObject("/Filter")] = NameObject("/FlateDecode")
    writer.root_object[NameObject("/OpenAction")] = DictionaryObject(
        {
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): writer._add_object(code),
        }
    )
    file = io.BytesIO()
    writer.write(file)
    assert FileReader().read(file.getvalue()).unread
    # a folder that starts after the end of the image
    data = bytearray(image(["a.exe"]))
    data[16 * 2048 + 158 : 16 * 2048 + 162] = struct.pack("<I", 9999)
    assert FileReader().read(bytes(data)).unread


@pytest.mark.parametrize(
    "target",
    [
        "file://evil%2Eexample/t.dotm",
        r"\\?\UNC\evil.example\share\t.dotm",
        r"https:\\evil.example\t.dotm",
    ],
)
def test_other_ways_to_write_an_outside_address(target):
    assert inside._outside(target) == "evil.example"


def test_macro_code_of_empty_lines_is_quick():
    start = time.perf_counter()
    assert not inside._is_attack("\n" * 2_000_000)
    assert not inside._is_attack("sub a\n" * 300_000)
    assert not inside._is_attack(" _\n" * 500_000)
    assert time.perf_counter() - start < 6


def test_a_script_that_unpacks_to_gigabytes_is_cut():
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    code = StreamObject()
    code._data = zlib.compress(b"a" * 50_000_000)
    code[NameObject("/Filter")] = NameObject("/FlateDecode")
    found = FileContents()
    assert len(inside._script(code, found)) == inside.MAX_LIST
    assert found.unread
    # packed twice is only useful for hiding or for wasting time
    code[NameObject("/Filter")] = ArrayObject([NameObject("/FlateDecode")] * 2)
    assert inside._script(code, found) is None


def test_an_action_written_down_somewhere_else_is_found():
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    kind = writer._add_object(NameObject("/Launch"))
    writer.root_object[NameObject("/OpenAction")] = DictionaryObject(
        {NameObject("/S"): kind, NameObject("/F"): TextStringObject("cmd.exe")}
    )
    file = io.BytesIO()
    writer.write(file)
    assert "attachments.pdf_starts_program" in scan("a.pdf", file.getvalue())


def test_a_slow_file_leaves_time_for_the_next_one(monkeypatch):
    reader = FileReader()
    monkeypatch.setattr(inside, "MAX_FILE_SECONDS", 0)
    assert reader.read(pdf(link=LINK)).unread
    monkeypatch.setattr(inside, "MAX_FILE_SECONDS", 1.5)
    assert reader.read(pdf(action="/Launch")).starts_program


def test_links_in_a_file_do_not_push_out_the_ones_in_the_message():
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    for number in range(300):
        link = Link(rect=(0, 0, 9, 9), url=f"https://site{number}.example/")
        writer.add_annotation(0, link)
    file = io.BytesIO()
    writer.write(file)
    text = "https://www.google.com/url?q=https://other.example/login"
    email = make_email(text=text, attachments=[("a.pdf", file.getvalue())] * 2)
    assert [u.url for u in email.urls][:2] == [text, "https://other.example/login"]
    assert len(email.urls) == 2 + inside.MAX_LINKS
    assert email.links_skipped


def test_the_same_small_sign_in_many_files_counts_once():
    files = [(f"{n}.pdf", pdf(script="app.launchURL('x')")) for n in range(4)]
    findings = run(AttachmentAnalyzer(), make_email(attachments=files))
    assert [f.points for f in findings] == [15]


def test_a_damaged_file_leaves_nothing_in_the_log(caplog):
    with caplog.at_level(0):
        FileReader().read(pdf(link=LINK).replace(b"/Catalog", b"/Catalog/X [SECRETWORD 5]>>\n"))
    assert "SECRETWORD" not in caplog.text


def test_nothing_from_a_file_is_saved():
    email = make_email(attachments=[("a.pdf", pdf(link=LINK, packed="x.exe"))])
    assert "contents" not in str(email.model_dump()["attachments"])
