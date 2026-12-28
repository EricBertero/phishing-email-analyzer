"""Code Created by: Eric Bertero

2026-12-28
* inside.py
* Looks inside attached PDFs, Office files and disk images: which links they have, if they run
  something by themselves, and which files are hidden in them.

The files are only read. Nothing in them is run, saved to disk, opened or sent anywhere.
"""

from __future__ import annotations

import html
import io
import logging
import re
import time
import zipfile
from collections import deque
from collections.abc import Iterator

import olefile
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

from phishanalyzer.models import FileContents
from phishanalyzer.parsing.filetype import sniff

log = logging.getLogger(__name__)

# limits so a file made to waste memory or time gets skipped
MAX_BYTES = 50_000_000
MAX_SECONDS = 4.0
MAX_OBJECTS = 50_000
MAX_LINKS = 200
MAX_NAMES = 2_000
MAX_CODE = 5_000_000
MAX_LIST = 1_000_000

# these add up or check the boxes of a form, which every program for forms writes
_FORM_CODE = re.compile(r"\s*(?:AF\w+\s*\(|event\.value\s*=)")

# the name of a PDF in the same folder
_NEXT_PDF = re.compile(r"[\w .()-]+\.pdf\Z", re.I)

# the names that make a macro start without a click on anything
_BY_ITSELF = re.compile(
    r"\bsub\s+(?:auto_?(?:open|exec|close|new|exit)|document_?(?:open|close|new|beforeclose)"
    r"|(?:this)?workbook_(?:open|activate|beforeclose|windowactivate)|presentation_open"
    r"|\w+_(?:layout|painted|painting|mousemove|mousehover|gotfocus))\b"
)
# what a macro needs to start a program or to download one
_ACTS = re.compile(
    r"\bshell(?:execute\w*)?\s*[(\"]|\bshell\s+\w|wscript\.shell|shell\.application|powershell"
    r"|\bmshta\b|certutil|bitsadmin|\bcmd(?:\.exe)?\s*/c|urldownloadtofile|\bmsxml2\."
    r"|microsoft\.xmlhttp|winhttp|adodb\.stream|schedule\.service|winmgmts:|virtualalloc"
    r"|createthread|callbyname|"
    # a hidden name instead of a written one, like CreateObject(x & y)
    r"\bcreateobject\s*\(\s*[^\"\s]|\bcreateobject\s*\(\s*\"[^\"]*\"\s*&"
)
# the start of a macro's code, which is always the word "Attribute"
_CODE_START = re.compile(rb"\x01..\x00?Attribut", re.S)

_RELATION = re.compile(r"<(?:\w+:)?Relationship\s[^<>]*>", re.I)
_ATTRIBUTE = re.compile(r"\b(Type|Target|TargetMode)\s*=\s*(\"[^\"]*\"|'[^']*')", re.I)
# parts of a document that can bring in code, so they shouldn't come from the internet
_LOADED = ("attachedtemplate", "oleobject", "frame", "subdocument")

_SECTOR = 2048


class FileReader:
    """Reads the attachments of one email, with one time limit for all of them together."""

    def __init__(self) -> None:
        self._deadline = time.monotonic() + MAX_SECONDS

    def read(self, data: bytes) -> FileContents | None:
        """What's inside a file, or None for a kind that isn't looked into."""
        kind = sniff(data)
        reader = {"pdf": self._pdf, "zip": self._office, "ole": self._ole, "iso": self._image}
        if kind not in reader:
            return None
        found = FileContents()
        if len(data) > MAX_BYTES or self._late():
            found.unread = True
            return found
        try:
            reader[kind](data, found)
        except Exception as exc:  # attackers send broken files, one must never stop the scan
            log.debug("could not look inside a file: %s", type(exc).__name__)
            found.unread = True
        return found

    def _late(self) -> bool:
        return time.monotonic() > self._deadline

    # ------------------------------------------------------------------ PDF
    def _pdf(self, data: bytes, found: FileContents) -> None:
        reader = PdfReader(io.BytesIO(data))
        # many PDFs are locked against changes only, and open with an empty password
        if reader.is_encrypted and not reader.decrypt(""):
            found.unread = True
            return
        # A link or a script can hang on many places, so walk through everything in the file
        waiting: deque = deque([reader.trailer.get("/Root")])
        seen: set[tuple[int, int]] = set()
        count = 0
        while waiting:
            item = waiting.popleft()
            count += 1
            if count > MAX_OBJECTS or self._late():
                found.unread = True
                return
            if isinstance(item, IndirectObject):
                place = (item.idnum, item.generation)
                if place in seen:
                    continue
                seen.add(place)
                try:
                    item = item.get_object()
                except Exception:  # one damaged piece must not hide the others
                    found.unread = True
                    continue
            if isinstance(item, DictionaryObject):
                self._pdf_piece(item, found)
                waiting.extend(item.raw_get(key) for key in item)
            elif isinstance(item, ArrayObject):
                # going over the list directly keeps the pieces that aren't loaded yet
                waiting.extend(list.__iter__(item))

    def _pdf_piece(self, piece: DictionaryObject, found: FileContents) -> None:
        action = piece.get("/S")
        target = piece.get("/URI" if action == "/URI" else "/F")
        if isinstance(target, DictionaryObject):
            target = target.get("/UF") or target.get("/F")
        if action in ("/URI", "/SubmitForm"):
            _add_link(found, target)
        # some forms open the PDF next to them this way, and that's harmless
        elif action == "/Launch" and ("/Win" in piece or not _NEXT_PDF.match(str(target))):
            found.starts_program = True
        if "/JS" in piece:
            code = piece["/JS"]
            text = code.get_data()[:MAX_CODE] if hasattr(code, "get_data") else code
            text = text.decode("latin-1") if isinstance(text, bytes) else str(text)
            if text.strip() and not _FORM_CODE.match(text):
                found.script = True
        # a file packed into the PDF
        if "/EF" in piece and len(found.files) < MAX_NAMES:
            found.files.append(str(piece.get("/UF") or piece.get("/F") or "")[:200])

    # ------------------------------------------------------------------ Office files
    def _office(self, data: bytes, found: FileContents) -> None:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()[:MAX_NAMES]
            names = {entry.filename.lower() for entry in entries}
            # other zip files are checked by their list of names
            if "[content_types].xml" not in names:
                return
            # macros of the old kind sit in a hidden sheet, also in files that end in .xlsx
            found.macros = any("/macrosheets/" in name for name in names)
            for entry in entries:
                if self._late():
                    found.unread = True
                    return
                name = entry.filename.lower()
                if name.endswith("vbaproject.bin"):
                    found.macros = True
                    self._macros(_unpack(archive, entry, MAX_CODE), found)
                elif name.endswith(".rels"):
                    _relations(_unpack(archive, entry, MAX_LIST), found)

    def _ole(self, data: bytes, found: FileContents) -> None:
        self._macros(data, found)

    def _macros(self, data: bytes, found: FileContents) -> None:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            code = []
            for path in ole.listdir()[:MAX_NAMES]:
                if self._late():
                    found.unread = True
                    break
                if path[-1].lower() in ("_vba_project", "dir"):
                    found.macros |= path[-1].lower() == "_vba_project"
                    continue
                stream = ole.openstream(path).read(MAX_CODE)
                if start := _CODE_START.search(stream):
                    code.append(_decompress(stream[start.start() :]))
        # VBA ignores upper case, and " _" goes on with the same line
        text = re.sub(r"\s_\r?\n\s*", " ", "\n".join(code)).lower()
        # a comment does nothing
        text = re.sub(r"(?m)^\s*(?:'|rem\s).*$", "", text)
        found.macros_attack = bool(_BY_ITSELF.search(text) and _ACTS.search(text))

    # ------------------------------------------------------------------ disk images
    def _image(self, data: bytes, found: FileContents) -> None:
        folders: deque[tuple[int, int, str]] = deque()
        # the list of contents starts at block 16, once in short and once in long names
        for block in range(16, 48):
            head = data[block * _SECTOR : (block + 1) * _SECTOR]
            if head[1:6] != b"CD001" or head[0] == 255:
                break
            if head[0] in (1, 2):
                encoding = "utf-16-be" if head[0] == 2 else "latin-1"
                folders.append((*_extent(head[156:190]), encoding))
        # a newer kind of image has no such list
        found.unread = not folders
        seen: set[tuple[int, str]] = set()
        while folders:
            start, size, encoding = folders.popleft()
            if (start, encoding) in seen:
                continue
            seen.add((start, encoding))
            for name, is_folder, place, length in _listing(data, start, size, encoding):
                if self._late() or len(found.files) >= MAX_NAMES:
                    found.unread = True
                    return
                if is_folder:
                    folders.append((place, length, encoding))
                else:
                    found.files.append(name[:200])


def _add_link(found: FileContents, target: object) -> None:
    if isinstance(target, bytes):
        target = target.decode("latin-1")
    link = str(target or "").strip()
    if len(found.links) < MAX_LINKS and link and link not in found.links:
        found.links.append(link)


def _unpack(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, most: int) -> bytes:
    # only read up to the limit, because a tiny zip can unpack to gigabytes
    with archive.open(entry) as file:
        return file.read(most)


def _relations(data: bytes, found: FileContents) -> None:
    """The links of an Office file, and the parts it loads from somewhere else."""
    wide = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    text = data.decode("utf-16" if wide else "utf-8", errors="replace")
    for tag in _RELATION.findall(text):
        facts = {k.lower(): html.unescape(v[1:-1]).strip() for k, v in _ATTRIBUTE.findall(tag)}
        target = facts.get("target", "")
        kind = facts.get("type", "").rsplit("/", 1)[-1].lower()
        if facts.get("targetmode", "").lower() != "external":
            continue
        if kind == "hyperlink":
            _add_link(found, target)
        elif kind in _LOADED and re.match(r"https?:|ftp:|mhtml:|\\\\|file:/*\\\\", target, re.I):
            found.loads_from_outside = True


def _decompress(data: bytes) -> str:
    """Unpack the code of a macro. Microsoft describes the format in MS-OVBA, part 2.4.1."""
    out = bytearray()
    place = 1
    while place + 2 <= len(data) and len(out) < MAX_CODE:
        head = int.from_bytes(data[place : place + 2], "little")
        end = min(place + (head & 0x0FFF) + 3, len(data))
        place += 2
        # these three bits are the same in every chunk, so anything else is where the code ends
        if (head >> 12) & 7 != 3:
            break
        if not head & 0x8000:
            # this chunk isn't packed
            out += data[place:end]
            place = end
            continue
        chunk = len(out)
        while place < end:
            flags = data[place]
            place += 1
            for bit in range(8):
                if place >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[place])
                    place += 1
                    continue
                # a copy of something that came earlier: how far back and how long
                token = int.from_bytes(data[place : place + 2], "little")
                place += 2
                bits = max((len(out) - chunk - 1).bit_length(), 4)
                length = (token & (0xFFFF >> bits)) + 3
                back = (token >> (16 - bits)) + 1
                if back > len(out) - chunk:
                    return out.decode("latin-1")
                for _ in range(length):
                    out.append(out[-back])
    return out.decode("latin-1")


def _extent(record: bytes) -> tuple[int, int]:
    """Where a file or folder starts in the image, and how long it is."""
    return int.from_bytes(record[2:6], "little"), int.from_bytes(record[10:14], "little")


def _listing(
    data: bytes, start: int, size: int, encoding: str
) -> Iterator[tuple[str, bool, int, int]]:
    """The name, kind and place of everything in one folder of a disk image."""
    folder = data[start * _SECTOR : start * _SECTOR + min(size, MAX_LIST)]
    place = 0
    while place < len(folder):
        length = folder[place]
        # a zero fills up the rest of the block
        if length < 34:
            place = (place // _SECTOR + 1) * _SECTOR
            continue
        record = folder[place : place + length]
        place += length
        raw = record[33 : 33 + record[32]]
        # these two stand for the folder itself and the one above it
        if raw in (b"\x00", b"\x01"):
            continue
        name = raw.decode(encoding, errors="replace").split(";")[0]
        yield name, bool(record[25] & 2), *_extent(record)
