"""Code Created by: Eric Bertero

2026-12-28
* inside.py
* Looks inside attached PDFs, Office files and disk images: which links they have, if they run
  something by themselves, and which files are hidden in them.

The files are only read. Nothing in them is run, saved to disk, opened or sent anywhere.
"""

from __future__ import annotations

import io
import ipaddress
import logging
import re
import time
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterator
from urllib.parse import unquote
from xml.parsers import expat

import olefile
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject

from phishanalyzer.models import FileContents
from phishanalyzer.parsing.filetype import sniff
from phishanalyzer.parsing.pdf import TimedPdf

log = logging.getLogger(__name__)

# this library writes pieces of a damaged file into the log, and those are private
logging.getLogger("pypdf").setLevel(logging.CRITICAL + 1)

# limits so a file made to waste memory or time gets skipped
MAX_BYTES = 20_000_000
MAX_SECONDS = 4.0
# one slow file must leave some time for the others
MAX_FILE_SECONDS = 1.5
MAX_OBJECTS = 50_000
MAX_LINKS = 200
MAX_NAMES = 2_000
MAX_CODE = 2_000_000
MAX_LIST = 1_000_000

# What a script in a PDF needs to open, send or hide something. Forms use scripts too, but only to
# add up boxes, check a date or print.
_BAD_SCRIPT = re.compile(
    r"launchurl|geturl|opendoc|exportdataobject|importdataobject|\beval\b|unescape|fromcharcode"
    r"|bytetochar|\bcollab\b|newplayer|\bsoap\b|net\.http|\b(?:app|this|doc|event)\s*\[",
    re.I,
)
_WEB_LINK = re.compile(r"https?://[^\s\"'<>()\\]{1,2000}", re.I)
# a document next to the PDF. Some forms open their second part this way.
_NEXT_FILE = re.compile(r"(?!/)[^\\:]{1,300}\.(?:pdf|docx?|xlsx?|pptx?|txt|csv|png|jpe?g)\Z", re.I)

# the names that make a macro start without a click on anything
_BY_ITSELF = re.compile(
    r"(?:auto_?(?:open|exec|close|new|exit)|document_?(?:open|close|new|beforeclose)"
    r"|(?:this)?workbook_(?:open|activate|beforeclose|windowactivate)|presentation_open"
    r"|\w+_(?:layout|painted|painting|mousemove|mousehover|gotfocus))"
)
# where a piece of macro code starts, with its name
_PROCEDURE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|private|friend|static|declare|ptrsafe)[ \t]+)*"
    r"(?:sub|function)[ \t]+(\w+)"
)
# what a macro needs to start a program or to save one
_ACTS = re.compile(
    r"\bshell(?:execute\w*)?\s*[(\"]|\bshell[ \t]+\w|wscript\.shell|shell\.application|powershell"
    r"|\bmshta\b|certutil|bitsadmin|\bcmd(?:\.exe)?\s*/c|urldownloadtofile|adodb\.stream"
    r"|savetofile|schedule\.service|winmgmts:|virtualalloc|createthread|callbyname|winexec"
    r"|createprocess|\bgetobject\s*\(\s*\"new:|"
    # a name put together from pieces, like CreateObject("WSc" & x)
    r"\bcreateobject\s*\(\s*(?:\"[^\"\n]*\"\s*[&+]|\w+\s*[&+(])"
)
# the start of a macro's code, which is always the word "Attribute"
_CODE_START = re.compile(rb"\x01..\x00?Attribut", re.S)

# parts of a document that can bring in code, so they shouldn't come from the internet
_LOADED = ("attachedtemplate", "oleobject", "frame", "subdocument")
# \\server\folder, also written as a file link
_SHARE = re.compile(r"(?:file:/*)?(?:\\\\[?.]\\UNC\\|\\\\|//)([^\\/]+)[\\/]", re.I)
# names and addresses that only exist inside an office
# "C:" is a folder on the same computer.
_OFFICE_NAME = re.compile(r"[\w-]+[:|]?|.+\.(?:local|lan|internal|corp|home|intranet)", re.I)
_OFFICE_ADDRESSES = [
    ipaddress.ip_network(part)
    for part in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]

_SECTOR = 2048


class FileReader:
    """Reads the attachments of one email, with one time limit for all of them together."""

    def __init__(self) -> None:
        self._end = time.monotonic() + MAX_SECONDS
        # when the file that's being read has used up its share
        self._file_end = self._end

    def read(self, data: bytes) -> FileContents | None:
        """What's inside a file, or None for a kind that isn't looked into."""
        kind = sniff(data)
        reader = {"pdf": self._pdf, "zip": self._office, "ole": self._macros, "iso": self._image}
        if kind not in reader:
            return None
        found = FileContents()
        self._file_end = min(time.monotonic() + MAX_FILE_SECONDS, self._end)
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
        return time.monotonic() > self._file_end

    def _check_time(self) -> None:
        # read() catches this and marks the file as unread
        if self._late():
            raise TimeoutError

    # ------------------------------------------------------------------ PDF
    def _pdf(self, data: bytes, found: FileContents) -> None:
        reader = TimedPdf(data, self._check_time)
        # many PDFs are locked against changes only, and open with an empty password
        if reader.is_encrypted and not reader.decrypt(""):
            found.locked = True
            return
        # A link or a script can hang on many places, so walk through everything in the file
        root = _value(reader.trailer, "/Root")
        if not isinstance(root, DictionaryObject):
            # without its first page there's nothing to follow, and that doesn't make it safe
            found.unread = True
            return
        waiting: deque = deque([root])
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
        # when the file had to be repaired, a newer version of something can be missing
        found.unread |= reader.damaged

    def _pdf_piece(self, piece: DictionaryObject, found: FileContents) -> None:
        action = _value(piece, "/S")
        target = _value(piece, "/URI" if action == "/URI" else "/F")
        if isinstance(target, DictionaryObject):
            target = _value(target, "/UF") or _value(target, "/F")
        if action in ("/URI", "/SubmitForm", "/GoToR"):
            _add_link(found, target)
        elif action == "/Launch" and ("/Win" in piece or not _NEXT_FILE.match(str(target))):
            found.starts_program = True
        if "/JS" in piece:
            code = _script(_value(piece, "/JS"), found)
            # code that's packed in an odd way has something to hide
            found.script |= code is None or bool(_BAD_SCRIPT.search(code))
            for link in _WEB_LINK.findall(code or ""):
                _add_link(found, link)
        # a file packed into the PDF
        if "/EF" in piece:
            if len(found.files) < MAX_NAMES:
                found.files.append(str(_value(piece, "/UF") or _value(piece, "/F") or "")[:200])
            else:
                found.unread = True

    # ------------------------------------------------------------------ Office files
    def _office(self, data: bytes, found: FileContents) -> None:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = {entry.filename.lower(): entry for entry in archive.infolist()}
            # other zip files are checked by their list of names
            if "[content_types].xml" not in entries:
                return
            # macros of the old kind sit in a hidden sheet, also in files that end in .xlsx
            found.macros = any("/macrosheets/" in name for name in entries)
            macros = {"vbaproject.bin"}
            for name in [name for name in entries if name.endswith(".rels")]:
                if self._late():
                    found.unread = True
                    return
                raw = _unpack(archive, entries[name], MAX_LIST, found)
                # the macros can have any name, and this says which one
                macros |= _relations(raw, found)
            for name in [name for name in entries if name.rsplit("/", 1)[-1] in macros]:
                found.macros = True
                if self._late():
                    found.unread = True
                    return
                self._macros(_unpack(archive, entries[name], MAX_BYTES, found), found)

    def _macros(self, data: bytes, found: FileContents) -> None:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            code, size = [], 0
            for path in ole.listdir():
                if self._late() or size > MAX_CODE:
                    found.unread = True
                    break
                name = path[-1].lower()
                found.macros |= name == "_vba_project"
                if name in ("_vba_project", "dir"):
                    continue
                stream = ole.openstream(path).read(MAX_CODE + 1)
                if start := _CODE_START.search(stream):
                    code.append(_decompress(stream[start.start() :]))
                    size += len(code[-1])
                    # the part after the limit could be the bad one
                    found.unread |= size >= MAX_CODE or len(stream) > MAX_CODE
        found.macros_attack |= _is_attack("\n".join(code)[: 2 * MAX_CODE], self._check_time)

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
            self._check_time()
            if len(seen) > MAX_NAMES:
                found.unread = True
                return
            start, size, encoding = folders.popleft()
            # a list that's too long or past the end of the file can't be read completely
            found.unread |= size > MAX_LIST or start * _SECTOR + size > len(data)
            if (start, encoding) in seen:
                continue
            seen.add((start, encoding))
            for name, is_folder, place, length in _listing(
                data, start, size, encoding, self._check_time
            ):
                if len(found.files) >= MAX_NAMES:
                    found.unread = True
                    return
                if is_folder:
                    folders.append((place, length, encoding))
                else:
                    found.files.append(name[:200])


def _value(piece: DictionaryObject, key: str) -> object:
    """A value of a PDF piece, also when it's written down somewhere else in the file."""
    try:
        return piece[key]
    except Exception:  # not there, or the place it points to is damaged
        return None


def _script(code: object, found: FileContents) -> str | None:
    """The text of a script, or None when it's packed in a way nobody needs."""
    if not isinstance(code, StreamObject):
        text = code.decode("latin-1") if isinstance(code, bytes) else str(code or "")
        found.unread |= len(text) > MAX_LIST
        return text[:MAX_LIST]
    raw, packed = code._data, _value(code, "/Filter")
    if packed in ("/FlateDecode", ["/FlateDecode"]) and not _value(code, "/DecodeParms"):
        # stop at the limit, because a tiny piece can unpack to gigabytes
        raw = zlib.decompressobj().decompress(raw, MAX_LIST + 1)
    elif packed:
        return None
    # what comes after the limit was never read
    found.unread |= len(raw) > MAX_LIST
    wide = raw.startswith((b"\xfe\xff", b"\xff\xfe"))
    return raw[:MAX_LIST].decode("utf-16" if wide else "latin-1", errors="replace")


def _add_link(found: FileContents, target: object) -> None:
    if isinstance(target, bytes):
        target = target.decode("latin-1")
    link = str(target or "").strip()
    if not link or link in found.links:
        return
    if len(found.links) < MAX_LINKS:
        found.links.append(link)
    else:
        found.links_skipped = True


def _unpack(
    archive: zipfile.ZipFile, entry: zipfile.ZipInfo, most: int, found: FileContents
) -> bytes:
    # only read up to the limit, because a tiny zip can unpack to gigabytes
    with archive.open(entry) as file:
        data = file.read(most + 1)
    found.unread |= len(data) > most
    return data


def _relations(data: bytes, found: FileContents) -> set[str]:
    """Read one list of links in an Office file. Gives back the names of the macro files."""
    macros = set()

    def start(tag: str, facts: dict[str, str]) -> None:
        kind = facts.get("Type", "").rsplit("/", 1)[-1].lower()
        target = facts.get("Target", "").strip()
        if kind == "vbaproject":
            macros.add(target.rsplit("/", 1)[-1].lower())
        if facts.get("TargetMode", "").lower() != "external":
            return
        if kind == "hyperlink":
            _add_link(found, target)
        elif kind in _LOADED and (host := _outside(target)):
            # the address goes through the link checks too, like the phishing lists
            web = re.sub(r"^mhtml:", "", target, flags=re.I)
            is_web = re.match(r"https?://", web, re.I)
            _add_link(found, web if is_web else f"https://{host}/")
            if len(found.outside) < MAX_LINKS:
                found.outside.append(host)

    def refuse(*_: object) -> None:
        # Office never writes these, and they can blow up to a huge text
        raise ValueError("entities")

    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    parser.StartDoctypeDeclHandler = refuse
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, ValueError):
        found.unread = True
    return macros


def _outside(target: str) -> str | None:
    """The computer a part is loaded from, or None when it's this one or one in the office."""
    target = re.sub(r"^mhtml:", "", target, flags=re.I)
    if match := re.match(r"(?:https?|ftp):[/\\]{2}([^/\\?#]+)", target, re.I):
        return match.group(1).rsplit("@", 1)[-1].split(":")[0].lower()
    # Word also understands %2E for a dot, and [2001:db8::1] for a newer kind of address
    share = _SHARE.match(unquote(target))
    # \\server@SSL\folder is a web address too
    server = share.group(1).split("@")[0].strip("[]").lower() if share else ""
    return server if server and not _in_the_office(server) else None


def _in_the_office(server: str) -> bool:
    """True for a computer that can only be reached from inside a company."""
    # 3405803785 is another way to write an address on the internet
    if re.fullmatch(r"\d+|0x[\da-f]+", server):
        return False
    try:
        address = ipaddress.ip_address(server)
    except ValueError:  # it's a name
        return bool(_OFFICE_NAME.fullmatch(server))
    return any(address in part for part in _OFFICE_ADDRESSES)


def _is_attack(code: str, check_time: Callable[[], None] = lambda: None) -> bool:
    """True when macros start by themselves and then start or save a program."""
    # VBA ignores upper case, and " _" goes on with the same line
    text = re.sub(r"[ \t]_\r?\n[ \t]*", " ", code).lower()
    # a comment does nothing
    text = re.sub(r"(?m)^[ \t]*(?:'|rem[ \t]).*$", "", text)
    starts = list(_PROCEDURE.finditer(text))
    check_time()
    parts: dict[str, list[str]] = {}
    ends = [following.start() for following in starts[1:]] + [len(text)]
    for this, end in zip(starts, ends, strict=False):
        parts.setdefault(this.group(1), []).append(text[this.end() : end])
    # put together once at the end, because many macros can have the same name
    pieces = {name: "".join(bodies) for name, bodies in parts.items()}
    # follow the code from the pieces that start by themselves to the ones they mention
    waiting = [name for name in pieces if _BY_ITSELF.fullmatch(name)]
    seen = set(waiting)
    while waiting:
        check_time()
        body = pieces[waiting.pop()]
        if _ACTS.search(body):
            return True
        called = (set(re.findall(r"\w+", body)) & pieces.keys()) - seen
        seen |= called
        waiting.extend(called)
    return False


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
    data: bytes, start: int, size: int, encoding: str, check_time: Callable[[], None]
) -> Iterator[tuple[str, bool, int, int]]:
    """The name, kind and place of everything in one folder of a disk image."""
    folder = data[start * _SECTOR : start * _SECTOR + min(size, MAX_LIST)]
    place = 0
    while place < len(folder):
        # also for the records that get skipped, or an image full of them never ends
        check_time()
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
