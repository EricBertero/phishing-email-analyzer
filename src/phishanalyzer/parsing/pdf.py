"""Code Created by: Eric Bertero

2026-12-29
* pdf.py
* Opens a PDF with a time limit, so a small file made to waste time can't freeze the scan.

The PDF library reads a whole list of pieces in one go, and only the reading itself knows how long
that takes. So the clock is checked each time the library asks for the next few letters.
"""

from __future__ import annotations

import io
import logging
import re
import struct
import threading
import zlib
from collections.abc import Callable
from contextlib import AbstractContextManager

from pypdf import PdfReader, apply_configuration
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    PdfObject,
    StreamObject,
    read_object,
)

# Many small pieces can be packed together. Real files keep those packs far below this.
MAX_PACK = 1_000_000
MAX_PIECES = 10_000
# how many pieces the list of contents can have
MAX_ENTRIES = 300_000
# and how big that list can be, because unpacking it is slow
MAX_TABLE = 3_000_000
# About a second for 6 MB. A scanned colour page is 11 MB.
MAX_SLOW_PICTURE = 15_000_000
MAX_ODD_PICTURE = 5_000_000
# the oldest ways of packing are much slower to undo
MAX_OLD = 2_000_000
# the normal way to pack something, the others are old and slow
_SPACE = re.compile(rb"[\0\s]{0,100}")
_NORMAL = (None, "/FlateDecode", ["/FlateDecode"])


# space between two words, also with a short comment in it
_GAP = rb"(?:[\0\s]|%[^\r\n]{0,50}[\r\n]){1,50}"
# the number and the version in front of "obj", where a piece starts
_HEADER = re.compile(rb"(?<!\d)(\d{1,20})" + _GAP + rb"(\d{1,20})" + _GAP + rb"\Z")
# a header that's written so strangely that the line above doesn't find it
_ODD_HEADER = re.compile(rb"(?:\d|[\0\s]{100})[\0\s]{1,100}\Z")
# the place of the newest list, and a normal row in the older kind of list
_START = re.compile(rb"startxref[\0\s]{0,20}(\d{1,12})(?=[\0\s%]|\Z)")
_ROW = re.compile(rb"\d{10} \d{5} [nf]")
_NUMBERS = re.compile(rb"[\d\0\s]*")

# What the library says about small things that can't change which version is read
_HARMLESS = (
    "Superfluous whitespace",
    "Duplicate %%EOF",
    "startxref on same line",
    "EOF marker not at start",
    "/Prev=0 in the trailer",
    "Ignoring non-string first /ID",
    "Ignoring malformed /ID",
    # some programs lock a file in a slightly wrong way, and the text is still complete
    "Ignoring padding error",
    # a link to a piece that isn't in the file, those that are listed get checked below
    "Object %(idnum)d %(generation)d not defined",
)
# the notes of the PDF that each thread is reading now
_reading = threading.local()


class _Listener(logging.Handler):
    """Notices when the library reports a problem.

    Nothing gets written, because the messages can hold private pieces of the file.
    """

    def emit(self, record: logging.LogRecord) -> None:
        problems = getattr(_reading, "problems", None)
        # one is enough, so a file with a million mistakes doesn't fill the memory
        if problems is not None and not str(record.msg).startswith(_HARMLESS):
            problems[:] = [True]
        # empty it, in case something else also listens
        record.msg, record.args = "PDF problem", None


_library = logging.getLogger("pypdf")
_library.setLevel(logging.WARNING)
_library.propagate = False
_library.addHandler(_Listener())


def unpack_limit(most: int) -> AbstractContextManager:
    """Inside this, the library stops when something unpacks to more than `most` bytes."""
    old = min(most, MAX_OLD)
    return apply_configuration(
        zlib_maximum_output_length=most,
        lzw_maximum_output_length=old,
        run_length_maximum_output_length=old,
        ascii85_maximum_output_length=old,
        brotli_maximum_output_length=old,
        jbig2_maximum_output_length=old,
        # packed again and again is only useful for wasting time
        stream_filters_maximum_length=2,
    )


def is_simple(piece: StreamObject) -> bool:
    """True when it's packed in the normal way, which is quick to undo."""
    return "/DecodeParms" not in piece and piece.get("/Filter") in _NORMAL


def _follow(piece: object) -> object:
    """The piece itself, also when only its place in the file is given."""
    return piece.get_object() if isinstance(piece, IndirectObject) else piece


def picture_limit(picture: StreamObject) -> int | None:
    """How much a picture may unpack to, or None when everything about it is quick to undo."""
    # its masks and lists of colours get unpacked too, and a mask can have colours of its own
    masks = [_follow(picture.get(name)) for name in ("/SMask", "/Mask")]
    parts = list(masks)
    for owner in (picture, *masks):
        colours = _follow(owner.get("/ColorSpace")) if isinstance(owner, StreamObject) else None
        inside = list.__iter__(colours) if isinstance(colours, ArrayObject) else ()
        parts += [colours, *(_follow(part) for part in inside)]
    if not all(is_simple(part) for part in parts if isinstance(part, StreamObject)):
        return MAX_ODD_PICTURE
    return None if is_simple(picture) else MAX_SLOW_PICTURE


def as_png(picture: StreamObject) -> bytes | None:
    """A picture packed like most scanners do it, as a PNG file. None for all other pictures.

    PNG files are packed in exactly the same way, so only the start and the end are missing. The
    picture library unpacks them much faster than the PDF library.
    """
    facts = _follow(picture.get("/DecodeParms"))
    if picture.get("/Filter") != "/FlateDecode" or not isinstance(facts, DictionaryObject):
        return None
    if any(name in picture for name in ("/SMask", "/Mask", "/Decode", "/ImageMask")):
        return None
    width, height, bits = (picture.get(n) for n in ("/Width", "/Height", "/BitsPerComponent"))
    # how many colours, and how a PNG calls that
    space = _follow(picture.get("/ColorSpace"))
    if isinstance(space, ArrayObject):
        # A list starts with its kind. Exact colours don't matter for a code.
        space = "exact" if space and space[0] in ("/ICCBased", "/CalRGB", "/CalGray") else None
    colours = facts.get("/Colors", 1)
    kind = {
        ("/DeviceGray", 1): 0,
        ("/DeviceRGB", 3): 2,
        ("exact", 1): 0,
        ("exact", 3): 2,
    }.get((space, colours))
    known = kind is not None and bits == 8 and facts.get("/BitsPerComponent", 8) == 8
    sizes = isinstance(width, int) and isinstance(height, int) and width > 0 and height > 0
    predictor = facts.get("/Predictor", 1)
    if not known or not sizes or facts.get("/Columns") != width or not 10 <= predictor <= 15:
        return None
    head = struct.pack(">IIBBBBB", width, height, 8, kind, 0, 0, 0)
    parts = ((b"IHDR", head), (b"IDAT", picture._data), (b"IEND", b""))
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
        for name, data in parts
    )


class _TimedFile(io.BytesIO):
    """A file in memory that raises TimeoutError when its time is up."""

    def __init__(self, data: bytes, check_time: Callable[[], None]) -> None:
        super().__init__(data)
        self._check_time = check_time

    def read(self, size: int | None = -1) -> bytes:
        self._check_time()
        return super().read(size)


class TimedPdf(PdfReader):
    """A PDF that stops with TimeoutError. `check_time` has to raise it."""

    def __init__(self, data: bytes, check_time: Callable[[], None]) -> None:
        self._check_time = check_time
        self._data = data
        # where the lists themselves are, because they don't have to be in a list
        self._lists: set[int] = set()
        # Gets filled when the library had to guess, so what it reads can be an old version.
        # Each thread reads one PDF at a time.
        self._problems: list[bool] = []
        _reading.problems = self._problems
        with unpack_limit(MAX_TABLE):
            super().__init__(
                _TimedFile(data, check_time),
                xref_stream_maximum_entries=MAX_ENTRIES,
                xref_rebuild_maximum_entries=MAX_ENTRIES,
            )

    @property
    def damaged(self) -> bool:
        """True when the library had to repair the file or guess something."""
        return bool(self._problems)

    def _read_pdf15_xref_stream(self, stream):
        # a file can have many of these lists, one after the other
        self._check_time()
        # the first digit was already read
        self._lists.add(_SPACE.match(self._data, stream.tell() - 1).end())
        table = super()._read_pdf15_xref_stream(stream)
        # The library remembers the list under its number. When a later save used that number for
        # a real piece, the library would then show the list instead of the piece.
        for place in [key for key, piece in self.resolved_objects.items() if piece is table]:
            del self.resolved_objects[place]
        return table

    def _find_startxref_pos(self, stream) -> int:
        place = super()._find_startxref_pos(stream)
        # other programs start at the last one in the file
        last = _START.match(self._data, max(self._data.rfind(b"startxref"), 0))
        if not last or int(last[1]) != place:
            self._problems[:] = [True]
        return place

    def _read_standard_xref_table(self, stream) -> None:
        start = stream.tell()
        super()._read_standard_xref_table(stream)
        rows = self._data[start : stream.tell()].partition(b"trailer")[0].lstrip(b"xref")
        # the library skips a row that's written in an odd way, and other programs read it
        if not _NUMBERS.fullmatch(_ROW.sub(b"", rows)):
            self._problems[:] = [True]

    def check_places(self) -> None:
        """Compare the lists with the file itself, because a list can leave out the newest version.

        In a normal file, the last copy of every piece is the one in the lists.
        """
        newest: dict[tuple[int, int], int] = {}
        at = self._data.find(b"obj")
        while at >= 0:
            self._check_time()
            header = _HEADER.search(self._data, max(at - 200, 0), at)
            # a word like "objects" is just text
            word = self._data[at + 3 : at + 4].isalpha()
            if not header and not word and _ODD_HEADER.search(self._data, max(at - 200, 0), at):
                self._problems[:] = [True]
                return
            if header and not word and header.start() not in self._lists:
                newest[int(header[1]), int(header[2])] = header.start()
            at = self._data.find(b"obj", at + 3)
        for (number, version), place in newest.items():
            self._check_time()
            listed = self.xref.get(version, {}).get(number)
            free = self.xref_free_entry.get(version, {}).get(number, False)
            if version == 0 and number in self.xref_objStm:
                # it's in a pack, and that has to be newer than this copy
                good = place < newest.get((self.xref_objStm[number][0], 0), 0)
            elif listed is None:
                good = free
            else:
                # spaces in front of the number are fine
                good = not free and 0 <= place - listed < 100
                good = good and not self._data[listed:place].strip(b"\0 \t\r\n\f")
            if not good:
                self._problems[:] = [True]
                return

    # The next four are what the library does when the lists in a file are wrong
    def _rebuild_xref_table(self, stream) -> None:
        self._problems[:] = [True]
        super()._rebuild_xref_table(stream)

    def _load_recovery_cache(self, data):
        self._problems[:] = [True]
        return super()._load_recovery_cache(data)

    def _find_previous_startxref_pos(self, stream) -> int:
        self._problems[:] = [True]
        return super()._find_previous_startxref_pos(stream)

    def _get_object_recovery_offset(self, idnum: int, generation: int) -> int | None:
        place = super()._get_object_recovery_offset(idnum, generation)
        # A piece that isn't listed and isn't there is just empty, and many honest files have one
        if place is not None or idnum in self.xref.get(generation, {}):
            self._problems[:] = [True]
        return place

    def _get_object_from_stream(self, indirect_reference: IndirectObject) -> PdfObject:
        """Read all the pieces of a pack. The library's own version never looks at the clock."""
        self._check_time()
        number = self.xref_objStm[indirect_reference.idnum][0]
        # a pack inside a pack isn't allowed
        if number in self.xref_objStm:
            raise ValueError("pack in a pack")
        pack = IndirectObject(number, 0, self).get_object()
        if not isinstance(pack, StreamObject) or not is_simple(pack):
            raise ValueError("not a normal pack")
        with unpack_limit(MAX_PACK):
            data = pack.get_data()
        # it starts with the number and the place of every piece
        first, count = int(pack["/First"]), int(pack["/N"])
        if count > MAX_PIECES:
            raise ValueError("too many pieces")
        numbers = [int(n) for n in data[:first].split()[: 2 * count]]
        # with the same number twice, other programs could show the other one
        if len(set(numbers[::2])) < len(numbers[::2]):
            self._problems[:] = [True]
        file = _TimedFile(data, self._check_time)
        for piece, place in zip(numbers[::2], numbers[1::2], strict=False):
            # A PDF can be changed later by adding to its end. Then this is an old version, and
            # the list of contents says where the new one is.
            newest = self.xref_objStm.get(piece, (None,))[0] == number
            if not newest or (0, piece) in self.resolved_objects:
                continue
            file.seek(_SPACE.match(data, first + place).end())
            self.cache_indirect_object(0, piece, read_object(file, self))
        # KeyError when the pack doesn't have the piece, so the file counts as damaged
        return self.resolved_objects[(0, indirect_reference.idnum)]
