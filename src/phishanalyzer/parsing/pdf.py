"""Code Created by: Eric Bertero

2026-12-29
* pdf.py
* Opens a PDF with a time limit, so a small file made to waste time can't freeze the scan.

The PDF library reads a whole list of pieces in one go, and only the reading itself knows how long
that takes. So the clock is checked each time the library asks for the next few letters.
"""

from __future__ import annotations

import io
from collections.abc import Callable
from contextlib import AbstractContextManager

from pypdf import PdfReader, apply_configuration
from pypdf.generic import IndirectObject, PdfObject, StreamObject, read_object

# Many small pieces can be packed together. Real files keep those packs far below this.
MAX_PACK = 1_000_000
MAX_PIECES = 10_000
# how many pieces the list of contents can have
MAX_ENTRIES = 300_000
# and how big that list can be, because unpacking it is slow
MAX_TABLE = 3_000_000
# the normal way to pack something, the others are old and slow
_NORMAL = (None, "/FlateDecode", ["/FlateDecode"])


def unpack_limit(most: int) -> AbstractContextManager:
    """Inside this, the library stops when something unpacks to more than `most` bytes."""
    return apply_configuration(
        zlib_maximum_output_length=most,
        lzw_maximum_output_length=most,
        run_length_maximum_output_length=most,
        ascii85_maximum_output_length=most,
        brotli_maximum_output_length=most,
        jbig2_maximum_output_length=most,
        # packed again and again is only useful for wasting time
        stream_filters_maximum_length=2,
    )


def is_simple(piece: StreamObject) -> bool:
    """True when it's packed in the normal way, which is quick to undo."""
    return "/DecodeParms" not in piece and piece.get("/Filter") in _NORMAL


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
        with unpack_limit(MAX_TABLE):
            super().__init__(
                _TimedFile(data, check_time),
                xref_stream_maximum_entries=MAX_ENTRIES,
                xref_rebuild_maximum_entries=MAX_ENTRIES,
            )

    def _read_pdf15_xref_stream(self, stream):
        # a file can have many of these lists, one after the other
        self._check_time()
        return super()._read_pdf15_xref_stream(stream)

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
        file = _TimedFile(data, self._check_time)
        for piece, place in zip(numbers[::2], numbers[1::2], strict=False):
            if (0, piece) in self.resolved_objects:
                continue
            file.seek(first + place)
            self.cache_indirect_object(0, piece, read_object(file, self))
        # KeyError when the pack doesn't have the piece, so the file counts as damaged
        return self.resolved_objects[(0, indirect_reference.idnum)]
