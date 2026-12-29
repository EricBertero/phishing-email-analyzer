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

from pypdf import PdfReader, apply_configuration
from pypdf.generic import IndirectObject, StreamObject

# Many small pieces can be packed together. Real files keep those packs far below this.
MAX_PACK = 1_000_000
# how many pieces the list of contents can have
MAX_ENTRIES = 300_000
# and how big that list can be, because unpacking it is slow
MAX_TABLE = 3_000_000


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
        super().__init__(
            _TimedFile(data, check_time),
            xref_stream_maximum_entries=MAX_ENTRIES,
            xref_rebuild_maximum_entries=MAX_ENTRIES,
        )

    def _read_pdf15_xref_stream(self, stream):
        # a file can have many of these lists, one after the other
        self._check_time()
        with apply_configuration(zlib_maximum_output_length=MAX_TABLE):
            return super()._read_pdf15_xref_stream(stream)

    def _get_object_from_stream(self, indirect_reference: IndirectObject):
        # a pack is unpacked first and read from there, so the file above doesn't see it
        self._check_time()
        number = self.xref_objStm[indirect_reference.idnum][0]
        # a pack inside a pack isn't allowed, and the library refuses it
        pack = None if number in self.xref_objStm else IndirectObject(number, 0, self).get_object()
        if isinstance(pack, StreamObject) and (
            "/DecodeParms" in pack or len(pack.get_data()) > MAX_PACK
        ):
            raise TimeoutError
        return super()._get_object_from_stream(indirect_reference)
