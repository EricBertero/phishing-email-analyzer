"""Code Created by: Eric Bertero

2026-12-27
* qr.py
* Reads QR codes in images and PDFs. Everything happens on this computer and no link is
  ever opened.
"""

from __future__ import annotations

import io
import logging
import re
import time
from collections.abc import Iterator

import zxingcpp
from PIL import Image, ImageSequence

from phishanalyzer.domains import is_ip, registrable_domain
from phishanalyzer.parsing.pdf import TimedPdf, as_png, picture_limit, unpack_limit

log = logging.getLogger(__name__)

# limits so a file made to waste memory or time gets skipped
MAX_BYTES = 20_000_000
MAX_PIXELS = 25_000_000
MAX_PDF_PAGES = 10
MAX_FRAMES = 10
# limits for all the files of one email together
MAX_PICTURES = 30
MAX_SECONDS = 4.0
# bigger pictures get shrunk to about this size first, a QR code is still readable
READ_PIXELS = 2_000_000

# only simple picture formats, since some others make Pillow start another program
_FORMATS = ("PNG", "JPEG", "GIF", "BMP", "WEBP")
# first bytes of the file types that can show a QR code
_MAGIC = (b"%PDF", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF", b"II*\x00", b"MM\x00*")

# a web address written without http, like evil.example/login or 192.0.2.9:80/a
_BARE_LINK = re.compile(
    r"^([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10})(?::\d{1,5})?(?:[/?#]\S*)?$", re.I
)


def can_hold_qr(content_type: str, data: bytes) -> bool:
    """True for images and PDFs, also when the email gives them the wrong type."""
    return content_type.startswith("image/") or data.startswith(_MAGIC)


class QrReader:
    """Reads the pictures of one email and remembers if it had to skip any."""

    def __init__(self) -> None:
        # every QR text found so far
        self.texts: list[str] = []
        # True when a picture was too big, damaged or over the limits, so a code can be missing
        self.skipped = False
        self._pictures = 0
        # when this email has used up its time, set at the first picture
        self._deadline: float | None = None

    def read(self, data: bytes) -> None:
        """Look for QR codes in one image or PDF."""
        # nothing to read in an empty file
        if not data:
            return
        if self._deadline is None:
            self._deadline = time.monotonic() + MAX_SECONDS
        if len(data) > MAX_BYTES or self._over_limit():
            self.skipped = True
            return
        try:
            # look at the real content and not at the file name, since names can lie
            if data.startswith(b"%PDF"):
                self._pdf(data)
            else:
                self._image(data)
        except Exception as exc:  # attackers send broken files, one must never stop the scan
            log.debug("could not look for QR codes: %s", type(exc).__name__)
            self.skipped = True

    def _over_limit(self) -> bool:
        # too many pictures or too much time for one email
        late = self._deadline is not None and time.monotonic() > self._deadline
        return late or self._pictures >= MAX_PICTURES

    def _check_time(self) -> None:
        # read() catches this and remembers that something was skipped
        if self._deadline is not None and time.monotonic() > self._deadline:
            raise TimeoutError

    def _image(self, data: bytes) -> None:
        # opening only reads the header, so the size is known before the picture is unpacked
        with Image.open(io.BytesIO(data), formats=_FORMATS) as image:
            if image.width * image.height > MAX_PIXELS:
                self.skipped = True
                return
            # moving GIFs can show the code in a later frame
            for number, frame in enumerate(ImageSequence.Iterator(image)):
                if number >= MAX_FRAMES or self._over_limit():
                    self.skipped = True
                    return
                self._decode(frame)

    def _decode(self, image: Image.Image) -> None:
        self._pictures += 1
        # shrink big pictures, because the search gets slow with size
        shrink = 1
        while image.width * image.height / shrink**2 > READ_PIXELS:
            shrink += 1
        # put see-through images on white, otherwise the code can end up black on black
        if image.mode in ("RGBA", "LA", "P", "PA"):
            rgba = image.convert("RGBA")
            image = Image.alpha_composite(Image.new("RGBA", rgba.size, "white"), rgba)
        grey = image.convert("L")
        if shrink > 1:
            grey = grey.reduce(shrink)
        # only look for QR codes and skip normal barcodes
        for code in zxingcpp.read_barcodes(grey, formats=zxingcpp.BarcodeFormat.QRCode):
            if code.text.strip():
                self.texts.append(code.text.strip())

    def _pdf(self, data: bytes) -> None:
        found_before = len(self.texts)
        pages = TimedPdf(data, self._check_time).pages
        # a long PDF is only checked at the start
        if len(pages) > MAX_PDF_PAGES:
            self.skipped = True
        seen: set[int] = set()
        for page in pages[:MAX_PDF_PAGES]:
            for item in _pdf_pictures(page, seen):
                if self._over_limit():
                    self.skipped = True
                    return
                try:
                    self._pdf_picture(item)
                except Exception as exc:  # one odd picture must not hide the next one
                    log.debug("could not read a PDF picture: %s", type(exc).__name__)
                    self.skipped = True
        # a code can be drawn with lines and not be a picture, so finding nothing isn't proof
        if len(self.texts) == found_before:
            self.skipped = True

    def _pdf_picture(self, item) -> None:
        # a photo inside a PDF is a normal JPEG file, so it gets the same size check
        if item.get("/Filter") in ("/DCTDecode", ["/DCTDecode"]):
            self._image(item._data)
        elif int(item["/Width"]) * int(item["/Height"]) > MAX_PIXELS:
            self.skipped = True
        else:
            try:
                if png := as_png(item):
                    self._image(png)
                    return
            except OSError:  # a small mistake inside, which the slow way below doesn't mind
                self._check_time()
            # other ways of packing are slow to undo, about a second for 6 MB
            with unpack_limit(picture_limit(item) or 3 * MAX_PIXELS):
                self._decode(item.decode_as_image())


def _pdf_pictures(holder, seen: set[int], depth: int = 0) -> Iterator:
    """Every picture on a PDF page, also the ones packed inside other objects."""
    resources = holder.get("/Resources")
    objects = resources.get_object().get("/XObject") if resources else None
    for ref in objects.get_object().values() if objects else ():
        item = ref.get_object()
        # the same picture can be listed many times to waste time, so read it once
        if id(item) in seen:
            continue
        seen.add(id(item))
        if item.get("/Subtype") == "/Image":
            yield item
        elif item.get("/Subtype") == "/Form" and depth < 3:
            yield from _pdf_pictures(item, seen, depth + 1)


def as_link(text: str) -> str | None:
    """The web link a phone would open for this QR text, or None if it isn't a link."""
    # some codes start with URL: before the address
    text = re.sub(r"^url:\s*", "", text, flags=re.I)
    if text.lower().startswith(("http://", "https://")):
        return text
    # phones also open addresses that have no http in front
    match = _BARE_LINK.match(text)
    if not match:
        return None
    host = match.group(1).lower()
    # the end has to look like a real domain, so a ticket number like A1.22 isn't a link
    if is_ip(host) or (registrable_domain(host) and host.rsplit(".", 1)[1].isalpha()):
        return f"http://{text}"
    return None
