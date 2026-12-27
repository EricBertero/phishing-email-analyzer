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

import zxingcpp
from PIL import Image
from pypdf import PdfReader

log = logging.getLogger(__name__)

# limits so a file made to waste memory or time gets skipped
MAX_BYTES = 20_000_000
MAX_PIXELS = 25_000_000
MAX_PDF_PAGES = 5
MAX_PDF_IMAGES = 10

# a web address written without http, like evil.example/login
_BARE_LINK = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/\S*)?$", re.I)


# first bytes of the file types that can show a QR code
_MAGIC = (b"%PDF", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF")


def can_hold_qr(content_type: str, data: bytes) -> bool:
    """True for images and PDFs, also when the email gives them the wrong type."""
    return content_type.startswith("image/") or data.startswith(_MAGIC)


def qr_texts(data: bytes) -> list[str]:
    """Text of every QR code in an image or PDF. A file that can't be read gives nothing."""
    # skip empty and very big files
    if not data or len(data) > MAX_BYTES:
        return []
    try:
        # look at the real content and not at the file name, since names can lie
        if data.startswith(b"%PDF"):
            return _from_pdf(data)
        return _from_image(data)
    except Exception as exc:  # attackers send broken files, one must never stop the scan
        log.debug("could not look for QR codes: %s", type(exc).__name__)
        return []


def _from_image(data: bytes) -> list[str]:
    # opening only reads the header, so the size is known before the picture is unpacked
    with Image.open(io.BytesIO(data)) as image:
        if image.width * image.height > MAX_PIXELS:
            return []
        # put see-through images on white, otherwise the code can end up black on black
        rgba = image.convert("RGBA")
        white = Image.new("RGBA", rgba.size, "white")
        grey = Image.alpha_composite(white, rgba).convert("L")
    # only look for QR codes and skip normal barcodes
    codes = zxingcpp.read_barcodes(grey, formats=zxingcpp.BarcodeFormat.QRCode)
    return [code.text.strip() for code in codes if code.text.strip()]


def _from_pdf(data: bytes) -> list[str]:
    found: list[str] = []
    checked = 0
    # only the first pages, since a scam puts its code where people see it
    for page in PdfReader(io.BytesIO(data)).pages[:MAX_PDF_PAGES]:
        resources = page.get("/Resources")
        objects = resources.get_object().get("/XObject") if resources else None
        if not objects:
            continue
        for name, ref in objects.get_object().items():
            item = ref.get_object()
            # skip anything that isn't a picture, and pictures that are too big
            if item.get("/Subtype") != "/Image":
                continue
            if int(item["/Width"]) * int(item["/Height"]) > MAX_PIXELS:
                continue
            # stop when the PDF has too many pictures
            checked += 1
            if checked > MAX_PDF_IMAGES:
                return found
            try:
                found += _from_image(page.images[name].data)
            except Exception as exc:  # one odd picture must not hide the next one
                log.debug("could not read a PDF picture: %s", type(exc).__name__)
    return found


def as_link(text: str) -> str | None:
    """The web link a phone would open for this QR text, or None if it isn't a link."""
    if text.lower().startswith(("http://", "https://")):
        return text
    # phones also open addresses that have no http in front
    return f"http://{text}" if _BARE_LINK.match(text) else None
