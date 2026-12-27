"""Code Created by: Eric Bertero

2026-12-27
* filetype.py
* Works out what kind of file something is, from its first bytes and its declared type.
"""

from __future__ import annotations

import re

# The first bytes of a file -> what it really is
_MAGIC = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    # a Windows shortcut, which can start any program
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
)
PICTURES = {"png", "jpeg", "gif"}
# These run something when opened
PROGRAMS = {"pe", "elf", "lnk", "iso"}
# A CD image has its mark in this place instead of at the start
_ISO_MARK = slice(0x8001, 0x8006)

# A message can be written in either of these
WEB_PAGES = {"text/html", "application/xhtml+xml"}

# An attribute like onerror="..." runs code
_HANDLER = rb"<[^<>]*[\s\"']on\w+\s*=|<\w+/on\w+\s*="
# Facts for the mail program about an order or a flight. Nothing in there runs.
_FACTS = re.compile(rb"<script type=[\"']application/ld\+json[\"']\s*>", re.I)
_ACTIVE_PAGE = re.compile(rb"<script|http-equiv\s*=\s*[\"']?refresh|" + _HANDLER, re.I)

# The name of each tag in a drawing
_TAG = re.compile(rb"<([^\s<>/!?]+)")
# The tags that only draw. Everything else, like script, a or form, makes it more than a picture.
_DRAWING_TAGS = set(
    b"svg g defs symbol use switch image path rect circle ellipse line polyline polygon text tspan "
    b"textpath tref title desc style lineargradient radialgradient meshgradient meshrow meshpatch "
    b"stop pattern clippath mask marker filter view solidcolor "
    # notes that drawing programs leave for themselves
    b"metadata rdf work format type creator agent rights license permits requires prohibits date "
    b"source language subject bag li description namedview grid guide page path-effect perspective "
    b"xmpmeta publisher flowroot flowregion flowpara flowspan".split()
)
_LINK = re.compile(rb"href[\s\"'=]*([^\s\"'>]{0,20})", re.I)
# Also a list of default attributes and a style sheet, which can both add code later
_CODE_IN_DRAWING = re.compile(rb"[\s\"']on\w+\s*=|<!attlist|<\?xml-stylesheet", re.I)
# Bytes that don't belong in a text file and can split a tag's name
_ODD_BYTES = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# These write every tag the normal way
_CLEAR_ENCODINGS = {b"utf-8", b"us-ascii", b"iso-8859-1", b"windows-1252"}
_ENCODING = re.compile(rb"encoding[\s\"'=]*([\w-]+)", re.I)
# A short name for a web address, which drawing programs put at the top of the file
_ADDRESS_NAME = re.compile(rb"<!entity\s+[\w.-]+\s+[\"']https?://[^\"'<>&]*[\"']\s*>", re.I)

# File types that are a risk by themselves -> the ending a mail program would give them
_RISKY_TYPES = {
    "application/hta": "hta",
    "application/bat": "bat",
    "application/x-bat": "bat",
    "text/x-bat": "bat",
    "text/x-msdos-batch": "bat",
    "application/x-powershell": "ps1",
    "text/x-powershell": "ps1",
    "application/x-vbs": "vbs",
    "application/x-vbscript": "vbs",
    "text/vbs": "vbs",
    "text/x-vbscript": "vbs",
    "application/x-cd-image": "iso",
    "application/java-archive": "jar",
    "application/javascript": "js",
    "application/x-javascript": "js",
    "application/ecmascript": "js",
    "text/ecmascript": "js",
    "text/javascript": "js",
    "text/vbscript": "vbs",
    "application/x-dosexec": "exe",
    "application/x-msdos-program": "exe",
    "application/x-msdownload": "exe",
    "application/vnd.microsoft.portable-executable": "exe",
    "application/x-msi": "msi",
    "application/x-ms-shortcut": "lnk",
    "application/x-ms-application": "application",
    "application/x-iso9660-image": "iso",
    "application/x-apple-diskimage": "dmg",
    "application/xhtml+xml": "xhtml",
    "image/svg+xml": "svg",
    "text/html": "html",
    "application/vnd.ms-word.document.macroenabled.12": "docm",
    "application/vnd.ms-excel.sheet.macroenabled.12": "xlsm",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12": "pptm",
}


def sniff(data: bytes) -> str | None:
    """What a file really is, whatever its name says."""
    # look for a CD image first, because it can start with any other mark
    if data[_ISO_MARK] in (b"CD001", b"BEA01"):
        return "iso"
    return next((kind for magic, kind in _MAGIC if data.startswith(magic)), None)


def risky_ending(content_type: str) -> str | None:
    """The file ending for a declared type that can do harm, or None for the others."""
    return _RISKY_TYPES.get(content_type.lower())


def runs_something(page: bytes) -> bool:
    """True if a web page has a script in it or jumps to another page."""
    return bool(_ACTIVE_PAGE.search(_FACTS.sub(b"", page)))


def _is_plain_drawing(svg: bytes) -> bool:
    """True if an SVG only draws. Anything unclear counts as not plain."""
    svg = svg.removeprefix(b"\xef\xbb\xbf")  # a mark some programs put in front of a text file
    encoding = _ENCODING.search(svg.partition(b"?>")[0]) if svg.lstrip()[:5] == b"<?xml" else None
    # other encodings can hide a tag from the checks below
    if (encoding and encoding.group(1).lower() not in _CLEAR_ENCODINGS) or _ODD_BYTES.search(svg):
        return False
    if svg.lower().count(b"<!entity") != len(_ADDRESS_NAME.findall(svg)):
        return False
    # svg:path is the same tag as path
    tags = [tag.lower().rsplit(b":", 1)[-1] for tag in _TAG.findall(svg)]
    # the first tag decides if a browser opens it as a drawing or as a web page
    if not tags or tags[0] != b"svg":
        return False
    # tags for effects, like feGaussianBlur, start with "fe"
    if any(tag not in _DRAWING_TAGS and not tag.startswith(b"fe") for tag in tags):
        return False
    # links to a part of the drawing itself or to a picture inside it are fine
    for link in _LINK.findall(svg):
        target = link.lower()
        if (target and not target.startswith((b"#", b"data:image/"))) or b"svg" in target:
            return False
    return not _CODE_IN_DRAWING.search(svg)


def is_unnamed_file(content_type: str, data: bytes, inline_id: str | None = None) -> bool:
    """True if a part with no file name is a file, and not a piece of the message itself.

    The inline id is how the message shows a picture inside its text.
    """
    if content_type.startswith(("multipart/", "message/")):
        return False  # a broken message, and its words are private
    if content_type == "image/svg+xml" and inline_id:
        return not _is_plain_drawing(data)
    # text parts are other versions of the message or invites, and image parts are pictures shown
    # inside it, unless the type or the content says something else
    if content_type.startswith(("text/", "image/")) or content_type in WEB_PAGES:
        if content_type not in WEB_PAGES and risky_ending(content_type):
            return True
        # real text has no zero bytes, so a note that starts with MZ isn't taken for a program
        kind = sniff(data) if b"\x00" in data else None
        return kind is not None and kind not in PICTURES
    return True
