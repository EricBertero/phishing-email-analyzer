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

# A drawing that can run code or open a page. Prefixes like svg:script count too.
_ACTIVE_SVG = re.compile(
    rb"<(?:[\w-]+:)?(?:script|foreignobject)|<!entity|\son\w+\s*=|href\s*=\s*[\"']?\s*[^#\"'\s>]",
    re.I,
)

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
    if kind := next((kind for magic, kind in _MAGIC if data.startswith(magic)), None):
        return kind
    return "iso" if data[_ISO_MARK] in (b"CD001", b"BEA01") else None


def risky_ending(content_type: str) -> str | None:
    """The file ending for a declared type that can do harm, or None for the others."""
    return _RISKY_TYPES.get(content_type.lower())


def is_unnamed_file(content_type: str, data: bytes, inline_id: str | None = None) -> bool:
    """True if a part with no file name is a file, and not a piece of the message itself.

    The inline id is how the message shows a picture inside its text.
    """
    if content_type.startswith(("multipart/", "message/")):
        return False  # a broken message, and its words are private
    if content_type == "image/svg+xml" and inline_id:
        return bool(_ACTIVE_SVG.search(data))
    # text parts are other versions of the message or invites, and image parts are pictures shown
    # inside it, unless the type or the content says something else
    if content_type.startswith(("text/", "image/")):
        if content_type != "text/html" and risky_ending(content_type):
            return True
        # real text has no zero bytes, so a note that starts with MZ isn't taken for a program
        kind = sniff(data) if b"\x00" in data else None
        return kind is not None and kind not in PICTURES
    return True
