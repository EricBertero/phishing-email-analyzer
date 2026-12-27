"""Code Created by: Eric Bertero

2026-12-27
* filetype.py
* Works out what kind of file something is, from its first bytes and its declared type.
"""

from __future__ import annotations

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
)
PICTURES = {"png", "jpeg", "gif"}

# File types that are a risk by themselves -> the ending a mail program would give them
_RISKY_TYPES = {
    "application/hta": "hta",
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
    return next((kind for magic, kind in _MAGIC if data.startswith(magic)), None)


def risky_ending(content_type: str) -> str | None:
    """The file ending for a declared type that can do harm, or None for the others."""
    return _RISKY_TYPES.get(content_type.lower())


def is_unnamed_file(content_type: str, data: bytes) -> bool:
    """True if a part with no file name is a file, and not a piece of the message itself."""
    if content_type in ("text/plain", "text/html"):
        return False
    # text parts are other versions of the message or invites, and image parts are pictures shown
    # inside it, unless the type or the content says something else
    if content_type.startswith(("text/", "image/")):
        kind = sniff(data)
        return bool(risky_ending(content_type)) or (kind is not None and kind not in PICTURES)
    return True
