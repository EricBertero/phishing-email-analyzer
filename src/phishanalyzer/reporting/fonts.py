"""Code Created by: Eric Bertero

[2026-12-27]
* fonts.py
* Finds fonts on this computer for letters the standard PDF fonts don't have.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)

# Tried in this order. The first one covers most alphabets, the rest fill the gaps.
_WINDOWS = (
    "arial.ttf",  # Polish, Russian, Greek, Hebrew, Arabic
    "leelawui.ttf",  # Thai, Khmer
    "seguisym.ttf",  # symbols and emoji
    "msyh.ttc",  # Chinese
    "msgothic.ttc",  # Japanese
    "malgun.ttf",  # Korean
    "Nirmala.ttc",  # Hindi and other languages of India
    "Nirmala.ttf",  # the same on older computers
    "ebrima.ttf",  # African languages
    "tahoma.ttf",
    "simsun.ttc",
)
_MAC = ("Arial.ttf", "Arial Unicode.ttf")
_LINUX = (
    "DejaVuSans.ttf",
    "LiberationSans-Regular.ttf",
    "FreeSans.ttf",
    "FreeSerif.ttf",
    "Loma.ttf",
    "wqy-zenhei.ttc",
    "wqy-microhei.ttc",
    "DroidSansFallbackFull.ttf",
)

# Joiners and direction marks. Arabic, Hindi and emoji really use these.
_JOINERS = "\u200c\u200d\u200e\u200f\u061c"
# Picks the color or plain version of an emoji, so it says nothing by itself
_EMOJI_STYLES = "".join(map(chr, range(0xFE00, 0xFE10)))
# Alphabets where letters change places or shape. The PDF tool draws them one by one,
# so words can look misspelled.
_NEED_SHAPING = ((0x0900, 0x0DFF), (0x0F00, 0x109F), (0x1780, 0x17FF))

# The bold version of a font, for titles
_BOLD = {
    "arial.ttf": "arialbd.ttf",
    "Arial.ttf": "Arial Bold.ttf",
    "DejaVuSans.ttf": "DejaVuSans-Bold.ttf",
}


@dataclass(frozen=True)
class Font:
    path: Path
    bold: Path | None = None


@lru_cache(maxsize=1)
def candidates() -> tuple[Path, ...]:
    """The fonts to try on this computer, only the ones that exist."""
    if sys.platform == "win32":
        names, folders = _WINDOWS, [Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"]
    elif sys.platform == "darwin":
        names, folders = _MAC, [Path("/System/Library/Fonts"), Path("/Library/Fonts")]
    else:
        # Every Linux keeps its fonts in a different subfolder, so look by name
        names, folders = _LINUX, [Path("/usr/share/fonts"), Path("/usr/local/share/fonts")]
    found: dict[str, Path] = {}
    for folder in folders:
        for path in folder.rglob("*.tt[fc]"):
            found.setdefault(path.name.lower(), path)
    return tuple(found[name.lower()] for name in names if name.lower() in found)


@lru_cache(maxsize=16)
def letters_in(path: Path) -> frozenset[int]:
    """Every character this font can draw. Empty if the font can't be read."""
    from reportlab.pdfbase.ttfonts import TTFont

    try:
        return frozenset(TTFont(path.stem, str(path)).face.charToGlyph)
    except Exception as exc:  # a broken font should not cost us the report
        log.warning("can't use the font %s: %s", path.name, type(exc).__name__)
        return frozenset()


def is_standard(char: str) -> bool:
    """True if Helvetica has it, so no extra font is needed."""
    try:
        char.encode("cp1252")
    except UnicodeEncodeError:
        return False
    return True


def _show_hidden(match: re.Match) -> str:
    char = match.group()
    if char in _EMOJI_STYLES:
        return ""
    if char in _JOINERS:
        before = match.string[match.start() - 1 : match.start()]
        after = match.string[match.end() : match.end() + 1]
        # Next to a, b, c or 1, 2, 3 a joiner has no use, so there it's a trick
        if not any(near.isascii() and near.isalnum() for near in (before, after)):
            return char
    return f"[U+{ord(char):04X}]"


# Every character that takes no space on the screen, plus old control codes
_HIDDEN = re.compile(
    "["
    + "".join(
        re.escape(chr(code))
        for code in range(0x7F, sys.maxunicode + 1)
        if unicodedata.category(chr(code)) in ("Cf", "Cc") or chr(code) in _EMOJI_STYLES
    )
    + "]"
)


def show_hidden(text: str) -> str:
    """Make characters you can't see visible, like [U+200B] for a zero width space.

    Scammers put them inside an address to make it look like a real one, or flip the
    reading direction so "exe.pdf" is really "fdp.exe".
    """
    return _HIDDEN.sub(_show_hidden, text)


def with_bold(path: Path, needed: set[str]) -> Font:
    """Add the bold version, but only if it has all the same letters we need."""
    name = _BOLD.get(path.name)
    bold = path.with_name(name) if name else None
    if bold and bold.is_file() and all(ord(char) in letters_in(bold) for char in needed):
        return Font(path, bold)
    return Font(path)


def prepare(text: str) -> tuple[str, list[Font], bool]:
    """Get text ready for the PDF.

    Returns the text, the fonts it needs, and whether some letters won't look right: they
    became a "?" because no font has them, or their alphabet needs shaping.
    """
    text = show_hidden(text)
    left = {char for char in set(text) if not is_standard(char)}
    wrong = any(low <= ord(char) <= high for char in left for low, high in _NEED_SHAPING)
    fonts = []
    for path in candidates():
        if not left:
            break
        found = {char for char in left if ord(char) in letters_in(path)}
        if found:
            fonts.append(with_bold(path, found))
            left -= found
    # None deletes a joiner we can't draw, "?" marks a letter we can't draw
    swap = {ord(char): None if char in _JOINERS else "?" for char in left}
    return text.translate(swap), fonts, wrong or "?" in swap.values()
