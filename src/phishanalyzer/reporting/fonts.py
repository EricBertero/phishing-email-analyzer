"""Code Created by: Eric Bertero

[2026-12-27]
* fonts.py
* Finds fonts on this computer for letters the standard PDF fonts don't have.
"""

from __future__ import annotations

import logging
import os
import sys
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)

# Tried in this order. The first one covers most alphabets, the rest fill the gaps.
_WINDOWS = (
    "arial.ttf",  # Polish, Russian, Greek, Hebrew, Arabic
    "tahoma.ttf",  # Thai
    "seguisym.ttf",  # symbols and emoji
    "msyh.ttc",  # Chinese
    "msgothic.ttc",  # Japanese
    "malgun.ttf",  # Korean
    "simsun.ttc",  # Chinese on older computers
)
_MAC = (
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/Library/Fonts/Arial Unicode.ttf",
)
_LINUX = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
)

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


def candidates() -> list[Path]:
    """The fonts to try on this computer, only the ones that exist."""
    if sys.platform == "win32":
        folder = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        paths = [folder / name for name in _WINDOWS]
    else:
        paths = [Path(name) for name in (_MAC if sys.platform == "darwin" else _LINUX)]
    return [path for path in paths if path.is_file()]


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


def is_invisible(char: str) -> bool:
    """Characters with no shape of their own, like zero width spaces.

    This includes the ones that flip the reading direction. Scammers use those to make
    "exe.pdf" out of "fdp.exe", so the PDF leaves them out and shows the real order.
    """
    return (
        unicodedata.category(char) == "Cf"
        or "\ufe00" <= char <= "\ufe0f"  # picks the color or plain version of an emoji
        or "\x7f" <= char <= "\x9f"  # old control codes
    )


def with_bold(path: Path, needed: set[str]) -> Font:
    """Add the bold version, but only if it has all the same letters we need."""
    name = _BOLD.get(path.name)
    bold = path.with_name(name) if name else None
    if bold and bold.is_file() and all(ord(char) in letters_in(bold) for char in needed):
        return Font(path, bold)
    return Font(path)


def prepare(text: str) -> tuple[str, list[Font], bool]:
    """Get text ready for the PDF.

    Returns the text, the fonts it needs, and whether some characters became a "?"
    because no font on this computer has them.
    """
    special = {char for char in set(text) if ord(char) > 126}
    hidden = {char for char in special if is_invisible(char)}
    left = {char for char in special - hidden if not is_standard(char)}
    fonts = []
    for path in candidates():
        if not left:
            break
        found = {char for char in left if ord(char) in letters_in(path)}
        if found:
            fonts.append(with_bold(path, found))
            left -= found
    # None deletes the character, "?" marks one we can't show
    swap: dict[int, str | None] = {ord(char): None for char in hidden}
    swap.update({ord(char): "?" for char in left})
    return text.translate(swap), fonts, bool(left)
