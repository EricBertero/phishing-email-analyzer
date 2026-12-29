"""Recover the original sender from a forwarded email's body.

Users often forward suspicious mail to themselves or to a security mailbox; the outer
headers then describe the forwarder, and the interesting sender only exists as text.
"""

from __future__ import annotations

import re
import unicodedata
from email.utils import parseaddr

from phishanalyzer.models import ForwardedHeader

# Gmail: "---------- Forwarded message ---------", Outlook: "-----Original Message-----",
# Apple Mail: "Begin forwarded message:", Italian Gmail: "Messaggio inoltrato".
_MARKER = re.compile(
    r"-{2,}\s*(?:Forwarded message|Original Message|Messaggio inoltrato|Messaggio originale)"
    r"\s*-{2,}|Begin forwarded message:|Inizio messaggio inoltrato:",
    re.I,
)
# the longest sender name that gets checked
MAX_NAME = 500
_BLANK = "\u115f\u1160\u2800\u3164\uffa0"
_FIELD = re.compile(r"^\s*[>*]*\s*(From|Da|Subject|Oggetto)\s*:\s*(.+?)\s*$", re.I | re.M)


def short_name(name: str) -> str:
    """The start and the end of a sender name, because a huge one slows down the checks."""
    if len(name) <= MAX_NAME:
        return name
    # Letters that can't be seen go first, or the real name could hide behind hundreds of them.
    # The last ones are blank but count as normal letters.
    seen = (c for c in name if unicodedata.category(c) not in ("Mn", "Cf", "Cc"))
    text = " ".join("".join(" " if c in _BLANK else c for c in seen).split())
    half = MAX_NAME // 2
    return text if len(text) <= MAX_NAME else f"{text[:half]} {text[-half:]}"


def parse_forwarded(text: str) -> ForwardedHeader | None:
    marker = _MARKER.search(text or "")
    if not marker:
        return None
    # The header block is the first handful of lines after the marker.
    block = "\n".join(text[marker.end() :].strip().splitlines()[:10])
    info = ForwardedHeader()
    for name, value in _FIELD.findall(block):
        name = name.lower()
        if name in ("from", "da") and info.from_addr is None:
            display, addr = parseaddr(value.replace("*", ""))
            info.from_display = short_name(display) or None
            info.from_addr = addr.lower() or None
        elif name in ("subject", "oggetto") and info.subject is None:
            info.subject = value
    return info if info.from_addr else None
