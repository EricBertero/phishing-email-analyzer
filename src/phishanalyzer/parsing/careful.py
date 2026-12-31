"""Code Created by: Eric Bertero

[2026-12-31]
* careful.py
* Reads the headers of an email without letting a strange one freeze or crash the app.

Python's normal way to read a header gets very slow, and uses a lot of memory, when the header is
long and written in an odd way. So long headers are read here in a simpler way that always takes
about as long as the header is. Nothing is cut off, because a scammer could hide text there.
"""

from __future__ import annotations

import binascii
import codecs
import re
from dataclasses import dataclass, field
from email.policy import EmailPolicy
from email.utils import getaddresses
from typing import Any

# Headers up to this many characters are read the normal way
MAX_NORMAL = 1_000
# and only until this many characters were read that way in one email
MAX_NORMAL_TOTAL = 60_000

# These hold names and addresses
_ADDRESSES = {
    "from",
    "to",
    "cc",
    "bcc",
    "sender",
    "reply-to",
    "resent-from",
    "resent-to",
    "resent-cc",
    "resent-bcc",
    "resent-sender",
}
# These start with one word, and more settings can follow after a ";"
_SETTINGS = {"content-type", "content-disposition", "content-transfer-encoding"}
# Text that's packed because it has special letters: =?utf-8?q?Caf=C3=A9?=
_PACKED = re.compile(r"=\?([^?\s]{1,75})\?([bq])\?([^?]*)\?=", re.I)
# "base64", or "text/html" where spaces around the "/" are allowed
_FIRST_WORD = re.compile(r"[^\s;,/=]+(?: ?/ ?[^\s;,/=]+)?")
# What matters when looking for notes in round brackets
_MARKS = re.compile(r'\\.|["()]', re.S)
_ADDRESS = re.compile(r"[^\s<>@,;:\"()\[\]]{1,64}@[^\s<>@,;:\"()]{1,255}")
# Python knows these, but no mail program uses them and the first two take forever on a long text
_NOT_FOR_MAIL = {"punycode", "idna", "unicode_escape", "raw_unicode_escape", "undefined"}


def safe_charset(name: str | None) -> str:
    """The name of an alphabet that Python can read quickly, or utf-8 when it's a strange one."""
    try:
        known = codecs.lookup(name or "utf-8").name.replace("-", "_")
    except (LookupError, ValueError):  # a name can hold characters that aren't allowed
        return "utf-8"
    return "utf-8" if known in _NOT_FOR_MAIL else str(name or "utf-8")


@dataclass
class _Notes:
    """What to remember while reading one email."""

    # what was read before, because the library asks for the same header again and again
    known: dict[tuple[str, str], Any] = field(default_factory=dict)
    # how many characters were read the normal way
    used: int = 0


class CarefulPolicy(EmailPolicy):
    """Tells Python's email library how to read headers. Make a new one for every email."""

    # a policy can't be changed after it's made, but what it holds can
    notes: _Notes = _Notes()

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**{"notes": _Notes(), **kwargs})

    def header_fetch_parse(self, name: str, value: str) -> Any:
        if hasattr(value, "name"):  # it was read already
            return value
        key = (name.lower(), value)
        if key not in self.notes.known:
            self.notes.known[key] = self._read(name, value)
        return self.notes.known[key]

    def _read(self, name: str, value: str) -> Any:
        # The normal way doesn't see "text/html (a note)" as a web page, so nobody would read it
        if name.lower() in _SETTINGS:
            return read_long(name, value)
        if len(value) <= MAX_NORMAL and self.notes.used < MAX_NORMAL_TOTAL:
            self.notes.used += len(value)
            try:
                return super().header_fetch_parse(name, value)
            except Exception:  # hundreds of open brackets are too much for the normal way
                return read_long(name, value)
        return read_long(name, value)


def read_long(name: str, value: str) -> str:
    """The text of a header, read in a simple way that stays fast."""
    # bytes that aren't plain letters are kept in a special way, so turn them into text first
    text = value.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
    text = " ".join(text.split())
    if name.lower() in _ADDRESSES:
        return _addresses(text)
    if name.lower() in _SETTINGS:
        kind = _settings(text)
        # how the content is packed has no settings, and the library wants only the word
        return kind.split(";")[0] if name.lower() == "content-transfer-encoding" else kind
    return unpack(text)


def unpack(text: str) -> str:
    """Turn packed words into normal text. Two of them in a row belong together."""
    out: list[str] = []
    # bytes of the packed words so far, because one letter can be split over two words
    waiting, waiting_charset = bytearray(), ""
    place = 0
    for word in _PACKED.finditer(text):
        between = text[place : word.start()]
        charset = safe_charset(word[1].split("*")[0]).lower()
        data = _bytes_of(word[2], word[3])
        if data is None:  # damaged, so it stays as it is
            continue
        if waiting_charset and (between.strip() or charset != waiting_charset):
            out.append(waiting.decode(waiting_charset, errors="replace"))
            waiting = bytearray()
        if not waiting_charset or between.strip():
            out.append(between)
        waiting += data
        waiting_charset = charset
        place = word.end()
    if waiting_charset:
        out.append(waiting.decode(waiting_charset, errors="replace"))
    out.append(text[place:])
    return "".join(out)


def _bytes_of(kind: str, packed: str) -> bytes | None:
    raw = packed.encode("utf-8")
    try:
        if kind.lower() == "q":
            return binascii.a2b_qp(raw, header=True)
        return binascii.a2b_base64(raw + b"=" * (-len(raw) % 4))
    except binascii.Error:
        return None


def _addresses(text: str) -> str:
    """Names and addresses. Take them apart before unpacking, a name can hide a comma or "<"."""
    try:
        pairs = getaddresses([text])
    except RecursionError:  # thousands of groups inside each other
        pairs = []
    if not any("@" in address for _, address in pairs):
        # the library gives up on strange ones, but a mail program still shows something
        found = _ADDRESS.search(text)
        if not found:
            return unpack(text)
        pairs = [(text[: found.start()].strip(' <"'), found[0])]
    out = []
    for name, address in pairs:
        name = unpack(name).replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'"{name}" <{address}>' if name else address)
    return ", ".join(out)


def _settings(text: str) -> str:
    """One word like "text/html", and then the settings without the notes in brackets."""
    text = _without_notes(text).strip()
    word = _FIRST_WORD.match(text)
    if not word:
        return unpack(text)
    # some mail forgets the ";", then what follows is still a setting
    rest = text[word.end() :].lstrip(" ,;")
    kind = "".join(word[0].split())
    return f"{kind}; {unpack(rest)}" if rest else kind


def _without_notes(text: str) -> str:
    """Leave out everything between round brackets, but not inside quotes."""
    out: list[str] = []
    place = opened = depth = 0
    quoted = False
    for mark in _MARKS.finditer(text):
        if mark[0] == '"' and not depth:
            quoted = not quoted
        elif mark[0] == "(" and not quoted:
            if not depth:
                opened = mark.start()
            depth += 1
        elif mark[0] == ")" and depth:
            depth -= 1
            if not depth:
                out.append(text[place:opened])
                place = mark.end()
    # a bracket that's never closed isn't a note
    out.append(text[place:])
    return " ".join(out)
