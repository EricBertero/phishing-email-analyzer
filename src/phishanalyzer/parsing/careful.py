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
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.policy import EmailPolicy
from email.utils import getaddresses, parseaddr
from typing import Any
from urllib.parse import unquote_to_bytes

# Headers up to this many characters are read the normal way
MAX_NORMAL = 1_000
# and only until this many characters were read that way in one email
MAX_NORMAL_TOTAL = 60_000

# These hold one address, and these a list of them
_ONE_ADDRESS = {"from", "sender", "reply-to", "resent-from", "resent-sender"}
_LISTS = {"to", "cc", "bcc", "resent-to", "resent-cc", "resent-bcc"}
_ADDRESSES = _ONE_ADDRESS | _LISTS
_KIND = "content-type"
_USE = "content-disposition"
_PACKING = "content-transfer-encoding"

# Text that's packed because it has special letters: =?utf-8?q?Caf=C3=A9?=
_PACKED = re.compile(r"=\?([^?\s]{1,75})\?([bq])\?([^?]*)\?=", re.I)
# What matters when looking for notes in round brackets and for the end of an address
_MARKS = re.compile(r'\\.|["(),]', re.S)
_NOTE_MARKS = re.compile(r"\\.|[()]", re.S)
# It only starts where a word starts, or a long text without "@" would take minutes
_ADDRESS = re.compile(r"(?<![^\s<>@,;:\"()\[\]])[^\s<>@,;:\"()\[\]]+@[^\s<>@,;:\"()=?]{1,255}")
# The name in front of the "@" can be in quotes, like "ann lee"@shop.example
_WHOLE_ADDRESS = re.compile(
    r"(?:[^\s<>@,;:\"()\[\]]+|\"(?:[^\"\\<>\r\n]|\\[^\r\n])+\")@[^\s<>@,;:\"()=?]{1,255}"
)

# "text/html", where spaces around the "/" are allowed, and "attachment" or "base64"
_KIND_WORD = re.compile(r"""\s*["']?([^\s;,/=\"'()]+)["']?\s*/\s*["']?([^\s;,/=\"'()]+)["']?""")
_WORD = re.compile(r"\s*([^\s;,/=\"()]+)(?!\s*=)(?=[\s;,/\"()]|$)")
# One setting: a name, "=", and a value with or without quotes. It also matches a word without a
# value, so the search never has to go back. A name can hold the wide spaces that Japanese and
# French use, so only a normal space or a tab ends it.
_SETTING = re.compile(
    r"""([^ \t;,="()]+)
    (?:[ \t]*=[ \t]*(?:
        "((?:[^"\\]|\\.)*+)
        |((?:
            =\?[^?\s]{1,75}\?[bq]\?[^?]*\?=
            |=(?=[^ \t;,="()*])
            |\([^ \t;,="()*]*\)
            |[^ \t;,="()*]
        )++)
    ))?""",
    re.I | re.S | re.X,
)
_IN_VALUE = re.compile(r"=\s*[^\s;=\"]+$")
# A long value can be split in numbered pieces, and "*" at the end means it's packed with "%"
_PIECE = re.compile(r"([^*]+)(?:\*0*(\d{1,9}))?(\*)?", re.S)
# the number of a piece, if it's packed with "%", and its text
_Piece = tuple[int | None, bool, str]
# These can be read in more than one way. Mail programs don't agree on it, so keep every way
_KEEP_ALL = {"filename", "name", "boundary"}
MAX_READINGS = 50
# What's written behind a value in quotes, without the spaces in front
MAX_BEHIND = 200
_BEHIND = re.compile(rf'[ \t]*+((?:"[^"]{{0,{MAX_BEHIND}}}"|[^;]){{0,{MAX_BEHIND}}}+)')
# the start of a value, up to the first character that isn't allowed without quotes
_SHORT = re.compile(r"[^\s;,()<>@:\\\"/\[\]?=]+")
# a name that ends like a file, such as ".exe"
_ENDING = re.compile(r"\.\w+$")
# Python knows these, but no mail program uses them and the first two take forever on a long text
_NOT_FOR_MAIL = {"punycode", "idna", "unicode_escape", "raw_unicode_escape", "undefined"}


def safe_charset(name: str | None) -> str:
    """The name of an alphabet that Python can read quickly, or utf-8 when it's a strange one."""
    try:
        found = codecs.lookup(name or "utf-8")
    except (LookupError, ValueError):  # a name can hold characters that aren't allowed
        return "utf-8"
    # Python calls some things an alphabet that aren't one, like "hex" and "zip"
    real = getattr(found, "_is_text_encoding", True)
    if not real or found.name.replace("-", "_") in _NOT_FOR_MAIL:
        return "utf-8"
    return str(name or "utf-8")


def _to_text(data: bytes, charset: str) -> str:
    try:
        return data.decode(safe_charset(charset), errors="replace")
    except (LookupError, ValueError):  # a few fail even with errors="replace"
        return data.decode("utf-8", errors="replace")


def first_address(text: str | None) -> tuple[str, str]:
    """The name and address in a header, both empty when it's too strange to tell."""
    try:
        return parseaddr(text or "")
    except RecursionError:  # thousands of groups inside each other
        return "", ""


def all_addresses(texts: list[str]) -> list[str]:
    try:
        return [address for _, address in getaddresses(texts) if address]
    except RecursionError:
        return []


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
        # The normal way misses file names, and doesn't see "text/html (a note)" as a web page
        if name.lower() in (_KIND, _USE, _PACKING):
            return read_long(name, value)
        # Python 3.12 shows only the first address of a sender that has two. Newer versions don't.
        if name.lower() in _ADDRESSES:
            return read_long(name, value)
        if len(value) > MAX_NORMAL or self.notes.used >= MAX_NORMAL_TOTAL:
            return read_long(name, value)
        self.notes.used += len(value)
        try:
            return super().header_fetch_parse(name, value)
        except Exception:  # hundreds of open brackets are too much for the normal way
            return read_long(name, value)


class Settings(str):
    """A header like "text/html; charset=utf-8", and all the ways to read some of its values."""

    readings: dict[str, list[str]]
    # True when there were too many ways, or one was too long, to keep everything
    cut: bool = False


def read_long(name: str, value: str) -> str:
    """The text of a header, read in a simple way that stays fast."""
    # bytes that aren't plain letters are kept in a special way, so turn them into text first
    text = value.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
    # a long header goes on in the next line
    text = re.sub(r"[\r\n]+", "", text)
    name = name.lower()
    if name in _ONE_ADDRESS:
        return _one_address(text)
    if name in _LISTS:
        return _list_of_addresses(text)
    if name in (_KIND, _USE):
        return _settings(text, _KIND_WORD if name == _KIND else _WORD)
    if name == _PACKING:
        word = re.match(r"[^\s;,/=\"()]*", _without_notes(text).strip())
        return word[0] if word else ""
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
            out.append(_to_text(waiting, waiting_charset))
            waiting = bytearray()
        if not waiting_charset or between.strip():
            out.append(between)
        waiting += data
        waiting_charset = charset
        place = word.end()
    if waiting_charset:
        out.append(_to_text(waiting, waiting_charset))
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


# ---------------------------------------------------------------------- addresses
# Two characters that never belong in a header. They go around the number of a packed word.
_START, _END = "\ue000", "\ue001"
_NUMBER = re.compile(f"{_START}([0-9]+){_END}")
# The next piece of a sender: something in quotes, something between < and >, one mark or words
_PIECES = re.compile(r'"((?:[^"\\]|\\.)*)"|<([^<>]*)>|\\.|[^"<>()\\]+|.', re.S)
# The start of an address in quotes it doesn't need
_QUOTED = re.compile(r'^"([^\s<>@,;:\\"()\[\]]+)"@')
# An "@" that belongs to an address, even one written with spaces. "Ann @ Shop" is fine.
_LEFTOVER = re.compile(rf"@\s*(?:[^\s@]+\s*)?[.\u3002\uff0e\uff61{_START}]")
# Very old mail has a list of servers in front of the address: <@a.example,@b.example:ann@c.example>
_SERVERS = re.compile(r"^@[^\s@:,]+(?:\s*,\s*@[^\s@:,]+)*\s*:\s*")


def _quoted(name: str) -> str:
    # The name is unpacked last, because it can hide a comma or a "<"
    name = " ".join(unpack(name).split()).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{name}"' if name else ""


def _written(name: str, address: str) -> str:
    name = _quoted(name)
    return f"{name} <{address}>" if name else address


def _one_address(text: str) -> str:
    text, packed = _swap(text)
    name, address = _find_address(text, packed)
    written = _written(_swap_back(name, packed), address)
    # The text is read once more later on, and that has to give the same address
    if not address or first_address(written)[1] != address:
        # Nobody can tell who sent it. The whole line becomes the name, so the checks still see
        # it, and the quotes around a name make sure nothing in there is taken for the sender.
        whole = _quoted(_swap_back(text, packed))
        return f"{whole} <>" if whole else ""
    return written


def _list_of_addresses(text: str) -> str:
    text, packed = _swap(text)
    out = []
    # One strange address must not hide the others, so go through them one by one
    for part in _parts(text):
        name, address = _find_address(part, packed)
        if address:
            out.append(_written(_swap_back(name, packed), address))
        else:
            found = [_unpack_address(match, packed) for match in _ADDRESS.findall(part)]
            out += [address for address in found if address]
    if out:
        return ", ".join(out)
    shown = unpack(_swap_back(text, packed))
    return "" if "@" in shown else shown


def _swap(text: str) -> tuple[str, list[str]]:
    """Put a number in place of each packed word, so nothing inside it looks like an address."""
    packed: list[str] = []

    def number(word: re.Match[str]) -> str:
        # Not every mail program unpacks these, and the rest see a real address in there
        if "<" in word[0] or ">" in word[0]:
            return word[0]
        packed.append(word[0])
        return f"{_START}{len(packed) - 1}{_END}"

    # the sender could write the two marks as well, so take those out first
    return _PACKED.sub(number, text.replace(_START, "").replace(_END, "")), packed


def _swap_back(text: str, packed: list[str]) -> str:
    return _NUMBER.sub(lambda number: packed[int(number[1])], text)


def _unpack_address(address: str, packed: list[str]) -> str:
    """Some programs pack a domain like bücher.example. Empty when it's no address anymore."""
    if _START in address:
        address = unpack(_swap_back(address, packed))
    return address if _WHOLE_ADDRESS.fullmatch(address) else ""


def _find_address(text: str, packed: list[str]) -> tuple[str, str]:
    """The name and address in a text from _swap. No address when it's unclear."""
    # "outside" is everything that isn't in brackets, and "bare" is that without what's in quotes
    name, outside, bare = [], [], []
    notes, in_brackets = [], []
    place = 0
    while place < len(text):
        if text[place] == "(":
            end = _note_end(text, place)
            notes.append(text[place + 1 : end - 1 if end else None])
            if not end:  # never closed, so what's behind it could be the real sender
                if "@" in notes[-1]:
                    return "", ""
                break
            place = end
            outside.append(" ")
            bare.append(" ")
            continue
        piece = _PIECES.match(text, place)
        assert piece  # it always takes at least one character
        place = piece.end()
        if piece[2] is not None:
            in_brackets.append(piece[2])
            name.append(" ")
            bare.append(" ")
            continue
        quoted = piece[1] is not None
        name.append(re.sub(r"\\(.)", r"\1", piece[1], flags=re.S) if quoted else piece[0])
        outside.append(piece[0])
        bare.append('""' if quoted else piece[0])

    if in_brackets:
        choices = {_SERVERS.sub("", _without_notes(inside).strip()) for inside in in_brackets}
        # People also write "ann@shop.example <ann@shop.example>"
        choices |= {match[0].strip("'") for match in _ADDRESS.finditer("".join(bare))}
        rest = _ADDRESS.sub(" ", "".join(bare))
    else:
        choices = {"".join(outside).strip(" \t,;")}
        rest = ""
    # With two different addresses one of them is probably fake, so leave it unclear
    if len({choice.lower() for choice in choices}) != 1 or _LEFTOVER.search(rest):
        return "", ""
    # "ann.lee"@shop.example is the same as ann.lee@shop.example
    address = _QUOTED.sub(r"\1@", choices.pop())
    if not _WHOLE_ADDRESS.fullmatch(address):
        return "", ""
    note = " ".join(notes)
    shown = "".join(name).strip(" \t,;") if in_brackets else ""
    if shown and note.strip():
        note = f" ({note})"
    return shown + note, _unpack_address(address, packed)


def _note_end(text: str, place: int) -> int | None:
    """Where the note that starts here ends. Notes can have other notes inside."""
    depth = 0
    for mark in _NOTE_MARKS.finditer(text, place):
        depth += {"(": 1, ")": -1}.get(mark[0], 0)
        if not depth:
            return mark.end()
    return None


def _parts(text: str) -> Iterator[str]:
    """Split a list at the commas that aren't in quotes or brackets."""
    place = depth = 0
    quoted = False
    for mark in _MARKS.finditer(text):
        if mark[0] == '"' and not depth:
            quoted = not quoted
        elif quoted:
            continue
        elif mark[0] == "(":
            depth += 1
        elif mark[0] == ")":
            depth = max(depth - 1, 0)
        elif mark[0] == "," and not depth:
            yield text[place : mark.start()]
            place = mark.end()
    yield text[place:]


# ---------------------------------------------------------------------- settings
def _settings(text: str, first: re.Pattern[str]) -> Settings:
    """Write a header like "text/html; charset=utf-8" down again in the cleanest way."""
    text = _without_notes(text).strip()
    if packed := _PACKED.match(text):
        text = unpack(packed[0]) + text[packed.end() :]
    word = first.match(text)
    kind = "/".join(word.groups()) if word else ""
    pieces: dict[str, list[_Piece]] = {}
    readings: dict[str, list[str]] = {name: [] for name in _KEEP_ALL}
    behind: dict[str, list[str]] = {name: [] for name in _KEEP_ALL}
    cut = False
    for setting in _SETTING.finditer(text, word.end() if word else 0):
        name, quoted, plain = setting.groups()
        piece = _PIECE.fullmatch(name)
        if (quoted is None and plain is None) or not piece:
            continue
        key = piece[1].lower()
        is_packed = bool(piece[3])
        if quoted is not None:
            value = re.sub(r"\\(.)", r"\1", quoted, flags=re.S)
            end = setting.end(2)
            if key not in _KEEP_ALL:
                pass
            elif text[end : end + 1] == '"':
                # some programs go on behind the quotes, so "a.txt" .exe can be a program
                rest = _BEHIND.match(text, end + 1) if len(behind[key]) < MAX_READINGS else None
                cut |= rest is None or len(rest[1]) >= MAX_BEHIND
                if rest and rest[1]:
                    more = rest[1].replace('"', "")
                    behind[key].append(value + more)
                    # Some stop there at the first odd character. That can be a part of an honest
                    # name with quotes in it, so it only counts as unclear.
                    short = _SHORT.match(more)
                    other = value + short[0] if short else value
                    if key == "boundary":  # this one is compared with the lines in the email
                        behind[key].append(other)
                    else:
                        cut |= other not in (value, value + more) and bool(_ENDING.search(other))
                    # a quote that's closed too far away to read it
                    cut |= rest[1].count('"') % 2 == 1 and text.find('"', rest.end()) >= 0
            elif not readings[key]:
                # the quote is never closed, so the name can also end at the next ";"
                readings[key].append(value.split(";")[0].strip())
        elif is_packed or key == "boundary":  # there a "'" has a meaning of its own
            value = plain
        else:
            value = plain.strip("'")
            # without quotes it can also go on until the next ";", like "my bill.exe"
            cut |= key in _KEEP_ALL and len(readings[key]) >= MAX_READINGS
            if key in _KEEP_ALL and len(readings[key]) < MAX_READINGS:
                start = setting.start(3)
                longer = text[start : start + MAX_NORMAL].split(";")[0]
                cut |= len(longer) == MAX_NORMAL
                readings[key].append(longer.strip(" \t'"))
        short = _SHORT.match(plain or "") if key in _KEEP_ALL else None
        if short:  # without a limit, or a scammer could use it up before the real one
            # some programs stop at the first odd character, so "bill.exe:x" is "bill.exe" there
            readings[key].append(short[0])
        number = int(piece[2]) if piece[2] else None
        pieces.setdefault(key, []).append((number, is_packed, value))
    out = [kind]
    for name, found in pieces.items():
        # Usually the first one counts. A value in pieces needs the piece with number 0.
        whole = [piece for piece in found if piece[0] is None]
        split = sorted((p for p in found if p[0] is not None), key=lambda piece: piece[0] or 0)
        first_is_split = split and not split[0][0] and found[0][0] is not None
        ways = [split, whole[:1]] if first_is_split or not whole else [whole[:1], split]
        # nobody packs the line between the parts of an email
        finish = str if name == "boundary" else _clean
        value = finish(_put_together(ways[0]))
        if name in _KEEP_ALL:
            cut |= len(whole) > MAX_READINGS
            ways += [[piece] for piece in whole[1:MAX_READINGS]]
            readings[name] += [finish(_put_together(way)) for way in ways if way]
            readings[name] += [finish(way) for way in behind[name]]
        # a "\" at the very end would confuse the library, and no file name ends with one
        value = value.rstrip("\\").replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'{name}="{value}"')
    result = Settings("; ".join(out))
    # each one once, in the same order
    result.cut = cut
    result.readings = {name: list(dict.fromkeys(found)) for name, found in readings.items()}
    return result


def _clean(value: str) -> str:
    # an invisible zero character would hide the ending of a file name
    return unpack(value).replace("\0", "")


def _put_together(pieces: list[_Piece]) -> str:
    """The value of one setting, which can be split in pieces."""
    seen: set[int | None] = set()
    out: list[str] = []
    waiting, charset = bytearray(), "utf-8"
    for number, packed, value in pieces:
        if number in seen:  # the first one counts
            continue
        seen.add(number)
        if packed and not out and not waiting and value.count("'") >= 2:
            charset, _, value = value.split("'", 2)
        if packed:
            waiting += unquote_to_bytes(value)
            continue
        out += [_to_text(waiting, charset), value]
        waiting = bytearray()
    out.append(_to_text(waiting, charset))
    return "".join(out)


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
                # "name=bill(1).pdf" is a name and not a note
                if _IN_VALUE.search(text, max(place, opened - 300), opened):
                    continue
            depth += 1
        elif mark[0] == ")" and depth:
            depth -= 1
            if not depth:
                out.append(text[place:opened])
                place = mark.end()
    # a bracket that's never closed isn't a note
    out.append(text[place:])
    return " ".join(out)
