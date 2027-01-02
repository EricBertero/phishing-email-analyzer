"""Raw RFC 822 bytes -> `Email`. One parser for every provider and for local .eml files."""

from __future__ import annotations

import contextlib
import hashlib
import re
from collections import Counter
from collections.abc import Iterator
from email import message_from_bytes
from email.message import EmailMessage, Message
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import NamedTuple

from phishanalyzer.models import Attachment, Email, Url
from phishanalyzer.parsing.careful import CarefulPolicy, all_addresses, first_address, safe_charset
from phishanalyzer.parsing.filetype import WEB_PAGES, is_unnamed_file, runs_something
from phishanalyzer.parsing.forwarded import parse_forwarded, short_name
from phishanalyzer.parsing.inside import MAX_LINKS, FileReader
from phishanalyzer.parsing.qr import QrReader, as_link, can_hold_qr
from phishanalyzer.parsing.received import origin_hop, parse_received
from phishanalyzer.parsing.urls import add_hidden_urls, extract_urls, html_to_text, images_in_html
from phishanalyzer.parsing.wrappers import unwrap

# Mail servers and filters write these in plain text
_FROM_SERVERS = re.compile(
    r"received|received-spf|authentication-results|arc-.*|x-(?:spam|forefront|microsoft|ms)-.*",
    re.I,
)
# control characters and unusual spaces, but not the ones that fold a long header
_ODD = re.compile(r"[^\S \t\r\n]|[\x00-\x08\x0e-\x1f\x7f]")


def _as_written(value: str) -> str:
    """The text of a header a server wrote, without decoding anything in it."""
    text = value.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
    return _ODD.sub("?", text)


def _savable(text: str) -> str:
    """Some charsets give half characters, which can't be saved and crash everything later."""
    # Not a "?", because the checks have to see that there's something odd in an address
    return re.sub("[\ud800-\udfff]", "\ufffd", text)


def _header_items(msg: Message) -> list[tuple[str, str]]:
    items = []
    for name, value in msg.raw_items():
        try:
            if _FROM_SERVERS.fullmatch(name):
                items.append((name, " ".join(_as_written(value).split())))
                continue
            text = str(msg.policy.header_fetch_parse(name, value))
        except Exception:  # malformed header: keep the raw text rather than dropping it
            text = str(value)
        items.append((name, _savable(" ".join(text.split()))))
    return items


def _decode_text(part: EmailMessage) -> str:
    # The library can do this too, but it takes minutes with a few strange charsets
    payload = part.get_payload(decode=True) or b""
    try:
        text = payload.decode(safe_charset(part.get_content_charset()), errors="replace")
    except (LookupError, ValueError):  # some charsets fail even with errors="replace"
        text = payload.decode("utf-8", errors="replace")
    return _savable(text)


# how often to split a message inside a message by hand
MAX_SPLITS = 5


def _split_at(body: str, line: str, last: str) -> EmailMessage | None:
    """Split a text at every "--" + line. The ones with "--" behind them become "--" + last."""
    odd = re.compile(rf"^--{re.escape(line)}(--)?[ \t]*(?=\r?$)", re.M)
    body = odd.sub(lambda found: f"--{last}" if found[1] else "--next-part", body)
    head = b"Content-Type: multipart/mixed; boundary=next-part\r\n\r\n"
    raw = head + body.encode("ascii", errors="surrogateescape")
    split = message_from_bytes(raw, policy=CarefulPolicy())
    return split if split.is_multipart() else None  # type: ignore[return-value]


def _split_by_body(body: str) -> EmailMessage | None:
    """Split a message whose header gives the wrong line between its parts."""
    # the first line that starts with "--" is most likely the one
    lines = (line[0].rstrip()[2:] for line in re.finditer(r"^--[^\r\n]+", body, re.M))
    line = next((line for line in lines if 0 < len(line) <= 200), None)
    return _split_at(body, line, "next-part--") if line is not None else None


def _parts_after_the_end(part: EmailMessage) -> EmailMessage | None:
    """More parts behind the line that says it was the last one. The library skips those."""
    line, rest = (part.get_boundary() or "").rstrip(), part.epilogue or ""
    if not line or not re.search(rf"^--{re.escape(line)}[ \t]*\r?$", rest, re.M):
        return None
    # There can be many sets of parts, so none of them may end the reading again
    return _split_at(rest, line, "next-part")


class _Lines(NamedTuple):
    """Every line in an email that could be the line between two parts, without the "--"."""

    all: set[str]
    # the ones that are also in there with other spaces around them
    unclear: set[str]


def _lines_between_parts(raw: bytes) -> _Lines:
    found = re.findall(rb"^--([^\r\n]+)", raw.replace(b"\r", b"\n"), re.M)
    lines = {line.decode("utf-8", errors="replace").rstrip() for line in found}
    lines |= {line.removesuffix("--").rstrip() for line in lines}
    times = Counter(line.strip() for line in lines)
    return _Lines(lines, {line for line, count in times.items() if count > 1})


def _leaves(
    msg: EmailMessage, email: Email, lines: _Lines, tries: int = MAX_SPLITS
) -> Iterator[EmailMessage]:
    """Every part of an email that isn't made of other parts."""
    for part in msg.walk():
        if part.is_multipart():
            # When the header can be read in two ways, and both lines are in the email, another
            # mail program can show other parts than we see
            ways = getattr(part.get("Content-Type"), "readings", {}).get("boundary", [])
            others = {way.rstrip() for way in ways} - {part.get_boundary()}
            email.parts_unclear |= len(ways) > 10 or not others.isdisjoint(lines.all)
            # Some programs also see "-- line" and "--line" as the same, and some don't
            email.parts_unclear |= (part.get_boundary() or "").strip() in lines.unclear
            if more := _parts_after_the_end(part):
                if tries:
                    yield from _leaves(more, email, lines, tries - 1)
                else:
                    email.parts_unclear = True
            continue
        # the text as it came in, because the library would decode it with any strange charset
        body = part._payload  # type: ignore[attr-defined]
        if part.get_content_maintype() == "multipart" and isinstance(body, str):
            # an empty one has nothing we could miss
            line = re.escape((part.get_boundary() or "").strip())
            if re.sub(rf"^--[ \t]*{line}(?:--)?[ \t]*\r?$", "", body, flags=re.M).strip():
                email.parts_unclear = True
            if tries and (split := _split_by_body(body)):
                yield from _leaves(split, email, lines, tries - 1)
                if tries < MAX_SPLITS:  # the text of the outer one already has this in it
                    continue
        # the whole text gets checked too, because we could have split it at the wrong line
        yield part


def _file_name(part: EmailMessage) -> str | None:
    name = part.get_filename()
    return _savable(name) if name else None


def _other_names(part: EmailMessage) -> list[str]:
    """All the names a mail program could show for a file, except the one we use."""
    names: list[str] = []
    for header in ("Content-Disposition", "Content-Type"):
        readings = getattr(part.get(header), "readings", {})
        names += readings.get("filename", []) + readings.get("name", [])
    names = [_savable(name) for name in names]
    return [name for name in dict.fromkeys(names) if name and name != _file_name(part)]


def _is_attachment(part: EmailMessage, data: bytes) -> bool:
    if part.is_multipart():
        return False
    if part.get_content_disposition() == "attachment" or part.get_filename():
        return True
    # mail programs also show a file when the email forgot to give it a name
    return is_unnamed_file(part.get_content_type(), data, part.get("Content-ID"))


def _addr(value: str | None) -> str | None:
    if not value:
        return None
    return first_address(value)[1].strip("<>").lower() or None


def _read_qr_codes(email: Email, pictures: list[bytes]) -> None:
    """Save the text of each QR code, and add its link so every link check sees it."""
    reader = QrReader()
    for data in pictures:
        reader.read(data)
    email.qr_codes = reader.texts
    email.qr_skipped = reader.skipped
    known = {u.url for u in email.urls}
    for text in reader.texts:
        link = unwrap(as_link(text) or "")
        if link and link not in known:
            known.add(link)
            email.urls.append(Url(url=link, source="qr"))


def _look_in_files(email: Email) -> None:
    """Look inside the attachments, and add their links so every link check sees them too."""
    reader = FileReader()
    known = {u.url for u in email.urls}
    links: list[Url] = []
    for att in email.attachments:
        att.contents = reader.read(att.data)
        if not att.contents:
            continue
        email.links_skipped |= att.contents.links_skipped
        for text in att.contents.links:
            # "mailto:" and links to another page of the same file aren't web links
            link = unwrap(as_link(text) or "")
            if link and link not in known:
                known.add(link)
                links.append(Url(url=link, source="file"))
    if len(links) > MAX_LINKS:
        email.links_skipped = True
    # These go last. The checks only look at the first links of a long list, and a file full of
    # harmless ones must not push out the links of the message.
    add_hidden_urls(email)
    email.urls += links[:MAX_LINKS]
    add_hidden_urls(email, only="file")


def parse_message(raw: bytes, provider_id: str | None = None) -> Email:
    msg: EmailMessage = message_from_bytes(raw, policy=CarefulPolicy())  # type: ignore[assignment]
    headers = _header_items(msg)
    email = Email(provider_id=provider_id, headers=headers, raw=raw)

    email.message_id = (email.header("Message-ID") or "").strip() or None
    email.subject = email.header("Subject") or ""
    display, addr = first_address(email.header("From"))
    email.from_display = short_name(display) or None
    email.from_addr = addr.lower() or None
    email.reply_to = _addr(email.header("Reply-To"))
    email.return_path = _addr(email.header("Return-Path"))
    email.to = [a.lower() for a in all_addresses(email.header_all("To"))]
    if date := email.header("Date"):
        with contextlib.suppress(TypeError, ValueError):
            email.date = parsedate_to_datetime(date)

    text_parts, html_parts = [], []
    pictures: list[bytes] = []  # images and PDFs that could hold a QR code
    for part in _leaves(msg, email, _lines_between_parts(raw)):
        payload = part.get_payload(decode=True) or b""
        # Images shown inside the message often have no file name, so check every part.
        if can_hold_qr(part.get_content_type(), payload):
            pictures.append(payload)
        kind = part.get_content_type()
        named = part.get_content_disposition() == "attachment" or bool(part.get_filename())
        # Outlook shows a second web page as a file to open, and there its scripts run
        second_page = kind in WEB_PAGES and html_parts and runs_something(payload)
        if _is_attachment(part, payload) or second_page:
            email.attachments.append(
                Attachment(
                    filename=_file_name(part),
                    content_type=kind,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    data=payload,
                    other_names=_other_names(part),
                )
            )
        if named:
            continue
        # A part can be both, so a fake file mark in front of a text doesn't hide the text
        if kind == "text/html":
            html_parts.append(_decode_text(part))
        elif kind in WEB_PAGES:  # XHTML, which Python hands over as bytes
            html_parts.append(payload.decode("utf-8", errors="replace"))
        elif kind == "text/plain" or kind.startswith("multipart/"):  # damaged, but still words
            text_parts.append(_decode_text(part))
    email.text_body = "\n".join(text_parts)
    email.html_body = "\n".join(html_parts)
    email.urls = extract_urls(email.text_body, email.html_body)
    _read_qr_codes(email, pictures + images_in_html(email.html_body))
    # a link can carry another one, like google.com/url?q=https://bad.example
    _look_in_files(email)

    email.received = parse_received(email.header_all("Received"))
    if origin := origin_hop(email.received):
        email.sender_ip = origin.from_ip
        email.sender_rdns = origin.from_rdns

    email.forwarded = parse_forwarded(email.text_body or html_to_text(email.html_body))
    return email


def is_email(email: Email) -> bool:
    """False for a file that has none of the lines every email starts with."""
    known = {"from", "to", "subject", "date", "message-id", "received"}
    return any(name.lower() in known for name, _ in email.headers)


def parse_file(path: Path) -> Email:
    return parse_message(path.read_bytes())
