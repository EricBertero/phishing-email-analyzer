"""Raw RFC 822 bytes -> `Email`. One parser for every provider and for local .eml files."""

from __future__ import annotations

import contextlib
import hashlib
import re
from email import message_from_bytes
from email.message import EmailMessage, Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path

from phishanalyzer.models import Attachment, Email, Url
from phishanalyzer.parsing.careful import CarefulPolicy, safe_charset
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
        items.append((name, " ".join(text.split())))
    return items


def _decode_text(part: EmailMessage) -> str:
    charset = part.get_content_charset()
    try:
        # a few charsets take minutes to undo, and no real mail uses them
        if charset and safe_charset(charset) != charset:
            raise LookupError("strange charset")
        text = part.get_content()
    except Exception:
        # Unknown or lying charset: decode bytes leniently instead of losing the body.
        payload = part.get_payload(decode=True) or b""
        try:
            text = payload.decode(safe_charset(charset), errors="replace")
        except (LookupError, ValueError):  # some charsets fail even with errors="replace"
            text = payload.decode("utf-8", errors="replace")
    # Some charsets give half characters that can't be saved and crash the checks later
    return text.encode("utf-8", errors="replace").decode("utf-8")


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
    return parseaddr(value)[1].strip("<>").lower() or None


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
    display, addr = parseaddr(email.header("From") or "")
    email.from_display = short_name(display) or None
    email.from_addr = addr.lower() or None
    email.reply_to = _addr(email.header("Reply-To"))
    email.return_path = _addr(email.header("Return-Path"))
    email.to = [a.lower() for _, a in getaddresses(email.header_all("To")) if a]
    if date := email.header("Date"):
        with contextlib.suppress(TypeError, ValueError):
            email.date = parsedate_to_datetime(date)

    text_parts, html_parts = [], []
    pictures: list[bytes] = []  # images and PDFs that could hold a QR code
    for part in msg.walk():
        if part.is_multipart():
            continue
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
                    filename=part.get_filename(),
                    content_type=kind,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    data=payload,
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


def parse_file(path: Path) -> Email:
    return parse_message(path.read_bytes())
