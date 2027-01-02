"""Raw RFC 822 bytes -> `Email`. One parser for every provider and for local .eml files."""

from __future__ import annotations

import binascii
import contextlib
import hashlib
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from email import message_from_bytes
from email.errors import MissingHeaderBodySeparatorDefect
from email.message import EmailMessage, Message
from email.utils import parsedate_to_datetime
from pathlib import Path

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


_PACKING = "Content-Transfer-Encoding"
# what never belongs in a part packed with base64
_NOT_PACKED = re.compile(r"[^A-Za-z0-9+/=\s]|\S[ \t]+\S")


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


def _content(part: EmailMessage) -> bytes:
    """What's in a part, unpacked."""
    body = part._payload  # type: ignore[attr-defined]
    data = part.get_payload(decode=True) or b""
    if isinstance(body, str) and str(part.get(_PACKING, "")).lower() == "base64":
        # One letter too many and the library gives up, so we get the text back as it was. Mail
        # programs just leave that letter out. With other characters in there it's most likely
        # readable text, so that stays as it is.
        gave_up = data == b"".join(body.encode("ascii", "surrogateescape").splitlines())
        if gave_up and not _NOT_PACKED.search(body):
            # "=" is the end, and the letters behind it would change the file
            letters = "".join(body.split("=", 1)[0].split())
            letters = letters[: len(letters) - (len(letters) % 4 == 1)]
            return binascii.a2b_base64(letters + "=" * (-len(letters) % 4))
    return data


def _decode_text(part: EmailMessage) -> str:
    # The library can do this too, but it takes minutes with a few strange charsets
    payload = _content(part)
    try:
        text = payload.decode(safe_charset(part.get_content_charset()), errors="replace")
    except (LookupError, ValueError):  # some charsets fail even with errors="replace"
        text = payload.decode("utf-8", errors="replace")
    return _savable(text)


# how often to split a message inside a message by hand
MAX_SPLITS = 5


def _split_by_body(body: str) -> EmailMessage | None:
    """Split a message whose header gives the wrong line between its parts."""
    # the first line that starts with "--" is most likely the one
    lines = (line[0].rstrip()[2:] for line in re.finditer(r"^--[^\r\n]+", body, re.M))
    line = next((line for line in lines if 0 < len(line) <= 200), None)
    if line is None:
        return None
    body = re.sub(rf"^--{re.escape(line)}(--)?[ \t]*(?=\r?$)", r"--next-part\1", body, flags=re.M)
    head = b"Content-Type: multipart/mixed; boundary=next-part\r\n\r\n"
    raw = head + body.encode("ascii", errors="surrogateescape")
    split = message_from_bytes(raw, policy=CarefulPolicy())
    return split if split.is_multipart() else None  # type: ignore[return-value]


# mail programs don't agree on these characters in the line between two parts
_LOOSE = re.compile(r"[\s\x00-\x1f\x7f'\"\\]+")
# a header that says what kind of part it is, with or without a space in front of the ":"
_KIND_HEADER = re.compile(r"^content-[a-z-]+[ \t]*:", re.I | re.M)


def _is_odd(part: EmailMessage) -> bool:
    """True when mail programs don't agree on what kind of part this is."""
    for name in ("Content-Type", "Content-Disposition", _PACKING):
        # with two that differ, some use the first one and some the last one
        found = part.get_all(name, [])
        if len({(str(h).lower(), str(getattr(h, "readings", ""))) for h in found}) > 1:
            return True
    body = part._payload  # type: ignore[attr-defined]
    packing = str(part.get(_PACKING, "")).lower()
    if any(isinstance(defect, MissingHeaderBodySeparatorDefect) for defect in part.defects):
        # The library stops at the first header it can't read, and the rest becomes text. Others
        # only skip that one, so look if there's more until the first empty line.
        late = re.sub(r"\r\n?", "\n", body if isinstance(body, str) else part.preamble or "")
        if _KIND_HEADER.search(late.split("\n\n", 1)[0]):
            return True
    if isinstance(body, str):
        # "=" is the end of packed text, but some programs go on behind it
        end = body.find("=")
        behind = end >= 0 and re.search(r"[A-Za-z0-9+/]", body[end:])
        return packing == "base64" and bool(behind or _NOT_PACKED.search(body))
    # An email inside an email shouldn't be packed. The library doesn't unpack it, some others do.
    return part.get_content_maintype() == "message" and packing in ("base64", "quoted-printable")


def _find_skipped_parts(msg: EmailMessage, raw: bytes, email: Email) -> None:
    """Mark an email when another mail program could show parts in it that we didn't get.

    There is one line with "--" in front of every part. With more of those lines than parts, the
    library left something out, for example behind the line that says it was the last part.
    """
    found = re.findall(rb"^--([^\r\n]+)", raw.replace(b"\r", b"\n"), re.M)
    exact = {line.decode("utf-8", errors="replace").rstrip() for line in found}
    exact |= {line.removesuffix("--") for line in exact}
    lines = Counter(_LOOSE.sub("", line.decode("utf-8", errors="replace")) for line in found)
    read: Counter[str] = Counter()
    ways: set[str] = set()
    for part in msg.walk():
        settings = part.get_all("Content-Type", [])
        names = [n for s in settings for n in getattr(s, "readings", {}).get("boundary", [])]
        ways |= {_LOOSE.sub("", name) for name in names}
        email.parts_unclear |= len(names) > 10 or _is_odd(part)
        for header in (*settings, *part.get_all("Content-Disposition", [])):
            email.parts_unclear |= getattr(header, "cut", False)
        if part.get_content_maintype() == "multipart":
            parts = part.get_payload() if part.is_multipart() else []
            line = _LOOSE.sub("", part.get_boundary() or "")
            read[line] += len(parts)
            # a line made of hidden characters only, so there's nothing to count
            email.parts_unclear |= bool(parts) and not line
            # the header gives a second line, and it's in the email too
            others = {_LOOSE.sub("", name) for name in names} - {line, ""}
            email.parts_unclear |= any(lines[name] for name in others)
            # also when only a space or a quote is different
            others = {name.rstrip() for name in names} - {part.get_boundary()}
            email.parts_unclear |= not others.isdisjoint(exact)
    # "--" alone is how many people start their signature
    known = (ways | set(read)) - {""}
    email.parts_unclear |= any(lines[name] > read[name] for name in known)
    # for some programs a line only has to start like the one between the parts
    rest = sorted(set(lines) - known - {f"{name}--" for name in known})
    for name in set(read) - {""}:
        place = bisect_left(rest, name)
        email.parts_unclear |= place < len(rest) and rest[place].startswith(name)


def _has_text(body: str, boundary: str) -> bool:
    """True when there's more in this text than the lines between the parts."""
    line = "--" + _LOOSE.sub("", boundary)
    return any(
        _LOOSE.sub("", text) not in ("", line, f"{line}--") for text in re.split(r"[\r\n]+", body)
    )


def _leaves(msg: EmailMessage, email: Email, tries: int = MAX_SPLITS) -> Iterator[EmailMessage]:
    """Every part of an email that isn't made of other parts."""
    for part in msg.walk():
        if part.is_multipart():
            continue
        # the text as it came in, because the library would decode it with any strange charset
        body = part._payload  # type: ignore[attr-defined]
        if part.get_content_maintype() == "multipart" and isinstance(body, str):
            # an empty one has nothing we could miss
            if _has_text(body, part.get_boundary() or ""):
                email.parts_unclear = True
            if tries and (split := _split_by_body(body)):
                yield from _leaves(split, email, tries - 1)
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
    _find_skipped_parts(msg, raw, email)
    for part in _leaves(msg, email):
        payload = _content(part)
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
