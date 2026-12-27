"""
Code Created by: Eric Bertero

2026-12-27
* wrappers.py
* Finds the real link inside another one: links rewritten by an email security product,
  and links that go through a redirect on a well known site. Nothing is opened.
"""

from __future__ import annotations

import base64
import re
from urllib.parse import unquote

from phishanalyzer.domains import browser_url, hostname_of_url, registrable_domain, split_url

# Only this much of a link is read, so a giant one can't slow the scan down
MAX_LINK = 8_000
# How many links inside one link are kept
MAX_INSIDE = 20
# How many times a link can be packed again and still be read
MAX_PACKED = 5

SAFE_LINKS = (".safelinks.protection.outlook.com", ".safelinks.protection.office365.us")
PROOFPOINT = {"urldefense.proofpoint.com", "urldefense.com", "urldefense.us"}
CISCO = "secure-web.cisco.com"
BARRACUDA = "linkprotect.cudasvc.com"

# "Share this" buttons. They open a window to write a post, they don't send the reader on.
_SHARE = re.compile(
    r"(?:www\.|m\.)?facebook\.com/(?:sharer|share|dialog/share)\b"
    r"|(?:www\.)?(?:twitter|x)\.com/(?:intent|share)\b"
    r"|(?:www\.)?linkedin\.com/(?:sharearticle|sharing|cws/share)\b"
    r"|(?:www\.)?pinterest\.com/pin/create\b"
    r"|(?:api\.whatsapp\.com/send|wa\.me/|t\.me/share\b)",
    re.I,
)

# Proofpoint writes how many characters it changed in a row as one of these letters. A means 2.
_RUN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
# the start of http in base64
_BASE64_LINK = re.compile(r"aHR0c[A-Za-z0-9+/_-]{8,}")
# A link, or //site.example right after a =. The ?= lets a link inside another one be found too
_LINK = re.compile(
    r"(?=(https?:[/\\]+[^\s&\"'<>/\\][^\s&\"'<>]{0,2000}))"
    r"|(?<==)(?=([/\\]{2}[^\s&\"'<>/\\.]{1,63}\.[^\s&\"'<>]{1,2000}))",
    re.I,
)


def is_wrapper(host: str | None) -> bool:
    """True for the sites that security products put in front of a link."""
    host = host or ""
    return host.endswith(SAFE_LINKS) or host in PROOFPOINT or host in (CISCO, BARRACUDA)


def _parameter(query: str, name: str) -> str:
    """One value after the ? of a link, exactly as it's written there."""
    pairs = [pair.partition("=") for pair in query.split("&")]
    values = [value for key, _, value in pairs if unquote(key).lower() == name]
    # a real one has it once. With two of them we can't tell which one the browser gets sent to
    return values[0] if len(values) == 1 else ""


def _from_base64(text: str) -> str:
    """The text behind some base64, or nothing if it's broken."""
    text = text.replace("-", "+").replace("_", "/")
    try:
        # cut to whole groups of 4, the last letters of a link don't matter here
        usable = text[: len(text) // 4 * 4] if len(text) % 4 == 1 else text + "=" * (-len(text) % 4)
        return base64.b64decode(usable).decode("utf-8", errors="replace")
    except ValueError:
        return ""


def _proofpoint_v3(packed: str) -> str:
    """Version 3 puts a * where a character was changed and lists the real ones at the end."""
    link, end, rest = packed.partition("__;")
    letters, mark, _ = rest.partition("!")
    if not end or not mark:
        return ""
    changed = iter(_from_base64(letters))

    def put_back(star: re.Match) -> str:
        # ** and a letter means several in a row
        count = _RUN.index(star.group(1)) + 2 if star.group(1) else 1
        return "".join(next(changed, "\n") for _ in range(count))

    link = re.sub(r"\*(?:\*([A-Za-z0-9_-]))?", put_back, link)
    # a line break means there weren't enough characters, so this isn't a real one
    return "" if "\n" in link else link


def _original(url: str) -> str:
    """The link that a security product replaced, or nothing if it isn't one of theirs."""
    host = hostname_of_url(url)
    if not is_wrapper(host):
        return ""
    whole = split_url(url)[1]
    # version 3 can keep a # of the original link, so read it before that part is dropped
    if host in PROOFPOINT and whole.startswith("/v3/__"):
        return _proofpoint_v3(whole.removeprefix("/v3/__"))
    # a browser never sends the part after the #, so what's in there is only a trick
    path, _, query = whole.partition("#")[0].partition("?")
    if host in PROOFPOINT:
        packed = _parameter(query, "u")
        if path == "/v2/url":
            # version 2 uses - for % and _ for /
            return unquote(packed.replace("-", "%").replace("_", "/"))
        return unquote(packed) if path == "/v1/url" else ""
    if host == CISCO:
        # a code and then the whole link as one piece
        match = re.fullmatch(r"/[^/]+/(https?%3A%2F%2F[^/]+)", path, re.I)
        return unquote(match.group(1)) if match and not query else ""
    return unquote(_parameter(query, "a" if host == BARRACUDA else "url"))


def unwrap(url: str) -> str:
    """The original link when a security product rewrote it, otherwise the same link.

    Without this every link in such a mailbox seems to go to Microsoft or Proofpoint.
    """
    # mail that passes through two companies can be wrapped twice
    for _ in range(3):
        original = browser_url(_original(url)) if len(url) <= MAX_LINK else ""
        is_link = original.lower().startswith(("http://", "https://"))
        if not is_link or not hostname_of_url(original):
            break
        url = original
    return url


def look_inside(url: str) -> tuple[list[str], bool]:
    """Links to other sites written inside a link, where a redirect could send the reader.

    Also says True when there was more than we read.
    """
    host = hostname_of_url(url) or ""
    rest = split_url(url)[1]
    # /share/../l.php opens /l.php, which does send the reader on
    if _SHARE.match(host + rest[:100]) and ".." not in unquote(rest.partition("?")[0]):
        return [], False
    skipped = len(rest) > MAX_LINK
    rest = rest[:MAX_LINK]
    found: list[str] = []
    # Google Translate shows any site under its own name: - stands for a dot and -- for a -
    if host.endswith(".translate.goog"):
        name = host.removesuffix(".translate.goog").replace("--", "\n").replace("-", ".")
        found.append(f"https://{name.replace(chr(10), '-')}{rest}")
    # Google's fast pages leave out the https:
    if (registrable_domain(host) or "").startswith("google.") and (
        match := re.match(r"/amp/(?:s/)?([^/?#]+\.[^/?#]+.*)", rest)
    ):
        found.append(f"https://{match.group(1)}")

    # it can be packed more than once
    for _ in range(MAX_PACKED):
        found += [m.group(1) or m.group(2) for m in _LINK.finditer(rest)]
        for packed in _BASE64_LINK.findall(rest):
            found += [m.group(1) for m in _LINK.finditer(_from_base64(packed)) if m.group(1)][:1]
        if (plain := unquote(rest)) == rest:
            break
        rest = plain
    else:
        # still packed after all that, so say that we didn't see everything
        skipped |= bool(re.search(r"https?%", rest, re.I))

    links: list[str] = []
    # each one once, in the order they were found
    for link in dict.fromkeys(found):
        link = unwrap(browser_url(link))
        # what's left of a Proofpoint link that couldn't be read as one, its own end isn't ours
        link = link.partition("__;")[0]
        site = hostname_of_url(link)
        # a link back to the same site is normal, like the page to show after a login
        if not site or "." not in site or site == host or link in links:
            continue
        if len(links) == MAX_INSIDE:
            return links, True
        links.append(link)
    return links, skipped


def inner_links(url: str) -> list[str]:
    """Only the links from `look_inside`."""
    return look_inside(url)[0]
