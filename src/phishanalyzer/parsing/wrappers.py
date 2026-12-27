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

# A link longer than this is cut before looking inside, so a giant one can't slow the scan down
MAX_LINK = 8_000
# How many links inside one link are kept, enough that decoys can't push out the real one
MAX_INSIDE = 20

SAFE_LINKS = (".safelinks.protection.outlook.com", ".safelinks.protection.office365.us")
PROOFPOINT = {"urldefense.proofpoint.com", "urldefense.com", "urldefense.us"}

# Proofpoint writes how many characters it changed in a row as one of these letters. A means 2.
_RUN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
# the start of http in base64
_BASE64_LINK = re.compile(r"aHR0c[A-Za-z0-9+/_-]{8,}")
# a link, or //site.example right after a =
_LINK = re.compile(r"https?:[/\\]+[^\s&\"'<>]+|(?<==)[/\\]{2}[^\s&\"'<>/\\]+\.[^\s&\"'<>]+", re.I)


def _parameter(url: str, name: str) -> str:
    """One value after the ? of a link, exactly as it's written there."""
    match = re.search(rf"[?&]{name}=([^&#]*)", url)
    return match.group(1) if match else ""


def _from_base64(text: str) -> str:
    """The text behind some base64, or nothing if it's broken."""
    text = text.replace("-", "+").replace("_", "/")
    try:
        # cut to whole groups of 4, the last letters of a link don't matter here
        usable = text[: len(text) // 4 * 4] if len(text) % 4 == 1 else text + "=" * (-len(text) % 4)
        return base64.b64decode(usable).decode("utf-8", errors="replace")
    except ValueError:
        return ""


def _proofpoint_v3(url: str) -> str:
    """Version 3 puts a * where a character was changed and lists the real ones at the end."""
    match = re.search(r"/v3/__(.+?)__;([^!]*)!", url)
    if not match:
        return ""
    changed = iter(_from_base64(match.group(2)))

    def put_back(star: re.Match) -> str:
        # ** and a letter means several in a row
        count = _RUN.index(star.group(1)) + 2 if star.group(1) else 1
        return "".join(next(changed, "\n") for _ in range(count))

    link = re.sub(r"\*(?:\*([A-Za-z0-9_-]))?", put_back, match.group(1))
    # a line break means there weren't enough characters, so this isn't a real one
    return "" if "\n" in link else link


def _original(url: str) -> str:
    """The link that a security product replaced, or nothing if it isn't one of theirs."""
    host = hostname_of_url(url) or ""
    if host.endswith(SAFE_LINKS):
        return unquote(_parameter(url, "url"))
    if host in PROOFPOINT:
        if "/v3/" in url:
            return _proofpoint_v3(url)
        packed = _parameter(url, "u")
        # version 2 uses - for % and _ for /
        return unquote(packed.replace("-", "%").replace("_", "/") if "/v2/" in url else packed)
    if host == "secure-web.cisco.com":
        return unquote(url.rpartition("/")[2])
    if host == "linkprotect.cudasvc.com":
        return unquote(_parameter(url, "a"))
    return ""


def unwrap(url: str) -> str:
    """The original link when a security product rewrote it, otherwise the same link.

    Without this every link in such a mailbox seems to go to Microsoft or Proofpoint.
    """
    # mail that passes through two companies can be wrapped twice
    for _ in range(3):
        original = browser_url(_original(url)) if len(url) <= MAX_LINK else ""
        if not original.lower().startswith(("http://", "https://")) or not hostname_of_url(
            original
        ):
            break
        url = original
    return url


def inner_links(url: str) -> list[str]:
    """Other sites written inside a link, where a redirect could send the reader."""
    host = hostname_of_url(url) or ""
    rest = split_url(url[:MAX_LINK])[1]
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
    for _ in range(3):
        found += [m.group(0) for m in _LINK.finditer(rest)]
        for packed in _BASE64_LINK.findall(rest)[:MAX_INSIDE]:
            found += _LINK.findall(_from_base64(packed))[:1]
        if (plain := unquote(rest)) == rest:
            break
        rest = plain

    links: dict[str, str] = {}
    for link in found:
        site = hostname_of_url(link := browser_url(link))
        # a link back to the same site is normal, like the page to show after a login
        if site and "." in site and site != host:
            links.setdefault(site, link)
        if len(links) == MAX_INSIDE:
            break
    return list(links.values())
