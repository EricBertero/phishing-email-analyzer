"""Extract URLs from plain-text and HTML bodies."""

from __future__ import annotations

import base64
import contextlib
import re
import warnings
from urllib.parse import urljoin

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, NavigableString, Tag

from phishanalyzer.domains import browser_url
from phishanalyzer.models import Url

# Ported from the hackathon version: http(s)/ftp URLs and bare www. links.
_URL_RE = re.compile(r"((?:https?|ftp)://[^\s/$.?#].[^\s<>\"'\]\[]*|www\.[^\s<>\"'\]\[]+)", re.I)
_TRAILING = ".,;:!?)]}>'\""


def _clean(url: str) -> str:
    # Strip sentence punctuation that the regex swallowed, e.g. "(see https://x.com/a)."
    while url and url[-1] in _TRAILING:
        url = url[:-1]
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def _is_web_url(url: str) -> bool:
    return url.lower().startswith(("http://", "https://", "ftp://", "www."))


def urls_from_text(text: str) -> list[Url]:
    return [Url(url=_clean(m), source="text") for m in _URL_RE.findall(text or "")]


def _parse(html: str) -> BeautifulSoup:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", MarkupResemblesLocatorWarning)
        return BeautifulSoup(html, "html.parser")


def _soup(html: str) -> BeautifulSoup:
    return _strip(_parse(html))


def _strip(soup: BeautifulSoup) -> BeautifulSoup:
    # these parts never show up on screen
    for tag in soup(["style", "script", "head"]):
        tag.decompose()
    return soup


# Tags that start a new line on screen. Text split by any other tag stays one word, so
# `gi<b></b>ft` is read as "gift", the way the reader sees it.
_BLOCKS = {
    "address", "article", "blockquote", "br", "dd", "div", "dl", "dt", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "ol", "p", "pre", "section",
    "table", "td", "th", "tr", "ul",
}  # fmt: skip

# Styles that make text invisible. Hidden letters can split a word to fool the phrase checks.
_HIDDEN = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|%)?\s*(?:;|!|$)", re.I
)


def html_to_text(html: str) -> str:
    """Visible text of an HTML body, whitespace-normalised per line."""
    if not html:
        return ""
    pieces: list[str] = []
    # walk through the page with a to-do list, so the time grows evenly with the size
    todo: list = [_soup(html)]
    while todo:
        node = todo.pop()
        if isinstance(node, Tag):
            if node.has_attr("hidden") or _HIDDEN.search(str(node.get("style") or "")):
                continue
            # a line break goes before and after a block, so add one, the children, and one
            edge = ["\n"] if node.name in _BLOCKS else []
            todo += [*edge, *reversed(node.contents), *edge]
        elif type(node) in (str, NavigableString):  # skips comments
            pieces.append(str(node))
    text = "".join(pieces)
    return "\n".join(line for raw in text.splitlines() if (line := " ".join(raw.split())))


def _link_text(tag: Tag) -> str | None:
    """The words of one link, up to the next link inside it.

    Browsers never put a link in a link. Stopping there also means each word is read once, so
    thousands of links that are never closed stay fast.
    """
    pieces: list[str] = []
    todo = list(reversed(tag.contents))
    while todo:
        node = todo.pop()
        if isinstance(node, Tag):
            if not (node.name in ("a", "area") and node.has_attr("href")):
                todo += reversed(node.contents)
        elif type(node) in (str, NavigableString):  # skips comments
            pieces.append(str(node))
    return " ".join(" ".join(pieces).split())[:1000] or None


def _full_url(href: str, start: str) -> str:
    """The address a click opens, when the page sets the start for all its short links."""
    # with a start of the same kind, https:page means the same as page
    kind = start.split(":", 1)[0]
    if re.match(rf"{kind}:(?![/\\]{{2}})", href, re.I):
        href = href[len(kind) + 1 :]
    # every other address that names its own kind, like mailto:, stays as it is
    elif re.match(r"[a-z][a-z0-9+.-]*:|#|$", href, re.I):
        return href
    with contextlib.suppress(ValueError):  # a broken start address
        return urljoin(start, href.replace("\\", "/"))
    return href


def urls_from_html(html: str) -> list[Url]:
    if not html:
        return []
    soup = _parse(html)
    # the first base tag sets the start, so read it before the head is removed
    base = soup.find("base", href=True)
    start = browser_url(base["href"]) if base else ""
    _strip(soup)
    found: list[Url] = []
    # area is a clickable part of a picture
    for a in soup.find_all(["a", "area"], href=True):
        href = re.sub(r"[\t\r\n]", "", a["href"]).strip()
        if _is_web_url(start):
            href = _full_url(href, start)
        href = browser_url(href)
        if _is_web_url(href):
            found.append(Url(url=_clean(href), display_text=_link_text(a), source="html"))
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        found.append(Url(url=_clean(action) if action else "", source="form"))
    # URLs written out as text (not wrapped in <a>) are still clickable in many clients.
    found.extend(urls_from_text(soup.get_text(" ")))
    return found


def images_in_html(html: str) -> list[bytes]:
    """Images written straight into the HTML as `data:image/...;base64,...`."""
    images = []
    for img in _soup(html).find_all("img", src=True) if "data:image" in html.lower() else []:
        head, _, body = img["src"].partition(",")
        if head.lower().startswith("data:image") and "base64" in head.lower():
            try:
                images.append(base64.b64decode(body))
            except ValueError:  # damaged base64
                continue
    return images


def extract_urls(text: str, html: str) -> list[Url]:
    """All URLs in the email, de-duplicated; the richest occurrence of each URL wins.

    HTML links come first so the entry that carries anchor text is kept.
    """
    seen: dict[str, Url] = {}
    for url in [*urls_from_html(html), *urls_from_text(text)]:
        key = url.url if url.source != "form" else f"form:{url.url}"
        if key not in seen:
            seen[key] = url
    return list(seen.values())
