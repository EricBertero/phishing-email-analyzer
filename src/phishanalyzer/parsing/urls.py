"""Extract URLs from plain-text and HTML bodies."""

from __future__ import annotations

import base64
import contextlib
import re
import unicodedata
import warnings
from urllib.parse import urljoin

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, NavigableString, Tag

from phishanalyzer.domains import browser_url, drop_invisible, hostname_of_url, split_url
from phishanalyzer.models import Email, Url
from phishanalyzer.parsing.wrappers import MAX_LINK, is_wrapper, look_inside, unwrap

# Finds links written in a text: http, https and ftp addresses, and names that start with www.
# A link goes on until a space, a quote or a bracket.
_URL_RE = re.compile(
    r"""
    (?: (?:https?|ftp)://
        (?: \[[0-9a-f:.]+\]           # the site can be a number like [2001:db8::1]
          | [^\s/$.?\#]\S? )        # or a name. Browsers allow odd characters at the start
      | www\.(?=[^\s<>"'\[\]])
    )
    [^\s<>"'\[\]]*
    """,
    re.IGNORECASE | re.VERBOSE,
)
# The same with a user name in front, like http://bank"x@site.example. Browsers accept quotes
# and brackets in the user name, and open the site after the @. The pattern above stops too early.
_URL_WITH_USER_RE = re.compile(
    r"""(?:https?|ftp)://[^\s/?#\\@]{0,200}@(?:\[[0-9a-f:.]+\])?[^\s<>"'\[\]]*""", re.IGNORECASE
)
_TRAILING = (
    ".,;:!?)]}>'\""
    # the same kind of marks in other languages, like curly and angle quotes
    "\u201c\u201d\u201e\u2018\u2019\u00ab\u00bb\u2039\u203a\u300c\u300d\u2026\u3001"
)


def _clean(url: str) -> str:
    # Strip sentence punctuation that the regex swallowed, e.g. "(see https://x.com/a)."
    url = url.rstrip(_TRAILING)
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def _drop_symbols(url: str) -> str:
    """Take off a quote, dash or emoji that touches the end of a site's name in a sentence."""
    site = split_url(url)[0]
    if site.isascii() or not url.endswith(site):
        return url
    for i, c in enumerate(site):
        symbol = unicodedata.category(c) in ("Pi", "Pf", "Ps", "Pe", "Pd", "So")
        if not c.isascii() and (symbol or "\u2190" <= c <= "\u21ff"):
            # with a dot after it, this could be a trick to look like another site, so keep it
            return url if "." in site[i:] else url[: len(url) - len(site) + i]
    return url


def _is_web_url(url: str) -> bool:
    return url.lower().startswith(("http://", "https://", "ftp://", "www."))


def urls_from_text(text: str) -> list[Url]:
    text = text or ""
    found = [match.group() for match in _URL_RE.finditer(text)]
    # Keep both readings, because a mail app and a browser can disagree about where a link ends
    known = set(found)
    found += [link for link in _URL_WITH_USER_RE.findall(text) if link not in known]
    return [Url(url=_drop_symbols(_clean(m)), source="text") for m in found]


def _parse(html: str) -> BeautifulSoup:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", MarkupResemblesLocatorWarning)
        # a browser keeps the first address of a link that has two
        return BeautifulSoup(html, "html.parser", on_duplicate_attribute="ignore")


def _soup(html: str) -> BeautifulSoup:
    return _strip(_parse(html))


def _strip(soup: BeautifulSoup) -> BeautifulSoup:
    # These parts never show up on screen. The head itself stays, because one that never closes
    # has the whole page inside it.
    for tag in soup(["style", "script", "title"]):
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


def _visible_text(nodes: list, stop_at_links: bool = False) -> str:
    """The words a reader sees, with a line break around each block."""
    pieces: list[str] = []
    # walk through the page with a to-do list, so the time grows evenly with the size
    todo = list(reversed(nodes))
    while todo:
        node = todo.pop()
        if isinstance(node, Tag):
            if node.has_attr("hidden") or _HIDDEN.search(str(node.get("style") or "")):
                continue
            if stop_at_links and node.name in ("a", "area") and node.has_attr("href"):
                continue
            # a line break goes before and after a block, so add one, the children, and one
            edge = ["\n"] if node.name in _BLOCKS else []
            todo += [*edge, *reversed(node.contents), *edge]
        elif type(node) in (str, NavigableString):  # skips comments
            pieces.append(str(node))
    return "".join(pieces)


def html_to_text(html: str) -> str:
    """Visible text of an HTML body, whitespace-normalised per line."""
    if not html:
        return ""
    text = _visible_text([_soup(html)])
    return "\n".join(line for raw in text.splitlines() if (line := " ".join(raw.split())))


def _link_text(tag: Tag) -> str | None:
    """The words of one link, up to the next link inside it.

    Browsers never put a link in a link. Stopping there also means each word is read once, so
    thousands of links that are never closed stay fast.
    """
    text = drop_invisible(_visible_text(tag.contents, stop_at_links=True))
    return " ".join(text.split())[:1000] or None


def _page_start(soup: BeautifulSoup) -> str:
    """Where short links on the page start from, or nothing if the page doesn't say."""
    base = soup.find("base", href=True)
    start = browser_url(base["href"]) if base else ""
    site = hostname_of_url(start)
    if not start.startswith(("http://", "https://")) or not site:
        return ""
    # an IPv6 address needs its brackets back
    site = f"[{site}]" if ":" in site else site
    if port := re.search(r":(\d{1,5})$", split_url(start)[0]):
        site += port.group(0)
    # This gets copied into every short link, so keep it short. Only the site matters here.
    return f"{start.split(':')[0]}://{site}{split_url(start)[1][:200]}"


def _full_url(href: str, start: str) -> str:
    """The address a click opens, when the page sets the start for all its short links."""
    # with a start of the same kind, https:page means the same as page
    kind = start.split(":", 1)[0]
    # two slashes in front mean another site, on the same kind of link
    if re.match(r"[/\\]{2}", href):
        return f"{kind}:{href}"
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
    # read this before anything is removed
    start = _page_start(soup)
    _strip(soup)
    found: list[Url] = []
    # area is a clickable part of a picture
    for a in soup.find_all(["a", "area"], href=True):
        href = re.sub(r"[\t\r\n]", "", a["href"]).strip("".join(map(chr, range(33))))
        if start:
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


# An email gets at most this many extra links from inside its links
MAX_HIDDEN = 1_000
# and this many characters of links are searched, a normal newsletter has far less than that
MAX_SEARCHED = 2_000_000


def add_hidden_urls(email: Email, only: str | None = None) -> None:
    """Add the links written inside other links, so that every link check sees them too.

    With `only`, it looks at the links from one place, like the attached files.
    """
    known = {u.url for u in email.urls}
    hidden: list[Url] = []
    searched = 0
    # the link as it was in the email can hold more than the one we took out of it
    urls = [u for u in email.urls if only in (None, u.source)]
    outer = [(u.wrapped, hostname_of_url(u.url)) for u in urls if u.wrapped]
    outer += [(u.url, None) for u in urls if u.source != "form"]
    for link, taken_out in outer:
        searched += min(len(link), MAX_LINK)
        if searched > MAX_SEARCHED or len(hidden) >= MAX_HIDDEN:
            email.links_skipped = True
            break
        links, skipped = look_inside(link)
        email.links_skipped |= skipped
        for inside in links:
            if inside not in known and hostname_of_url(inside) != taken_out:
                known.add(inside)
                hidden.append(Url(url=inside, source="inside"))
    email.urls += hidden


def _unwrap(url: Url) -> None:
    """Swap a link that a security product rewrote for the original one."""
    original = unwrap(url.url)
    if original == url.url:
        return
    url.url, url.wrapped = original, url.url
    # A pasted link shows the rewritten address as its text, which is no lie about where it goes
    if is_wrapper(hostname_of_url((url.display_text or "").strip())):
        url.display_text = original


def extract_urls(text: str, html: str) -> list[Url]:
    """All URLs in the email, de-duplicated; the richest occurrence of each URL wins.

    HTML links come first so the entry that carries anchor text is kept.
    """
    seen: dict[str, Url] = {}
    for url in [*urls_from_html(html), *urls_from_text(text)]:
        _unwrap(url)
        key = url.url if url.source != "form" else f"form:{url.url}"
        first = seen.setdefault(key, url)
        # the same link can come back with other words on it, and those need a check too
        if first is not url and url.display_text:
            if first.display_text:
                first.other_texts.append(url.display_text)
            else:
                first.display_text = url.display_text
    return list(seen.values())
