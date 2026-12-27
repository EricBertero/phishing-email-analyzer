"""Code Created by: Eric Bertero

2026-12-27
* foreign_links.py
* Looks at where the links go compared to who sent the email: a sign-in page on somebody
  else's site, a stranger's site with the sender's name in it, a page on a hacked website.

These checks don't read the words of the message, so rewording it or using another language
doesn't help a scammer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from phishanalyzer.analyzers.fraud import CLICK_TRACKERS
from phishanalyzer.analyzers.headers import load_brands
from phishanalyzer.analyzers.urls import on_abused_hosting
from phishanalyzer.domains import (
    domain_of_address,
    hostname_of_url,
    is_webmail,
    registrable_domain,
    same_org,
    split_url,
)
from phishanalyzer.models import Email, Finding, Severity

# a whole word of the path that means "sign in", in a few languages
_SIGN_IN_PAGE = re.compile(
    r"(?:^|[/.=&])(?:log-?in|sign-?in|logon|auth|authenticate|sso|password|verify"
    r"|verification|validate|kyc|connexion|identification|acceso|iniciar-sesion|accedi|accesso"
    r"|verifica|anmelden|anmeldung|bestaetigen)(?:$|[/.?=&])",
    re.I,
)
# WordPress folders that only hold pictures, documents and program parts. A page that runs from
# there was put in by somebody who broke in.
_HACKED_PAGE = re.compile(r"/wp-(?:content|includes)/[^?#]{0,1000}\.php\d?(?:[?#/]|$)", re.I)
# how many different links to look at, and how much of each path
_MANY = 200
_MAX_URL = 5000
_LONG = 500


@dataclass(frozen=True)
class ForeignLink:
    """A link that belongs to neither the sender nor a known company."""

    host: str
    path: str
    # true when it belongs to the sender of a forwarded message, which anyone can type
    typed_sender: bool = False

    def points(self, full: int) -> int:
        return full // 2 if self.typed_sender else full


def _path(url: str) -> str:
    # %6C is just a hidden "l"; a long path is cut in the middle, so padding hides nothing
    path = unquote(split_url(url[:_MAX_URL])[1])
    return path if len(path) <= 2 * _LONG else f"{path[:_LONG]} {path[-_LONG:]}"


def foreign_links(email: Email) -> list[ForeignLink]:
    known = set().union(*load_brands().values()) | CLICK_TRACKERS
    outer = domain_of_address(email.from_addr)
    typed = domain_of_address(email.forwarded.from_addr) if email.forwarded else None
    links: dict[tuple[str, str], ForeignLink] = {}
    for url in email.urls:
        host = hostname_of_url(url.url[:_MAX_URL])
        # links to the sender's own site don't count, so they can't push out the others
        if not host or same_org(host, outer):
            continue
        path = _path(url.url)
        domain = registrable_domain(host)
        # google.com/url sends you on to any other site, and free hosting is open to anyone
        sends_on = domain == "google.com" and re.match(r"/url(?:[?#]|$)", path)
        if domain in known and not sends_on and not on_abused_hosting(host):
            continue
        links.setdefault((host, path), ForeignLink(host, path, same_org(host, typed)))
        if len(links) >= _MANY:
            break
    return list(links.values())


def link_signs(email: Email, links: list[ForeignLink]) -> list[Finding]:
    findings = []

    def add(signal: str, points: int, message: str, host: str) -> None:
        findings.append(
            Finding(
                signal=f"fraud.{signal}",
                points=points,
                severity=Severity.MEDIUM,
                message=message,
                evidence={"host": host[:100]},
            )
        )

    page = next((link for link in links if _SIGN_IN_PAGE.search(link.path)), None)
    if page:
        # shared folders and staff portals look like this too, so it needs a second sign
        add(
            "foreign_sign_in",
            page.points(15),
            "The link opens a sign-in page on a site that belongs to neither the sender nor a "
            "company we know.",
            page.host,
        )
    name = _sender_name(email)
    # companies often own a second domain, so this only counts next to a sign-in page
    copy = next((link for link in links if name and name in link.host), None)
    if copy and page:
        add(
            "sender_name_in_link",
            5,
            "The link goes to somebody else's site that has the sender's name in its address.",
            copy.host,
        )
    # the sender's own site can be the hacked one, so this looks at every link
    for url in email.urls[:2000]:
        if "wp" in url.url[:_MAX_URL].lower() and _HACKED_PAGE.search(_path(url.url)):
            add(
                "hacked_site",
                25,
                "The link opens a page from a folder of a website where no page belongs. Hacked "
                "websites are used like this, also those of real companies.",
                hostname_of_url(url.url[:_MAX_URL]) or "",
            )
            break
    return findings


def _sender_name(email: Email) -> str | None:
    """The longest part of the sender's domain, like "greenacre" in greenacre-supplies."""
    domain = domain_of_address(email.from_addr)
    if not domain or is_webmail(email.from_addr):
        return None
    name = max((registrable_domain(domain) or "").split(".")[0].split("-"), key=len)
    # short parts are in too many other addresses
    return name if len(name) >= 6 else None
