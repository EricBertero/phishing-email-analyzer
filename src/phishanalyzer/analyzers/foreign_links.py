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

from phishanalyzer.analyzers.fraud import CLICK_TRACKERS
from phishanalyzer.analyzers.headers import load_brands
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
    r"(?:^|[/.=&-])(?:log-?in|sign-?in|logon|auth|authenticate|sso|password|verify"
    r"|verification|validate|kyc|connexion|identification|acceso|iniciar-sesion|accedi|accesso"
    r"|verifica|anmelden|anmeldung|bestaetigen)(?:$|[/.?=&-])",
    re.I,
)
# Folders of WordPress where no visitor page belongs. Pictures and PDFs there are normal.
_HACKED_PAGE = re.compile(
    r"/wp-(?:content|includes|admin)/[^?#]{0,300}(?:\.php\d?|\.html?|/)(?:[?#]|$)", re.I
)


def foreign_links(email: Email) -> list[tuple[str, str]]:
    """Host and path of each link that belongs to neither the sender nor a known company."""
    known = set().union(*load_brands().values()) | CLICK_TRACKERS
    senders = [email.from_addr, email.forwarded.from_addr if email.forwarded else None]
    domains = [domain_of_address(address) for address in senders]
    links = []
    for url in email.urls[:50]:
        host = hostname_of_url(url.url)
        if not host or registrable_domain(host) in known:
            continue
        if not any(same_org(host, domain) for domain in domains):
            links.append((host, split_url(url.url)[1]))
    return links


def link_signs(email: Email) -> list[Finding]:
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

    links = foreign_links(email)
    page = next((host for host, path in links if _SIGN_IN_PAGE.search(path[:500])), None)
    if page:
        add(
            "foreign_sign_in",
            20,
            "The link opens a sign-in page on a site that belongs to neither the sender nor a "
            "company we know.",
            page,
        )
    name = _sender_name(email)
    # companies often own a second domain, so this only counts next to a sign-in page
    copy = next((host for host, _ in links if name and name in host), None)
    if copy and page:
        add(
            "sender_name_in_link",
            10,
            "The link goes to somebody else's site that has the sender's name in its address.",
            copy,
        )
    # the sender's own site can be the hacked one
    for url in email.urls[:50]:
        if _HACKED_PAGE.search(split_url(url.url)[1][:500]) and (host := hostname_of_url(url.url)):
            add(
                "hacked_site",
                25,
                "The link opens a page from a folder of a website where no page belongs. Hacked "
                "websites are used like this, also those of real companies.",
                host,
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
