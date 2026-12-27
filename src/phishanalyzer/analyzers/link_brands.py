"""
Code Created by: Eric Bertero

2026-12-27
* link_brands.py
* Notices links whose address pretends to belong to a known company, like
  paypal.com.bad.example or usps-redelivery.example. Only the text of the link is read.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from functools import cache

from phishanalyzer.analyzers.blocklists import on_free_host, shown
from phishanalyzer.analyzers.headers import (
    _BAIT_WORDS,
    _PLAIN_LABELS,
    _embeds_brand,
    load_brands,
)
from phishanalyzer.analyzers.intel import unavailable
from phishanalyzer.analyzers.urls import on_abused_hosting
from phishanalyzer.domains import (
    browser_host,
    domain_label,
    domain_of_address,
    hostname_of_url,
    is_ip,
    levenshtein,
    plain_letters,
    registrable_domain,
)
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import Blocklists
from phishanalyzer.models import Email, Finding, Severity

# Names that are also normal words. office-hours.example is fine, office-login.example isn't, so
# every other word next to them has to be one that scammers use.
_EVERYDAY = {
    "office", "booking", "poste", "ledger", "chase", "ameli", "outlook", "apple", "google",
    "youtube", "instagram", "facebook", "ebay", "evri", "enel",
}  # fmt: skip
# Too short or too common to say anything about a link
_IGNORED = _PLAIN_LABELS | {
    "aeat", "aexp", "bell", "bofa", "citi", "db", "live", "me", "meta", "post", "td", "xbox",
    "zoom",
}  # fmt: skip
# Longer names that real words and other companies come close to. Short ones are left out anyway:
# costo is Italian for cost.
_NO_TYPOS = {"consensys", "laposte", "booking", "youtube", "outlook"}
# PayPal's rival in Japan and a battery maker, one letter off
_REAL_NAMES = {"paypay", "amaron"}
# Sites of these companies under another name, which only links use
_OWN_SITES = {"paypal.me", "spotify.link"}
# One word for two, the way scammers write it
_NICKNAMES = {"appleid": "apple", "amazonprime": "amazon"}

# Words scammers put next to a company's name in a link, on top of the ones for senders
_LINK_WORDS = _BAIT_WORDS | {
    "express", "italiane", "locked", "prime", "reschedule", "securite", "seguridad", "sicherheit",
    "sicurezza", "verifica", "verificar",
    "ayuda", "bank", "banking", "business", "cancel", "claim", "client", "cliente", "clients",
    "com", "delivery", "desk", "doc", "docs", "document", "documents", "file", "files", "fee",
    "gift", "home", "invoice", "konto", "kunden", "limited", "live", "member", "membership", "net",
    "org", "package", "page", "parcel", "password", "portal", "prize", "protection", "recover",
    "recovery", "redelivery", "refund", "renew", "renewal", "reset", "restore", "reward", "rewards",
    "safe", "session", "share", "shared", "shipment", "shipping", "sso", "subscription",
    "suspended", "tax", "track", "tracking", "unlock", "user", "users", "validate", "validation",
    "webmail", "www",
}  # fmt: skip


# Honest apps and guides have these next to a company's name too, like shopify-app
_SOFT_WORDS = {
    "", "app", "business", "client", "clients", "com", "customer", "desk", "doc", "docs", "file",
    "files", "help", "home", "id", "info", "mail", "net", "org", "page", "pay", "payment",
    "portal", "service", "services", "share", "shared", "shipping", "support", "team", "tracking",
    "user", "users", "web", "www",
}  # fmt: skip
# a word that is only a number counts too
_KNOWN = _LINK_WORDS | {""}
# digits that look like letters
_DIGITS = str.maketrans("0135", "oles")


# The company's whole address inside another one has no honest reason, so that's enough for a
# warning. A mention is far from it.
POINTS = {"address": 40, "name": 25, "typo": 25, "ending": 25, "mention": 10}


@cache
def _official() -> frozenset[str]:
    return frozenset().union(*load_brands().values())


@cache
def _names() -> dict[str, str]:
    """The name part of each real domain, like paypal, and whose it is."""
    names: dict[str, str] = {}
    for brand, domains in load_brands().items():
        for domain in sorted(domains):
            label = domain_label(domain)
            if label and label not in _IGNORED:
                names.setdefault(label, brand)
    return names | _NICKNAMES


@cache
def _addresses() -> dict[str, str]:
    """Each real domain, also with - for the dots, and whose it is."""
    addresses: dict[str, str] = {}
    for brand, domains in load_brands().items():
        for domain in sorted(domains):
            if (domain_label(domain) or "") not in _IGNORED:
                addresses.setdefault(domain, brand)
                addresses.setdefault(domain.replace(".", "-"), brand)
    return addresses


def _pieces(parts: list[str]) -> Iterator[str]:
    """Every run of 1 to 4 parts of a host name, so paypal.com is found inside a longer one."""
    for start in range(len(parts)):
        for size in range(1, 5):
            if start + size <= len(parts):
                yield ".".join(parts[start : start + size])


def _words(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text) if w]


def _next_to_bait(label: str, name: str) -> bool:
    """True when a part of the host is the name plus only words that scammers add."""
    words = _words(label)
    rest = [w for w in words if w != name]
    # confirm322 is confirm with a number behind it
    return name in words and bool(rest) and all(w.rstrip("0123456789") in _KNOWN for w in rest)


def _look_like(label: str) -> str:
    """The label the way it looks at first sight: rnicrosoft is microsoft, paypa1 is paypal."""
    if label.startswith("xn--"):
        label = plain_letters(label)
    return label.replace("rn", "m").replace("vv", "w").translate(_DIGITS)


def _is_typo(word: str, name: str) -> bool:
    if (len(name) < 7 and name not in ("paypal", "amazon")) or name in _NO_TYPOS:
        return False
    # amazon3 is the name with a number, not a typo
    if word.rstrip("0123456789") == name:
        return False
    # the first letter is what people do notice
    if word in _REAL_NAMES or word[:1] != name[0] or abs(len(word) - len(name)) > 1:
        return False
    return levenshtein(word, name) == 1


def _strength(words: list[str], name: str) -> str:
    """name when a scammer's word is next to it, and mention when it can also be an honest site."""
    rest = {w.rstrip("0123456789") for w in words if name not in w}
    # paypallogin has the word stuck to the name
    rest |= {w.replace(name, "").strip("0123456789") for w in words if name in w}
    return "name" if rest & (_LINK_WORDS - _SOFT_WORDS) else "mention"


def imitated(host: str) -> tuple[str, str] | None:
    """The company a link pretends to belong to, and how.

    That's address, name, typo, ending or mention, which is the weakest one.
    """
    host = ".".join(part for part in host.split(".") if part)
    org = registrable_domain(host)
    if not org or is_ip(host) or org in _official() | _OWN_SITES:
        return None
    # Google Translate has the real site in its name, and that one is checked as its own link
    if host.endswith(".translate.goog"):
        return None
    # without the ending, because google.com.hk is a real Google site
    parts = host.removesuffix("." + org.partition(".")[2]).split(".")
    # paypal.com.bad.example, or paypal-com.bad.example
    for piece in _pieces(parts):
        if piece in _addresses():
            return _addresses()[piece], "address"
    # usps.com-track.example, where the real address ends in the middle of a part
    for start in range(len(parts) - 1):
        for end in range(start + 1, min(start + 4, len(parts))):
            piece = ".".join([*parts[start:end], parts[end].partition("-")[0]])
            if "-" in parts[end] and piece in _addresses():
                return _addresses()[piece], "address"
    # check each part as it's written, and as it looks
    mention = None
    everything = _words(" ".join(parts))
    for part in dict.fromkeys(form for p in parts for form in (p, _look_like(p))):
        for name, brand in _names().items():
            if name not in part or part == name:
                continue
            careful = name in _EVERYDAY or len(name) < 5
            if _next_to_bait(part, name) if careful else _embeds_brand(part, name):
                how = _strength(_words(part), name)
                # every dhl-shipping shop is not DHL, so short names need the stronger word
                if how == "name":
                    return brand, how
                mention = mention or (brand, how)
    # paypal.login.example, where the words are in different parts
    for name, brand in _names().items():
        if name in parts[:-1] and name not in _EVERYDAY and _strength(everything, name) == "name":
            return brand, "name"
    last = parts[-1]
    # everyday words count here too, because nobody writes 0ffice by accident
    if (seen := _look_like(last)) != last and seen in _names() and len(seen) > 4:
        return _names()[seen], "typo"
    for name, brand in _names().items():
        if _is_typo(last, name):
            return brand, "typo"
        # netfiix-payment.example
        for word in everything:
            if _is_typo(word, name) and _LINK_WORDS & set(everything):
                return brand, "typo"
    # paypal.example is the exact name with an ending the company isn't known to use
    if last in _names() and last not in _EVERYDAY and len(last) > 4:
        return _names()[last], "ending"
    return mention


class LinkBrandAnalyzer:
    name = "link_brands"

    def __init__(self, lists: Blocklists | None = None):
        # the list of popular sites tells a company's own other sites from a fake
        self.lists = lists

    async def analyze(self, email: Email) -> list[Finding]:
        senders = {
            registrable_domain(browser_host(domain) or "")
            for addr in (email.from_addr, email.forwarded and email.forwarded.from_addr)
            if addr and (domain := domain_of_address(addr))
        }
        hosts = dict.fromkeys(h for u in email.urls if (h := hostname_of_url(u.url)))
        fakes = []
        for host in hosts:
            found = imitated(host)
            if not found:
                continue
            # A fake sender's domain already has its own check, so don't count it twice. The
            # sender's domain alone has to be the fake one, paypal-login.sender.example counts
            org = registrable_domain(host)
            if found[1] == "address" or org not in senders or not imitated(org or ""):
                fakes.append((host, *found))
        if not fakes:
            return []

        errors: list[IntelUnavailable] = []
        popular = None
        if self.lists:
            try:
                popular = await self.lists.entries("popular_sites")
            except IntelUnavailable as exc:
                errors.append(exc)
        findings = []
        # the strongest one first, because only one gets shown
        for host, brand, how in sorted(fakes, key=lambda fake: -POINTS[fake[2]]):
            if popular is None:
                # amazon.co.jp is real, and only the list could tell
                if how == "ending":
                    continue
            elif await asyncio.to_thread(self._is_popular, popular, host):
                continue
            findings.append(self._finding(host, brand, how))
            break
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings

    @staticmethod
    def _is_popular(popular, host: str) -> bool:
        # on free hosting the host is popular, not the customer's page on it
        if on_free_host(host) or on_abused_hosting(host):
            return popular.has(host)
        return popular.covers(registrable_domain(host) or host)

    @staticmethod
    def _finding(host: str, brand: str, how: str) -> Finding:
        site = shown(host, "a site")
        return Finding(
            signal="urls.imitates_brand",
            points=POINTS[how],
            severity=Severity.LOW if how == "mention" else Severity.HIGH,
            message=f"A link goes to {site}, which imitates {brand.title()} but isn't one of its "
            "known sites.",
            evidence={"host": site, "brand": brand, "match": how},
        )
