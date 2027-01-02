"""Sender identity checks: spoofed display names, lookalike domains, mismatched addresses."""

from __future__ import annotations

import re
from functools import cache
from importlib.resources import files

import yaml

from phishanalyzer.domains import (
    browser_host,
    domain_label,
    domain_of_address,
    hidden_letters,
    levenshtein,
    looks_random,
    plain_letters,
    registrable_domain,
    same_org,
    sender_domain,
)
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import normalise

# TLDs that are cheap/free and dominate phishing statistics (Spamhaus, Interisle reports).
# The last row has 3 or more listed phishing sites for each popular site (2026-12-27).
SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "rest", "zip", "mov", "buzz", "icu", "cfd", "sbs", "monster",
    "cyou", "lol", "quest", "bond", "gq", "tk", "ml", "cf", "ga", "work", "support",
    "autos", "casa", "hair", "help", "lat", "mom", "pics", "qpon", "xin",
}  # fmt: skip

# Reverse-DNS patterns of consumer / dynamic IP space; real mail servers are not on these.
_DYNAMIC_RDNS = re.compile(
    r"(?:^|[.\-])(?:res|dyn|dynamic|dhcp|dsl|adsl|cable|pool|ppp|client|broadband|"
    r"customer|home|cpe)(?:[.\-]|\d)|\d{1,3}[.\-]\d{1,3}[.\-]\d{1,3}[.\-]\d{1,3}",
    re.I,
)
_EMAIL_IN_TEXT = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")


@cache
def load_brands() -> dict[str, frozenset[str]]:
    text = files("phishanalyzer.data").joinpath("brands.yaml").read_text(encoding="utf-8-sig")
    return {brand.lower(): frozenset(domains) for brand, domains in yaml.safe_load(text).items()}


def tricky_letters(host: str) -> bool:
    """True for a domain that uses foreign letters or accents to look like another one."""
    if "xn--" not in host:
        return False
    if hidden_letters(host):
        return True
    # an accent is normal, unless the name without it is a big brand
    official = frozenset().union(*load_brands().values())
    # an i without its dot can pass for an i or an l, so try both
    return any(registrable_domain(plain_letters(host, dotless)) in official for dotless in "il")


def _brand_in(display: str, brand: str) -> bool:
    # Whole-word match, treating punctuation as separators: "Your-Costco Gift" -> costco.
    # Accents are dropped too, so "Société Générale" is found.
    words = " " + re.sub(r"[^a-z0-9]+", " ", normalise(display).lower()) + " "
    return f" {_brand_words(brand)} " in words


@cache
def _brand_words(brand: str) -> str:
    # the brand names never change, so clean each one only once
    return re.sub(r"[^a-z0-9]+", " ", normalise(brand).lower()).strip()


def brand_named(display: str | None, brands: dict[str, frozenset[str]]) -> str | None:
    """The known company a sender's name claims to be, if any."""
    if not display:
        return None
    return next((b for b in brands if _brand_in(display, b) and _means_company(display, b)), None)


# Some companies have an everyday word as their name. In these phrases it's just the word, like a
# newsletter called "The Weekly Ledger". Anything else, like "UPS Shipment", means the company.
_JUST_WORDS = {
    "apple": r"(?:green|red|big|golden|little|crab|candy|pine|rotten|sour) apple"
    r"|apple (?:cafe|cider|cores?|crumble|farms?|hill|juice|orchards?|picking|pie|trees?|valley)",
    "ledger": r"^the ledger$|ledger (?:enquirer|news|star|tribune)"
    r"|(?:business|city|county|daily|evening|general|market|morning|public|star|sunday|town"
    r"|village|weekly) ledger",
    "meta": r"meta (?:analysis|analyses|data|gaming|materials|model|physics)",
    "outlook": r"outlook (?:magazine|report|20\d\d)"
    r"|(?:annual|business|economic|energy|global|housing|industry|investment|market|monthly"
    r"|quarterly|weather|weekly) outlook",
    "poste": r"(?:bureau|chef|fiche|offre|offres) de poste|(?:du|la|un|votre) poste"
    r"|poste (?:a pourvoir|vacant)",
    "ups": r"(?:check|follow|grown|mix|pick|pin|pop|push|round|start|tune) ups|ups and downs",
}


def _means_company(display: str, brand: str) -> bool:
    """False when a brand's name is just a normal word in this sender's name."""
    if brand not in _JUST_WORDS:
        return True
    name = re.sub(r"[^a-z0-9]+", " ", display.lower()).strip()
    rest = re.sub(rf"\b(?:{_JUST_WORDS[brand]})\b", " ", name)
    # "Market Outlook Support" is pretending to be somebody
    return rest == name or _brand_in(rest, brand) or bool(_BAIT_WORDS & set(rest.split()))


def _is_official(domain: str, official: frozenset[str]) -> bool:
    return registrable_domain(domain) in official


class HeaderAnalyzer:
    name = "headers"

    def __init__(self, brands: dict[str, frozenset[str]] | None = None):
        self.brands = brands if brands is not None else load_brands()

    async def analyze(self, email: Email) -> list[Finding]:
        findings: list[Finding] = []
        senders = [("sender", email.from_display, email.from_addr)]
        if email.forwarded:
            findings.append(
                Finding(
                    signal="headers.forwarded",
                    points=0,
                    severity=Severity.INFO,
                    message="Forwarded message: the original sender was also analysed.",
                    evidence={"original_from": email.forwarded.from_addr},
                )
            )
            senders.append(
                ("original sender", email.forwarded.from_display, email.forwarded.from_addr)
            )

        # Mail programs show only one sender, so two of them or a broken one hides who it's from
        if len(email.header_all("From")) != 1 or not sender_domain(email.from_addr):
            findings.append(
                Finding(
                    signal="headers.unclear_sender",
                    points=10,
                    severity=Severity.MEDIUM,
                    message="The email doesn't clearly say who sent it: the From line is missing, "
                    "broken or there more than once.",
                )
            )

        for role, display, addr in senders:
            findings += self._sender_identity(role, display, addr)

        from_domain = domain_of_address(email.from_addr)
        reply_domain = domain_of_address(email.reply_to)
        if from_domain and reply_domain and not same_org(from_domain, reply_domain):
            findings.append(
                Finding(
                    signal="headers.reply_to_mismatch",
                    points=15,
                    severity=Severity.MEDIUM,
                    message=f"Replies go to {email.reply_to}, a different organisation "
                    f"from the sender ({email.from_addr}).",
                    evidence={"from": email.from_addr, "reply_to": email.reply_to},
                )
            )
        rp_domain = domain_of_address(email.return_path)
        if from_domain and rp_domain and not same_org(from_domain, rp_domain):
            # Normal for newsletters sent through an ESP, so only a weak signal.
            findings.append(
                Finding(
                    signal="headers.return_path_mismatch",
                    points=3,
                    severity=Severity.INFO,
                    message=f"Bounces go to {rp_domain}, not the From domain {from_domain}.",
                    evidence={"return_path": email.return_path},
                )
            )

        if email.sender_rdns and _DYNAMIC_RDNS.search(email.sender_rdns):
            findings.append(
                Finding(
                    signal="headers.dynamic_ip",
                    points=10,
                    severity=Severity.MEDIUM,
                    message=f"Sent from a residential/dynamic IP ({email.sender_ip}, "
                    f"{email.sender_rdns}), not a real mail server.",
                    evidence={"ip": email.sender_ip, "rdns": email.sender_rdns},
                )
            )
        if email.received and not email.message_id:
            findings.append(
                Finding(
                    signal="headers.missing_message_id",
                    points=5,
                    severity=Severity.LOW,
                    message="No Message-ID header; legitimate mail servers always add one.",
                )
            )
        return findings

    def _named_brand(self, display: str | None, domain: str | None) -> str | None:
        """The brand in this name, unless the email comes from that brand's own domain."""
        return next(
            (
                brand
                for brand, official in self.brands.items()
                if display
                and _brand_in(display, brand)
                and _means_company(display, brand)
                and not (domain and _is_official(domain, official))
            ),
            None,
        )

    def _brand_without_address(self, display: str | None) -> list[Finding]:
        brand = self._named_brand(display, None)
        if not brand:
            return []
        return [
            Finding(
                signal="headers.brand_impersonation",
                points=25,
                severity=Severity.HIGH,
                message=f"The sender calls itself '{display}' but shows no clear address, "
                f"so nothing proves it's {brand.title()}.",
                evidence={"brand": brand, "display": display},
            )
        ]

    def _sender_identity(self, role: str, display: str | None, addr: str | None) -> list[Finding]:
        domain = domain_of_address(addr)
        if not domain:
            # Forwarded mail often shows only a name, so this is just for the sender itself
            return self._brand_without_address(display) if role == "sender" else []
        findings: list[Finding] = []
        org = registrable_domain(domain) or domain
        label = domain_label(domain) or ""

        if display and (shown := _EMAIL_IN_TEXT.search(display)):
            shown_addr = shown.group(0).lower()
            if not same_org(domain_of_address(shown_addr), domain):
                findings.append(
                    Finding(
                        signal="headers.display_name_spoof",
                        points=20,
                        severity=Severity.HIGH,
                        message=f"The {role}'s display name shows {shown_addr}, but the "
                        f"mail really comes from {addr}.",
                        evidence={"display": display, "address": addr},
                    )
                )

        impersonated = self._named_brand(display, domain)
        if impersonated:
            findings.append(
                Finding(
                    signal="headers.brand_impersonation",
                    points=25,
                    severity=Severity.HIGH,
                    message=f"The {role} calls itself '{display}' but sends from {org}, "
                    f"which is not a domain {impersonated.title()} uses.",
                    evidence={"brand": impersonated, "display": display, "domain": domain},
                )
            )

        lookalike = self._lookalike(domain, label)
        if lookalike and lookalike != impersonated:
            findings.append(
                Finding(
                    signal="headers.lookalike_domain",
                    points=25,
                    severity=Severity.HIGH,
                    message=f"The {role}'s domain {org} imitates {lookalike.title()}.",
                    evidence={"brand": lookalike, "domain": domain},
                )
            )
        if tricky_letters(browser_host(domain) or ""):
            findings.append(
                Finding(
                    signal="headers.punycode_domain",
                    points=15,
                    severity=Severity.MEDIUM,
                    message=f"The {role}'s domain {domain} uses punycode, which can hide "
                    "lookalike characters.",
                )
            )
        # Machine-generated names in the domain or its subdomains (not the ESP's own hosts).
        random_parts = [p for p in domain.split(".") if looks_random(p)]
        if random_parts:
            findings.append(
                Finding(
                    signal="headers.random_domain",
                    points=10,
                    severity=Severity.MEDIUM,
                    message=f"The {role}'s domain {domain} looks machine-generated.",
                    evidence={"parts": random_parts},
                )
            )
        tld = domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                Finding(
                    signal="headers.suspicious_tld",
                    points=5,
                    severity=Severity.LOW,
                    message=f"The {role}'s domain uses .{tld}, a TLD heavily abused for phishing.",
                )
            )
        return findings

    def _lookalike(self, domain: str, label: str) -> str | None:
        """Brand whose official domain this one imitates (typo or brand + bait words)."""
        if len(label) < 5 or any(_is_official(domain, o) for o in self.brands.values()):
            return None
        for brand, official in self.brands.items():
            for real in official:
                real_label = domain_label(real) or ""
                if len(real_label) < 5 or label == real_label or real_label in _PLAIN_LABELS:
                    continue
                if levenshtein(label, real_label) <= (1 if len(real_label) < 8 else 2):
                    return brand  # paypa1, rnicrosoft, amazom
                if _embeds_brand(label, real_label):
                    return brand  # paypal-secure, microsoftsupport
        return None


# Real domains whose name is also a place, a surname or a common word. Plenty of honest domains look
# like these, so only the sender's name can give the fake ones away.
_PLAIN_LABELS = {
    "canada", "norton", "stripe", "interac", "telekom", "elster", "correos", "tangerine",
    "santander", "desjardins", "service", "notifications", "endesa",
}  # fmt: skip

# Words phishers glue onto a brand name; used so `paypalsecure` matches but `pineapple` doesn't.
_BAIT_WORDS = {
    "secure", "security", "login", "signin", "support", "account", "accounts", "verify",
    "verification", "update", "service", "services", "help", "helpdesk", "billing", "online",
    "auth", "wallet", "team", "alert", "alerts", "notice", "mail", "info", "customer", "id",
    "center", "centre", "app", "web", "official", "access", "confirm", "pay", "payment",
}  # fmt: skip


def _embeds_brand(label: str, brand: str) -> bool:
    if brand not in label:
        return False
    if re.search(rf"(?:^|-){re.escape(brand)}(?:-|$)", label):
        return True
    rest = [w for w in re.split(r"[^a-z0-9]+", label.replace(brand, " ")) if w]
    return bool(rest) and all(w in _BAIT_WORDS or w.isdigit() for w in rest)
