"""Static link checks. Links are never fetched: only their text is inspected."""

from __future__ import annotations

import base64
import contextlib
import re
from urllib.parse import unquote

from phishanalyzer.analyzers.headers import SUSPICIOUS_TLDS, tricky_letters
from phishanalyzer.domains import (
    domain_of_address,
    hostname_of_url,
    is_ip,
    registrable_domain,
    same_org,
    split_url,
)
from phishanalyzer.models import Email, Finding, Severity, Url

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "shorturl.com",
}  # fmt: skip

# Free hosting that phishers use to put a landing page on a reputable domain.
# Matched against the full hostname (suffix match). The ones with the most names in the lists of
# CERT Polska and Phishing.Database on 2026-12-27.
ABUSED_HOSTING = (
    "000webhostapp.com", "22web.org", "42web.io", "appspot.com", "atwebpages.com",
    "azurewebsites.net", "beget.tech", "blob.core.windows.net", "blogspot.com", "brizy.site",
    "cf-ipfs.com", "codeanyapp.com", "cprapid.com", "crabdance.com", "csb.app", "ddns.net",
    "duckdns.org", "dweb.link", "eu.cc", "filesusr.com", "firebaseapp.com",
    "firebasestorage.googleapis.com", "fleek.co", "forms.gle", "framer.app", "gitbook.io",
    "github.io", "glitch.me", "godaddysites.com", "graph.org", "herokuapp.com", "hopto.org",
    "ic0.app", "infura-ipfs.io", "ipfs.dweb.link", "ipfs.io", "lovable.app", "mooo.com",
    "mystrikingly.com", "myvnc.com", "netlify.app", "nftstorage.link", "ngrok-free.app",
    "ngrok.io", "ocry.com", "ondigitalocean.app", "pages.dev", "pantheonsite.io", "r2.dev",
    "repl.co", "replit.app", "replit.dev", "run.place", "selcdn.ru", "servehttp.com",
    "serveirc.com", "sites.google.com", "square.site", "storage.googleapis.com", "surge.sh",
    "swtest.ru", "sytes.net", "telegra.ph", "temporary.link", "trycloudflare.com",
    "typedream.app", "ubpages.com", "umbler.net", "usrfiles.com", "vercel.app", "w3s.link",
    "web.app", "webcindario.com", "webflow.io", "webwave.dev", "weebly.com", "weeblysite.com",
    "wixsite.com", "workers.dev", "xsph.ru", "yolasite.com", "zya.me",
)  # fmt: skip

# Anchor text that itself looks like a link or domain, e.g. "www.paypal.com".
_URLISH_TEXT = re.compile(
    r"^(?:https?://)?(?:www\.)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)(?:/\S*)?$", re.I
)


# a whole word of the path that means "sign in", in a few languages
SIGN_IN_PAGE = re.compile(
    r"(?:^|[/.=&])(?:log-?in|sign-?in|logon|auth|authenticate|sso|password|verify"
    r"|verification|validate|kyc|connexion|identification|acceso|iniciar-sesion|accedi|accesso"
    r"|verifica|anmelden|anmeldung|bestaetigen)(?:$|[/.?=&])",
    re.I,
)
# how much of a link and of its path to look at
MAX_URL = 5000
_LONG = 500


def link_path(url: str) -> str:
    # %6C is just a hidden "l"; a long path is cut in the middle, so padding hides nothing
    path = unquote(split_url(url[:MAX_URL])[1])
    return path if len(path) <= 2 * _LONG else f"{path[:_LONG]} {path[-_LONG:]}"


def on_abused_hosting(host: str) -> bool:
    # Google's blogs exist with the ending of many countries, like blogspot.hr
    if re.search(r"\.blogspot(?:\.[a-z]{2,3}){1,2}$", host):
        return True
    return any(host == h or host.endswith("." + h) for h in ABUSED_HOSTING)


def _has_user_part(url: str) -> bool:
    # https://paypal.com@evil.example opens evil.example
    return "@" in split_url(url)[0]


def _address_after(url: str) -> set[str]:
    """What stands after the # of a link when that's all there is, as it is and out of base64."""
    # long enough for any address, and a giant link stays fast
    after = unquote(unquote(url.partition("#")[2][:2_000])).strip("/")
    found = {after.lower()}
    # #/login/bWVAY29t and #bWVAY29t. An address that isn't packed only counts on its own,
    # because invitations have it further back
    for packed in {after, after.rpartition("/")[2]}:
        packed = packed.replace("-", "+").replace("_", "/").rstrip("=")
        with contextlib.suppress(ValueError):
            plain = base64.b64decode(packed + "=" * (-len(packed) % 4), validate=True)
            found.add(plain.decode("utf-8", errors="replace").strip().lower())
    return found


class UrlAnalyzer:
    name = "urls"

    async def analyze(self, email: Email) -> list[Finding]:
        links = [u for u in email.urls if u.source != "form" and hostname_of_url(u.url)]
        sender_orgs = {
            registrable_domain(domain_of_address(addr))
            for addr in (email.from_addr, email.forwarded and email.forwarded.from_addr)
            if addr
        }
        findings: list[Finding] = []
        findings += self._mismatched_text(links, sender_orgs)
        findings += self._host_checks(links)
        findings += self._knows_reader(email, links, sender_orgs)
        if email.links_skipped:
            # the one that matters could be among the rest, so don't call the email fine
            findings.append(
                Finding(
                    signal="urls.unavailable",
                    points=0,
                    severity=Severity.INFO,
                    message="A link has too many other links packed inside to check them all.",
                    unavailable=True,
                )
            )
        return findings

    def _mismatched_text(self, links: list[Url], sender_orgs: set[str | None]) -> list[Finding]:
        mismatches = []
        for link in links:
            real_host = hostname_of_url(link.url)
            # Links through the sender's own click tracker are normal in newsletters; a
            # phisher can't route victims through the impersonated company's domain.
            if link.source != "html" or registrable_domain(real_host) in sender_orgs:
                continue
            for text in filter(None, [link.display_text, *link.other_texts]):
                shown = _URLISH_TEXT.match(text.strip())
                if shown and not same_org(shown.group(1).lower(), real_host):
                    mismatches.append({"shown": text.strip(), "actual": link.url})
                    break
        if not mismatches:
            return []
        return [
            Finding(
                signal="urls.text_mismatch",
                points=20,
                severity=Severity.HIGH,
                message=f"A link displays {mismatches[0]['shown']} but actually points to "
                f"{hostname_of_url(mismatches[0]['actual'])}.",
                evidence={"links": mismatches[:5]},
            )
        ]

    @staticmethod
    def _knows_reader(email: Email, links: list[Url], sender_orgs: set) -> list[Finding]:
        """A link that ends in #you@company.example, so a fake login page can fill in your name.

        Only the part after the #. Newsletters often put the address after the ?.
        """
        readers = {a for a in email.to if "@" in a}
        if delivered := domain_of_address(email.header("Delivered-To")):
            name = str(email.header("Delivered-To")).rpartition("@")[0].strip(" <").lower()
            readers.add(f"{name}@{delivered}")
        for link in links:
            host = hostname_of_url(link.url) or ""
            if registrable_domain(host) in sender_orgs:
                continue
            if _address_after(link.url) & readers:
                return [
                    Finding(
                        signal="urls.knows_reader",
                        points=20,
                        severity=Severity.MEDIUM,
                        message="A link already has your email address at the end. Fake login "
                        "pages use that to look real.",
                        evidence={"host": host},
                    )
                ]
        return []

    def _host_checks(self, links: list[Url]) -> list[Finding]:
        ip_links, short, hosted, puny, userinfo = [], set(), set(), set(), []
        endings = set()
        for link in links:
            host = hostname_of_url(link.url) or ""
            if is_ip(host):
                ip_links.append(link.url)
            if registrable_domain(host) in SHORTENERS or host in SHORTENERS:
                short.add(host)
            if on_abused_hosting(host):
                hosted.add(host)
            if host.rpartition(".")[2] in SUSPICIOUS_TLDS:
                endings.add(host)
            if tricky_letters(host):
                puny.add(host)
            if _has_user_part(link.url):
                userinfo.append(link.url)

        findings = []
        if ip_links:
            findings.append(
                Finding(
                    signal="urls.ip_address",
                    # enough on its own that the email never gets called fine
                    points=20,
                    severity=Severity.MEDIUM,
                    message="A link points to a raw IP address instead of a domain name.",
                    evidence={"urls": ip_links[:5]},
                )
            )
        if hosted:
            findings.append(
                Finding(
                    signal="urls.abused_hosting",
                    points=15,
                    severity=Severity.MEDIUM,
                    message="Links lead to free cloud hosting often used for phishing pages "
                    f"({', '.join(sorted(hosted))}).",
                    evidence={"hosts": sorted(hosted)},
                )
            )
        if short:
            findings.append(
                Finding(
                    signal="urls.shortener",
                    points=5,
                    severity=Severity.LOW,
                    message=f"Links are hidden behind URL shorteners ({', '.join(sorted(short))}).",
                    evidence={"hosts": sorted(short)},
                )
            )
        if endings:
            findings.append(
                Finding(
                    signal="urls.suspicious_tld",
                    points=5,
                    severity=Severity.LOW,
                    message="A link goes to a site with an ending that scammers often use "
                    f"({', '.join(sorted(endings)[:3])}).",
                    evidence={"hosts": sorted(endings)[:5]},
                )
            )
        if puny:
            findings.append(
                Finding(
                    signal="urls.punycode",
                    points=15,
                    severity=Severity.MEDIUM,
                    message="A link uses foreign letters that look like normal ones, to imitate a "
                    "real site.",
                    evidence={"hosts": sorted(puny)},
                )
            )
        if userinfo:
            findings.append(
                Finding(
                    signal="urls.userinfo",
                    points=15,
                    severity=Severity.MEDIUM,
                    message="A link hides its real destination after an '@' "
                    "(e.g. https://paypal.com@evil.example).",
                    evidence={"urls": userinfo[:5]},
                )
            )
        return findings
