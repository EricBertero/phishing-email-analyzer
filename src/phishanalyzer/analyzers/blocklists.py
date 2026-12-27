# Code Created by: Eric Bertero
#
# 2026-12-27
# * blocklists.py
# * Compares an email's links, sender and attachments with the downloaded threat lists

from __future__ import annotations

import asyncio
import ipaddress
import re

from phishanalyzer.analyzers.intel import unavailable
from phishanalyzer.domains import (
    browser_host,
    domain_of_address,
    hostname_of_url,
    is_ip,
    is_public_ip,
    registrable_domain,
)
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import Blocklists, page_key
from phishanalyzer.intel.psbl import PsblClient
from phishanalyzer.models import Email, Finding, Severity

# this moved to domains.py, and other checks still import it from here under its old name
link_host = hostname_of_url


# Website builders, free hosts and free names (mooo.com) where anyone picks their own name in
# front of the domain. The host is popular, but a listed name on it belongs to one customer.
FREE_HOSTS = (
    "22web.org", "42web.io", "b-cdn.net", "beget.tech", "cloudlets.zone", "codesandbox.io",
    "creatorlink.net", "ct.ws", "easy.co", "epizy.com", "eu.cc", "filesusr.com", "flazio.com",
    "free.nf", "free.site.pro", "gitbook.io", "godaddysites.com", "goorm.io", "great-site.net",
    "hostingersite.com", "infinityfreeapp.com", "jimdofree.com", "kesug.com", "mooo.com",
    "myclickfunnels.com", "myddns.me", "mystrikingly.com", "mytemp.website", "neocities.org",
    "netlify.com", "ocry.com", "page.link", "publicvm.com", "rf.gd", "run.place", "short.gy",
    "site123.me", "somee.com", "squarespace.com", "sslip.io", "start.page", "strangled.net",
    "studio.site", "surge.sh", "systeme.io", "teachable.com", "tilda.ws", "tumblr.com",
    "typeform.com", "ucoz.net", "unaux.com", "up.railway.app", "wasmer.app",
    "web.core.windows.net", "webador.com", "webnode.com", "webnode.page", "weebly.com", "work.gd",
    "wpengine.com", "wuaze.com", "x10.mx",
)  # fmt: skip


# Names on those hosts that look like the host's own, for the links in the mail it sends
OWN_NAMES = (".m.teachable.com", ".em.teachable.com")


# with more sites than this in one email, reading the popular list once is faster
MANY_SITES = 50


def on_free_host(host: str) -> bool:
    """True for shop.weebly.com, but not for weebly.com itself."""
    return host.endswith(tuple(f".{h}" for h in FREE_HOSTS)) and not host.endswith(OWN_NAMES)


def shown(host: str, listed: str) -> str:
    """The host to show, or the list's entry if the sender hid other text in the host name."""
    return host if re.fullmatch(r"[a-z0-9._:-]+", host) else listed


def listed_parent(host: str, domains) -> str | None:
    """The list entry that covers this host: the host itself or a domain above it."""
    if is_ip(host):
        return host if host in domains else None
    top = registrable_domain(host)
    # walk up from a.b.example.com to example.com, but never to a shared ending like co.uk
    while top and (host == top or host.endswith(f".{top}")):
        if host in domains and "." in host:
            return host
        if host == top:
            return None
        host = host.split(".", 1)[1]
    return None


def _is_page(page: str, host: str, pages) -> bool:
    """True if this is a listed page, and not just the front page of the host."""
    return page != host and page in pages


def plain_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The address, with ::ffff:1.2.3.4 turned back into 1.2.3.4."""
    ip = ipaddress.ip_address(value.strip("[]"))
    return getattr(ip, "ipv4_mapped", None) or ip


class BlocklistAnalyzer:
    name = "blocklists"

    def __init__(self, lists: Blocklists):
        self.lists = lists

    async def analyze(self, email: Email) -> list[Finding]:
        findings: list[Finding] = []
        errors: list[IntelUnavailable] = []
        # each check needs its own list, so one broken list doesn't stop the others
        for check in (self._domains, self._attachments, self._sender_ip):
            try:
                findings += await check(email)
            except IntelUnavailable as exc:
                errors.append(exc)
        findings += await self._second_list(email, errors)
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings

    async def _domains(self, email: Email) -> list[Finding]:
        # every link is checked, looking things up here costs nothing
        hosts = dict.fromkeys(h for u in email.urls if (h := hostname_of_url(u.url)))
        addresses = [email.from_addr, email.reply_to]
        if email.forwarded:
            addresses.append(email.forwarded.from_addr)
        senders = dict.fromkeys(
            h for a in addresses if (d := domain_of_address(a)) and (h := browser_host(d))
        )
        if not hosts and not senders:
            return []
        domains = await self.lists.entries("cert_pl")
        findings = []

        links = [
            {"host": shown(h, m), "listed": m} for h in hosts if (m := listed_parent(h, domains))
        ]
        if links:
            findings.append(
                Finding(
                    signal="urls.phishing_list",
                    points=50,
                    severity=Severity.HIGH,
                    message=f"A link goes to {links[0]['host']}, which is on the CERT Polska "
                    "list of phishing and scam sites.",
                    evidence={"hosts": links[:5]},
                )
            )
        listed = [
            {"domain": shown(d, m), "listed": m}
            for d in senders
            if (m := listed_parent(d, domains))
        ]
        if listed:
            findings.append(
                Finding(
                    signal="reputation.sender_phishing_list",
                    points=40,
                    severity=Severity.HIGH,
                    message=f"The sender's domain {listed[0]['domain']} is on the CERT Polska "
                    "list of phishing and scam sites.",
                    evidence={"domains": listed},
                )
            )
        return findings

    async def _second_list(self, email: Email, errors: list[IntelUnavailable]) -> list[Finding]:
        """Phishing.Database, which adds less because it has more mistakes. Links only: many
        entries are small companies whose website was hacked, and their own mail is fine."""
        links = dict.fromkeys(
            (h, page_key(h, u.url)) for u in email.urls if (h := hostname_of_url(u.url))
        )
        if not links:
            return []

        async def load(name: str):
            # one broken file must not stop the other one
            try:
                return await self.lists.entries(name)
            except IntelUnavailable as exc:
                errors.append(exc)
                return None

        domains = await load("phishing_db") or ()
        pages = await load("phishing_db_pages") or ()
        try:
            first_list = await self.lists.entries("cert_pl")
        except IntelUnavailable:
            # the check for that list already reported it
            first_list = ()

        # sites to compare with the popular list: {site: (host to show, only this exact site)}
        sites: dict[str, tuple[str, bool]] = {}
        for host, page in links:
            # a link on both lists counts once
            if listed_parent(host, first_list):
                continue
            # this exact page is listed, so it doesn't matter how popular the site is.
            # adding ?x=1 to a listed page still opens that page
            if _is_page(page, host, pages) or _is_page(page.partition("?")[0], host, pages):
                return [self._second_finding(shown(host, "a listed site"), "page")]
            if host in pages:
                # a front page is listed, which means this host and nothing next to it
                sites.setdefault(host, (shown(host, "a listed site"), True))
            elif listed := listed_parent(host, domains):
                # on free hosting the listed name is one customer, anywhere else the popular
                # company owns every name on its domain
                exact = on_free_host(listed)
                site = listed if exact else registrable_domain(listed) or listed
                sites.setdefault(site, (shown(host, listed), exact))
        if not sites:
            return []

        popular = await load("popular_sites")
        if popular is None:
            return []
        # reading the whole popular list is slow, so do it outside the main loop, and only once
        # for an email packed with links
        if len(sites) > MANY_SITES:
            names = [site for site, (_, exact) in sites.items() if not exact]
            await asyncio.to_thread(popular.look_up, names)
        for site, (host, exact) in sites.items():
            if not await asyncio.to_thread(popular.has if exact else popular.covers, site):
                return [self._second_finding(host, "site")]
        return []

    @staticmethod
    def _second_finding(host: str, match: str) -> Finding:
        what = "A link goes to a page on" if match == "page" else "A link goes to"
        return Finding(
            signal="urls.second_phishing_list",
            points=25,
            severity=Severity.MEDIUM,
            message=f"{what} {host}, which the volunteers of Phishing.Database reported "
            "as phishing.",
            evidence={"hosts": [{"host": host, "match": match}]},
        )

    async def _attachments(self, email: Email) -> list[Finding]:
        if not email.attachments:
            return []
        hashes = await self.lists.entries("malware_hashes")
        files = [
            {"filename": a.filename, "sha256": a.sha256}
            for a in email.attachments
            if a.sha256 in hashes
        ]
        if not files:
            return []
        return [
            Finding(
                signal="attachments.malware_list",
                points=60,
                severity=Severity.CRITICAL,
                message=f"'{files[0]['filename'] or files[0]['sha256'][:12]}' is a known malware "
                "file reported by ESET or Cisco Talos.",
                evidence={"filename": files[0]["filename"], "files": files[:5]},
            )
        ]

    async def _sender_ip(self, email: Email) -> list[Finding]:
        if not is_public_ip(email.sender_ip):
            return []
        ip = plain_ip(email.sender_ip)
        # IPv4 and IPv6 ranges come in two separate files
        name = "spamhaus_drop" if ip.version == 4 else "spamhaus_drop_v6"
        network = next((n for n in await self.lists.entries(name) if ip in n), None)
        if network is None:
            return []
        return [
            Finding(
                signal="reputation.ip_drop_listed",
                points=40,
                severity=Severity.HIGH,
                message=f"The sending IP {ip} is in {network}, a network run by criminals "
                "according to Spamhaus DROP.",
                evidence={"ip": str(ip), "network": str(network)},
            )
        ]


class PsblAnalyzer:
    name = "psbl"

    def __init__(self, client: PsblClient):
        self.client = client

    async def analyze(self, email: Email) -> list[Finding]:
        ip = email.sender_ip
        if not is_public_ip(ip):
            return []
        ip = str(plain_ip(ip))
        try:
            listed = await self.client.listed(ip)
        except IntelUnavailable as exc:
            return [unavailable(self.name, [exc])]
        if not listed:
            return []
        return [
            Finding(
                # one spam trap hit is enough to get listed, and big mail providers share IPs
                # between customers, so this only adds a little
                signal="reputation.ip_spamtrap",
                points=10,
                severity=Severity.LOW,
                message=f"The sending IP {ip} recently sent mail to a spam trap (PSBL).",
                evidence={"ip": ip},
            )
        ]
