from __future__ import annotations

from typing import TYPE_CHECKING

from phishanalyzer.analyzers.adverts import AdvertAnalyzer
from phishanalyzer.analyzers.antivirus import AntivirusAnalyzer
from phishanalyzer.analyzers.attachments import AttachmentAnalyzer
from phishanalyzer.analyzers.auth import AuthAnalyzer
from phishanalyzer.analyzers.base import Analyzer
from phishanalyzer.analyzers.blocklists import BlocklistAnalyzer, PsblAnalyzer
from phishanalyzer.analyzers.content import ContentAnalyzer
from phishanalyzer.analyzers.domain_age import DomainAgeAnalyzer
from phishanalyzer.analyzers.fraud import FraudAnalyzer
from phishanalyzer.analyzers.headers import HeaderAnalyzer
from phishanalyzer.analyzers.history import (
    FirstTimeSenderAnalyzer,
    MarkedSenderAnalyzer,
    TrustedSenderAnalyzer,
)
from phishanalyzer.analyzers.intel import (
    AbuseIpdbAnalyzer,
    SpamhausAnalyzer,
    UrlhausAnalyzer,
    VirusTotalAnalyzer,
)
from phishanalyzer.analyzers.link_brands import LinkBrandAnalyzer
from phishanalyzer.analyzers.lures import LureAnalyzer
from phishanalyzer.analyzers.people import PeopleAnalyzer
from phishanalyzer.analyzers.sandbox import SandboxAnalyzer
from phishanalyzer.analyzers.spam import RspamdAnalyzer, SpamHeaderAnalyzer
from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.analyzers.wording import WordingAnalyzer

if TYPE_CHECKING:
    from phishanalyzer.config import Settings
    from phishanalyzer.intel import Intel
    from phishanalyzer.intel.blocklists import Blocklists
    from phishanalyzer.storage import Store


def offline_analyzers(
    settings: Settings | None = None, lists: Blocklists | None = None
) -> list[Analyzer]:
    """Checks that need no network access or API keys. `lists` only makes them more exact."""
    # this one needs the list of people from the settings
    people = [PeopleAnalyzer(settings.people)] if settings and settings.people else []
    return [
        AuthAnalyzer(),
        HeaderAnalyzer(),
        SpamHeaderAnalyzer(),
        ContentAnalyzer(),
        FraudAnalyzer(),
        LureAnalyzer(),
        AdvertAnalyzer(),
        WordingAnalyzer(),
        UrlAnalyzer(),
        LinkBrandAnalyzer(lists),
        AttachmentAnalyzer(),
        *people,
    ]


def build_analyzers(
    settings: Settings,
    intel: Intel | None,
    store: Store | None = None,
    provider: str | None = None,
) -> list[Analyzer]:
    """Offline checks plus every threat-intel check whose service is configured.

    `store` and `provider` enable the first-time sender check and sandbox queueing; without
    them the sandbox analyzer only looks up existing Hybrid Analysis reports (as in
    `scan-eml`).
    """
    analyzers = offline_analyzers(settings, intel.blocklists if intel else None)
    # a mailbox has history to compare with, a single uploaded email doesn't
    if store and provider:
        analyzers.append(FirstTimeSenderAnalyzer(store, provider))
        # what the person told us before counts too
        analyzers.append(MarkedSenderAnalyzer(store, provider))
        analyzers.append(TrustedSenderAnalyzer(store, provider))
    if intel is None:
        return analyzers
    if intel.blocklists:
        analyzers.append(BlocklistAnalyzer(intel.blocklists))
    if intel.psbl:
        analyzers.append(PsblAnalyzer(intel.psbl))
    if intel.domain_age or intel.new_domains:
        analyzers.append(
            DomainAgeAnalyzer(intel.domain_age, intel.new_domains, lists=intel.blocklists)
        )
    if intel.antivirus:
        analyzers.append(AntivirusAnalyzer(intel.antivirus, intel.cache))
    if intel.urlhaus:
        analyzers.append(UrlhausAnalyzer(intel.urlhaus, settings))
    if intel.spamhaus:
        analyzers.append(SpamhausAnalyzer(intel.spamhaus, settings))
    if intel.abuseipdb:
        analyzers.append(AbuseIpdbAnalyzer(intel.abuseipdb))
    if intel.virustotal:
        analyzers.append(VirusTotalAnalyzer(intel.virustotal, settings))
    if intel.hybrid_analysis:
        analyzers.append(
            SandboxAnalyzer(intel.hybrid_analysis, settings, store, provider, intel.virustotal)
        )
    if intel.rspamd:
        analyzers.append(RspamdAnalyzer(intel.rspamd))
    return analyzers


__all__ = [
    "AbuseIpdbAnalyzer",
    "AdvertAnalyzer",
    "Analyzer",
    "AttachmentAnalyzer",
    "AuthAnalyzer",
    "BlocklistAnalyzer",
    "ContentAnalyzer",
    "FirstTimeSenderAnalyzer",
    "FraudAnalyzer",
    "HeaderAnalyzer",
    "LinkBrandAnalyzer",
    "LureAnalyzer",
    "PeopleAnalyzer",
    "PsblAnalyzer",
    "RspamdAnalyzer",
    "SandboxAnalyzer",
    "SpamHeaderAnalyzer",
    "SpamhausAnalyzer",
    "UrlAnalyzer",
    "UrlhausAnalyzer",
    "VirusTotalAnalyzer",
    "WordingAnalyzer",
    "build_analyzers",
    "offline_analyzers",
]
