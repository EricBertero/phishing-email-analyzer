"""Code Created by: Eric Bertero

2026-12-27
* spam.py
* Reads the answers other spam filters left in the email (SpamAssassin, rspamd, Microsoft).
"""

from __future__ import annotations

import re

from phishanalyzer.analyzers.auth import received_by_microsoft
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.rspamd import RspamdClient
from phishanalyzer.models import Email, Finding, Severity

_SA_SCORE = re.compile(r"score=(-?\d+(?:\.\d+)?)", re.I)
_SA_REQUIRED = re.compile(r"required=(-?\d+(?:\.\d+)?)", re.I)
_SCL = re.compile(r"SCL:\s*(-?\d+)", re.I)

# What Microsoft calls an attack, with the points it gets. The full list is on
# https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo
_ATTACKS = {
    "HPHSH": 40,  # sure it's phishing
    "HPHISH": 40,
    "MALW": 40,  # a harmful file
    "AMP": 40,
    "SAP": 40,
    "PHSH": 25,  # phishing
    "INTOS": 25,  # phishing from inside the company
    "BIMP": 25,  # pretends to be a brand, a domain or a person
    "DIMP": 25,
    "GIMP": 25,
    "UIMP": 25,
    "SPOOF": 10,  # a faked sender, but forwarded mail can look like that too
}
_JUNK = ("SPM", "HSPM")
# the user or an admin said this sender is fine, or took the email out of quarantine
_ALLOWED = ("SFE", "SKA", "SKI", "SKN", "SKQ")


def _fields(header: str) -> dict[str, str]:
    """`SCL:1;CAT:PHSH;` -> {"SCL": "1", "CAT": "PHSH"}. The first of two equal names wins."""
    fields: dict[str, str] = {}
    for part in header.split(";"):
        name, _, value = part.partition(":")
        fields.setdefault(name.strip().upper(), value.strip().upper())
    return fields


def _microsoft(email: Email) -> list[Finding]:
    """What Microsoft's own filter said about an email it received."""
    reports = [_fields(value) for value in email.header_all("X-Forefront-Antispam-Report")]
    found = {report.get("CAT", "") for report in reports}
    # Every report counts here. A fake one can only make the email look worse.
    if attacks := found & _ATTACKS.keys():
        worst = max(sorted(attacks), key=lambda name: _ATTACKS[name])
        points = _ATTACKS[worst]
        return [
            Finding(
                signal="reputation.microsoft_phishing",
                points=points,
                severity=Severity.HIGH if points >= 40 else Severity.MEDIUM,
                message=f"Microsoft's filter called this message an attack ({worst}).",
                evidence={"category": worst},
            )
        ]

    # A scammer could write "spam" into a phishing email to make it look harmless. So the rest
    # only counts when Microsoft received the email and there's a single report.
    trusted = len(reports) <= 1 and received_by_microsoft(email)
    allowed = any(report.get("SFV") in _ALLOWED for report in reports)
    source = (
        email.header("X-MS-Exchange-Organization-SCL")
        or email.header("X-Forefront-Antispam-Report")
        or ""
    )
    match = _SCL.search(source) or re.fullmatch(r"\s*(-?\d+)\s*", source)
    scl = int(match.group(1)) if match else None
    junk = trusted and not allowed and found & set(_JUNK)
    if junk or (scl is not None and scl >= 5):
        return [
            Finding(
                signal="spam.exchange_scl",
                points=20,
                severity=Severity.MEDIUM,
                message="Microsoft Exchange rated this message spam"
                + (f" (SCL {scl})." if scl is not None else "."),
                evidence={"scl": scl},
            )
        ]

    # how many people complain about this mass mailer, from 0 to 9
    levels = [_fields(value).get("BCL", "") for value in email.header_all("X-Microsoft-Antispam")]
    if not trusted or allowed or len(levels) != 1 or not re.fullmatch("[4-9]", levels[0]):
        return []
    level = int(levels[0])
    return [
        Finding(
            signal="spam.bulk_complaints",
            points=10 if level >= 8 else 5,
            severity=Severity.LOW,
            message=f"Microsoft gets complaints about mass mail from this sender (BCL {level}).",
            evidence={"bcl": level},
        )
    ]


class SpamHeaderAnalyzer:
    """Reads existing spam-filter headers.

    Senders can forge these headers, but only to make a message look *cleaner*, so only
    spam-positive verdicts are scored. Negative ones are ignored rather than trusted.
    """

    name = "spam"

    async def analyze(self, email: Email) -> list[Finding]:
        findings: list[Finding] = []
        status = email.header("X-Spam-Status") or ""
        flag = (email.header("X-Spam-Flag") or "").strip().lower()
        score_text = email.header("X-Spam-Score")
        score_match = _SA_SCORE.search(status)
        score = float(score_match.group(1)) if score_match else _to_float(score_text)
        required_match = _SA_REQUIRED.search(status)
        required = float(required_match.group(1)) if required_match else 5.0

        if (
            status.lower().startswith("yes")
            or flag == "yes"
            or (score is not None and score >= required)
        ):
            findings.append(
                Finding(
                    signal="spam.filter_flagged",
                    points=20,
                    severity=Severity.MEDIUM,
                    message="An upstream spam filter flagged this message as spam"
                    + (
                        f" (score {score:g}, threshold {required:g})." if score is not None else "."
                    ),
                    evidence={"score": score, "required": required},
                )
            )

        return findings + _microsoft(email)


def _to_float(value: str | None) -> float | None:
    try:
        return float(value) if value else None
    except ValueError:
        return None


# rspamd action -> (points, severity). "no action" scores nothing.
_RSPAMD_ACTIONS = {
    "reject": (25, Severity.HIGH),
    "rewrite subject": (15, Severity.MEDIUM),
    "add header": (15, Severity.MEDIUM),
    "soft reject": (5, Severity.LOW),
    "greylist": (5, Severity.LOW),
}


class RspamdAnalyzer:
    """A real spam score from a local rspamd instance (Bayes, fuzzy hashes, RBLs...)."""

    name = "rspamd"

    def __init__(self, client: RspamdClient):
        self.client = client

    async def analyze(self, email: Email) -> list[Finding]:
        if not email.raw:
            return []
        try:
            result = await self.client.check(email.raw, ip=email.sender_ip, sender=email.from_addr)
        except IntelUnavailable as exc:
            return [
                Finding(
                    signal="rspamd.unavailable",
                    points=0,
                    severity=Severity.INFO,
                    message=f"rspamd could not be reached: {exc}",
                    unavailable=True,
                )
            ]
        points, severity = _RSPAMD_ACTIONS.get(result["action"], (0, Severity.INFO))
        return [
            Finding(
                signal="spam.rspamd",
                points=points,
                severity=severity,
                message=f"rspamd spam score {result['score']:.1f} "
                f"(reject at {result['required']:.1f}): action '{result['action']}'.",
                evidence=result,
            )
        ]
