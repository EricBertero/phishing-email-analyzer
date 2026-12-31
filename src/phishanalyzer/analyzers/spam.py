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
from phishanalyzer.parsing.received import origin_hop

_SA_SCORE = re.compile(r"score=(-?\d+(?:\.\d+)?)", re.I)
_SA_REQUIRED = re.compile(r"required=(-?\d+(?:\.\d+)?)", re.I)
_SCL = re.compile(r"SCL:\s*(-?\d{1,3})", re.I)
# the parts of Microsoft's reports that we read, like "CAT:PHSH;"
_FIELD = re.compile(r"(?:^|;)\s*(CAT|SFV|BCL)\s*:\s*([A-Za-z0-9]{0,10})", re.I)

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
}
_JUNK = ("SPM", "HSPM")
# the user or an admin said this sender is fine, or took the email out of quarantine
_ALLOWED = ("SFE", "SKA", "SKI", "SKN", "SKQ")


def _values(headers: list[str], name: str) -> list[str]:
    """Every value of one field: `SCL:1;CAT:PHSH;` has "PHSH" for "CAT"."""
    found = (match for header in headers for match in _FIELD.finditer(header))
    return [match[2].upper() for match in found if match[1].upper() == name]


def _microsoft(email: Email) -> list[Finding]:
    """What Microsoft's own filter said about an email it received."""
    reports = email.header_all("X-Forefront-Antispam-Report")
    answers = _values(reports, "CAT")
    # A sender can write these headers too. An attack counts wherever it's written, because
    # faking that only makes the email look worse. It has more points than spam.
    if attacks := set(answers) & _ATTACKS.keys():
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

    # Anything that could help the sender only counts when Microsoft received the email and
    # there's one answer. If there are two, one of them may be the sender's.
    received = received_by_microsoft(email)
    trusted = received and len(reports) <= 1 and len(answers) <= 1
    # every report has to say it, so an extra one from the sender isn't enough
    filters = [_values([report], "SFV") for report in reports]
    allowed = (
        received
        and bool(filters)
        and all(found and set(found) <= set(_ALLOWED) for found in filters)
    )
    # The highest number counts, so a second and lower one can't hide it. For an allowed sender
    # the one in the report doesn't count.
    numbers = [int(n) for report in reports if not allowed for n in _SCL.findall(report)]
    for value in email.header_all("X-MS-Exchange-Organization-SCL"):
        numbers += [int(n) for n in re.findall(r"^\s*(?:SCL:\s*)?(-?\d{1,3})\d*\s*$", value, re.I)]
    scl = max(numbers, default=None)
    is_spam = (scl is not None and scl >= 5) or (not allowed and bool(set(answers) & set(_JUNK)))
    if received and not allowed and "SPOOF" in answers:
        return [
            Finding(
                # forwarded mail can look faked too, so this alone is worth little
                signal="auth.microsoft_spoof",
                points=20 if is_spam else 10,
                severity=Severity.MEDIUM if is_spam else Severity.LOW,
                message="Microsoft's filter says the sender address is faked.",
                evidence={"scl": scl},
            )
        ]
    if is_spam:
        sure = trusted and not allowed and len({number >= 5 for number in numbers}) <= 1
        return [
            Finding(
                # A scammer could write "spam" into a phishing email to make it look harmless.
                # So it only counts for the spam label when Microsoft wrote it
                # and nothing it wrote says otherwise.
                signal="spam.exchange_scl" if sure else "reputation.exchange_spam",
                points=20,
                severity=Severity.MEDIUM,
                message="Microsoft Exchange rated this message spam"
                + (f" (SCL {scl})." if scl is not None else "."),
                evidence={"scl": scl},
            )
        ]

    # how many people complain about this mass mailer, from 0 to 9
    levels = _values(email.header_all("X-Microsoft-Antispam"), "BCL")
    level = max((int(n) for n in levels if re.fullmatch("[0-9]", n)), default=0)
    if not received or allowed or level < 4:
        return []
    return [
        Finding(
            signal="spam.bulk_complaints"
            if trusted and len(levels) == 1
            else "reputation.exchange_spam",
            points=10 if level >= 8 else 5,
            severity=Severity.LOW,
            message=f"Microsoft gets complaints about mass mail from this sender (BCL {level}).",
            evidence={"bcl": level},
        )
    ]


# the headers where a filter writes its answer
_MARKS = {"x-spam-status", "x-spam-flag", "x-spam-score"}
# Gmail and Outlook never write X-Spam headers, so in their mailboxes the sender did
_NO_MARKS = (".google.com", ".outlook.com", ".office365.us")


def _own_headers(email: Email) -> list[tuple[str, str]]:
    """The headers that the mailbox's own servers wrote.

    Each server adds its lines on top. So everything below the line of the server that took in
    the email was already there, and the sender could have written it.
    """
    origin = origin_hop(email.received)
    outside = next((i for i, hop in enumerate(email.received) if hop is origin), None)
    if outside is None or any(
        (hop.by_host or "").endswith(_NO_MARKS) for hop in email.received[: outside + 1]
    ):
        return []
    lines = [i for i, (name, _) in enumerate(email.headers) if name.lower() == "received"]
    return email.headers[: lines[outside]]


def _marked(headers: list[tuple[str, str]]) -> dict[str, float | None] | None:
    """The score and limit if a filter marked the email as spam. None if it didn't."""
    # of two headers with the same name the top one counts, because it was added last
    values = {name.lower(): value.strip() for name, value in reversed(headers)}
    status = values.get("x-spam-status", "")
    score = _number(_SA_SCORE.search(status))
    if score is None:
        # some servers round this one or write ten times the score, so it's the second choice
        score = _to_float(values.get("x-spam-score"))
    limit = _number(_SA_REQUIRED.search(status))
    limit = 5.0 if limit is None else limit
    says_so = status.lower().startswith("yes") or values.get("x-spam-flag", "").lower() == "yes"
    if not says_so and (score is None or not score >= limit):
        return None
    # a sender could write an endless number, which can't be saved
    return {"score": None if score is None else max(-1000, min(score, 1000)), "required": limit}


class SpamHeaderAnalyzer:
    """Reads what other spam filters wrote into the email.

    Senders can write these headers too. So "not spam" is ignored, and "spam" only counts for the
    spam label when the mailbox's own server wrote it. Otherwise a scammer could make a phishing
    email look like harmless spam.
    """

    name = "spam"

    async def analyze(self, email: Email) -> list[Finding]:
        findings: list[Finding] = []
        written = [header for header in _own_headers(email) if header[0].lower() in _MARKS]
        own = _marked(written)
        # the own server's "no" beats what another server wrote before it
        mark = own or _marked(email.headers)
        if not mark and not written:
            # Some servers add their mark at the bottom. Then a "no" from the sender stands above
            # it, so read it from the bottom too.
            mark = _marked(email.headers[::-1])
        if mark:
            score, required = mark["score"], mark["required"]
            findings.append(
                Finding(
                    signal="spam.filter_flagged" if own else "reputation.spam_mark",
                    points=20,
                    severity=Severity.MEDIUM,
                    message="An upstream spam filter flagged this message as spam"
                    + (
                        f" (score {score:g}, threshold {required:g})." if score is not None else "."
                    ),
                    evidence=mark,
                )
            )

        return findings + _microsoft(email)


def _number(match: re.Match[str] | None) -> float | None:
    return float(match.group(1)) if match else None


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
