"""Combine findings into a 0-100 score and a level."""

from __future__ import annotations

from phishanalyzer.config import Settings
from phishanalyzer.models import Finding, Level, Severity, Verdict

MAX_SCORE = 100

# Signals that are each only suspicious, but together mean the email is Critical.
COMBINATIONS: list[tuple[frozenset[str], str, str]] = [
    (
        frozenset({"reputation.sender_domain_blocklisted", "auth.dmarc_fail"}),
        "combo.blocklisted_spoof",
        "The sender's domain is on the Spamhaus DBL and failed DMARC.",
    ),
]

# Signals whose points only count up to a limit, see score_findings
MAX_GUESS = 25
LIMITED = ("wording.like_phishing", "spam.advert")

# A stranger who asks for money, a login or sends a risky file gets extra points. These
# are the starts of the signal names that count as such a request.
STRANGERS = {"history.first_time_sender", "headers.unclear_sender"}
FIRST_TIME_POINTS = 10
RISKY_FROM_STRANGERS = (
    "fraud.",
    "attachments.",
    "people.",
    "content.credential_request",
    "content.payment_lure",
    "urls.imitates_brand",
    "urls.knows_reader",
)

# Weak signs that don't count for a sender the person trusts, when there's nothing else wrong.
QUIET_WHEN_TRUSTED = {
    "history.first_time_sender",
    "history.marked_phishing",  # they trusted the sender after that
    "headers.return_path_mismatch",  # normal for newsletters
    "wording.like_phishing",
    "spam.advert",
}


def _trust(findings: list[Finding]) -> list[Finding]:
    """Drop the weak signs for a trusted sender, but only if nothing else is wrong."""
    present = {f.signal for f in findings}
    # anyone can type an address, so without a DMARC pass the trust counts for nothing
    if not {"history.trusted_sender", "auth.dmarc_pass"} <= present:
        return findings
    # with two From lines we can't know which of them passed
    if "headers.unclear_sender" in present:
        return findings
    # A trusted person's mailbox can be broken into. So any other sign, like a link, a file or
    # a request for money, makes this email count as if nobody had trusted them.
    if any(
        (f.points > 0 or f.force_critical) and f.signal not in QUIET_WHEN_TRUSTED for f in findings
    ):
        return findings
    return [
        f.model_copy(update={"points": 0}) if f.signal in QUIET_WHEN_TRUSTED else f
        for f in findings
    ]


def _first_time_request(findings: list[Finding], settings: Settings) -> list[Finding]:
    """Extra points when a first-time sender asks for something risky."""
    # a link that only mentions a brand, like an app for Shopify, isn't a request
    present = {
        f.signal
        for f in findings
        if f.points > 0
        and not f.unavailable
        and not (f.signal == "urls.imitates_brand" and f.evidence.get("match") == "mention")
    }
    risky = sorted(s for s in present if s.startswith(RISKY_FROM_STRANGERS))
    if not STRANGERS & present or not risky:
        return []
    return [
        Finding(
            signal="combo.first_time_request",
            points=settings.weights.get("combo.first_time_request", FIRST_TIME_POINTS),
            severity=Severity.MEDIUM,
            message="A sender this mailbox doesn't know is asking for money or account details, or "
            "sent a risky file.",
            evidence={"signals": risky},
        )
    ]


def _combinations(findings: list[Finding]) -> list[Finding]:
    present = {f.signal for f in findings if f.points > 0 and not f.unavailable}
    return [
        Finding(
            signal=signal,
            points=0,
            severity=Severity.CRITICAL,
            message=message,
            evidence={"signals": sorted(required)},
            force_critical=True,
        )
        for required, signal, message in COMBINATIONS
        if required <= present
    ]


def score_findings(findings: list[Finding], settings: Settings) -> Verdict:
    # Apply per-signal weight overrides from config.yaml.
    weighted = [
        f.model_copy(update={"points": settings.weights[f.signal]})
        if f.signal in settings.weights
        else f
        for f in findings
    ]
    weighted = _trust(weighted)
    weighted += _first_time_request(weighted, settings)
    weighted += _combinations(weighted)
    points = {name: 0 for name in LIMITED}
    total = 0
    for finding in weighted:
        if finding.unavailable:
            continue
        if finding.signal in points:
            points[finding.signal] += max(finding.points, 0)
        else:
            total += max(finding.points, 0)
    # these two can only lift the score up to a limit, and never lower it
    limits = settings.thresholds
    # The word model is a guess. It can help to reach Suspicious, but never High or Critical,
    # because a Critical email can be moved out of the inbox.
    # It also needs a second sign, and being new to the mailbox isn't one.
    second = any(
        f.points > 0 and not f.unavailable and f.signal not in {*LIMITED, *STRANGERS}
        for f in weighted
    )
    most = (limits.high if second else limits.suspicious) - 1
    guess = min(points["wording.like_phishing"], MAX_GUESS)
    total = max(total, min(total + guess, most))
    # An advert is a nuisance and not a danger. It can make an email Low, but it can't cause a
    # warning or make one worse.
    total = max(total, min(total + points["spam.advert"], limits.suspicious - 1))
    score = min(total, MAX_SCORE)
    level = settings.thresholds.level_for(score)

    if any(f.force_critical for f in weighted):
        level = Level.CRITICAL
        score = max(score, settings.thresholds.critical)

    ordered = sorted(weighted, key=lambda f: (f.force_critical, f.points), reverse=True)
    return Verdict(
        score=score,
        level=level,
        findings=ordered,
        partial=any(f.unavailable for f in weighted),
    )
