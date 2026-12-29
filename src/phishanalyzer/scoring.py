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
GUESS = "wording.like_phishing"
LIMITED = (GUESS, "spam.advert")
# what the email wants from you, only used together with the word model
ASKS = "content.asks_something"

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
    weighted += _first_time_request(weighted, settings)
    weighted += _combinations(weighted)
    # Every bill asks for money, so a request only means something in an email that sounds bad
    guessed = any(f.signal == GUESS and f.points > 0 for f in weighted)
    weighted = [f for f in weighted if f.signal != ASKS or guessed]
    points = {name: 0 for name in LIMITED}
    total = asks = 0
    for finding in weighted:
        if finding.unavailable:
            continue
        if finding.signal in points:
            points[finding.signal] += max(finding.points, 0)
        elif finding.signal == ASKS:
            asks = max(finding.points, 0)
        else:
            total += max(finding.points, 0)
    # when the other checks found a better second sign, the request would only be noise
    others = sum(
        max(f.points, 0)
        for f in weighted
        if not f.unavailable and f.signal not in {*LIMITED, *STRANGERS, ASKS}
    )
    if others >= asks:
        weighted = [f for f in weighted if f.signal != ASKS]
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
    guess = min(points[GUESS], MAX_GUESS)
    # The request is that second sign when the other checks found nothing better. It isn't added
    # on top of them.
    total = max(total, min(max(total, asks) + guess, most))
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
