"""Code Created by: Eric Bertero

2026-12-27
* kinds.py
* Says if a bad email is likely phishing or likely spam, from the findings the checks made.

Phishing wants something from you: a login, money, card details or an opened file. Spam only
wants to sell. The answer never changes the score. It uses nothing but the saved findings, so it
also works for emails that were checked before this file existed.
"""

from __future__ import annotations

from phishanalyzer.models import Finding, Kind, Level

# Signs that somebody wants to trick you. These are the starts of the signal names.
_PHISHING = (
    "fraud.",
    "people.",
    "attachments.",
    "content.credential_request",
    "content.html_form",
    "headers.brand_impersonation",
    "headers.display_name_spoof",
    "headers.lookalike_domain",
    "headers.punycode_domain",
    "auth.dmarc_fail",
    "reputation.sender_phishing_list",
    "reputation.link_domain_blocklisted",
    "urls.ip_address",
    "urls.phishing_list",
    "urls.punycode",
    "urls.second_phishing_list",
    "urls.text_mismatch",
    "urls.urlhaus_",
    "urls.userinfo",
    "urls.vt_",
    "combo.blocklisted_spoof",
)
# Signs of advertising and mass mail
_SPAM = (
    "spam.",
    "content.prize_lure",
    "fraud.easy_money",
    "reputation.ip_spamtrap",
)
# Everything else, like a new domain or a short link, is used by both, so it says nothing.

# one sign this strong is enough, whatever else the email looks like
_CLEAR = 25
# less than this is only a hint
_ENOUGH = 15


def _is(finding: Finding, starts: tuple[str, ...]) -> bool:
    # a check that couldn't run proves nothing
    counts = finding.points > 0 or finding.force_critical
    return counts and not finding.unavailable and finding.signal.startswith(starts)


def _split(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    spam = [f for f in findings if _is(f, _SPAM)]
    return [f for f in findings if _is(f, _PHISHING) and f not in spam], spam


def kind_of(findings: list[Finding], level: Level | None) -> Kind | None:
    """Likely phishing or spam, or None when the email looks fine or wasn't checked.

    A Low email is most likely fine, so it can only be called spam. Calling it phishing would
    say the opposite of the verdict next to it.
    """
    if level is None or Level(level) is Level.CLEAN:
        return None
    phishing, spam = _split(findings)
    tricks, adverts = sum(f.points for f in phishing), sum(f.points for f in spam)
    if Level(level) is Level.LOW:
        return Kind.SPAM if adverts >= _ENOUGH and adverts > tricks else None
    # calling phishing "spam" is the worse mistake, so phishing wins when both fit
    if any(f.force_critical or f.points >= _CLEAR for f in phishing):
        return Kind.PHISHING
    if tricks >= _ENOUGH and tricks >= adverts:
        return Kind.PHISHING
    if adverts >= _ENOUGH:
        return Kind.SPAM
    return Kind.UNSURE


def reasons_for(findings: list[Finding], kind: Kind | None) -> list[str]:
    """The signal names behind the answer, strongest first."""
    phishing, spam = _split(findings)
    chosen = {Kind.PHISHING: phishing, Kind.SPAM: spam}.get(kind, [])
    chosen = sorted(chosen, key=lambda f: (f.force_critical, f.points), reverse=True)
    return [f.signal for f in chosen]
