"""Code Created by: Eric Bertero

[2026-12-27]
* sender_checks.py
* Turns the SPF, DKIM and DMARC findings of one email into rows a person can read: did it
* pass, why not, and what that could mean. It only explains, it never changes the score.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from phishanalyzer.domains import same_org

# What each of the three checks asks, in everyday words
WHAT = {
    "SPF": "Was it sent from a server the sending domain allows?",
    "DKIM": "Does it carry a valid signature, so it wasn't changed on the way?",
    "DMARC": "Does the address you see in From match what was actually checked?",
}

# For every result: the short answer, its color, why it happens, and what it could mean
# The colors are "ok" (green), "bad" (red), "warn" (amber) and "none" (grey)
RESULTS: dict[str, tuple[str, str, str, str]] = {
    "spf_pass": (
        "Passed",
        "ok",
        "The server that sent it is on the sending domain's list.",
        "A scammer can pass this too, using a domain they own.",
    ),
    "spf_fail": (
        "Failed",
        "bad",
        "The sending server is not on the domain's list, and the domain says to reject it.",
        "Someone may be pretending to be that domain. It can also happen when email is "
        "automatically forwarded.",
    ),
    "spf_softfail": (
        "Failed (soft)",
        "warn",
        "The sending server is not on the list, but the domain only asks to treat it "
        "with suspicion.",
        "Often a forwarded email or a company that forgot to list one of its servers. "
        "It can also be a fake.",
    ),
    "spf_neutral": (
        "No answer",
        "none",
        "The domain has a list but doesn't say either way about this server.",
        "It proves nothing, for or against.",
    ),
    "spf_none": (
        "No result",
        "none",
        "The domain publishes no list of its servers, or your mail service didn't record "
        "this check.",
        "It is not a failure, but nothing shows the server is allowed to send it.",
    ),
    "spf_temperror": (
        "Couldn't check",
        "none",
        "Looking up the domain's list failed for a moment.",
        "Usually a network hiccup. It says nothing about the email.",
    ),
    "spf_permerror": (
        "Couldn't check",
        "warn",
        "The domain's list is set up wrong, so it can't be read.",
        "A mistake by whoever runs the domain. Nothing is proven either way.",
    ),
    "dkim_pass": (
        "Passed",
        "ok",
        "The signature is valid.",
        "The signed parts weren't changed after it was sent.",
    ),
    "dkim_fail": (
        "Failed",
        "bad",
        "There is a signature, but it doesn't match the email.",
        "The email was changed on the way or the signature is faked. Mailing lists that "
        "add a footer can cause this too.",
    ),
    "dkim_none": (
        "No valid signature",
        "none",
        "The email isn't signed, or your mail service didn't record a passing signature.",
        "It is not proof of a fake, but nothing shows the email is unchanged.",
    ),
    "dkim_unaligned": (
        "Passed for another domain",
        "warn",
        "The signature is valid, but it belongs to a different domain than the From address.",
        "Normal for some newsletter services. It doesn't prove the From address is real.",
    ),
    "dkim_temperror": (
        "Couldn't check",
        "none",
        "Looking up the signing key failed for a moment.",
        "Usually a network hiccup. It says nothing about the email.",
    ),
    "dkim_permerror": (
        "Couldn't check",
        "warn",
        "The signature or its key is set up wrong, so it can't be checked.",
        "Nothing is proven either way.",
    ),
    "dmarc_temperror": (
        "Couldn't check",
        "none",
        "Looking up the domain's rule failed for a moment.",
        "Usually a network hiccup. It says nothing about the email.",
    ),
    "dmarc_permerror": (
        "Couldn't check",
        "warn",
        "The domain's rule is set up wrong, so it can't be read.",
        "Nothing is proven either way.",
    ),
    # Microsoft's word for "no rule published, but it would likely have passed"
    "dmarc_bestguesspass": (
        "No result",
        "none",
        "The domain hasn't set up DMARC, though it would probably have passed.",
        "It is not a failure, but it isn't proof either.",
    ),
    "dmarc_pass": (
        "Passed",
        "ok",
        "SPF or DKIM passed for the same domain as the From address.",
        "The From domain is very likely real. The domain itself can still belong to a scammer.",
    ),
    "dmarc_fail": (
        "Failed",
        "bad",
        "Neither SPF nor DKIM passed for the domain in the From address.",
        "A strong sign that someone is faking the sender. Mailing lists and forwarding can "
        "also cause it. Don't trust the From address without checking.",
    ),
    "dmarc_none": (
        "No result",
        "none",
        "The domain hasn't set up DMARC, or your mail service didn't record it.",
        "It is not a failure, but the From address could be faked without being caught.",
    ),
}

# Used when nothing was written down at all, like a saved file or an internal email
NOT_RECORDED = (
    "Not recorded",
    "none",
    "This email has no record of the check. Saved, forwarded and internal emails often don't.",
    "It didn't fail. It just couldn't be looked at.",
)
# Used when the "passed" lines could have been typed by the sender
NOT_TRUSTED = (
    "Can't confirm",
    "warn",
    "We can't tell which server wrote the result, so a pass was ignored.",
    "A sender can fake these lines, so don't count this as passed.",
)
# What the domain asks mail services to do when this check fails
POLICIES = {
    "none": "If this check fails, the domain asks only to be told, not to block anything",
    "quarantine": "If this check fails, the domain asks for the email to go to junk",
    "reject": "If this check fails, the domain asks for the email to be refused",
}

# A word from the server we don't know
OTHER_RESULT = (
    "Not passed",
    "warn",
    "Your mail service reported a result that isn't a pass.",
    "Treat it as not proven.",
)


@dataclass
class Check:
    name: str
    question: str
    answer: str
    color: str
    why: str
    meaning: str
    # Extra facts from the email, like which domain signed it
    detail: str = ""


def sender_checks(findings: list[dict[str, Any]]) -> list[Check]:
    """One row each for SPF, DKIM and DMARC, or nothing if the checks never ran."""
    # newer emails keep every result in one place, which also says "missing"
    full = next((f for f in findings if f.get("signal") == "auth.checks"), None)
    if full and isinstance(full.get("evidence"), dict):
        return _from_full(full["evidence"])
    # older emails only have one finding per check
    found: dict[str, dict[str, Any]] = {}
    for f in findings:
        signal = str(f.get("signal", ""))
        if signal.startswith("auth."):
            found[signal.removeprefix("auth.")] = f
    # an email that couldn't be checked at all has none of these
    if not found:
        return []
    rows = []
    for name, question in WHAT.items():
        start = name.lower() + "_"
        key = next((k for k in found if k.startswith(start)), None)
        # "passed for another domain" is still a pass, which the sender could have typed
        if key == "dkim_unaligned" and "untrusted_results" in found:
            text = NOT_TRUSTED
        elif key:
            text = RESULTS.get(key, OTHER_RESULT)
        elif "untrusted_results" in found:
            text = NOT_TRUSTED
        else:
            text = NOT_RECORDED
        evidence = found[key].get("evidence") if key else None
        rows.append(Check(name, question, *text, detail=_detail(evidence)))
    return rows


def _from_full(evidence: dict[str, Any]) -> list[Check]:
    """Rows built from the server's own words for each check."""
    trusted = evidence.get("trusted") is True
    rows = []
    for name, question in WHAT.items():
        entry = evidence.get(name.lower())
        # DKIM can have several signatures, so look for the best one
        entries = entry if isinstance(entry, list) else [entry]
        entries = [e for e in entries if isinstance(e, dict)]
        sender = evidence.get("from_domain")
        # with several signatures: one from the sender's own domain that passed, then any
        # pass, then a fail, then whatever came first
        passed = [e for e in entries if e.get("result") == "pass"]
        own = [e for e in passed if sender and same_org(str(e.get("domain")), str(sender))]
        failed = [e for e in entries if e.get("result") == "fail"]
        best = (own or passed or failed or entries or [{}])[0]
        result = str(best.get("result") or "missing")
        key = f"{name.lower()}_{result}"
        domain = best.get("domain")
        # a signature can be fine but belong to someone else
        if key == "dkim_pass" and domain and sender and not same_org(str(domain), str(sender)):
            key = "dkim_unaligned"
        if result == "missing":
            text = NOT_RECORDED
        elif result == "pass" and not trusted:
            text = NOT_TRUSTED
        elif key in RESULTS:
            text = RESULTS[key]
        else:
            text = OTHER_RESULT
        detail = f"Domain checked: {str(domain)[:100]}" if domain else ""
        policy = best.get("policy")
        # only show the domain's rule when we believe who wrote it down
        if name == "DMARC" and trusted and str(policy) in POLICIES:
            detail += f". {POLICIES[str(policy)]}"
        rows.append(Check(name, question, *text, detail=detail.lstrip(". ")))
    return rows


def _detail(evidence: Any) -> str:
    """Which domain signed it, when the finding says so."""
    if not isinstance(evidence, dict):
        return ""
    signers = evidence.get("signers")
    if not isinstance(signers, list) or not signers:
        return ""
    # these come from the email, so keep them short
    return "Signed by " + ", ".join(str(s)[:100] for s in signers[:3])
