"""SPF / DKIM / DMARC results, as recorded by the recipient's mail server."""

from __future__ import annotations

import ipaddress
import re
from itertools import pairwise

from phishanalyzer.domains import domain_of_address, is_ip, same_org
from phishanalyzer.models import Email, Finding, ReceivedHop, Severity
from phishanalyzer.parsing.received import origin_hop

# A result only counts at the start of a part, like "; dmarc=pass ...". The sender controls
# some of the text later in a part (smtp.mailfrom=...), and could write "dmarc=pass" there.
_RESULT = re.compile(r"\s*(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)\b(.*)", re.I | re.S)
# A quote that never closes runs to the end. That keeps this fast on a header full of quotes,
# and nothing the sender wrote after an open quote gets counted as a result.
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*(?:"|\\?\Z)', re.S)
# Exchange Online servers have addresses like 2603:10a6:... and 2603:10b6:...
_MICROSOFT_INSIDE = ipaddress.ip_network("2603:1000::/24")
_COMMENT = re.compile(r"\([^()]*\)")
_DKIM_DOMAIN = re.compile(r"header\.(?:d|i)=@?([^\s;]+)", re.I)

# SPF result -> (points, severity). `pass` is reported as info with 0 points.
_SPF = {
    "fail": (15, Severity.MEDIUM),
    "softfail": (8, Severity.LOW),
    "neutral": (5, Severity.LOW),
    "none": (5, Severity.LOW),
    "temperror": (3, Severity.LOW),
    "permerror": (5, Severity.LOW),
}


def parse_auth_results(value: str) -> dict[str, list[tuple[str, str]]]:
    """`Authentication-Results` -> {"dkim": [("pass", "header.i=@x.com ...")], ...}."""
    results: dict[str, list[tuple[str, str]]] = {}
    # Quoted text and comments can hold a ";" written by the sender, so they go first.
    # Comments can sit inside each other, so keep going until none are left (10 is plenty).
    value = _QUOTED.sub("", value)
    for _ in range(10):
        value, removed = _COMMENT.subn(" ", value)
        if not removed:
            break
    for part in value.split(";"):
        if match := _RESULT.match(part):
            method, result, props = match.groups()
            results.setdefault(method.lower(), []).append((result.lower(), props))
    return results


def _inside_microsoft(address: str | None) -> bool:
    """True for an address Microsoft's mail servers use to talk to each other."""
    if not is_ip(address):
        return False
    ip = ipaddress.ip_address(address)
    return ip.is_private or (ip.version == 6 and ip in _MICROSOFT_INSIDE)


def _handed_over(above: ReceivedHop, below: ReceivedHop) -> bool:
    """True if a Microsoft server got the email from the Microsoft server one line below."""
    name = above.from_helo or ""
    giver = (below.by_host or "").split(".")[0]
    # the sender picks its own name, but not its address
    ours = name.endswith((".outlook.com", ".office365.us")) and _inside_microsoft(above.from_ip)
    return bool(giver) and ours and name.startswith(f"{giver}.")


def received_by_microsoft(email: Email) -> bool:
    """True when Microsoft's servers took in the email from outside and kept it."""
    top = email.received[0].by_host or "" if email.received else ""
    origin = origin_hop(email.received)
    outside = next((i for i, hop in enumerate(email.received) if hop is origin), None)
    if outside is None or not top.endswith((".outlook.com", ".office365.us")):
        return False
    # Each server names the one it got the email from, so all the lines from the top down to
    # the server that took it in must join up. Lines the sender made up don't.
    chain = email.received[: outside + 1]
    return all(_handed_over(above, below) for above, below in pairwise(chain))


def written_by_receiver(email: Email) -> bool:
    """True when the server that took in the email also wrote its authentication results.

    Each server adds its lines on top, so everything below the line of the first outside
    server could have been written by the sender.
    """
    names = [name.lower() for name, _ in email.headers]
    # Microsoft's own servers have public addresses too, and origin_hop knows how to skip them
    origin = origin_hop(email.received)
    outside = next((i for i, hop in enumerate(email.received) if hop is origin), None)
    if outside is None or "authentication-results" not in names:
        return False
    top = email.received[0].by_host or ""
    # where the results are, counted in Received lines above them
    place = names[: names.index("authentication-results")].count("received")
    # the header starts with the name of the server that wrote it
    author = (email.header("Authentication-Results") or "").split(";")[0].split()[:1]
    if not author or "=" in author[0]:
        # Microsoft is the one big provider that leaves its name out
        return place <= outside and received_by_microsoft(email)
    # Gmail writes its results right below its Received line, and always writes them. Its
    # inside servers use an address starting with 2002:a as their name.
    if author[0].lower() == "mx.google.com":
        ours = top.endswith(".google.com") or top.startswith("2002:a")
        receiver = email.received[outside].by_host == "mx.google.com"
        return ours and receiver and place <= outside + 1
    return "." in top and same_org(author[0], top) and place <= outside


# who sent it, as the SPF part of the header names it
_SPF_DOMAIN = re.compile(r"(?:smtp\.(?:mailfrom|helo)|envelope-from)=([^\s;]+)", re.I)
# what the sender's domain asks servers to do with fakes. Gmail puts it in a comment.
_POLICY = re.compile(r"\s*dmarc\s*=\s*[a-z]+\s*\(p=(none|quarantine|reject)\b", re.I)


def _domain(pattern: re.Pattern[str], props: str) -> str | None:
    """The domain named in one result. The sender may have picked it, so it's cut short."""
    match = pattern.search(props)
    if not match:
        return None
    domain = match.group(1).rpartition("@")[2].strip("<>\"'").lower()[:253]
    # Microsoft writes "none" when there is no domain
    return None if domain in ("", "none") else domain


def checks_summary(header: str | None, from_domain: str | None, trusted: bool) -> Finding:
    """Every result as the server wrote it, so the technical details can show them all."""
    results = parse_auth_results(header or "")
    spf, spf_props = next(iter(results.get("spf", [])), ("missing", ""))
    dmarc = next((result for result, _ in results.get("dmarc", [])), "missing")
    parts = _QUOTED.sub("", header or "").split(";")
    policies = {m.group(1).lower() for part in parts if (m := _POLICY.match(part))}
    if dmarc == "missing":
        policies = set()
    return Finding(
        signal="auth.checks",
        points=0,
        severity=Severity.INFO,
        message="The SPF, DKIM and DMARC results, as the mail server wrote them.",
        evidence={
            "trusted": trusted,
            "spf": {"result": spf[:20], "domain": _domain(_SPF_DOMAIN, spf_props)},
            "dkim": [
                {"result": result[:20], "domain": _domain(_DKIM_DOMAIN, props)}
                for result, props in results.get("dkim", [])[:5]
            ]
            or [{"result": "missing", "domain": None}],
            # two different policies means somebody made one up
            "dmarc": {
                "result": dmarc[:20],
                "policy": policies.pop() if len(policies) == 1 else None,
            },
            "from_domain": from_domain,
        },
    )


class AuthAnalyzer:
    name = "auth"

    async def analyze(self, email: Email) -> list[Finding]:
        # Only the topmost header was written by the recipient's server; lower ones could
        # have been injected by the sender.
        header = email.header("Authentication-Results")
        from_domain = domain_of_address(email.from_addr)
        if header is None:
            spf_header = email.header("Received-SPF")
            if spf_header is None:
                return [
                    Finding(
                        signal="auth.no_results",
                        points=0,
                        severity=Severity.INFO,
                        message="No authentication results recorded (forwarded, exported or "
                        "internal message); SPF/DKIM/DMARC could not be evaluated.",
                    ),
                    checks_summary(None, from_domain, trusted=False),
                ]
            # only the result and the sender's address, the comment can hold anything
            sender = re.search(r"\benvelope-from=[^\s;]+", _COMMENT.sub(" ", spf_header))
            header = "spf=" + spf_header.split()[0] if spf_header.split() else ""
            header += f" {sender.group(0)}" if header and sender else ""

        results = parse_auth_results(header)
        trusted = written_by_receiver(email)
        summary = checks_summary(header, from_domain, trusted)
        findings = [
            *self._spf(results.get("spf", [])),
            *self._dkim(results.get("dkim", []), from_domain),
            *self._dmarc(results.get("dmarc", [])),
        ]
        if trusted:
            return [*findings, summary]
        # The sender may have written this header, so a "pass" in it proves nothing. Bad
        # results still count, because nobody fakes a bad result for their own email.
        return [
            Finding(
                signal="auth.untrusted_results",
                points=0,
                severity=Severity.INFO,
                message="We can't tell which server wrote the SPF, DKIM and DMARC results, so "
                "the ones that say pass were ignored.",
            ),
            *(f for f in findings if f.points > 0),
            summary,
        ]

    def _spf(self, results: list[tuple[str, str]]) -> list[Finding]:
        result = results[0][0] if results else "none"
        if result == "pass":
            return [
                Finding(
                    signal="auth.spf_pass", points=0, severity=Severity.INFO, message="SPF passed."
                )
            ]
        points, severity = _SPF.get(result, (5, Severity.LOW))
        return [
            Finding(
                signal=f"auth.spf_{result}",
                points=points,
                severity=severity,
                message=f"SPF result is '{result}': the sending server is not authorised "
                "by the envelope sender's domain.",
                evidence={"spf": result},
            )
        ]

    def _dkim(self, results: list[tuple[str, str]], from_domain: str | None) -> list[Finding]:
        passing = [props for result, props in results if result == "pass"]
        if not passing:
            failed = any(result == "fail" for result, _ in results)
            return [
                Finding(
                    signal="auth.dkim_fail" if failed else "auth.dkim_none",
                    points=15 if failed else 5,
                    severity=Severity.MEDIUM if failed else Severity.LOW,
                    message="DKIM signature failed verification: the message may have been "
                    "altered or forged."
                    if failed
                    else "Message is not DKIM-signed.",
                )
            ]
        signers = [m.group(1).lower() for p in passing if (m := _DKIM_DOMAIN.search(p))]
        if from_domain and signers and not any(same_org(s, from_domain) for s in signers):
            return [
                Finding(
                    signal="auth.dkim_unaligned",
                    points=5,
                    severity=Severity.LOW,
                    message="DKIM passed, but only for a domain unrelated to the From address.",
                    evidence={"signers": signers, "from_domain": from_domain},
                )
            ]
        return [
            Finding(
                signal="auth.dkim_pass",
                points=0,
                severity=Severity.INFO,
                message="DKIM passed.",
                evidence={"signers": signers},
            )
        ]

    def _dmarc(self, results: list[tuple[str, str]]) -> list[Finding]:
        result = results[0][0] if results else "none"
        if result == "pass":
            return [
                Finding(
                    signal="auth.dmarc_pass",
                    points=0,
                    severity=Severity.INFO,
                    message="DMARC passed: the From domain is authenticated.",
                )
            ]
        if result == "fail":
            return [
                Finding(
                    signal="auth.dmarc_fail",
                    points=30,
                    severity=Severity.HIGH,
                    message="DMARC failed: the From domain did not authenticate this "
                    "message. A strong sign of spoofing.",
                )
            ]
        return [
            Finding(
                signal="auth.dmarc_none",
                points=10,
                severity=Severity.LOW,
                message="No DMARC result: nothing ties the visible From domain to the "
                "authenticated sender.",
                evidence={"dmarc": result},
            )
        ]
