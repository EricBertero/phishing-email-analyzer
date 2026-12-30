"""Parse the `Received:` chain to find where a message really came from."""

from __future__ import annotations

import re

from phishanalyzer.domains import is_ip, is_public_ip
from phishanalyzer.models import ReceivedHop

_FROM = re.compile(r"\bfrom\s+(\S+)", re.I)
# Hostname or bare IP: Gmail's internal hops use IPv6, e.g. "by 2002:adf:f18d::".
_BY = re.compile(r"\bby\s+([A-Za-z0-9.:\-]+)", re.I)
_PAREN = re.compile(r"\(([^()]*)\)")
# The name a server gives itself: "helo=[10.0.0.1]" or "HELO 10.0.0.1". The sender picks it, so
# an address in there isn't where the email came from.
_HELO = re.compile(r"\b(?:helo|ehlo)[= ]\s?\S+", re.I)
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# An IPv6 address has at most 45 characters. Without that limit, a sender could write a very
# long line of colons that takes minutes to check.
_IPV6 = re.compile(r"\[(?:IPv6:)?((?=[0-9a-fA-F]*:)[0-9a-fA-F:.]{2,45})\]")
# Exchange writes the address without square brackets: "(2603:10a6:20b:465::16)"
_BARE_IPV6 = re.compile(r"^ ?((?=[0-9a-fA-F]*:)[0-9a-fA-F:.]{2,45}) ?$")
# Microsoft's own servers pass a message around before and after the one that received it
_MICROSOFT = ".outlook.com"
_MICROSOFT_EDGE = ".mail.protection.outlook.com"
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}\.?$")


def parse_hop(value: str) -> ReceivedHop:
    value = " ".join(value.split())
    hop = ReceivedHop()
    by = _BY.search(value)
    if by:
        hop.by_host = by.group(1).lower().rstrip(".")
    if not (frm := _FROM.search(value)):
        return hop

    hop.from_helo = frm.group(1).strip("[]").lower().rstrip(".")
    # The "from" clause runs until "by"; its parenthesised groups carry what the receiver
    # observed. Typical forms:
    #   (mta1.example.com. [203.0.113.5])   (unknown [203.0.113.5])
    #   (HELO x) ([203.0.113.5])            (example.com. 203.0.113.5)
    end = by.start() if by and by.start() > frm.end() else len(value)
    groups = [_HELO.sub(" ", group) for group in _PAREN.findall(value[frm.end() : end])]
    for group in groups:
        for pattern in (_IPV6, _BARE_IPV6, _IPV4):
            if ip := pattern.search(group):
                hop.from_ip = ip.group(1)
                break
        if hop.from_ip:
            rdns = group.split()[0] if group.split() else ""
            if _HOST.match(rdns) and not is_ip(rdns.rstrip(".")):
                hop.from_rdns = rdns.lower().rstrip(".")
            break
    if hop.from_ip is None and is_ip(hop.from_helo):
        hop.from_ip = hop.from_helo
    return hop


def parse_received(values: list[str]) -> list[ReceivedHop]:
    """Hops newest-first, i.e. in header order."""
    return [parse_hop(v) for v in values]


def origin_hop(hops: list[ReceivedHop]) -> ReceivedHop | None:
    """The hop where the recipient's server accepted the message from the outside world.

    Headers are prepended by each server, so the topmost hop with a public connecting IP
    was written by the recipient's own infrastructure and is trustworthy. Everything
    below it could have been forged by the sender.
    """
    if hops and (hops[0].by_host or "").endswith(_MICROSOFT):
        # Microsoft's internal servers have public addresses too, so start at the server
        # that took the message in. Without one, the mail never left Microsoft.
        edge = (i for i, h in enumerate(hops) if (h.by_host or "").endswith(_MICROSOFT_EDGE))
        hops = hops[next(edge, len(hops)) :]
    return next((hop for hop in hops if is_public_ip(hop.from_ip)), None)
