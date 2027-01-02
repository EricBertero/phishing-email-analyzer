"""Parse the `Received:` chain to find where a message really came from."""

from __future__ import annotations

import re

from phishanalyzer.domains import is_ip, is_public_ip
from phishanalyzer.models import ReceivedHop

_FROM = re.compile(r"\bfrom\s+(\S+)", re.I)
# Hostname or bare IP: Gmail's internal hops use IPv6, e.g. "by 2002:adf:f18d::".
_BY = re.compile(r"\bby\s+([A-Za-z0-9.:\-]+)", re.I)
_PAREN = re.compile(r"\(([^()]*)\)")
# What the sender says about itself: "(HELO 10.0.0.1)" or "(account x HELO y)" fills
# its whole group, and "helo=[10.0.0.1]" or "ident=x" comes after the address. The sender picks
# it, so an address in there isn't where the email came from.
_HELO = re.compile(r"^ ?(?:helo|ehlo|account) [^=].*|(?:^| )(?:helo|ehlo|ident) ?=.*", re.I)
# These say nothing about the sender's address. The last two are for mail from the same computer.
_NO_SENDER = re.compile(r"(?:^| )port=\d+|^ ?(?:\[unix socket\]|localhost) ?$", re.I)
# Mail handed over on the same computer, or picked up from another mailbox by a program like
# fetchmail. Nobody connected to send it, so the line has no address of a sender.
_NOT_SENT = re.compile(r"\bwith (?:local|pop3|imap)", re.I)
# Exim writes "from [203.0.113.5]:57914", without a name in front
_ONLY_IP = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]{2,45})\](?::\d{1,5})?", re.I)
_BRACKET_IPV4 = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# An IPv6 address has at most 45 characters. Without that limit, a sender could write a very
# long line of colons that takes minutes to check.
_IPV6 = re.compile(r"\[(?:IPv6:)?((?=[0-9a-fA-F]*:)[0-9a-fA-F:.]{2,45})(?:%\w{1,20})?\]")
# Exchange writes the address without square brackets: "(2603:10a6:20b:465::16)".
# Inside a company it can end with the number of the network card: "(fe80::a1b2%12)"
_BARE_IPV6 = re.compile(r"^ ?((?=[0-9a-fA-F]*:)[0-9a-fA-F:.]{2,45})(?:%\w{1,20})? ?$")
# Microsoft's own servers pass a message around before and after the one that received it
_MICROSOFT = ".outlook.com"
_MICROSOFT_EDGE = ".mail.protection.outlook.com"
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}\.?$")


def _split(text: str) -> tuple[list[str], str]:
    """What's inside each outer pair of brackets, and the text with those parts blanked out.

    Smaller brackets stay in their group. The text keeps its length, so positions still fit.
    """
    groups, rest, depth, start, end = [], [], 0, 0, 0
    for i, char in enumerate(text):
        if char == "(":
            depth += 1
            if depth == 1:
                start = i + 1
                rest.append(text[end:i])
        elif char == ")" and depth:
            depth -= 1
            if depth == 0:
                groups.append(text[start:i])
                end = i + 1
                rest.append(" " * (end - start + 1))
    if depth:
        # a bracket that never closes would swallow the rest, so use the smallest pairs then
        return _PAREN.findall(text), text
    return groups, "".join(rest) + text[end:]


def parse_hop(value: str) -> ReceivedHop:
    value = " ".join(value.split())
    hop = ReceivedHop()
    # the sender can write "by" into its own name, and that's in brackets
    plain_text = _split(value)[1]
    by = _BY.search(plain_text)
    if by:
        hop.by_host = by.group(1).lower().rstrip(".")
    if not (frm := _FROM.search(value)):
        return hop

    only_ip = _ONLY_IP.fullmatch(frm.group(1))
    name = only_ip.group(1) if only_ip else frm.group(1).strip("[]")
    hop.from_helo = name.lower().rstrip(".")
    # The "from" clause runs until "by"; its parenthesised groups carry what the receiver
    # observed. Typical forms:
    #   (mta1.example.com. [203.0.113.5])   (unknown [203.0.113.5])
    #   (HELO x) ([203.0.113.5])            (example.com. 203.0.113.5)
    #   (r.example [203.0.113.5] (may be forged))
    received = by is not None and by.start() > frm.end()
    end = by.start() if by and received else len(value)
    #   [203.0.113.5]                       (user@203.0.113.5)
    groups, rest = _split(value[frm.end() : end])
    # what's before an @ is a user name that the sender's computer gave
    groups = [_HELO.sub("", group).rpartition("@")[2] for group in groups]
    for group in groups:
        for pattern in (_IPV6, _BRACKET_IPV4, _BARE_IPV6, _IPV4):
            if ip := pattern.search(group):
                hop.from_ip = ip.group(1)
                break
        if hop.from_ip:
            rdns = group.split()[0] if group.split() else ""
            if _HOST.match(rdns) and not is_ip(rdns.rstrip(".")):
                hop.from_rdns = rdns.lower().rstrip(".")
            break
    # an address the server wrote down in brackets always counts, whatever the line says after it
    if by and hop.from_ip is None and _NOT_SENT.match(plain_text[by.end() :].lstrip()):
        return hop
    if hop.from_ip is None and (plain := _ONLY_IP.search(rest)) and is_ip(plain.group(1)):
        hop.from_ip = plain.group(1)
    # something is written about the sender, but there's no address in it
    about = [_NO_SENDER.sub("", group).strip() for group in groups]
    hop.from_unclear = received and hop.from_ip is None and any(about)
    if hop.from_ip is None and is_ip(hop.from_helo):
        hop.from_ip = hop.from_helo
    # only the sender's own name for itself is there
    if received and hop.from_ip is None and "" in groups:
        hop.from_unclear = True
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
    # If a line above it has an address nobody can read, that line may be the one from outside
    hop = next((hop for hop in hops if is_public_ip(hop.from_ip) or hop.from_unclear), None)
    return hop if hop and is_public_ip(hop.from_ip) else None
