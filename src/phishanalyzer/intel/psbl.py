# Code Created by: Eric Bertero
#
# 2026-12-27
# * psbl.py
# * Asks the Passive Spam Block List over DNS if a mail server sent spam recently

from __future__ import annotations

import ipaddress

from phishanalyzer.intel.base import IntelCache, IntelUnavailable
from phishanalyzer.intel.spamhaus import Resolve

ZONE = "psbl.surriel.com"
LOOPBACK = ipaddress.ip_network("127.0.0.0/8")


class PsblClient:
    service = "psbl"

    def __init__(self, cache: IntelCache, resolve: Resolve, cache_seconds: float = 12 * 3600):
        self.cache = cache
        self.resolve = resolve
        self.cache_seconds = cache_seconds

    async def listed(self, ip: str) -> bool:
        """True if this IPv4 address recently sent mail to a PSBL spam trap."""
        # PSBL is only asked about IPv4 here
        if ipaddress.ip_address(ip).version != 4:
            return False
        cache_key = f"psbl:ip:{ip}"
        hit = self.cache.get(cache_key)
        if hit is not None:
            return hit["v"]
        # DNS block lists want the address backwards: 1.2.3.4 becomes 4.3.2.1.zone
        name = ".".join(reversed(ip.split("."))) + f".{ZONE}"
        try:
            answers = await self.resolve(name)
        except IntelUnavailable as exc:
            # the shared DNS helper names Spamhaus in its errors, so say who we asked
            raise IntelUnavailable(f"psbl: {str(exc).removeprefix('spamhaus: ')}") from exc
        # a real listing is always a 127.x address, anything else is a DNS provider's ad page
        if any(ipaddress.ip_address(a) not in LOOPBACK for a in answers):
            raise IntelUnavailable("psbl: this DNS server gives fake answers")
        self.cache.set(cache_key, {"v": bool(answers)}, self.cache_seconds)
        return bool(answers)
