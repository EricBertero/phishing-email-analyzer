"""Hostname / domain helpers shared by the parser and analyzers."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import unicodedata
from functools import cache
from urllib.parse import unquote

import tldextract

# Offline: use the Public Suffix List snapshot bundled with tldextract, never fetch it.
# Private suffixes (e.g. us.com, web.app) count, so `x.digitalfluxzone.us.com` resolves to
# `digitalfluxzone.us.com` instead of `us.com`.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


def domain_of_address(address: str | None) -> str | None:
    """`Name <user@Example.com>` / `user@example.com` -> `example.com`."""
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip(" >").lower() or None


# No real host name is longer than this
MAX_HOST = 253
# invisible characters don't count, and anything longer than this can't be a real host either
MAX_RAW_HOST = 4 * MAX_HOST

# Cyrillic and Greek letters that look the same as English ones
LOOKALIKES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u03b1\u03b9\u03bd\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7",
    "aeopcyxijsdhqwlABEKMHOPCTXIJSoaivABEHIKMNOPTX",
)


# characters nobody can see, which browsers drop
_INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)
# Letters from other Latin alphabets that look like plain ones
_ODD_LATIN = str.maketrans(
    "\u0251\u0261\u0142\u00f8\u0111\u0127\u017f\u0269\u019a\u0253\u0257\u0254\u025b",
    "aglodhsilbdce",
)
# Letters made for writing down sounds. A few are left out because real languages use them.
_PHONETIC = re.compile(
    "[\u0250-\u0252\u0255\u0258\u025a\u025c-\u0262\u0264-\u0267\u026a-\u0271\u0273-\u0288"
    "\u028a\u028c-\u02af\u1d00-\u1dbf]"
)


def drop_invisible(text: str) -> str:
    """The text without the characters nobody can see."""
    return _INVISIBLE.sub("", "".join(c for c in text if unicodedata.category(c) != "Cf"))


def plain_letters(host: str, dotless: str = "i") -> str:
    """The host with every letter swapped for the plain one it looks like.

    An i without its dot can pass for an i or an l, so the caller picks which one.
    """
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            with contextlib.suppress(UnicodeError, ValueError, OverflowError):
                label = label[4:].encode("ascii").decode("punycode")
        # split the accents from their letters and drop them
        label = label.replace("\u0131", dotless).translate(LOOKALIKES).translate(_ODD_LATIN)
        label = unicodedata.normalize("NFKD", label)
        labels.append("".join(c for c in label if unicodedata.category(c) != "Mn"))
    return ".".join(labels)


def _old_ipv4(host: str) -> str | None:
    """Browsers also accept 192.0.2.1 written as one number or in hex, like 0xc0000201."""
    parts = host.split(".")
    if len(parts) > 4 or not re.fullmatch(r"(?:0x[0-9a-f]{0,8}|\d{1,11})", parts[-1]):
        return None
    numbers = []
    for part in parts:
        if not re.fullmatch(r"0x[0-9a-f]{0,8}|0[0-7]{0,11}|[1-9]\d{0,10}", part):
            return None
        # 0x means base 16, a zero in front means base 8
        base = 16 if part.startswith("0x") else 8 if part.startswith("0") else 10
        numbers.append(int(part.removeprefix("0x") or "0", base))
    # the last number fills all the bytes that are left
    *first, last = numbers
    if any(n > 255 for n in first) or last >= 256 ** (4 - len(first)):
        return None
    value = last + sum(n << (8 * (3 - i)) for i, n in enumerate(first))
    return str(ipaddress.IPv4Address(value))


def browser_host(host: str) -> str | None:
    """The host name a browser would really open, however it was written in the email."""
    # %62ad.example is bad.example
    host = drop_invisible(unquote(host))
    # some characters turn into many letters, so reading a giant host would take seconds
    if len(host) > MAX_RAW_HOST:
        return None
    # full-width letters become normal ones, and other languages have their own dots
    host = unicodedata.normalize("NFKC", host).replace("\u3002", ".")
    # soft hyphens and other invisible characters are dropped by browsers
    host = drop_invisible(host)
    # one letter at a time, because lower() on a whole Greek word changes its last letter
    host = "".join(c.lower() for c in host).strip(".")
    labels = []
    # cut first, turning a giant label into punycode is very slow
    for label in host[: MAX_HOST + 1].split("."):
        # names with accents are written in their xn-- form
        labels.append(label if label.isascii() else f"xn--{label.encode('punycode').decode()}")
    host = ".".join(labels)
    # a browser refuses to open a name with one of these in it
    if not 0 < len(host) <= MAX_HOST or re.search(r"[\s/\\?#@<>\[\]^|%]", host):
        return None
    return _old_ipv4(host) or host


def browser_url(url: str) -> str:
    """The link with its start written the normal way, since browsers accept odd ones."""
    # browsers drop line breaks and tabs anywhere, and spaces around the link
    url = re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(33))))
    # they also read a backslash as a slash and accept any number of slashes after https:
    if match := re.match(r"(https?):[/\\]*", url, re.I):
        rest = url[match.end() :]
        # only before the ? or #, after that a backslash is just text
        end = min((i for c in "?#" if (i := rest.find(c)) >= 0), default=len(rest))
        return f"{match.group(1).lower()}://{rest[:end].replace(chr(92), '/')}{rest[end:]}"
    # //site.example means the same kind of link as the page, and email has no page
    if re.match(r"[/\\]{2}", url):
        return browser_url("https:" + url)
    return url


def split_url(url: str) -> tuple[str, str]:
    """The two halves of a link: the site with any user name in front, and the rest.

    Python's own urlsplit gives up on links that a browser still opens.
    """
    match = re.match(r"[a-z][a-z0-9+.-]*://([^/?#]*)(.*)", browser_url(url), re.I | re.S)
    return (match.group(1), match.group(2)) if match else ("", "")


def hostname_of_url(url: str) -> str | None:
    """Host of a link, read the way a browser reads it."""
    # everything before the last @ is a user name, which the browser doesn't open
    site = split_url(url)[0].rpartition("@")[2]
    if site.startswith("["):  # an IPv6 address
        host = site[1:].partition("]")[0]
        return host.lower() if is_ip(host) else None
    host = site.partition(":")[0]
    return browser_host(host) if host else None


def hidden_letters(host: str) -> bool:
    """True when a name in xn-- form only pretends to be written in normal letters.

    munchen with dots on the u is a normal German name. paypal with a Cyrillic "a" is a trick.
    """
    for label in host.split("."):
        if not label.startswith("xn--"):
            continue
        try:
            name = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError, OverflowError):
            return True
        foreign_ending = host.rsplit(".", 1)[-1].startswith("xn--")
        # a hyphen starts a new word, and "it-" in front of a Russian word is normal
        for word in name.split("-"):
            # the first word of a letter's official name is its alphabet, like CYRILLIC
            alphabets = {unicodedata.name(c, "?").split()[0] for c in word if c.isalpha()}
            # two alphabets in one word, except Japanese, which mixes them all the time
            if "LATIN" in alphabets and alphabets & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}:
                return True
            # One foreign alphabet, but every letter has an English twin. That's normal for a
            # word in a Russian domain ending, and a trick in front of .com
            twins = word.translate(LOOKALIKES).isascii()
            if alphabets and "LATIN" not in alphabets and twins and not foreign_ending:
                return True
        # phonetic letters aren't used in real names, and neither are symbols, except the
        # Catalan and Japanese middle dots
        if _PHONETIC.search(name):
            return True
        if any(
            not (c.isalnum() or c in "-\u00b7\u30fb" or unicodedata.category(c)[0] == "M")
            for c in name
        ):
            return True
    return False


def is_ip(host: str | None) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        return ipaddress.ip_address(value.strip("[]")).is_global
    except ValueError:
        return False


@cache
def registrable_domain(host: str | None) -> str | None:
    """Organisational domain (eTLD+1): `a.b.mail.example.co.uk` -> `example.co.uk`."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    if is_ip(host):
        return host
    parts = _extract(host)
    if not parts.domain:
        return host
    if not parts.suffix:
        # TLD not on the Public Suffix List (brand-new TLD, internal name): treat the
        # last two labels as the organisation instead of collapsing to a bare label.
        return ".".join(host.split(".")[-2:])
    return f"{parts.domain}.{parts.suffix}"


def domain_label(host: str | None) -> str | None:
    """Registrable domain without its suffix: `mail.paypal.co.uk` -> `paypal`."""
    if not host or is_ip(host):
        return None
    return _extract(host.lower()).domain or None


def same_org(a: str | None, b: str | None) -> bool:
    return bool(a and b) and registrable_domain(a) == registrable_domain(b)


def looks_random(label: str) -> bool:
    """Heuristic for machine-generated names like `mzpffvewq` or `svbudsbhgyufdvghdfk`.

    Real words (in English and Italian) almost never have 6+ consonants in a row;
    "strengths" has 5. `y` counts as a vowel so "rhythms" is not flagged.
    """
    if label.lower().startswith("xn--"):  # a foreign name in its coded form always looks random
        return False
    letters = re.sub(r"[^a-z]", "", label.lower())
    if len(letters) < 8:
        return False
    longest_run = max((len(run) for run in re.findall(r"[^aeiouy]+", letters)), default=0)
    return longest_run >= 6


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


# Anyone can open an address at these, so the domain says nothing about who is writing.
# The first group exists in many countries (yahoo.fr, gmx.at), so only the name is listed.
_WEBMAIL_NAMES = {"aol", "gmail", "gmx", "googlemail", "hotmail", "outlook", "yahoo", "ymail"}
_WEBMAIL_DOMAINS = {
    "126.com", "163.com", "bell.net", "bluewin.ch", "btinternet.com", "comcast.net", "fastmail.com",
    "fastmail.fm", "free.fr", "hey.com", "hushmail.com", "icloud.com", "laposte.net",
    "libero.it", "live.ca", "live.co.uk", "live.com", "live.fr", "live.it", "live.nl", "mac.com",
    "mail.com", "mail.ru", "me.com", "msn.com", "naver.com", "orange.fr", "outlook.com",
    "pm.me", "proton.me", "protonmail.com", "qq.com", "rogers.com", "rediffmail.com", "sfr.fr",
    "shaw.ca", "sympatico.ca", "t-online.de", "telus.net", "terra.com.br", "tiscali.it",
    "tutanota.com", "uol.com.br", "verizon.net", "videotron.ca", "virgilio.it", "wanadoo.fr",
    "web.de", "yandex.com", "yandex.ru", "zoho.com",
}  # fmt: skip


def is_webmail(address: str | None) -> bool:
    """True for an address at a free or home internet provider, like gmail.com."""
    domain = registrable_domain(domain_of_address(address))
    if not domain:
        return False
    return domain in _WEBMAIL_DOMAINS or domain.split(".")[0] in _WEBMAIL_NAMES


def sender_domain(address: str | None) -> str | None:
    """Company domain of a normal address, or None for one that can't be read as one."""
    domain = domain_of_address(address)
    # an address has one @, a dot in the domain, no spaces and a sane length
    if not domain or not address or len(address) > 320 or address.count("@") != 1:
        return None
    if "." not in domain or re.search(r"[\s\[\]<>]", address) or is_ip(domain):
        return None
    return registrable_domain(domain)
