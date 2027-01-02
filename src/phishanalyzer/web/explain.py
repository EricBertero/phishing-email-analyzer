"""Code Created by: Eric Bertero

[2026-12-27]
* explain.py
* Turns the findings of one email into plain words for the email page: a verdict, what to
  do, and what gave it away. It only explains. The score and level come from the analyzers.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from typing import Any

from phishanalyzer.analyzers.attachments import DANGEROUS_EXTENSIONS
from phishanalyzer.domains import hostname_of_url, is_webmail
from phishanalyzer.models import Level
from phishanalyzer.results import counted, result_of
from phishanalyzer.storage import ScannedEmail

# Longest piece of an email we show in one row, so a huge name can't fill the page
MAX_VALUE = 120
# Findings worth fewer points than this stay in the technical details
MIN_POINTS = 10
# Most rows and most links we list, so an email with thousands of files can't bury the advice
MAX_ROWS = 10
MAX_LINKS = 5
# Accents stacked on one letter. Real writing needs a few, more would draw over the page
MAX_ACCENTS = 4
# Letters that look like empty space, used to make a name or subject seem blank
BLANKS = set("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")

SENDER, LINK, FILE, MESSAGE, OTHER = "Sender", "Link", "Attachment", "Message", "Other checks"
# In a forwarded email, the person who wrote it first
ORIGINAL = "First sender"
# A code made of squares that you scan with a phone
QR = "QR code"
FORWARD_START = "The original sender"

UNCONFIRMED = "We couldn't confirm it was really sent from this address. It may be forged."
BAD_LINK = "Security lists report this address as harmful."
BAD_FILE = "Security scanners recognize this file as harmful."

# What each signal means for someone who isn't technical: where it was found, and one sentence
PLAIN: dict[str, tuple[str, str]] = {
    "auth.dmarc_fail": (SENDER, UNCONFIRMED),
    "auth.dkim_fail": (SENDER, UNCONFIRMED),
    "auth.spf_fail": (SENDER, UNCONFIRMED),
    "auth.spf_softfail": (SENDER, UNCONFIRMED),
    "auth.spf_neutral": (SENDER, "Nothing proves this address really sent it."),
    "auth.spf_none": (SENDER, "Nothing proves this address really sent it."),
    "auth.spf_permerror": (SENDER, "Nothing proves this address really sent it."),
    "auth.spf_temperror": (SENDER, "Nothing proves this address really sent it."),
    "reputation.ip_policy_listed": (SENDER, "It was sent from a home connection."),
    "auth.dmarc_none": (SENDER, "Nothing proves this address really sent it."),
    "headers.brand_impersonation": (
        SENDER,
        "It uses a well-known company's name, but not that company's address.",
    ),
    "headers.lookalike_domain": (
        SENDER,
        "The address is made to look like a well-known company's.",
    ),
    "headers.display_name_spoof": (
        SENDER,
        "The name shows one email address, but it came from a different one.",
    ),
    "headers.punycode_domain": (SENDER, "The address can hide letters that only look normal."),
    "headers.random_domain": (SENDER, "The address looks made up by a computer."),
    "headers.dynamic_ip": (SENDER, "It came from a home connection, not a company mail server."),
    "headers.reply_to_mismatch": (
        "Replies go to",
        "Your answer would go to a different company than the one that wrote to you.",
    ),
    "reputation.sender_domain_blocklisted": (SENDER, "Security lists report this sender."),
    "combo.blocklisted_spoof": (SENDER, "Security lists report this sender."),
    "reputation.ip_blocklisted": (SENDER, "Security lists report the server that sent it."),
    "reputation.ip_abuse_reports": (SENDER, "Other people reported the server that sent it."),
    "reputation.sender_domain_new": (SENDER, "This address was set up only recently."),
    "urls.second_phishing_list": (LINK, "Volunteers reported this website for phishing."),
    "urls.domain_new": (LINK, "This website was set up only recently, like most scam sites."),
    "urls.text_mismatch": (LINK, "The link shows one address but opens a different one."),
    "urls.ip_address": (LINK, "It opens a bare number instead of a website name."),
    "urls.abused_hosting": (LINK, "It opens a page on free hosting, where fake pages are common."),
    "urls.punycode": (LINK, "The address can hide letters that only look normal."),
    "urls.userinfo": (LINK, "The link is written to hide where it really goes."),
    "urls.urlhaus_online": (LINK, BAD_LINK),
    "urls.urlhaus_known": (LINK, BAD_LINK),
    "urls.urlhaus_host_online": (LINK, BAD_LINK),
    "urls.urlhaus_host_known": (LINK, BAD_LINK),
    "urls.vt_malicious": (LINK, BAD_LINK),
    "urls.vt_detections": (LINK, BAD_LINK),
    "reputation.link_domain_blocklisted": (LINK, BAD_LINK),
    "reputation.link_domain_abused": (LINK, "Scammers are using this real website right now."),
    "attachments.dangerous_type": (FILE, "This type of file can run a program on your computer."),
    "attachments.double_extension": (FILE, "The name is made to look like a harmless document."),
    "attachments.type_mismatch": (FILE, "What's inside doesn't match the type in its name."),
    "attachments.macro": (FILE, "It contains macros, small programs that can install malware."),
    "attachments.macro_attack": (FILE, "Its macros start by themselves and run something."),
    "attachments.loads_from_outside": (FILE, "It loads hidden parts from somewhere else."),
    "attachments.pdf_starts_program": (FILE, "This PDF tries to start a program."),
    "attachments.pdf_script": (FILE, "This PDF has a script in it, which is unusual."),
    "attachments.hidden_program": (FILE, "There's a program hidden inside it."),
    "attachments.locked": (FILE, "It needs a password, so we couldn't look inside."),
    "attachments.unread": (FILE, "We couldn't check all of this file."),
    "attachments.unclear_parts": (
        "The email",
        "It's put together in an odd way, so we may have missed a part of it.",
    ),
    "attachments.html": (FILE, "It's a web page, often used to show a fake sign-in screen."),
    "attachments.archive_dangerous": (FILE, "There's a program hidden inside it."),
    "attachments.encrypted_archive": (FILE, "It's locked with a password, so it can't be checked."),
    "attachments.archive_uninspectable": (FILE, "We couldn't look inside this kind of file."),
    "attachments.antivirus_malware": (FILE, "Your antivirus says this file is harmful."),
    "attachments.antivirus_blocked": (FILE, "Your computer's security rules block this file."),
    "attachments.vt_malicious": (FILE, BAD_FILE),
    "attachments.vt_detections": (FILE, BAD_FILE),
    "attachments.sandbox_malicious": (FILE, "It behaved like malware when it was tested."),
    "attachments.sandbox_suspicious": (FILE, "It behaved oddly when it was tested."),
    "fraud.role_from_webmail": (
        SENDER,
        "They give a job title but write from a free email address.",
    ),
    "people.name_used": (
        SENDER,
        "They use the name of somebody on your list, but not that person's address.",
    ),
    "fraud.bait_domain": (
        SENDER,
        "The address uses words like 'secure' or 'login' to look official.",
    ),
    "fraud.bank_change": (MESSAGE, "It says bank details changed. Call them before you pay."),
    "fraud.gift_card": (MESSAGE, "It asks you to buy gift cards. That's a very common scam."),
    "fraud.secret_payment": (
        MESSAGE,
        "It asks for money and doesn't want you to check with anyone.",
    ),
    "fraud.boss_opener": (MESSAGE, "It avoids phone calls or asks you to keep it secret."),
    "fraud.blackmail": (
        MESSAGE,
        "It threatens you and asks for cryptocurrency. This is almost always a bluff.",
    ),
    "fraud.fake_renewal": (
        MESSAGE,
        "It's a bill from a free email address, asking you to phone them.",
    ),
    "fraud.account_threat_webmail": (
        MESSAGE,
        "It warns about your account from a free email address.",
    ),
    "fraud.small_fee": (
        MESSAGE,
        "It wants a small fee paid through a link. Check on the company's own site.",
    ),
    "fraud.refund_lure": (MESSAGE, "It offers you money back if you follow a link."),
    "fraud.loss_threat": (MESSAGE, "It says you'll lose something soon unless you follow a link."),
    "fraud.file_behind_login": (
        MESSAGE,
        "It says a file is waiting, but you have to sign in first.",
    ),
    "fraud.copyright_threat": (
        LINK,
        "It says you used someone's work and wants you to open the proof.",
    ),
    "fraud.asks_card_details": (MESSAGE, "It asks for card details, a PIN or a personal number."),
    "fraud.asks_password": (MESSAGE, "It asks for your password."),
    "fraud.mail_login": (MESSAGE, "It wants your email or work login on another site."),
    "fraud.advance_fee": (
        MESSAGE,
        "It offers you a lot of money and asks for your details.",
    ),
    "fraud.job_scam": (MESSAGE, "It offers easy pay and moves you to a chat app."),
    "fraud.easy_money": (MESSAGE, "It promises a loan or a profit that sounds too easy."),
    "fraud.overpayment": (
        MESSAGE,
        "They may pay too much and want you to send some of it on.",
    ),
    "fraud.gift_card_payment": (MESSAGE, "It wants to be paid in gift cards. That's a scam."),
    "fraud.staff_records": (MESSAGE, "It asks for the pay or personal records of all staff."),
    "fraud.false_registry": (
        MESSAGE,
        "It's about registering a name or domain. Many of these are fake bills.",
    ),
    "fraud.claims_institution": (
        SENDER,
        "They say they're a bank or public office, but we don't know the address.",
    ),
    "fraud.brand_link": (SENDER, "They use a known company's name and want you to click."),
    "fraud.invented_domain": (
        SENDER,
        "The web address is made of everyday words, not a company name.",
    ),
    "headers.nameless_sender": (SENDER, "Nothing says which company this really is."),
    "fraud.cancel_by_phone": (MESSAGE, "It's a charge you can only cancel by phoning them."),
    "fraud.qr_request": (QR, "It wants you to scan a code to pay or confirm something."),
    "fraud.account_ultimatum": (MESSAGE, "It threatens to close or delete something."),
    "fraud.account_threat_link": (
        LINK,
        "It warns about your account and sends you to another site.",
    ),
    "fraud.qr_login": (QR, "The code opens a sign-in page that isn't the sender's."),
    "fraud.qr_login_own_site": (QR, "It wants you to sign in by scanning a code. That's unusual."),
    "fraud.qr_unreadable": (QR, "It asks you to scan a code that we couldn't read."),
    "urls.phishing_list": (LINK, "This site is on a public list of scam sites."),
    "reputation.sender_phishing_list": (
        SENDER,
        "The sender's website is on a public list of scam sites.",
    ),
    "attachments.malware_list": (FILE, "This exact file is on a public list of harmful files."),
    "reputation.ip_drop_listed": (
        SENDER,
        "It was sent from a network known to be run by criminals.",
    ),
    "reputation.ip_spamtrap": (SENDER, "The server that sent it has sent junk mail before."),
    "history.first_time_sender": (SENDER, "You haven't had email from this address before."),
    "history.trusted_sender": (SENDER, "You trust this sender."),
    "history.marked_phishing": (SENDER, "You marked an earlier email from them as phishing."),
    "headers.unclear_sender": (SENDER, "The email doesn't clearly say who sent it."),
    "content.urgency": (MESSAGE, "It rushes you to act."),
    "urls.imitates_brand": (LINK, "The address is made to look like a well known company's."),
    "urls.knows_reader": (LINK, "It already has your email address in it, like many fake logins."),
    "urls.suspicious_tld": (LINK, "The address ends in a way scammers often use."),
    "urls.shortener": (LINK, "A short link hides where it really goes."),
    "headers.suspicious_tld": (SENDER, "The address ends in a way scammers often use."),
    "headers.missing_message_id": (SENDER, "It's missing information that normal email has."),
    "headers.return_path_mismatch": (SENDER, "Bounced mail would go to a different company."),
    "auth.dkim_none": (SENDER, "Nothing proves this address really sent it."),
    "auth.dkim_unaligned": (SENDER, "Nothing proves this address really sent it."),
    "content.credential_request": (MESSAGE, "It asks you to confirm or unlock an account."),
    "content.payment_lure": (MESSAGE, "It's about money, which is what most scams are after."),
    "content.prize_lure": (MESSAGE, "It promises a prize or a gift."),
    "content.html_form": (MESSAGE, "It asks you to type details straight into the email."),
    "combo.first_time_request": (
        SENDER,
        "This mailbox doesn't know the sender yet, and they want something risky from you.",
    ),
    # signs about mailboxes, files and favours
    "fraud.mail_password": (LINK, "It wants your email password on another page."),
    "fraud.mailbox_problem": (MESSAGE, "It says your mailbox has a problem only a link can fix."),
    "fraud.meeting_install": (MESSAGE, "It wants you to install something to join a meeting."),
    "fraud.open_web_page": (FILE, "It wants you to open a web page sent as a file."),
    "fraud.enable_content": (
        FILE,
        "It wants you to turn on content or macros, which is how files install viruses.",
    ),
    "fraud.file_password": (
        FILE,
        "The file is locked and the password is in the email, so scanners can't look inside.",
    ),
    "fraud.asks_code": (MESSAGE, "It asks for a code sent to your phone. Never give that out."),
    "fraud.bank_callback": (MESSAGE, "It warns about a payment and gives you a number to call."),
    "fraud.order_on_credit": (MESSAGE, "A buyer you don't know wants goods now and pays later."),
    "fraud.odd_payment": (MESSAGE, "It wants a fee paid in a way you can't trace or get back."),
    "fraud.shared_document": (MESSAGE, "It shares a document through a site we don't know."),
    "fraud.person_in_a_hurry": (
        MESSAGE,
        "A free email address asks for a favour or money and says you can't reach them as usual.",
    ),
    "fraud.odd_link_domain": (
        LINK,
        "The link goes to an unknown site with a made-up sounding name.",
    ),
    "fraud.foreign_sign_in": (
        LINK,
        "It opens a sign-in page on a site that isn't the sender's or a company we know.",
    ),
    "fraud.sender_name_in_link": (
        LINK,
        "The site has the sender's name in its address but belongs to someone else.",
    ),
    "fraud.hacked_site": (LINK, "The page sits in an odd corner of a site that may be hacked."),
    "fraud.card_failed": (MESSAGE, "It says a payment or card failed, to make you log in."),
    "fraud.security_alert": (MESSAGE, "It's a security warning that wants you to act."),
    "spam.advert": (MESSAGE, "It's advertising you didn't ask for."),
    "spam.bulk": (OTHER, "It was sent to a whole list of people."),
    "spam.filter_flagged": (OTHER, "Another spam filter flagged it."),
    "reputation.microsoft_phishing": (OTHER, "Microsoft's filter called it an attack."),
    "reputation.spam_mark": (OTHER, "It's marked as spam, maybe by the sender."),
    "reputation.exchange_spam": (
        OTHER,
        "It's marked as spam or mass mail, but the sender may have changed that.",
    ),
    "auth.microsoft_spoof": (SENDER, "Microsoft's filter says the address is faked."),
    "spam.bulk_complaints": (OTHER, "Many people complain about mass mail from this sender."),
    "spam.exchange_scl": (OTHER, "Microsoft's spam filter flagged it."),
    "spam.rspamd": (OTHER, "The spam filter flagged it."),
}

# Findings that mean the attachment is, or contains, a program
PROGRAMS = {
    "attachments.dangerous_type",
    "attachments.archive_dangerous",
    "attachments.hidden_program",
    "attachments.pdf_starts_program",
    "attachments.macro_attack",
    "attachments.malware_list",
    "fraud.enable_content",
}
# Findings that mean the message wants money
MONEY = {
    "content.payment_lure",
    "fraud.bank_change",
    "fraud.gift_card",
    "fraud.secret_payment",
    "fraud.blackmail",
    "fraud.fake_renewal",
    "fraud.small_fee",
    "fraud.advance_fee",
    "fraud.overpayment",
    "fraud.gift_card_payment",
    "fraud.false_registry",
    "fraud.odd_payment",
    "fraud.bank_callback",
}

# Signs that it's a scam for sure enough that asking the sender would be a mistake,
# because the sender is the scammer and will just say yes
KNOWN_SCAMS = {
    "fraud.gift_card_payment",
    "fraud.blackmail",
    "fraud.fake_renewal",
    "fraud.qr_login",
    # no real company or friend needs these, so asking the sender only helps the scammer
    "fraud.asks_code",
    "fraud.odd_payment",
    "fraud.bank_callback",
    "urls.phishing_list",
    "urls.urlhaus_online",
    "urls.urlhaus_known",
    "urls.urlhaus_host_online",
    "urls.urlhaus_host_known",
    "urls.vt_malicious",
    "reputation.link_domain_blocklisted",
    "reputation.sender_phishing_list",
    "attachments.malware_list",
    "attachments.vt_malicious",
    "attachments.sandbox_malicious",
}

# Used when another part of the app adds a signal this file doesn't know yet
PREFIX_PLACE = {
    "fraud": MESSAGE,
    "wording": MESSAGE,
    "attachments": FILE,
    "urls": LINK,
    "headers": SENDER,
    "auth": SENDER,
    "history": SENDER,
}


@dataclass
class Evidence:
    """One row of "What gave it away"."""

    place: str
    value: str = ""
    # The part of the value to highlight, always at its end (like ".exe")
    mark: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass
class Explanation:
    kind: str  # danger, careful, fine or unchecked: picks the color and icon
    word: str
    title: str
    text: str
    steps: list[str]
    evidence: list[Evidence]
    # Who wrote a forwarded email first, or empty
    first_sender: str = ""
    # True when the email has a risky file, so the page asks if it was opened
    has_file: bool = False
    # "Likely phishing" or "Likely spam", or empty when we can't or needn't say
    threat: str = ""
    threat_text: str = ""


# The short label for each kind of bad email, and what it means
THREATS = {
    "phishing": (
        "Likely phishing",
        "It seems to be after a login, money or card details, or wants you to open "
        "something harmful.",
    ),
    "spam": ("Likely spam", "It seems to be unwanted advertising."),
    "unsure": ("Spam or phishing", "It looks bad, but the signs don't say which of the two."),
}


def _threat(row: ScannedEmail) -> tuple[str, str]:
    # an email that couldn't be checked has nothing to go on
    if row.level is None:
        return "", ""
    try:
        kind = row.verdict().kind
    except ValueError:
        # a row saved by an older version might not load, so just leave the label off
        return "", ""
    # "just advertising" would sound reassuring next to "Dangerous" or a check that failed
    if str(kind) == "spam" and (row.partial or Level(row.level).rank >= Level.HIGH.rank):
        return "", ""
    return THREATS.get(str(kind), ("", ""))


def clean(value: Any, keep_end: bool = False, limit: int = MAX_VALUE) -> str:
    """Make text from an email safe to show: no hidden characters, not too long."""
    if not isinstance(value, str):
        return ""
    # Cut very long text first, so the loop below stays fast. Leave room for removed characters
    room = limit * 4
    text = value[-room:] if keep_end else value[:room]
    kept: list[str] = []
    accents = 0
    for ch in text:
        kind = unicodedata.category(ch)
        accents = accents + 1 if kind == "Mn" else 0
        if ch in "\r\n\t" or kind in ("Zl", "Zp"):
            kept.append(" ")
        # Cc, Cf and Cs are invisible. Some of them flip the text direction, so that
        # "invoice\u202efdp.exe" would show up as "invoiceexe.pdf"
        elif kind not in ("Cc", "Cf", "Cs") and ch not in BLANKS and accents <= MAX_ACCENTS:
            kept.append(ch)
    text = "".join(kept).strip()
    if len(text) <= limit and len(value) <= room:
        return text
    # A file name or web address keeps its end, because the end is what matters in it
    return "…" + text[-limit:] if keep_end else text[:limit] + "…"


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _host(value: Any) -> str:
    """Only the website name of a link, because full links are long and hard to read."""
    if not isinstance(value, str):
        return ""
    try:
        # Browsers read \ as /, so "http://evil.example\@bank.example" opens evil.example
        return hostname_of_url(value.replace("\\", "/")) or ""
    except ValueError:
        return ""


def _link_value(evidence: dict[str, Any]) -> str:
    """List the websites in the evidence. Each analyzer stores them a bit differently."""
    found: list[str] = []
    for link in _items(evidence.get("links")):
        if isinstance(link, dict):
            found.append(_host(link.get("actual")))
    for url in _items(evidence.get("urls")):
        found.append(_host(url.get("url") if isinstance(url, dict) else url))
    found.append(_host(evidence.get("url")))
    # one check saves just the site name
    found.append(evidence.get("host"))
    for host in [*_items(evidence.get("hosts")), evidence.get("domain")]:
        found.append(host.get("host") if isinstance(host, dict) else host)
    # Clean them, then remove empty ones and repeats without changing the order
    names = list(dict.fromkeys(n for f in found if (n := clean(f, keep_end=True))))
    more = f" and {len(names) - MAX_LINKS} more" if len(names) > MAX_LINKS else ""
    return ", ".join(names[:MAX_LINKS]) + more


def _value(place: str, evidence: dict[str, Any], row: ScannedEmail) -> tuple[str, str]:
    """The text to show for a finding, and the end of it to highlight."""
    if place == SENDER:
        domain = evidence.get("domain")
        # the scam list check keeps its websites in a list, so take the first one
        listed = _items(evidence.get("domains"))
        if not domain and listed and isinstance(listed[0], dict):
            domain = listed[0].get("domain")
        # Some checks are about another address in the email, like its reply address
        if isinstance(domain, str) and not (row.from_addr or "").lower().endswith(domain.lower()):
            return "", clean(domain, keep_end=True)
        return clean(row.from_display), clean(row.from_addr, keep_end=True)
    if place == ORIGINAL:
        # Don't blame the person who forwarded the email to us
        found = evidence.get("address") or evidence.get("domain")
        return clean(evidence.get("display")), clean(found, keep_end=True)
    if place == "Replies go to":
        return "", clean(evidence.get("reply_to"), keep_end=True)
    if place in (LINK, QR):
        return "", _link_value(evidence)
    if place == FILE:
        # The known-file check keeps its files in a list
        found = _items(evidence.get("files"))
        source = found[0] if found and isinstance(found[0], dict) else evidence
        name = clean(source.get("filename"), keep_end=True).rstrip(". ")
        stem, dot, ending = name.rpartition(".")
        # Highlight the ending only when the ending itself is the problem
        if dot and ending.strip().lower() in DANGEROUS_EXTENSIONS:
            return stem, dot + ending
        return name, ""
    if place == MESSAGE:
        # Most checks keep a list of phrases, the scam checks keep just one
        # A secret payment also has the "don't tell anyone" part, and a small fee its amount
        one = [evidence.get(name) for name in ("phrase", "amount", "pressure")]
        phrases = [*_items(evidence.get("phrases")), *one]
        found = [clean(p) for p in phrases if isinstance(p, str)]
        return ", ".join(f"“{p}”" for p in found[:3]), ""
    return "", ""


def _collect(findings: list[dict[str, Any]], row: ScannedEmail, forwarded: bool) -> list[Evidence]:
    """Group findings about the same thing, strongest first."""
    rows: dict[tuple[str, str, str], Evidence] = {}
    for f in findings:
        signal = str(f.get("signal", ""))
        prefix = signal.split(".")[0]
        place, reason = PLAIN.get(
            signal, (PREFIX_PLACE.get(prefix, OTHER), clean(f.get("message")))
        )
        # Check the start only. The rest of the message can contain a name the sender chose
        if place == SENDER and forwarded and str(f.get("message")).startswith(FORWARD_START):
            place = ORIGINAL
        evidence = f.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        # This check doesn't say which sender it means. If the forwarder doesn't use free
        # webmail, it was the first sender, so don't blame the forwarder
        own_domain = not is_webmail(row.from_addr)
        if signal == "fraud.role_from_webmail" and forwarded and own_domain:
            place = ORIGINAL
        value, mark = _value(place, evidence, row)
        item = rows.setdefault((place, value, mark), Evidence(place, value, mark))
        # Two checks can mean the same thing to the reader, so say it once
        if reason and reason not in item.reasons:
            item.reasons.append(reason)
    found = list(rows.values())
    if len(found) > MAX_ROWS:
        extra = len(found) - MAX_ROWS
        found = found[:MAX_ROWS]
        found.append(Evidence("More", reasons=[f"{extra} more are in the technical details."]))
    return found


def _title(findings: list[dict[str, Any]], danger: bool) -> tuple[str, bool]:
    """The one thing the person must not do, and whether a risky file is involved."""
    signals = {str(f.get("signal", "")) for f in findings}
    places = {
        PLAIN[s][0] if s in PLAIN else PREFIX_PLACE.get(s.split(".")[0], OTHER) for s in signals
    }
    has_file, has_link = FILE in places, LINK in places
    has_code = QR in places
    # A program or a known scam is never worth opening, whoever sent it
    stop = danger or signals & (PROGRAMS | KNOWN_SCAMS)
    until = "" if stop else " until you've checked with the sender"
    # These two have their own headline, because the thing to avoid isn't just a click
    if "fraud.blackmail" in signals:
        return "Don't pay, and don't reply", has_file
    if signals & {"fraud.fake_renewal", "fraud.bank_callback"}:
        return "Don't pay, and don't call their number", has_file
    # Say both, or a reader might think the code is still fine to scan
    if has_code and (has_link or has_file):
        return f"Don't scan the code or click anything{until}", has_file
    if has_file and has_link:
        return f"Don't open or click anything{until}", True
    if has_file:
        return f"Don't open the attachment{until}", True
    if has_link:
        return f"Don't click the links{until}", False
    if has_code:
        return f"Don't scan the code{until}", False
    if signals & MONEY:
        return f"Don't pay anything{until}", False
    return ("Don't reply or do what it asks" if danger else "Check who sent this first"), False


def explain(row: ScannedEmail) -> Explanation:
    """Build everything the email page says about one email."""
    x = _explain(row)
    x.threat, x.threat_text = _threat(row)
    # the person's own answer goes on top of what the checks said
    if row.marked == "safe":
        x.kind, x.word, x.title = "fine", "Looks fine", "You marked this as safe"
        x.text = "This is your answer, not ours. What our checks found is still listed below."
        x.steps, x.threat, x.threat_text = [], "", ""
    elif row.marked == "phishing":
        x.kind, x.word, x.title = "danger", "Dangerous", "You marked this as phishing"
        x.text = "We treat it as dangerous from now on."
        x.steps = ["Don't click links, open files or reply.", "Delete it."]
        x.threat, x.threat_text = "", ""
    return x


def _explain(row: ScannedEmail) -> Explanation:
    """The verdict, advice and evidence, without the spam or phishing label."""
    # No level means the analyzer failed on this email, so nothing is known about it
    if row.level is None:
        return Explanation(
            "unchecked",
            "Not checked",
            "We couldn't check this email",
            "Something went wrong while reading it, so we can't say if it's safe.",
            [
                "Don't click, open or reply to anything in it yet.",
                "If you were expecting it, ask the sender another way if it's really theirs.",
            ],
            [],
        )

    findings = counted(row.findings)
    # Emails someone forwarded have two senders: the forwarder and the person who wrote it
    forward = next((f for f in row.findings if f.get("signal") == "headers.forwarded"), None)
    evidence = forward.get("evidence") if forward else None
    first = clean((evidence or {}).get("original_from"), keep_end=True)

    result = result_of(row.level, row.partial, row.findings)
    if result in ("unchecked", "fine"):
        if result == "unchecked":
            return Explanation(
                "unchecked",
                "Not fully checked",
                "Some checks didn't finish",
                "We can't say if this email is safe yet. Some checks failed.",
                ["Don't open files or click links in it until you've checked with the sender."],
                [],
                first,
            )
        return Explanation(
            "fine",
            "Looks fine",
            "We found nothing serious",
            "No check is perfect. If it asks for money, a password or new bank details, call "
            "the sender on a number you already have before you do anything.",
            [],
            [],
            first,
        )

    # Weak signs stay in the details, unless weak signs are all there is
    strong = [f for f in findings if f.get("force_critical") or f.get("points", 0) >= MIN_POINTS]
    shown = strong or findings
    danger = Level(row.level).rank >= Level.HIGH.rank
    title, has_file = _title(shown, danger)
    rows = _collect(shown, row, forward is not None)
    if danger:
        # Reporting a forwarded email would blame the colleague who passed it on
        last = (
            "Delete it, and warn the person who forwarded it to you."
            if forward
            else "Report it as phishing in your mailbox, then delete it."
        )
        return Explanation(
            "danger",
            "Dangerous",
            title,
            "This email has strong signs of a scam or an attack.",
            [
                "Don't click, open, scan or reply to anything in it.",
                "If you need to check an account, open the company's website or app yourself.",
                last,
            ],
            rows,
            first,
            has_file,
        )
    # A known scam gets no "check with the sender" steps
    if KNOWN_SCAMS & {str(f.get("signal")) for f in shown}:
        return Explanation(
            "careful",
            "Be careful",
            title,
            "This has a clear sign of a scam. Asking the sender won't help.",
            [
                "Don't pay, click, open, scan, call or reply to anything in it.",
                "If you're worried about an account, open the company's website or app yourself.",
                "Delete it, and warn the person who forwarded it to you."
                if forward
                else "Delete it.",
            ],
            rows,
            first,
            has_file,
        )
    steps = [
        "Contact the person who wrote it first, not only the one who forwarded it. Use a phone "
        "number you already had."
        if forward
        else "Contact the sender another way, such as a phone number you already had.",
        "Don't use a number or link from this email. It could be the scammer's.",
        "Go ahead only if they say they really sent it.",
    ]
    if PROGRAMS & {str(f.get("signal")) for f in shown}:
        steps[2] = "Don't open the program, even if they did send it. Ask for a normal document."
    return Explanation(
        "careful",
        "Be careful",
        title,
        "This email could be real, but something about it doesn't add up.",
        steps,
        rows,
        first,
        has_file,
    )
