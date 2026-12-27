"""Code Created by: Eric Bertero

2026-12-27
* fraud.py
* Finds scams that have no bad link or file: gift card requests, changed bank details, fake
  bosses, account threats and QR codes that lead to a login.

One phrase is rarely enough to call something a scam, so most checks need the request plus a
second warning sign, like secrecy or a free webmail address. Changed bank details are the
exception: a real change and a fake one look the same, so both get flagged and the user is
told to call the supplier.
"""

from __future__ import annotations

import re

from phishanalyzer.analyzers.content import CREDENTIAL_REQUEST
from phishanalyzer.analyzers.headers import load_brands
from phishanalyzer.analyzers.urls import on_abused_hosting
from phishanalyzer.domains import (
    domain_of_address,
    hostname_of_url,
    registrable_domain,
    same_org,
)
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.qr import can_hold_qr
from phishanalyzer.parsing.text import message_text, normalise


def _any(*patterns: str) -> re.Pattern[str]:
    # join the patterns into one, matching upper and lower case
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.I)


# Anyone can open an address here, so the domain says nothing about who is writing.
WEBMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "yahoo.fr", "yahoo.it", "yahoo.es", "yahoo.co.uk", "ymail.com", "aol.com",
    "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.net", "gmx.de", "web.de",
    "proton.me", "protonmail.com", "zoho.com", "yandex.com", "mail.ru", "hotmail.fr",
    "hotmail.it", "hotmail.es", "outlook.fr", "outlook.it", "outlook.es", "libero.it",
    "virgilio.it", "tiscali.it", "orange.fr", "laposte.net", "free.fr", "wanadoo.fr", "sfr.fr",
}  # fmt: skip

# Newsletter tools that rewrite links to count clicks. Seen in lots of normal email.
CLICK_TRACKERS = {
    "sendgrid.net", "mailchimp.com", "list-manage.com", "mandrillapp.com", "mailgun.org",
    "sparkpostmail.com", "hubspotlinks.com", "hs-sites.com", "awstrack.me", "mailjet.com",
    "sendinblue.com", "brevo.com", "klaviyomail.com", "exacttarget.com", "mktoweb.com",
    "rs6.net", "createsend.com", "postmarkapp.com", "pstmrk.it", "customeriomail.com",
}  # fmt: skip

# Sentences that warn about scams or report what somebody else said are not requests.
_ABOUT_SCAMS = _any(
    r"\b(?:scam|scammer|fraudster|criminal|phishing|impostor)s?\b",
    r"\bpretend(?:s|ing)? to be\b",
    r"\bif (?:you|anyone|someone|somebody)\b.*\b(?:receives?|gets?|asks?|says?|saying|contacts?)\b",
    r"\b(?:never|won't|will not|don't) (?:\w+ ){0,3}(?:ask|tell|notify|inform|email|accept|share)",
    r"\b(?:truffa|truffatori|arnaque|escrocs?|estafa|estafadores)\b",
)

_BANK_CHANGE = _any(
    # our bank details have changed
    r"\b(?:our|my) (?:new )?(?:bank(?:ing)?|payment|account|iban)(?: account)?"
    r"(?: details| information| coordinates)? (?:has|have|was|were|is|are)"
    r"(?: recently| now| just| been| being)* (?:changed|updated|replaced)\b",
    # we have changed banks
    r"\b(?:we|i)(?: have|'ve)?(?: recently| just)* (?:changed|switched)"
    r"(?: our| my| to a new)? bank(?:s|ing details| details| account)?\b",
    # our new IBAN, the new bank account below
    r"\b(?:our|my|the|this|following) (?:new|updated|alternative|alternate) "
    r"(?:iban|(?:bank(?:ing)? )?account|bank(?:ing)? (?:details|information))\b"
    r"(?=[^.\n]*\b(?:below|attached|for|instead|from now)\b)",
    r"\b(?:use|to|into) (?:our|my) (?:new|updated|alternative|alternate) "
    r"(?:iban|(?:bank(?:ing)? )?account|bank(?:ing)? (?:details|information))\b",
    # update my direct deposit
    r"\b(?:update|change|modify|switch) my (?:direct deposit|payroll|salary|bank(?:ing)?)\b",
    # Italian
    r"\bnostr[ei] (?:nuov[ei] )?(?:coordinate bancarie|dati bancari|iban) "
    r"(?:sono (?:stat[ei] )?|e (?:stato )?)(?:cambiat[eoi]|modificat[eoi]|aggiornat[eoi])\b",
    r"\babbiamo cambiato banca\b",
    r"\b(?:sul|al|il) (?:nostro )?nuovo (?:iban|conto)\b",
    # French
    r"\b(?:nos coordonnees bancaires|notre rib|notre iban) (?:ont|a) (?:ete )?"
    r"(?:change|modifiee?s?|mise?s? a jour)\b",
    r"\bnous avons change de banque\b",
    r"\b(?:le|notre) nouve(?:au|l) (?:rib|iban|compte bancaire)\b",
    # Spanish
    r"\bhemos cambiado de (?:banco|cuenta)\b",
    r"\bnuestr[oa]s? (?:datos bancarios|cuenta bancaria|iban) (?:han|ha) cambiado\b",
    r"\b(?:la|nuestra) nueva cuenta bancaria\b",
)

# asking somebody to get gift cards
_GIFT_CARD = _any(
    r"\b(?:buy|purchase|get|pick up|grab|order)\b[^.?!\n]{0,60}\bgift ?cards?\b",
    r"\b(?:acquist\w+|compr\w+)\b[^.?!\n]{0,60}\b(?:carte regalo|gift ?cards?|buoni regalo)\b",
    r"\b(?:achet\w+|procur\w+)\b[^.?!\n]{0,60}\bcartes? cadeaux?\b",
    r"\bcompr\w+\b[^.?!\n]{0,60}\btarjetas? (?:de )?regalo\b",
)
# the scammer only needs the codes, not the cards
_SEND_CODES = _any(
    r"\bscratch (?:off )?(?:the|each)\b",
    r"\bsend (?:me |over )?(?:\w+ ){0,4}(?:codes?|pins?)\b",
    r"\b(?:manda|invia)\w* i codici\b",
    r"\benvoye\w*(?:[- ]moi)? les codes\b",
    r"\benvi\w+ los codigos\b",
)
# words that make it a direct request from one person to another
_DIRECT_ASK = _any(
    r"\bi need\b", r"\b(?:can|could|would) you\b", r"\bplease\b", r"\bfor me\b",
    r"\bmi serve\b", r"\bpuoi\b", r"\bj'ai besoin\b", r"\bpouvez[- ]vous\b", r"\bnecesito\b",
)  # fmt: skip

_PAYMENT_ASK = _any(
    r"\b(?:process|make|send|initiate|arrange|complete|release)\b[^.?!\n]{0,40}"
    r"\b(?:wire|bank transfer|payment|funds)\b",
    r"\b(?:wire|transfer) (?:the |a )?(?:sum|amount|funds|money)\b",
    r"\bpayment of [^.?!\n]{0,20}\d",
    r"\b(?:effettu|fa|esegu)\w*\b[^.?!\n]{0,40}\bbonifico\b",
    r"\b(?:fa(?:ire|ssiez|ites)|effectu\w+)\b[^.?!\n]{0,40}\bvirement\b",
    r"\b(?:hag|hac|realic|realiz)\w*\b[^.?!\n]{0,40}\btransferencia\b",
)
_SECRECY = _any(
    r"\bkeep (?:this|it) (?:\w+ )?(?:confidential|quiet|secret|private|between us)\b",
    r"\b(?:don't|do not) (?:discuss|mention|tell|share) (?:this|it|anyone|anybody)\b",
    r"\b(?:confidential|sensitive) (?:transaction|payment|acquisition|matter|task)\b",
    r"\b(?:discreet(?:ly)?|discretion|between us)\b",
    r"\b(?:resti|rimanga) tra (?:di )?noi\b", r"\bmassima riservatezza\b",
    r"\bstrictement confidentiel(?:le)?\b", r"\bentre nous\b",
    r"\bestrictamente confidencial\b", r"\bentre nosotros\b",
)  # fmt: skip
# "in a meeting" alone is normal, refusing every call is what scammers do
_NO_CALLS = _any(
    r"\b(?:can't|cannot|can not|unable to) (?:talk|speak|take (?:\w+ )?calls?|receive calls?)\b",
    r"\b(?:reply|respond|answer|contact me) (?:only )?(?:by|via|through) email only\b",
    r"\bnon posso (?:parlare|rispondere|telefonare)\b",
    r"\bne peux pas (?:parler|telephoner|repondre)\b",
    r"\bno puedo (?:hablar|llamar|atender)\b",
)
_ASKS_NUMBER = _any(
    r"\b(?:send|give|text|reply|share|drop)\b[^.?!\n]{0,30}\byour\b[^.?!\n]{0,20}"
    r"\b(?:cell|mobile|phone|whatsapp)\b",
    r"\b(?:tuo|suo) numero\b", r"\bvotre numero\b", r"\b(?:su|tu) numero\b",
)  # fmt: skip

_ROLE = _any(
    r"\b(?:ceo|cfo|coo|president|managing director|director|owner|founder)\b",
    r"\b(?:it|hr) (?:help ?desk|support|department|team)\b|\bhelp ?desk\b",
    r"\b(?:payroll|billing|accounts?|customer) (?:department|team|service|support)\b",
    r"\b(?:pdg|directeur|directrice|service client|comptabilite)\b",
    r"\b(?:amministratore delegato|direttore|direzione|servizio clienti)\b",
    r"\b(?:director general|gerente|atencion al cliente)\b",
)

_LOGIN = _any(
    r"\b(?:sign|log)[- ]?in\b", r"\bpassword\b", r"\bmailbox\b", r"\bmulti-?factor\b",
    r"\b(?:mfa|2fa)\b", r"\bauthenticat\w+\b", r"\b(?:verify|confirm) your\b",
    r"\byour (?:\w+ )?account\b", r"\bmot de passe\b", r"\bvotre compte\b",
    r"\bcontrasena\b", r"\b(?:su|tu) cuenta\b", r"\bil tuo account\b", r"\baccedi\b",
)  # fmt: skip
_SCAN_CODE = _any(
    r"\bscan\w*\b[^.?!\n]{0,40}\bcode\b", r"\bqr[- ]?code\b",
    r"\b(?:codice|codigo) qr\b",
)  # fmt: skip


# Normal when signing up or paying, even if the link goes through another company.
_EVERYDAY = _any(
    r"(?:verify|confirm) your (?:email|information|details)",
    r"update your (?:payment|billing|account|card)",
)


def _requests(text: str) -> str:
    """The text without quoted lines and without sentences that only talk about scams."""
    # lines starting with > are an older message that somebody replied to
    lines = [line for line in text.splitlines() if not line.lstrip().startswith(">")]
    # a line break can sit in the middle of a sentence, a blank line can't
    joined = re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(lines))
    # cut into sentences and drop the ones that warn or report
    sentences = re.split(r"(?<=[.!?])\s+|\n+", joined)
    return "\n".join(s for s in sentences if not _ABOUT_SCAMS.search(s))


def _claims_role(display: str | None, text: str) -> str | None:
    """The job title or department the sender claims in the name or signature."""
    if display and (match := _ROLE.search(normalise(display))):
        return match.group(0)
    # a signature line is short and is nothing but the title
    for line in text.splitlines()[-6:]:
        if match := _ROLE.fullmatch(line.strip(" ,.-")):
            return match.group(0)
    return None


class FraudAnalyzer:
    name = "fraud"

    def __init__(self) -> None:
        # real domains of big brands, where a login link is normal
        self.known_domains = set().union(*load_brands().values()) | CLICK_TRACKERS

    async def analyze(self, email: Email) -> list[Finding]:
        full_text = message_text(email)
        text = _requests(full_text)
        # in a forwarded email the person who wrote it is the original sender
        sender = email.forwarded or email
        webmail = registrable_domain(domain_of_address(sender.from_addr)) in WEBMAIL
        role = _claims_role(sender.from_display, full_text) if webmail else None

        findings: list[Finding] = []

        def add(signal: str, points: int, severity: Severity, message: str, **evidence) -> None:
            # small helper so each check below stays short
            findings.append(
                Finding(
                    signal=f"fraud.{signal}",
                    points=points,
                    severity=severity,
                    message=message,
                    evidence=evidence,
                )
            )

        if role:
            add(
                "role_from_webmail",
                15,
                Severity.MEDIUM,
                f"The sender signs as '{role}' but writes from a free webmail address that "
                "anyone can open.",
                role=role,
            )

        if match := _BANK_CHANGE.search(text):
            add(
                "bank_change",
                40,
                Severity.HIGH,
                "The message says bank details have changed. Before paying, call the person on "
                "a number you already have, not one from this email.",
                phrase=match.group(0),
            )

        secret, no_calls = _SECRECY.search(text), _NO_CALLS.search(text)
        gift = _GIFT_CARD.search(text)
        # the codes, secrecy, refusing calls or a free webmail address turn it into a scam
        if gift and (
            _SEND_CODES.search(text)
            or ((secret or no_calls or webmail) and _DIRECT_ASK.search(text))
        ):
            add(
                "gift_card",
                40,
                Severity.HIGH,
                "The message asks you to buy gift cards. This is a common scam where someone "
                "pretends to be your boss or a friend.",
                phrase=gift.group(0),
            )

        payment = _PAYMENT_ASK.search(text)
        if payment and (secret or no_calls):
            add(
                "secret_payment",
                40,
                Severity.HIGH,
                "The message asks for a payment and tries to stop you from checking it with "
                "someone else.",
                phrase=payment.group(0),
                pressure=(secret or no_calls).group(0),
            )

        number = _ASKS_NUMBER.search(text)
        if number and (no_calls or secret):
            add(
                "contact_probe",
                25,
                Severity.MEDIUM,
                "The sender can't talk but wants your phone number. Fake boss scams often "
                "start this way.",
                phrase=number.group(0),
            )

        self._account_threat(email, text, webmail, add)
        self._qr_login(email, text, add)
        return findings

    def _is_foreign(self, email: Email, url: str) -> bool:
        """True when a link goes somewhere that is neither the sender nor a known service."""
        host = hostname_of_url(url)
        if not host:
            return False
        # free hosting is never trusted, even on a big brand's domain
        if on_abused_hosting(host):
            return True
        if same_org(host, domain_of_address(email.from_addr)):
            return False
        if email.forwarded and same_org(host, domain_of_address(email.forwarded.from_addr)):
            return False
        return registrable_domain(host) not in self.known_domains

    def _account_threat(self, email: Email, text: str, webmail: bool, add) -> None:
        threat = CREDENTIAL_REQUEST.search(text)
        if not threat:
            return
        if webmail:
            add(
                "account_threat_webmail",
                25,
                Severity.HIGH,
                "The message warns about your account but comes from a free webmail address. "
                "Real companies write from their own domain.",
                phrase=threat.group(0),
            )
        # signup and billing emails often link to another company, so they stop here
        serious = [
            m.group(0) for m in CREDENTIAL_REQUEST.finditer(text) if not _EVERYDAY.match(m.group(0))
        ]
        if not serious:
            return
        # QR links have their own check below
        links = [u.url for u in email.urls if u.source in ("html", "text")]
        foreign = [u for u in links if self._is_foreign(email, u)]
        # a web page sent as an attachment does the same job as a link
        page = any(
            (a.filename or "").lower().endswith((".html", ".htm")) for a in email.attachments
        )
        if foreign or page:
            add(
                "account_threat_link",
                25,
                Severity.HIGH,
                "The message warns about your account and sends you to a page that doesn't "
                "belong to the sender.",
                phrase=serious[0],
                links=foreign[:5],
            )

    def _qr_login(self, email: Email, text: str, add) -> None:
        # a QR code is only a problem when the email is about signing in
        if not _LOGIN.search(text):
            return
        links = [u.url for u in email.urls if u.source == "qr"]
        foreign = [u for u in links if self._is_foreign(email, u)]
        if foreign:
            add(
                "qr_login",
                40,
                Severity.HIGH,
                "A QR code leads to a sign-in on a site that doesn't belong to the sender. QR "
                "codes move you to your phone, where the link is harder to check.",
                links=foreign[:5],
            )
        # the email talks about a code and has an image or PDF, but nothing could be read
        has_file = any(can_hold_qr(a.content_type, a.data) for a in email.attachments)
        if not email.qr_codes and has_file and _SCAN_CODE.search(text):
            add(
                "qr_unreadable",
                25,
                Severity.MEDIUM,
                "The message asks you to scan a code to sign in, but the code couldn't be read.",
            )
