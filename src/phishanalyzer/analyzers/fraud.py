"""Code Created by: Eric Bertero

2026-12-27
* fraud.py
* Finds scams that have no bad link or file: gift card requests, changed bank details, fake
  bosses, account threats, blackmail and QR codes that lead to a login.

One phrase is rarely enough to call something a scam, so most checks need the request plus a
second warning sign, like secrecy or a free webmail address. Changed bank details are the
exception: a real change and a fake one look the same, so both get flagged and the user is
told to call the supplier.

Every pattern has a length limit on its gaps ({0,60} and not *). Without a limit, a message
made of the same words over and over would freeze the scanner.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator

from phishanalyzer.analyzers.content import CREDENTIAL_REQUEST
from phishanalyzer.analyzers.headers import load_brands
from phishanalyzer.analyzers.more_languages import MORE
from phishanalyzer.analyzers.urls import MAX_URL, SIGN_IN_PAGE, link_path, on_abused_hosting
from phishanalyzer.domains import (
    domain_of_address,
    hostname_of_url,
    is_webmail,
    registrable_domain,
    same_org,
    split_url,
)
from phishanalyzer.models import Email, Finding, Severity, Url
from phishanalyzer.parsing.qr import can_hold_qr
from phishanalyzer.parsing.text import hide_codes, message_text, normalise


def any_of(*patterns: str) -> re.Pattern[str]:
    # join the patterns into one, matching upper and lower case
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.I)


# Newsletter tools that rewrite links to count clicks. Seen in lots of normal email.
CLICK_TRACKERS = {
    "sendgrid.net", "mailchimp.com", "list-manage.com", "mandrillapp.com", "mailgun.org",
    "sparkpostmail.com", "hubspotlinks.com", "hs-sites.com", "awstrack.me", "mailjet.com",
    "sendinblue.com", "brevo.com", "klaviyomail.com", "exacttarget.com", "mktoweb.com",
    "rs6.net", "createsend.com", "postmarkapp.com", "pstmrk.it", "customeriomail.com",
}  # fmt: skip

# how many sites to save with a warning
MAX_HOSTS = 20

# Words scammers put in domains they register, like mailbox-notice or secure-bank-help
_BAIT = {
    "access", "account", "accounts", "alert", "alerts", "auth", "bank", "banca", "banco",
    "billing", "client", "compte", "conto", "cuenta", "desk", "docs", "help", "helpdesk",
    "login", "mail", "mailbox", "notice", "online", "password", "payment", "payroll", "portal",
    "renew", "secure", "segura", "seguridad", "service", "sign", "signin", "support",
    "update", "validation", "verif", "verifica", "verificar", "verify", "webmail", "workplace",
}  # fmt: skip

# If one of these comes right before a phrase, the sender is warning about scams or telling
# what somebody else did, and is not asking for anything.
_REPORTED = any_of(
    # the scammer has to do something, so "to keep hackers out, enter your PIN" still counts
    r"\b(?:scammers?|attackers?|fraudsters?|criminals?|impostors?|thieves|hackers?|phishers?)"
    r"(?: \w+){0,3} (?:ask|asks|asking|tell|tells|want|wants|write|writes|say|says|send|sends|claim"
    r"|claims|pretend|pretends|try|tries|use|uses|may|might|will|can|could|often|pose|trick|make"
    r"|love|invent|demand|request|urge|call|calls|email|emails)\b",
    r"\bpretend(?:s|ing)? to be\b",
    # "other scams ask you to pay in bitcoin"
    r"\bscams?\b(?: (?!(?:we|i|our|us)\b)\w+){0,6} (?:ask|asks|asking|tell|tells|want|wants|say"
    r"|says) "
    r"(?:you|people|staff)\b",
    r"\bif (?:you|anyone|someone|somebody) (?:ever )?(?:receives?|gets?|sees?|asks?|says?)\b",
    r"\b(?:emails?|messages?|calls?|someone|somebody|others|anyone) "
    r"(?:saying|claims?|claiming|says)\b",
    r"\b(?:never|won't|will not) (?:\w+ ){0,3}(?:ask|tell|notify|inform|email|accept|request)\b",
    r"\b(?:truffatori|escrocs?|estafadores)\b",
    r"\bsi vous recevez\b", r"\bsi recibes?\b",
    r"\bse ricev[ei]\b", r"\b(?:betruger|kriminelle)\b", r"\bfalls sie\b[^.?!\n]{0,30}\berhalten\b",
    r"\bthey (?:\w+ )?(?:push|pressure|trick|urge) you to\b",
    *MORE["reported"],
)  # fmt: skip
# "gift card scams" is a topic, not a request
_ABOUT = re.compile(r"\s{0,2}(?:scams?|frauds?|phishing)\b")
# Words in front of a quote, when somebody describes what a scam looks like
_SPEECH = any_of(
    r"\b(?:another|one|emails?|messages?)\b[^.?!\n]{0,60}\b(?:says?|reads?|asks? (?:them|you|staff"
    r"|people) to)\W*$",
    r"\b(?:things|messages?|emails?|texts?|lines|phrases|something|subjects?) (?:like|such as)\W*$",
    r"\b(?:typical|real|common) (?:\w+ )?(?:line|example|version|subject)s? (?:reads?|says?"
    r"|is)\W*$",
    r"\b(?:reader|subscriber) forwarded (?:us|me) this(?: one)?\W*$",
    r"\b(?:des messages comme|mensajes como|messaggi come|nachrichten wie)\W*$",
)
# The same, but only when it touches the phrase: "your new IBAN", "have not changed"
_NOT_MINE = any_of(
    r"(?<!could )(?<!can )(?<!would )(?<!will )"
    r"\b(?:your|you|you've|their|his|her|its|votre|vos|vous avez|tuo|tua|suo nuovo|tu|tus"
    r"|not|never|open(?:ing)?|create|creating) (?:(?:a|an|the|own) )?$",
    *MORE["not_mine"],
)

_CHANGED = r"(?:changed|updated|replaced|moved|switched)"
_NEW = r"(?:new|updated|different|another|alternative|alternate|replacement)"
_BANK_DETAILS = (
    r"(?:iban|bank(?:ing)? (?:account|details|information|info|coordinates)|account details)"
)

_BANK_CHANGE = any_of(
    # our bank details have changed
    rf"\b(?:our|my) (?:\w+ )?{_BANK_DETAILS} (?:has|have|was|were|is|are)"
    rf"(?: recently| now| just| been| being){{0,3}} {_CHANGED}\b",
    r"\b(?:our|my) (?:payment|remittance) details (?:has|have) (?:recently |now )?changed\b",
    # we have changed banks, I recently switched to a new bank
    rf"\b(?:we|i)(?:'ve| have)?(?: recently| just| now| also){{0,2}} {_CHANGED}"
    rf"(?: our| my)?(?: to a (?:new|different))? (?:{_BANK_DETAILS}|banks?)\b",
    # our new IBAN, updated bank details
    rf"\b{_NEW} {_BANK_DETAILS}\b",
    # send it to our new account, goes to a different account
    rf"\b(?:pay|paid|send|sent|go|goes|remit|transfer|wire|deposit|use|payments?)\b"
    rf"[^.?!\n]{{0,60}}\b{_NEW} (?:\w+ )?account\b",
    r"\b(?:have|got|opened) a new (?:bank )?account\b",
    # update my direct deposit, change the account my salary goes into
    r"\b(?:update|change|modify|switch|replace) (?:my|the) (?:\w+ )?"
    r"(?:direct deposit|payroll|salary|bank(?:ing)?|account)\b",
    # the old account was closed, our account can't receive funds
    r"\b(?:old|previous|usual|existing|current|our|my) (?:bank )?(?:bank|account)\b[^.?!\n]{0,50}"
    r"\b(?:closed|frozen|under audit|audited|can(?:'t|not| not) receive|unable to receive"
    r"|under review|being (?:reviewed|audited|upgraded)|restricted|on hold|out of use|bounc\w+"
    r"|no longer)\b",
    # the bank did it: "our bank has moved us to a new account"
    r"\bbank (?:has |have |is )?(?:moved|moving|migrated|transferred|switched) (?:us|our)\b",
    # "our finance team moved our receivables to a different bank", "the new account is: DE00"
    r"\b(?:moved|switched|transferred) our (?:receivables|collections|payments|invoicing)\b"
    r"[^.?!\n]{0,30}\b(?:new|different|another) bank\b",
    r"\b(?:the|our) new account (?:is|details? (?:is|are)|number)\b",
    r"\bwe(?:'ll| will| now)? (?:be )?receiv(?:e|ing) payments through (?:our|a) new\b",
    r"\bmoved (?:our|my) (?:\w+ )?account to (?:a|another) (?:\w+ )?bank\b",
    r"\bnew details (?:are )?(?:on|in) the (?:attached|enclosed)\b",
    # "this time, pay it to another account", also said for taxes and rent
    r"\b(?:this time|just this once|questa volta|cette fois|esta vez|diesmal|dieses mal)\b"
    r"[^.?!\n]{0,60}\b(?:account|conto|compte|cuenta|konto)\b",
    # my pay should go somewhere new
    r"\b(?:swap|switch|move|redirect|change|send|put) my (?:pay|salary|wages|pay ?check"
    r"|direct deposit)\b[^.?!\n]{0,40}\b(?:new|different|other|another)\b",
    r"\b(?:cuenta|compte|conto) (?:habitual|actual|anterior|habituel|actuel|abituale|attuale"
    r"|solito|precedente?)\b[^.?!\n]{0,50}\b(?:revision|auditoria|audit|bloque\w*|cerrad\w*"
    r"|cancelad\w*|ferme|cloture|controle|verifica|bloccato|chiuso|revisione)\b",
    r"\b(?:ubliche[sn]?|bisherige[sn]?|alte[sn]?) konto\b[^.?!\n]{0,50}\b(?:gepruft|prufung"
    r"|gesperrt|geschlossen|aufgelost)\b",
    r"\bkonto (?:unserer|der) (?:tochter|schwester)\w*\b",
    # a new account number next to a change
    r"\b(?:changement|changes?|changed|nouve\w+|new|mise a jour|cambio|nuev\w+|nuov\w+|neue\w?)\b"
    r"[^\n]{0,160}\b(?:account|compte|cuenta|conto|konto|iban)\b[^\n]{0,30}\b[a-z]{2}\d{2} ?\d{4}",
    r"\bmise a jour de (?:nos|mes) (?:coordonnees|donnees) bancaires\b",
    r"\b(?:actualizacion|cambio) de (?:nuestros |mis )?datos bancarios\b",
    # the money must go somewhere else this time
    r"\b(?:sister|parent|partner|affiliate|subsidiary|group|agent'?s?|associate'?s?) "
    r"(?:company|firm|office)?(?:'s)? ?(?:bank )?account\b",
    r"\b(?:not|instead of) (?:to )?the (?:one|account|details|iban) (?:that )?"
    r"(?:you have|you used|on file|from last time|on the invoice)\b",
    r"\b(?:do not|don't|stop) (?:use|using|pay\w*|send\w*)[^.?!\n]{0,40}"
    r"\b(?:old|previous|former|usual) (?:bank |banking )?(?:account|details|iban)\b",
    # German
    r"\b(?:neue|geanderte|aktualisierte)[nrs]? (?:bankverbindung|bankdaten|iban|kontodaten"
    r"|kontoverbindung)\b",
    # a new account in the books isn't a bank account
    r"\b(?:neue|geanderte|aktualisierte)[nrs]? konto\b(?! in der buchhaltung angelegt)",
    r"\b(?:bankverbindung|bankdaten|iban|kontodaten|kontoverbindung)\b[^.?!\n]{0,40}"
    r"\b(?:geandert|gewechselt|aktualisiert)\b",
    r"\b(?:wir haben|ich habe)\b[^.?!\n]{0,30}\b(?:bank|konto|iban) gewechselt\b",
    r"\b(?:compte|cuenta|conto) (?:de (?:notre|nuestra)|della nostra) "
    r"(?:filiale|societe|empresa|filial|consociata|societa)\b",
    r"\b(?:compte|cuenta|conto) (?:de la|della) (?:filiale|filial|consociata)\b",
    # Italian
    r"\b(?:iban|coordinate bancarie|dati bancari|conto(?: corrente)?) (?:e|sono) "
    r"(?:stat[oaei] )?(?:cambiat|modificat|aggiornat)[oaei]\b",
    r"\b(?:abbiamo|ho) (?:appena |recentemente )?cambiato (?:banca|conto|iban)\b",
    r"\b(?:nuov[oaei]) (?:iban|conto|coordinate bancarie|dati bancari)\b",
    r"\b(?:cambio|aggiornamento|variazione) (?:di |delle |dell')?"
    r"(?:iban|conto|coordinate bancarie|dati bancari)\b",
    # French
    r"\b(?:coordonnees bancaires|rib|iban) (?:ont|a) (?:ete )?"
    r"(?:change|modifiee?s?|mise?s? a jour)\b",
    r"\b(?:nous avons|j'ai) (?:recemment )?change de (?:banque|compte|rib)\b",
    r"\bnouve(?:au|l|lles) (?:rib|iban|compte bancaire|coordonnees bancaires)\b",
    r"\bnouveau compte\b(?! (?:comptable|client|utilisateur|en ligne|\d{1,5} dans votre plan)\b)",
    r"\bchangement (?:de |du )?(?:rib|iban|banque|compte|coordonnees bancaires)\b",
    # Spanish
    r"\b(?:hemos|he) cambiado (?:de |la |el |nuestra )?(?:banco|cuenta|entidad|iban)\b",
    r"\b(?:datos bancarios|cuenta(?: bancaria)?|iban) (?:han|ha) cambiado\b",
    r"\b(?:nueva cuenta|cuenta nueva|nuevos datos bancarios|nuevo iban)\b",
    r"\bcambio de (?:cuenta|banco|iban)\b",
    *MORE["bank_change"],
)
# A bank change only matters when money is meant to follow it.
_MONEY = any_of(
    r"\b(?:payments?|invoices?|salary|payroll|pay ?run|wages|deposit|funds|remit\w*|records)\b",
    r"\b(?:iban|sort code|routing|swift|bank details|banking (?:information|details))\b",
    r"\b(?:paiements?|factures?|reglements?|regler|salaire|virements?|verser|rib)\b",
    r"\b(?:pagament\w+|fattur\w+|stipendio|bonific\w+|coordinate bancarie)\b",
    r"\b(?:zahlung\w*|rechnung\w*|uberweis\w*|gehalt\w*|bankverbindung|kontodaten)\b",
    r"\b(?:pagos?|facturas?|nomina|transferencias?|datos bancarios|banco|bancaria)\b",
    *MORE["money"],
)

# gift cards, also when only the brand is named
_CARD = any_of(
    r"\b(?:e-?)?gift[- ]?(?:cards?|vouchers?|certificates?)\b",
    r"\b(?:apple|itunes|google ?play|steam|ebay|amazon|visa|target|walmart|razer|xbox"
    r"|playstation|psn|sephora|vanilla|nike|paysafe|neosurf|transcash)"
    r" (?:gift )?(?:cards?|vouchers?|e-?codes?)\b",
    r"\b(?:pre-?paid (?:visa |mastercard )?|(?:visa|mastercard) pre-?paid )cards?\b",
    r"\b(?:store|shop|retail|digital) (?:gift )?(?:cards|vouchers)\b",
    r"\bcartes?[- ]cadeaux?\b", r"\btarjetas? (?:de )?regalo\b", r"\b(?:carte|buoni) regalo\b",
    r"\b(?:geschenk|gutschein)-?(?:karten?|codes?)\b", r"\bgutscheine?\b",
    *MORE["card"],
)  # fmt: skip
# asking somebody to get them
_BUY = any_of(
    r"\b(?:buy|purchase|get|pick|grab|order|need)\b[^.?!\n]{0,80}\b(?:cards?|vouchers?)\b",
    r"\b(?:acquist\w{1,6}|compr\w{1,6})\b[^.?!\n]{0,60}\b(?:carte|buoni|cards?|tarjetas?)\b",
    r"\b(?:achet\w{1,6}|procur\w{1,6})\b[^.?!\n]{0,60}\bcartes?\b",
    *MORE["buy"],
)
# the scammer only needs the codes, not the cards
_CODES = any_of(
    r"\bscratch (?:off )?(?:the|each|them|it)\b",
    r"\b(?:send|email|text|forward) (?:me|us|over) (?:\w+ ){0,5}(?:codes?|pins?)\b",
    r"\b(?:numbers?|codes?) on the back\b",
    r"\b(?:manda|invia)\w{0,4} (?:\w+ ){0,3}codici\b", r"\bgratta\w{0,3}\b",
    r"\bschick\w{0,2} (?:\w+ ){0,4}codes?\b", r"\bfreirubbel\w*\b",
    r"\benvoye\w{0,3}(?:[- ]moi)? (?:\w+ ){0,3}codes?\b", r"\bgrattez\b",
    r"\b(?:envi|mand)\w{1,6} (?:\w+ ){0,3}codigos?\b", r"\brasca\w{0,3}\b",
    *MORE["codes"],
)  # fmt: skip
_PAY_BACK = any_of(
    r"\breimburse you\b", r"\bphotos? of (?:the )?(?:front and )?back\b",
    r"\bpay you back\b",
    r"\b(?:you're|you are|get you) (?:paid back|reimbursed)\b",
    r"\bvous? rembourse\w*\b", r"\bti rimbors\w+\b", r"\bte (?:devuelvo|devolvere|reembols\w+)\b",
    *MORE["pay_back"],
)  # fmt: skip
# words that make it a direct request from one person to another
_DIRECT_ASK = any_of(
    r"\bi(?:'d)? need\b", r"\b(?:can|could|would) you\b", r"\bplease\b", r"\bfor me\b",
    r"\bfavou?r\b", r"\bhow soon can you\b", r"\bmi serve\b", r"\bpuoi\b",
    r"\bj'(?:ai|aurais) besoin\b", r"\b(?:pouvez|peux|pourriez)[- ](?:vous|tu)\b",
    r"\bnecesito\b", r"\bpuedes?\b", r"\bich brauche\b", r"\b(?:konnen|konnten) sie\b",
    r"\b(?:kannst|konntest) du\b", r"\bbitte\b",
    *MORE["direct_ask"],
)  # fmt: skip

_CURRENCY = r"(?:usd|eur|gbp|cad|pln|zl|reais|\u5143|dollars?|euros?|pounds?|[$\u20ac\u00a3])"
_AMOUNT = rf"(?:{_CURRENCY} ?\d|\d[\d.,]{{2,12}} ?{_CURRENCY})"
# The same, but all of it, and with more kinds of money. Only saved and never used for the score.
_UNIT = (
    r"(?<![a-z])(?:(?:us|ca|c|au|a|nz|hk|s)?\$|[\u20ac\u00a3\u00a5]|usd|eur|gbp|cad|aud|nzd|chf|sek"
    r"|nok|dkk|pln|zl|reais|r\$|\u5143|dollars?|euros?|pounds?|francs?)(?![a-z])"
)
_CENTS = r"(?:[.,]\d{1,2})?(?![-.,'/ ]?\d)"
_TIMES = (
    r"(?: ?(?:k|m|mio|mrd|thousand|(?:m|b)illions?|mille|mila|mil|milion[ei]|millones|tausend"
    r"|millionen)\b)?"
)
_GROUPS = r"\d{1,3}(?:[.,']\d{3}){1,3}|\d{1,3} \d{3}"
_WHOLE_AMOUNT = re.compile(
    rf"{_UNIT} ?(?:{_GROUPS}|\d{{1,6}}){_CENTS}{_TIMES}(?: ?{_UNIT})?"
    rf"|(?<!\d)(?<!\d[-.,'/ ])(?:{_GROUPS}|\d{{1,6}}){_CENTS}{_TIMES} ?{_UNIT}",
    re.I,
)
# A number after these is a bank account, a phone number or a code, also with a $ next to it
_NOT_MONEY = re.compile(
    r"\b(?:account|acct|a/c|iban|konto\w*|compte|cuenta|conto|rib|routing|sort code|swift|card"
    r"|number|no|nr|num|ref\w*|call|phone|tel|mobile|ssn|sin|pin|code|password"
    r"|rekening\w*|conta|hasl\w+|kod\w*|senha|wachtwoord)\b[^\w$\u20ac\u00a3]{0,5}$"
    # the Chinese words for password, code, account and card number
    "|(?:密码|密碼|验证码|驗證碼|账号|账户|帐号|帐户|帳號|帳戶|卡号|卡號)[^\\w]{0,5}$",
    re.I,
)
_PAYMENT_ASK = any_of(
    r"\b(?:process|make|send|initiate|arrange|complete|release|set up|approve|need)\b"
    r"[^.?!\n]{0,50}\b(?:wire|bank transfer|transfer|payment|funds)\b",
    rf"\b(?:wire|transfer|payment|tranche|sum)\b[^.?!\n]{{0,40}}{_AMOUNT}",
    r"\b(?:deposit|payment|transfer|wire|sum|balance|virement|bonifico|transferencia) (?:of|de|di) "
    r"(?:[a-z]{2,3} ?)?[$\u20ac\u00a3]? ?\d[\d., ]{2,}",
    r"\b(?:get|push|put|do) (?:an? |the |this )?(?:\w+[ -]){0,3}(?:transfer|payment|wire)"
    r" (?:out|through|today|now|over)\b",
    r"\b(?:uberweisung|betrag|zahlung)\b[^.?!\n]{0,40}\d[\d., ]{2,} ?(?:eur|euro|\u20ac)",
    r"\buberweis\w{1,4}\b[^.?!\n]{0,40}\d[\d., ]{2,}",
    r"\bdring\w* (?:\w+ ){0,3}(?:uberweisung|zahlung)\b",
    r"\b(?:effettu|fa|esegu|dispon)\w{0,6}\b[^.?!\n]{0,40}\bbonifico\b",
    r"\b(?:fa(?:ire|ssiez|ites)|effectu\w{1,4})\b[^.?!\n]{0,40}\bvirement\b",
    r"\b(?:hag|hac|realic|realiz)\w{0,5}\b[^.?!\n]{0,40}\btransferencia\b",
    *MORE["payment_ask"],
)
_SECRECY = any_of(
    r"\bkeep (?:this|it) (?:\w+ )?(?:confidential|quiet|secret|private|between us)\b",
    r"\b(?:don't|do not|not to|may not|must not|cannot) (?:discuss|mention|tell|speak|talk)\b"
    r"[^.?!\n]{0,20}\b(?:this|it|anyone|anybody|colleagues?|team|staff|others|office)\b",
    r"\b(?:don't|do not) (?:involve|copy|cc|loop in|inform|alert)\b",
    r"\bvertraulich\w*\b[^.?!\n]{0,40}\b(?:zahlung|uberweisung|ubernahme|angelegenheit|projekt)\b",
    r"\b(?:niemandem|mit niemandem)\b", r"\bstreng vertraulich\b", r"\bunter uns\b",
    r"\b(?:operation|operacion|operazione)[^.?!\n]{0,20} confiden[a-z]{3,6}\b",
    r"\b(?:confidential|sensitive|private) (?:transaction|payment|acquisition|matter|task|deal)\b",
    r"\bstrictly (?:confidential|private)\b", r"\b(?:discreet(?:ly)?|discretion)\b",
    r"\b(?:rather|prefer) (?:you|if you) (?:didn't|don't|did not|not) (?:mention|tell|discuss"
    r"|share)\b",
    r"\bbetween (?:us|you and me)\b",
    r"\bnon parl\w+ (?:con|a) nessuno\b",
    r"\b(?:rest\w+|rimanga) tra (?:di )?noi\b", r"\bmassima (?:riservatezza|discrezione)\b",
    r"\bstrictement confidentiel(?:le)?\b", r"\bentre nous\b", r"\bn'en parlez a personne\b",
    r"\bestrictamente confidencial\b", r"\bentre nosotros\b", r"\bno (?:lo|se lo) coment\w+\b",
    *MORE["secrecy"],
)  # fmt: skip
# "in a meeting" alone is normal, refusing every call is what scammers do
_NO_CALLS = any_of(
    r"\b(?:can't|cannot|can not|unable to) "
    r"(?:talk|speak|(?:take|receive|answer) (?:\w+ )?calls?)\b",
    r"\b(?:email only|no calls|only (?:by|via|through) email)\b",
    r"\b(?:don't|do not) (?:try to )?(?:call|ring|phone)\b(?! it\b)",
    r"\b(?:nicht (?:telefonieren|ans telefon|anrufen)|nur per (?:e-?mail|mail))\b",
    r"\bnon posso (?:parlare|rispondere|telefonare)\b",
    r"\bpeux pas (?:parler|telephoner|repondre|prendre d'appels?)\b",
    r"\bno puedo (?:hablar|llamar|atender|contestar)\b",
    *MORE["no_calls"],
)
# skipping the normal steps before money leaves the company
_SKIP_STEPS = any_of(
    r"\b(?:sort|do|handle|send|finish|deal with) (?:out )?(?:the )?"
    r"(?:paperwork|invoice|po|purchase order|approval|documents?) (?:later|after\w*)\b",
    r"\b(?:skip|bypass|without) (?:the )?(?:usual |normal )?(?:approvals?|process|sign-?off"
    r"|checks)\b",
    r"\bno need to (?:check|confirm|verify|clear|double[- ]check) (?:this |it |that )?with\b",
    r"\b(?:before|miss) (?:the )?(?:bank )?cut-?off\b",
)
_CARD_EXTRA = any_of(*(p.pattern for p in (_CODES, _SECRECY, _NO_CALLS, _PAY_BACK)))
_ASKS_NUMBER = any_of(
    r"\b(?:send|give|text|reply|share|drop|need)\b[^.?!\n]{0,30}\byour\b[^.?!\n]{0,20}"
    r"\b(?:cell|mobile|phone|whatsapp)\b",
    r"\b(?:tuo|suo) numero\b", r"\bvotre numero\b", r"\b(?:su|tu) numero\b",
    *MORE["asks_number"],
)  # fmt: skip
_FAVOUR = any_of(
    r"\b(?:quick |small |urgent )?(?:task|errand|favou?r|assignment) (?:for you|for me|from you)\b",
    r"\b(?:run an errand|a (?:quick|small|urgent) (?:task|favou?r|errand))\b",
    r"\bun (?:favore|service|servicio|favor)\b",
    *MORE["favour"],
)


_ROLE = any_of(
    r"\b(?:ceo|cfo|coo|president|managing director|director|owner|founder)\b",
    r"\bchief (?:executive|financial|operating) officer\b",
    r"\b(?:it|hr) (?:help ?desk|support|department|team|service)\b|\bhelp ?desk\b",
    r"\b(?:payroll|billing|accounts?|customer) (?:department|team|service|support)\b",
    r"\b(?:pdg|directeur|directrice|service client|comptabilite)\b",
    r"\b(?:amministratore delegato|direttore|direzione|servizio clienti)\b",
    r"\b(?:director general|gerente|atencion al cliente)\b",
)

_LOGIN = any_of(
    r"\b(?:sign|log)(?:ging|ning)?[- ]?in\b", r"\b(?:password|passcode)\b", r"\bmailbox\b",
    r"\b(?:multi|two)-?(?:factor|step)\b", r"\b(?:mfa|2fa)\b", r"\bauthenticat\w+\b",
    r"\b(?:verify|confirm) your\b", r"\byour (?:\w+ )?account\b", r"\bmot de passe\b",
    r"\bvotre compte\b", r"\bcontrasena\b", r"\b(?:su|tu) cuenta\b", r"\bil (?:tuo|suo) account\b",
    r"\bacced[ai]\b", r"\b(?:sua|tua) casella\b", r"\bvotre messagerie\b", r"\bsu buzon\b",
    *MORE["login"],
)  # fmt: skip
_SCAN_CODE = any_of(
    r"\bscan\w*\b[^.?!\n]{0,40}\b(?:code|square|image|picture)\b",
    r"\bqr[- ]?code\b",
    r"\b(?:codice|codigo) qr\b",
)
# the end of a sentence, but not the dot in 1.50 or in "approx."
_SENTENCE_END = re.compile(r"[?!\n]|(?<!approx)(?<!\bca)\.(?!\d)", re.I)
# what the button to a fake page often says
_BUTTON = any_of(
    r"\b(?:log|sign)(?:ging|ning)?[- ]?(?:in|on)\b",
    r"\b(?:continue|proceed|open|view|review|confirm|verify|validate|update|unlock|restore|keep"
    r"|renew|upgrade|download|activate|access|pay|claim|click|here)\b",
    r"\b(?:connecter|connexion|continuer|ouvrir|voir|confirmer|verifier|valider|payer)\b",
    r"\b(?:iniciar sesion|acceder|continuar|abrir|ver|confirmar|verificar|pagar)\b",
    r"\b(?:accedi|continua|apri|visualizza|conferma|verifica|paga)\b",
    r"\b(?:anmelden|einloggen|weiter|offnen|ansehen|bestatigen|prufen|bezahlen)\b",
)
# what happens if you don't obey
_OR_ELSE = any_of(
    r"\b(?:or|otherwise|unless|if (?:you|we) don't|failure to|avoid)\b[^.?!\n]{0,80}"
    r"\b(?:lose|lost|clos(?:ed|ure)|suspen(?:ded|sion)|deleted|deactivated|terminated"
    r"|cancell?ed)\b",
    r"\b(?:sinon|sans action|a defaut|eviter)\b[^.?!\n]{0,80}\b(?:suspen|ferme|supprime|desactive)",
    r"\b(?:altrimenti|in caso contrario)\b[^.?!\n]{0,80}\b(?:chius|sospes|bloccat|disattivat)",
    r"\b(?:si no|de lo contrario)\b[^.?!\n]{0,80}\b(?:cancel|suspen|bloque|cerra|elimin)",
    *MORE["or_else"],
)
# Normal when signing up or paying, even if the link goes through another company.
_EVERYDAY = any_of(
    r"(?:verify|confirm) your (?:email|information|details)",
    r"update your (?:payment|billing|account|card)",
)


# How many letters apart two warning signs can be. In a long newsletter they don't add up.
NEAR = 800


def find_requests(
    pattern: re.Pattern[str],
    text: str,
    mine: bool = False,
    near: re.Pattern[str] | None = None,
    but: re.Pattern[str] | None = None,
) -> Iterator[re.Match[str]]:
    """Every match that is a real request, and not a warning or a story about scams.

    With `mine`, phrases about someone else's things ("your new IBAN") are skipped too. With
    `near`, a match only counts when that pattern is close to it. With `but`, it doesn't count
    when that pattern comes right before it.
    """
    # find every place of the second pattern once, so repeated words stay fast to check
    spots = [m.start() for m in near.finditer(text)] if near else []
    position, skipped = 0, 0
    while match := pattern.search(text, position):
        position = max(match.end(), match.start() + 1)
        # a harmless mention earlier in the message must not hide the real one
        if near:
            nearest = bisect_left(spots, match.start() - NEAR)
            if nearest == len(spots) or spots[nearest] > match.end() + NEAR:
                continue
        # look at the words before the match, but only in the same sentence
        before = re.split(r"[.!?\n]\s", text[max(0, match.start() - 90) : match.start()])[-1]
        if (
            _REPORTED.search(before)
            or (mine and _NOT_MINE.search(before))
            or (but and but.search(before))
            or _is_example(text, match.start())
            or _ABOUT.match(text, match.end())
        ):
            # A long match can cover the start of a real request, so look inside it too. The
            # limit keeps this fast on a message that repeats itself.
            skipped += 1
            if skipped < 50:
                position = match.start() + 1
            continue
        yield match


def find_request(pattern: re.Pattern[str], text: str, **limits) -> re.Match[str] | None:
    # the first real request is enough for most checks
    return next(find_requests(pattern, text, **limits), None)


def _is_example(text: str, start: int) -> bool:
    """True inside a quote that shows what a scam looks like, as security newsletters do."""
    # look back a short way, in the same paragraph
    part = text[max(0, start - 300) : start].rsplit("\n\n", 1)[-1]
    # an even number of marks means that every quote was already closed
    straight = part.rfind('"') if part.count('"') % 2 else -1
    curly = part.rfind("\u201c")
    opening = max(straight, curly if curly > part.rfind("\u201d") else -1)
    # only an open quote counts, and it has to end soon, or one mark could hide a whole email
    after = text[start : start + 300].split("\n\n", 1)[0]
    if opening < 0 or not re.search('["\u201d]', after):
        return False
    lead = part[max(0, opening - 60) : opening]
    return bool(_REPORTED.search(lead) or _SPEECH.search(lead))


def _near(pattern: re.Pattern[str], text: str, anchor: re.Match[str]) -> re.Match[str] | None:
    # look only in the text around the first warning sign
    return pattern.search(text[max(0, anchor.start() - NEAR) : anchor.end() + NEAR])


def split_quotes(text: str) -> tuple[str, str]:
    """The sender's own words, and all the words with the > marks removed."""
    lines = text.splitlines()
    own = [line for line in lines if not line.lstrip().startswith(">")]
    everything = [line.lstrip("> ") for line in lines]
    # the subject is always the first line, so with nothing else the whole message is "quoted"
    if not any(line.strip() for line in own[1:]):
        own = everything
    return _join("\n".join(own)), _join("\n".join(everything))


def _join(text: str) -> str:
    # Chinese sentences end without a space, so add one. The checks look for the end that way.
    text = re.sub("\u3002 ?", ". ", text)
    text = re.sub("([!?])(?=[\u4e00-\u9fff])", r"\1 ", text)
    # a single line break can sit in the middle of a sentence, a blank line can't
    return re.sub(r"(?<!\n)\n(?!\n)", " ", text)


def _claims_role(display: str | None, text: str) -> str | None:
    """The job title or department the sender claims in the name or signature."""
    if display and (match := _ROLE.search(normalise(display))):
        return match.group(0)
    # a signature line is short and is nothing but the title
    for line in text.splitlines()[-8:]:
        if len(line) < 60 and (match := _ROLE.fullmatch(line.strip(" ,.-"))):
            return match.group(0)
    return None


def _bait_words(domain: str | None) -> list[str]:
    # split mailbox-notice into its words and keep the ones scammers like
    return [w for w in (registrable_domain(domain) or "").split(".")[0].split("-") if w in _BAIT]


class FraudAnalyzer:
    name = "fraud"

    def __init__(self) -> None:
        # real domains of big brands, where a login link is normal
        self.brand_domains = set().union(*load_brands().values())

    async def analyze(self, email: Email) -> list[Finding]:
        full_text = message_text(email)
        own, everything = split_quotes(full_text)
        # a forwarded block can be fake, so the outer sender counts as well
        forwarded = email.forwarded.from_addr if email.forwarded else None
        webmail = is_webmail(email.from_addr) or is_webmail(forwarded)

        findings = self._requests(own, webmail)
        # A reply can quote a scam somebody asked about. Still, a scammer could put > in front
        # of the whole message, so words that are only in the quote count for half.
        found = {f.signal for f in findings}
        for finding in self._requests(everything, webmail) if everything != own else []:
            if finding.signal not in found:
                finding.points //= 2
                finding.message += " This is in the quoted part of the message."
                findings.append(finding)

        sender = email.forwarded or email
        role = _claims_role(sender.from_display, full_text) or _claims_role(email.from_display, "")
        if webmail and role:
            findings.append(
                make_finding(
                    "role_from_webmail",
                    15,
                    Severity.MEDIUM,
                    f"The sender signs as '{role}' but writes from a free webmail address that "
                    "anyone can open.",
                    role=role,
                )
            )
        account = self._account_threat(email, everything) + self._qr_login(email, everything)
        findings += account
        # the domain name only matters when the message is about your account
        bait = _bait_words(domain_of_address(email.from_addr))
        if bait and (account or find_request(CREDENTIAL_REQUEST, everything)):
            findings.append(
                make_finding(
                    "bait_domain",
                    10,
                    Severity.LOW,
                    "The sender's domain is built from words like "
                    f"'{bait[0]}', which scammers use to look official.",
                    words=bait,
                )
            )
        return findings

    def _requests(self, text: str, webmail: bool) -> list[Finding]:
        """Requests for money, cards or secrecy in the words of the message."""
        findings: list[Finding] = []

        bank = find_request(_BANK_CHANGE, text, mine=True, near=_MONEY)
        if bank:
            findings.append(
                make_finding(
                    "bank_change",
                    40,
                    Severity.HIGH,
                    "The message says bank details have changed. Before paying, call the person "
                    "on a number you already have, not one from this email.",
                    phrase=bank.group(0),
                )
            )

        secret, no_calls = find_request(_SECRECY, text), find_request(_NO_CALLS, text)
        # Asking for the codes, secrecy, refusing calls or a promise to pay you back turns a
        # normal request into a scam. A free webmail address needs a clear request to buy.
        card = find_request(_CARD, text, near=_CARD_EXTRA)
        if not card and webmail and find_request(_BUY, text):
            card = find_request(_CARD, text)
        if card and _near(_DIRECT_ASK, text, card):
            findings.append(
                make_finding(
                    "gift_card",
                    40,
                    Severity.HIGH,
                    "The message asks you to buy gift cards. This is a common scam where someone "
                    "pretends to be your boss or a friend.",
                    phrase=card.group(0),
                )
            )

        payment = find_request(_PAYMENT_ASK, text)
        pressure = secret or no_calls
        dodge = pressure or find_request(_SKIP_STEPS, text)
        if payment and dodge:
            findings.append(
                make_finding(
                    "secret_payment",
                    40,
                    Severity.HIGH,
                    "The message asks for a payment and tries to stop you from checking it with "
                    "someone else.",
                    phrase=with_amount(payment, 80),
                    pressure=dodge.group(0),
                )
            )

        # fake boss scams open with a few of these before they ask for anything
        opener = [
            m
            for m in (
                secret,
                no_calls,
                find_request(_FAVOUR, text),
                find_request(_ASKS_NUMBER, text),
            )
            if m
        ]
        if pressure and len(opener) >= 2:
            findings.append(
                make_finding(
                    "boss_opener",
                    40 if len(opener) >= 3 else 25,
                    Severity.HIGH if len(opener) >= 3 else Severity.MEDIUM,
                    "The sender wants something from you but avoids phone calls or asks for "
                    "secrecy. Fake boss scams often start this way.",
                    phrases=[m.group(0) for m in opener],
                )
            )
        return findings

    def _is_foreign(self, email: Email, url: str, trackers: bool = True) -> bool:
        """True when a link goes somewhere that is neither the sender nor a known service."""
        host = hostname_of_url(url)
        if not host:
            return False
        # free hosting is never trusted, even on a big brand's domain
        if on_abused_hosting(host):
            return True
        senders = [email.from_addr, email.forwarded.from_addr if email.forwarded else None]
        if any(same_org(host, domain_of_address(address)) for address in senders):
            return False
        domain = registrable_domain(host)
        # click counters are normal behind a button but not inside a QR code
        if domain in CLICK_TRACKERS:
            return not trackers
        # google.com/url sends you on to any other site
        if domain == "google.com" and re.match(r"/url(?:[?#]|$)", split_url(url)[1]):
            return True
        return domain not in self.brand_domains

    def _account_threat(self, email: Email, text: str) -> list[Finding]:
        """Warnings about your account, judged by who sent them and where they lead."""
        threat = find_request(CREDENTIAL_REQUEST, text)
        if not threat:
            return []
        findings: list[Finding] = []
        phrase = threat.group(0)
        outer = is_webmail(email.from_addr)
        original = is_webmail(email.forwarded.from_addr) if email.forwarded else outer
        if outer or original:
            # a friend can forward a real notice from Gmail, so that counts for less
            findings.append(
                make_finding(
                    "account_threat_webmail",
                    25 if original else 10,
                    Severity.HIGH if original else Severity.LOW,
                    "The message warns about your account but comes from a free webmail address. "
                    "Real companies write from their own domain.",
                    phrase=phrase,
                )
            )

        # QR links have their own check below
        links = [u for u in email.urls if u.source in ("html", "text")]
        # a scammer can own the sending domain too, so look for the usual tricks around it
        if links and (consequence := _OR_ELSE.search(text)):
            findings.append(
                make_finding(
                    "account_ultimatum",
                    10,
                    Severity.LOW,
                    "The message threatens to close or delete something if you don't follow a "
                    "link.",
                    phrase=consequence.group(0),
                )
            )
        # signup and billing emails often link to another company, so they stop here
        serious = [
            m.group(0) for m in CREDENTIAL_REQUEST.finditer(text) if not _EVERYDAY.match(m.group(0))
        ]
        foreign = [u for u in links if self._is_foreign(email, u.url)]
        # a web page sent as an attachment does the same job as a link
        page = any(
            (a.filename or "").lower().endswith((".html", ".htm")) or a.content_type == "text/html"
            for a in email.attachments
        )
        if serious and (foreign or page):
            findings.append(
                make_finding(
                    "account_threat_link",
                    25,
                    Severity.HIGH,
                    "The message warns about your account and sends you to a page that doesn't "
                    "belong to the sender.",
                    phrase=serious[0],
                    hosts=_hosts(foreign),
                )
            )
        return findings

    def _qr_login(self, email: Email, text: str) -> list[Finding]:
        # a QR code is only a problem when the email is about signing in
        if not _LOGIN.search(text):
            return []
        findings: list[Finding] = []
        links = [u for u in email.urls if u.source == "qr"]
        foreign = [u for u in links if self._is_foreign(email, u.url, trackers=False)]
        if foreign:
            findings.append(
                make_finding(
                    "qr_login",
                    40,
                    Severity.HIGH,
                    "A QR code leads to a sign-in on a site that doesn't belong to the sender. QR "
                    "codes move you to your phone, where the link is harder to check.",
                    hosts=_hosts(foreign),
                )
            )
        elif links:
            findings.append(
                make_finding(
                    "qr_login_own_site",
                    30,
                    Severity.MEDIUM,
                    "The message wants you to sign in through a QR code. Real companies rarely "
                    "do this. Open their site yourself instead.",
                    hosts=_hosts(links),
                )
            )
        # the email talks about a code, but a picture or PDF couldn't be read
        has_file = any(can_hold_qr(a.content_type, a.data) for a in email.attachments)
        unread = email.qr_skipped or (has_file and not email.qr_codes)
        if unread and not foreign and _SCAN_CODE.search(text):
            findings.append(
                make_finding(
                    "qr_unreadable",
                    25,
                    Severity.MEDIUM,
                    "The message asks you to scan a code to sign in, but the code couldn't be "
                    "read.",
                )
            )
        return findings


def make_finding(signal: str, points: int, severity: Severity, message: str, **evidence) -> Finding:
    # small helper so every scam signal starts with fraud. and saves only a few words
    return Finding(
        signal=f"fraud.{signal}",
        points=points,
        severity=severity,
        message=message,
        evidence={k: short_phrase(v) if isinstance(v, str) else v for k, v in evidence.items()},
    )


def short_phrase(text: str) -> str:
    """The first and last words of a long phrase, without long numbers.

    The words in between can be private, and message text must not be saved.
    """
    amount = next(amounts(text), None)
    if amount:
        # the amount is what the reader has to see, so it's never cut or hidden
        parts = (_shorten(text[: amount.start()]), amount.group(0), _shorten(text[amount.end() :]))
        return " ".join(part.strip() for part in parts if part.strip())
    return _shorten(text)


def _shorten(text: str) -> str:
    # a phone, card or account number
    text = hide_codes(re.sub(r"\d(?:[ .()-]{0,2}\d){6,}", "(number)", text))
    words = text.split()
    if len(text) > 40:
        text = " ".join(words[:2])[:30] + " ... " + " ".join(words[-2:])[-25:]
    return text


def amounts(text: str, start: int = 0, end: int | None = None) -> Iterator[re.Match[str]]:
    """Every amount of money, but no account, card or phone number."""
    for amount in _WHOLE_AMOUNT.finditer(text, start, len(text) if end is None else end):
        before = text[max(0, amount.start() - 20) : amount.start()]
        # the end of a longer number, like (555) 123456
        rest = amount.group(0)[0].isdigit() and re.search(r"\d\W{0,4}$", before)
        # nobody writes an account number like €48,500
        clear = not amount.group(0)[0].isdigit() and re.search(r"\d[.,']\d{3}", amount.group(0))
        if not rest and (clear or not _NOT_MONEY.search(before)):
            yield amount


def with_amount(match: re.Match[str], room: int = 0) -> str:
    """The matched words up to the end of the amount, because a pattern can stop inside of it.

    With `room`, the amount can also start a bit later in the same sentence.
    """
    text, start, end = match.string, match.start(), match.end()
    after = _SENTENCE_END.split(text[end : end + room + 40])[0]
    for amount in amounts(text, start, end + len(after)):
        if amount.end() >= end and amount.start() <= end + room:
            return text[start : amount.end()]
    # "for 500 EUR please send a transfer" has it in front
    if room and not next(amounts(match.group(0)), None):
        before = len(_SENTENCE_END.split(text[max(0, start - room) : start])[-1])
        if amount := next(amounts(text, start - before, start), None):
            return text[amount.start() : end]
    return match.group(0)


def _hosts(links: list[Url]) -> list[str]:
    """The sites of the links. The one where you would sign in comes first."""
    best: dict[str, int] = {}
    # a text that only one link has says more than thirty times "Read more"
    texts_seen = Counter(link.display_text for link in links)
    for link in links:
        host = hostname_of_url(link.url)
        if not host:
            continue
        # An email can have lots of harmless links around the real one. A button has few words, so
        # the start and the end of a long text are enough.
        texts = [t for t in (link.display_text, *link.other_texts[:3]) if t]
        words = normalise(" | ".join(t if len(t) < 100 else f"{t[:50]} {t[-50:]}" for t in texts))
        signs = (
            SIGN_IN_PAGE.search(link_path(link.url[:MAX_URL])),
            _BUTTON.search(words),
            CREDENTIAL_REQUEST.search(words),
            on_abused_hosting(host),
            _bait_words(host),
            texts_seen[link.display_text] == 1,
        )
        best[host] = max(best.get(host, 0), sum(bool(sign) for sign in signs))
    # Save only the site name, because the rest of a link can hold a secret token. Sites that look
    # the same stay in the order of the email.
    return sorted(best, key=lambda host: -best[host])[:MAX_HOSTS]
