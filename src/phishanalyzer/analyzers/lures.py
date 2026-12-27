"""Code Created by: Eric Bertero

2026-12-27
* lures.py
* Finds common scam stories: parcel fees, tax refunds, fake renewals you have to cancel by
  phone, blackmail, inheritance money, fake jobs, requests for staff records or card details,
  and threats to delete something unless you click.

Each story needs two or three of its parts close together, because one word like "parcel" is in
a lot of normal mail. Many scammers write from a domain they own, so a link to the sender's own
site doesn't make a message safe here. Stories that real companies also tell get fewer points,
so they only raise a warning when the sender is new or something else is wrong too.

Like in fraud.py, every gap in a pattern has a length limit, to keep the scan fast.
"""

from __future__ import annotations

import re
from itertools import islice

from phishanalyzer.analyzers.content import CREDENTIAL_REQUEST
from phishanalyzer.analyzers.fraud import (
    NEAR,
    any_of,
    find_request,
    find_requests,
    make_finding,
    split_quotes,
)
from phishanalyzer.analyzers.headers import load_brands
from phishanalyzer.domains import domain_of_address, is_webmail, registrable_domain
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import message_text, normalise

# Governments write from these endings, and nobody else can register them
_GOVERNMENT = re.compile(
    r"(?:^|\.)(?:gov|mil|gov\.[a-z]{2}|gc\.ca|canada\.ca|gouv\.fr|gob\.[a-z]{2}|bund\.de"
    r"|europa\.eu)$"
)

# ------------------------------------------------------------------ parcels, tolls and fines
_PARCEL = any_of(
    r"\b(?:parcels?|packages?|shipments?|deliver(?:y|ies)|courier|consignment)\b",
    r"\b(?:tolls?|parking|traffic|speeding) (?:\w+ )?(?:fines?|tickets?|charges?|notices?|fees?"
    r"|balance|invoice|violations?|penalt\w+|bill|trip)\b",
    r"\b(?:penalty charge|unpaid tolls?|toll road)\b",
    r"\b(?:colis|livraison|peage|amende|contravention)\b",
    r"\b(?:paquete|envio|entrega|multa|peaje)\b",
    r"\b(?:pacco|spedizione|consegna|pedaggio)\b",
    r"\b(?:paket\w*|sendung\w*|zustellung|lieferung|bussgeld\w*|maut\w*)\b",
)
_FEE = any_of(
    r"\b(?:fees?|charges?|duty|duties|customs|postage|surcharge|unpaid|outstanding|balance|tolls?"
    r"|penalty|fine)\b",
    r"\b(?:frais|droits de douane|douane|taxe|amende)\b",
    r"\b(?:tasas?|aduana\w*|gastos|importe|multa)\b",
    r"\b(?:dazio|dogana\w*|spese|tariffa|oneri|multa)\b",
    r"\b(?:\w*gebuhr\w*|zoll\w*|versandkosten|nachporto|bussgeld\w*)\b",
)
_STUCK = any_of(
    r"\b(?:on hold|held|waiting|pending|undelivered|incomplete|unpaid|overdue|suspended|missed)\b",
    r"\b(?:could not|couldn't|cannot|can't|unable to|failed to|tried to) (?:be )?"
    r"(?:deliver\w*|complete\w*|process\w*|release\w*)\b",
    r"\b(?:return(?:ed)? to (?:the )?sender|before (?:it is|we can|release)|to (?:avoid|release)"
    r"|further (?:fees|penalties|action)|late fees?|reschedule|redeliver\w*)\b",
    r"\b(?:en attente|bloque|retenu|impaye\w*|suspendu\w*|renvoye|eviter|relivraison|majoration)\b",
    r"\b(?:retenid\w|pendiente|detenid\w|devuelt\w|evitar|recargo|no (?:se )?(?:ha )?pod\w+)\b",
    r"\b(?:in attesa|bloccat\w|trattenut\w|in sospeso|giacenza|evitare|non (?:e stato|siamo))\b",
    r"\b(?:angehalten|zuruckgehalten|wartet|offen\w*|ausstehend\w*|zuruckgesendet|nicht zugestellt"
    r"|vermeiden|mahn\w+)\b",
)
_PAY = any_of(
    r"\b(?:pay|paying|settle|clear|payment)\b",
    r"\b(?:pay(?:ez|er)|regle[rz]|paiement|pag(?:ar|ue|o|a|are|hi|amento)|abon\w+)\b",
    r"\b(?:bezahl\w*|zahl\w*|begleich\w*)\b",
)
# 1.99, 2,45 and so on. Scammers ask for a tiny amount because they want the card number.
_TINY_AMOUNT = re.compile(
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp|cad|chf) ?|\b(?:of|de|di|von"
    r"|only) )\s?[1-9][.,]\d\d(?![\d.,]\d)"
    r"|\b[1-9][.,]\d\d ?(?:[$\u20ac\u00a3]|(?:usd|eur|euros?|gbp|cad|chf|dollars?)\b)",
    re.I,
)

# ------------------------------------------------------------------ refunds
_REFUND = any_of(
    r"\b(?:tax|toll|council tax|energy|customs|income|overpayment|gst|hst) "
    r"(?:\w+ )?(?:refunds?|rebates?|credits?|returns? payment)\b",
    r"\b(?:owed|entitled|eligible|due|qualify|approved|issued)\b[^.?!\n]{0,60}"
    r"\b(?:refund|rebate|reimbursement|credit|compensation|payment of|benefit|grant)\b",
    r"\b(?:refund|rebate|reimbursement|deposit|credit|e-?transfer|payment) of "
    r"(?:[a-z]{2,3} ?)?[$\u20ac\u00a3]? ?\d",
    r"\b(?:overpaid|overcharged|billed twice|charged twice|unclaimed)\b",
    r"\b(?:interac )?e-?transfers?\b",
    r"\b(?:remboursement|trop[- ]percu)\b",
    r"\b(?:reembolso|devolucion)\b",
    r"\brimborso\b",
    r"\b(?:steuer)?(?:ruck)?erstattung\w*\b",
)
_CLAIM = any_of(
    r"\b(?:claim|collect|redeem)\b",
    r"\b(?:accept|submit|deposit|receive|request|complete|release|get) "
    r"(?:your|the|this|it|a|an) ?(?:\w+ )?(?:refund|rebate|money|funds|payment|request|deposit"
    r"|transfer|form|credit|claim|details)\b",
    r"\b(?:deposit|receive) (?:it|your money|the money|funds)\b",
    r"\bso (?:that )?we can (?:credit|pay|refund|send|transfer)\b",
    r"\b(?:recevoir|recuperer|percevoir|demander|reclamer|obtenir)\b",
    r"\b(?:solicit\w+|recibir|reclam\w+|cobrar)\b",
    r"\b(?:richied\w+|ricevere|ottenere|riscuot\w+|incass\w+)\b",
    r"\b(?:beantrag\w+|anforder\w+|erhalten|einfordern)\b",
)

# ------------------------------------------------------------------ cancel by phone
_BILLED = any_of(
    r"\b(?:auto-?|automatic(?:ally)? |been )?(?:renew(?:s|ed|al|ing)?|charged|debited|billed)\b",
    r"\b(?:subscription|order|purchase|invoice|plan|membership|transaction)\b",
)
_AMOUNT = re.compile(
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp|cad)) ?\d{2,}|\b\d{2,}(?:[.,]\d\d)? ?"
    r"(?:[$\u20ac\u00a3]|(?:usd|eur|euros?|gbp|cad|dollars?|pounds?)\b)",
    re.I,
)
# cancelling only works on the phone
_CANCEL_BY_PHONE = any_of(
    r"\b(?:cancel|refund|dispute|stop|reverse|(?:did not|didn't) (?:make|place|authori[sz]e|order)"
    r"|not (?:you|authori[sz]ed)|do not recogni[sz]e|don't recogni[sz]e)\b[^\n]{0,140}?"
    r"\b(?:call|phone|dial|ring|speak|contact|helpline|toll[- ]free|hotline|support)\b"
    r"[^\n]{0,60}?\+?\(?\d[\d ().-]{7,16}\d",
    r"\b(?:call|phone|dial|ring|speak|contact)\b[^\n]{0,60}?\+?\(?\d[\d ().-]{7,16}\d"
    r"[^\n]{0,80}?\b(?:cancel|refund|dispute|stop (?:this|the)|reverse)\b",
)

_CANCEL_ONLINE = any_of(
    r"\b(?:settings|online|sign in|log ?in|your (?:account|profile|dashboard))\b"
)

# ------------------------------------------------------------------ blackmail
_CRYPTO = any_of(r"\b(?:bitcoins?|btc|usdt|ethereum|monero|crypto\w*)\b", r"\bbc1[a-z0-9]{20,60}\b")
_THREAT_PARTS = (
    any_of(r"\b(?:camera|webcam|microphone|screen|cam|kamera|camara|webkamera)\b"),
    any_of(
        r"\b(?:record(?:ed|ing)|filmed|footage|video|clip|screenshots?)\b",
        r"\b(?:enregistre\w*|filme\w*|grabad\w|grabacion|filmat\w|registrat\w|aufgenommen"
        r"|aufnahme\w*|videoaufnahme\w*)\b",
    ),
    any_of(
        r"\b(?:adult|porn\w*|explicit|intimate|sexual)\b",
        r"\b(?:sites?|sitios?|siti|contenus?|contenid\w+) (?:pour |per |para )?adult\w*\b",
        r"\b(?:pornogra\w+|intim\w+|erwachsenen\w*)\b",
    ),
    any_of(
        r"\b(?:all |to )?your (?:contacts|family|friends|colleagues|clients|customers)\b",
        r"\b(?:everybody|everyone) (?:will |gets? |you know)",
        r"\b(?:vos|tes) (?:contacts|proches|clients)\b",
        r"\b(?:tus|sus) contactos\b",
        r"\b(?:tuoi|suoi) contatti\b",
        r"\b(?:ihre|deine)n? kontakte?n?\b",
    ),
    any_of(
        r"\b(?:hacked|infected|malware|trojan|spyware|installed|inside your|access to your)\b",
        r"\b(?:pirate\w*|infecte\w*|hackeado|hackerato|gehackt|trojaner|schadsoftware"
        r"|zugriff auf)\b",
    ),
    any_of(
        r"\b(?:downloaded|stolen|copied|encrypted|leak(?:ed)?|publish(?:ed)?)\b[^.?!\n]{0,50}"
        r"\b(?:data|files|database|records|documents|contacts|information)\b",
        r"\b(?:publish|leak|release|expose)\b",
    ),
)

# ------------------------------------------------------------------ money from a stranger
_FORTUNE = any_of(
    r"\b\d[\d.,]* ?(?:million|m) ?(?:us |u\.s\. |united states )?(?:dollars|usd|euros?|pounds)\b",
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp) ?)\d[\d.,]* ?(?:million|m)\b",
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp) ?)\d{1,3}[.,]\d{3}[.,]\d{3}\b",
    r"\b(?:inherit\w*|next of kin|unclaimed (?:funds|estate)|jackpot|lottery|bequeath\w*|dormant"
    r"|compensation fund|heritage|herencia|eredita|erbschaft|lotterie)\b",
    r"\b(?:donat(?:e|ing|ion))\b[^.?!\n]{0,60}\b(?:to you|your favou?r|good person|charity work)\b",
)
_SAD_STORY = any_of(
    r"\b(?:widow|late (?:husband|wife|father|client)|terminal\w*|cancer|dearest|beloved|god bless"
    r"|barrister|diplomat|united nations|confidential(?:ity)?|trustworthy|good faith)\b",
    r"\b(?:veuve|defunt|viuda|vedova|witwe|verstorben\w*)\b",
)
_REPLY_DETAILS = any_of(
    r"\b(?:reply|respond|send|provide|contact|get back)\b[^.?!\n]{0,60}\b(?:your (?:full )?"
    r"(?:names?|address|phone|details|bank|age|occupation)|my (?:lawyer|attorney|barrister"
    r"|agent))\b",
    r"\b(?:your share|percent (?:for|of)|\d\d ?% (?:for|of)|processing fee"
    r"|transfer in your favou?r)\b",
)

# ------------------------------------------------------------------ jobs, loans and investments
_JOB_PAY = any_of(
    r"[$\u20ac\u00a3] ?\d[\d.,]*(?: ?(?:-|to) ?[$\u20ac\u00a3]? ?\d[\d.,]*)? ?"
    r"(?:/|per|a|an|every|each|daily|weekly) ?(?:day|hour|week|task)?\b",
    r"\bearn\b[^.?!\n]{0,40}\d",
    r"\bdaily (?:pay|income|earnings|payout)\b",
)
_EASY_JOB = any_of(
    r"\b(?:no experience|work(?:ing)? from home|part[- ]time|flexible hours|your own schedule"
    r"|remote (?:job|position|role|work)|\d+ (?:minutes|hours) (?:a|per) day|simple tasks"
    r"|online tasks|we (?:found|saw|reviewed) your (?:cv|resume|profile))\b"
)
_CHAT_APP = any_of(r"\b(?:whatsapp|telegram|signal|wechat)\b")
_EASY_MONEY = any_of(
    r"\b(?:guaranteed|risk[- ]free|double your|fixed) (?:\w+ )?(?:returns?|profits?|income|money"
    r"|investment)\b",
    r"\b(?:pre-?approved|approved)\b[^.?!\n]{0,40}\b(?:loan|funding|credit line|financing"
    r"|advance)\b",
    r"\b(?:loan|funding|financing)\b[^.?!\n]{0,60}\b(?:no credit check|regardless of|bad credit"
    r"|within 24 hours|same day|no collateral)\b",
)
_UPFRONT = any_of(
    r"\b(?:processing|insurance|activation|admin\w*|release|arrangement|upfront|registration"
    r"|training|handling) (?:fee|deposit|payment|charge)\b",
    r"\b(?:refundable|small|first) (?:deposit|fee)\b",
)

# ------------------------------------------------------------------ staff records
_RECORDS = any_of(
    r"\b(?:w-?2s?|t4s?|p60s?|p45s?|1099s?)\b",
    r"\b(?:pay ?slips?|pay ?stubs?|payroll (?:report|file|records|summary|list|register))\b",
    r"\b(?:employee|staff|personnel) (?:list|records?|data|details|files?|information)\b",
    r"\bsocial (?:security|insurance) numbers\b",
    r"\b(?:fiches? de paie|bulletins? de (?:paie|salaire)|nominas|buste paga|cedolini"
    r"|gehaltsabrechnungen|lohnabrechnungen|personalliste)\b",
)
_EVERYONE = any_of(
    r"\b(?:all|everyone|everybody|every|each|entire|whole|staff|employees|full list"
    r"|complete list)\b",
    r"\b(?:tous|toutes|ensemble|todos|todas|tutti|tutte|alle[rn]?|samtliche\w*)\b",
)
_SEND_ME = any_of(
    r"\b(?:send|email|forward|share|get|pull|put together|prepare|need|provide)\b[^.?!\n]{0,120}"
    r"\b(?:me|us|over|i need|to this address)\b",
    r"\b(?:i need|can you send|could you send|please send|kindly send|send (?:me|us|over))\b",
    r"\b(?:envoye\w*|transmett\w+|enviar?me|envie\w*|mandami|inviami|mi (?:mandi|invii|servono)"
    r"|schicken sie mir|senden sie mir|ich brauche|j'ai besoin|necesito)\b",
)

# ------------------------------------------------------------------ asking for secrets
_TYPE_IN = (
    r"(?:enter(?:ing)?|confirm(?:ing)?|provid(?:e|ing)|submit(?:ting)?|supply|give (?:us|me)"
    r"|reply with|send (?:us|me|back)|type|validat(?:e|ing)|verify(?:ing)?|fill in|re-?enter"
    r"|(?:log|sign)(?:ging|ning)?[- ]?(?:in|on) with"
    r"|saisi\w+|renseign\w+|confirme[rz]|fournir|introdu\w+|ingres\w+|confirm[ea]r?|facilit\w+"
    r"|inser\w+|conferm\w+|forni\w+|eingeben|geben sie|bestatigen)"
)
_CARD_SECRET = re.compile(
    rf"\b{_TYPE_IN}\b[^.?!\n]{{0,60}}\b(?:card (?:number|details|information|data)|credit card"
    r"|debit card|cvv|cvc|security code|pin|one[- ]time (?:code|password)|(?:verification|sms) code"
    r"|(?:social (?:security|insurance)|sin|ssn) ?(?:number)?|online banking|bank(?:ing)? (?:login"
    r"|credentials|password)|carte bancaire|numero de carte|code confidentiel|(?:datos|numero) de "
    r"(?:su |la |tu )?tarjeta|(?:dati|numero) (?:della|di) (?:sua |tua )?carta|codice (?:pin|otp)"
    r"|kartennummer|kreditkarte\w*|kartendaten|tan)\b"
    r"|\b(?:card|bank(?:ing)?) details (?:here|below|on|at|using|through|via)\b",
    re.I,
)
_LOGIN_SECRET = re.compile(
    rf"\b{_TYPE_IN}\b[^.?!\n]{{0,60}}\b(?:password|passcode|credentials|login details"
    r"|e-?mail (?:account|login|address and)|mot de passe|identifiants|contrasena|credenciales"
    r"|credenziali|passwort|zugangsdaten|anmeldedaten)\b"
    r"|\b(?:log|sign) in (?:with|using) your (?:\w+ )?(?:e-?mail|work|office|microsoft|company)\b",
    re.I,
)
# "never enter your PIN" is advice
_ADVICE = any_of(
    r"\b(?:never|don't|do not|won't|will not|not|nobody|only|avoid|instead of|rather than|jamais|ne"
    r"|nunca"
    r"|mai|non|niemals|nie|nicht)\b"
)

# ------------------------------------------------------------------ do it or lose it
_THING = any_of(
    r"\b(?:your|this|the|all) (?:[\w.-]+ ){0,3}(?:domain(?: name)?|website|mailbox|inbox"
    r"|e-?mails?|messages|storage|cloud|photos|files"
    r"|account|service|line|power|electricity|subscription|licen[cs]e|benefits?|listing|page|card"
    r"|access|booking|reservation|profile|number|insurance|coverage)\b",
    r"\b(?:votre|vos|ton|tes|le|la|les|l'|ce|cette) ?(?:[\w.-]+ ){0,2}(?:domaine|site|boite"
    r"|messagerie|compte|service|droits|carte|abonnement|acces)\b",
    r"\b(?:su|sus|tu|tus|el|la|este|esta) (?:[\w.-]+ ){0,2}(?:dominio|sitio|buzon|cuenta"
    r"|servicio|tarjeta|suscripcion|acceso)\b",
    r"\b(?:il|la|lo|l'|suo|sua|tuo|tua|questo) ?(?:[\w.-]+ ){0,2}(?:sito|casella|conto|servizio"
    r"|carta|abbonamento|accesso|utenza)\b",
    r"\b(?:ihr|ihre|ihrem?|dein|deine|das|der|die) (?:[\w.-]+ ){0,2}(?:konto|postfach|dienst"
    r"|zugang|karte|abonnement|webseite|kundenkonto)\b",
)
_LOSE = any_of(
    r"\b(?:will|may|could|(?:due|about|going|scheduled|set|is|are) to) be (?:permanently "
    r"|automatically |immediately )?(?:deleted|lost"
    r"|erased"
    r"|terminated|closed|suspended|disconnected|removed|deactivated|cancell?ed|blocked|restricted"
    r"|locked|disabled|interrupted|released)\b",
    r"\b(?:lose|losing) (?:your|all|access|the|any)\b|\bpermanent loss\b",
    r"\b(?:sera|seront|soit|etre) (?:definitivement )?(?:supprime|suspendu|desactive|bloque|ferme"
    r"|perdu|resilie|interrompu)\w*\b",
    r"\b(?:sera|seran|ser) (?:\w+mente )?(?:eliminad|suspendid|bloquead|cancelad|desactivad|cerrad)"
    r"\w+\b",
    r"\b(?:verra|verranno|sara|saranno|essere) (?:\w+mente )?(?:eliminat|sospes|bloccat|chius"
    r"|disattivat|cancellat)\w+\b",
    r"\b(?:geloscht|gesperrt|deaktiviert|geschlossen|gekundigt|eingeschrankt)\b",
)
_DEADLINE = any_of(
    r"\b(?:today|tonight|tomorrow|midnight|end of (?:the )?day|immediately|final (?:notice"
    r"|reminder))\b",
    r"\b(?:within|in|next|have|lapses in|only) (?:the next )?(?:\d+|one|two|three) (?:hours?|days?"
    r"|business days)\b",
    r"\b(?:aujourd'hui|demain|sous \d+|dans les \d+|avant le|immediatement)\b",
    r"\b(?:hoy|manana|\d+ horas|\d+ dias|de inmediato|antes de)\b",
    r"\b(?:oggi|domani|entro \d+|entro (?:il|le|oggi)|immediatamente)\b",
    r"\b(?:heute|morgen|innerhalb|binnen|umgehend|sofort|\d+ stunden|\d+ tagen)\b",
)

# ------------------------------------------------------------------ files, voicemails and notices
_HIDDEN_FILE = any_of(
    r"\b(?:voice ?mail|voice message|missed call|(?:new|incoming|received) fax|e-?fax"
    r"|fax (?:message|document|received)|scanned document|secure (?:document"
    r"|message"
    r"|file)|encrypted (?:message|document|file)|remittance advice)\b",
    r"\b(?:shared|sent you|sent) (?:a |an |the )?(?:\w+ ){0,3}(?:document|file|folder|contract"
    r"|proposal|agreement|invoice|statement)\b",
    r"\b(?:document|file|contract|statement) (?:\w+ ){0,4}(?:shared with you|waiting for you"
    r"|ready (?:for you|to (?:view|sign)))\b",
    r"\b(?:message vocal|messagerie vocale|document (?:partage|securise)|documento (?:compartido"
    r"|condiviso|protetto)|mensaje de voz|messaggio vocale|sprachnachricht|dokument (?:freigegeben"
    r"|geteilt))\b",
)
_SIGN_IN = any_of(
    r"\b(?:sign|log)(?:ging|ning)?[- ]?(?:in|on)\b",
    r"\b(?:verify|confirm|authenticate|validate)\b[^.?!\n]{0,30}\b(?:identity|e-?mail|yourself"
    r"|account|access|recipient)\b",
    r"\b(?:your (?:e-?mail|work|office|company) (?:account|password|credentials|login))\b",
    r"\b(?:connecte[rz]|identifie[rz])[- ]?vous\b|\bse connecter\b|\binici\w+ sesion\b"
    r"|\bacced\w+\b|\banmeld\w+\b",
)
_FALSE_REGISTRY = any_of(
    r"\b(?:another|a third|other) (?:company|party|applicant)\b[^.?!\n]{0,80}\b(?:register"
    r"|registering"
    r"|applied|applying|application)\b",
    r"\b(?:trade ?mark|patent|business (?:directory|register|listing)|company (?:directory"
    r"|register))"
    r"\b[^.?!\n]{0,80}\b(?:publication|registration|renewal|listing|inclusion|annual) (?:fee|charge"
    r"|payment)\b",
    r"\b(?:brand|trade ?mark|company) (?:name )?[^.?!\n]{0,40}\b(?:in china|asia|\.cn)\b",
)

_INSTITUTION = any_of(
    r"\b(?:bank|banking|banque|banco|banca|bankia|sparkasse|volksbank|credit union|caisse)\b",
    r"\b(?:revenue|tax(?:es|ation)?|customs|treasury|government|ministry|police|court|council"
    r"|hmrc|irs|cra|service canada|interac|social security)\b",
    r"\b(?:impots|tresor public|dgfip|assurance maladie|ameli|caf|gouvernement|prefecture|antai)\b",
    r"\b(?:hacienda|agencia tributaria|seguridad social|correos|dgt|policia)\b",
    r"\b(?:agenzia (?:delle )?entrate|inps|poste|polizia|comune di)\b",
    r"\b(?:finanzamt|zoll|bundes\w+|polizei|steuer\w*|krankenkasse)\b",
    r"\b(?:health (?:card|insurance)|assurance sante|electric|hydro|energy|telecom|mobile)\b",
)


class LureAnalyzer:
    name = "lures"

    def __init__(self) -> None:
        # real domains of big brands, which do send parcel fees and refunds
        self.official = set().union(*load_brands().values())

    async def analyze(self, email: Email) -> list[Finding]:
        own, everything = split_quotes(message_text(email))
        findings = self._stories(email, own)
        # like in fraud.py, a story that is only in the quoted part counts for half
        found = {f.signal for f in findings}
        for finding in self._stories(email, everything):
            if finding.signal not in found:
                finding.points //= 2
                finding.message += " This is in the quoted part of the message."
                findings.append(finding)
        return findings

    def _is_official(self, email: Email) -> bool:
        # a forwarded email must come from an official sender in the first place
        sender = email.forwarded.from_addr if email.forwarded else email.from_addr
        domain = domain_of_address(sender)
        if not domain or is_webmail(sender):
            return False
        return registrable_domain(domain) in self.official or bool(_GOVERNMENT.search(domain))

    def _stories(self, email: Email, text: str) -> list[Finding]:
        findings: list[Finding] = []
        official = self._is_official(email)
        senders = [email.from_addr, email.forwarded.from_addr if email.forwarded else None]
        webmail = any(is_webmail(address) for address in senders)
        # somewhere to click: a link, a QR code or a web page as a file
        page = any(
            (a.filename or "").lower().endswith((".html", ".htm")) for a in email.attachments
        )
        clicks = page or any(u.source in ("html", "text", "qr") for u in email.urls)

        def add(signal: str, points: int, message: str, phrase: re.Match[str]) -> None:
            severity = Severity.HIGH if points >= 30 else Severity.MEDIUM
            findings.append(make_finding(signal, points, severity, message, phrase=phrase.group(0)))

        if clicks and not official:
            self._link_stories(text, page, add)
        self._money_stories(text, webmail, official, add)

        # a bank or tax office that isn't on an official domain, and wants something
        names = [email.from_display, email.forwarded.from_display if email.forwarded else None]
        claimed = next((m for n in names if n and (m := _INSTITUTION.search(normalise(n)))), None)
        wants = findings or find_request(CREDENTIAL_REQUEST, text)
        if claimed and wants and clicks and not official:
            add(
                "claims_institution",
                15,
                f"The sender calls itself '{claimed.group(0)}' and wants you to follow a link. "
                f"Banks "
                "and public offices tell you to open their site or app yourself.",
                claimed,
            )
        return findings

    def _link_stories(self, text: str, page: bool, add) -> None:
        """Stories that end with a link, a QR code or a web page to open."""
        fee = _together(text, _PARCEL, _FEE, _STUCK, _PAY)
        if fee:
            tiny = _TINY_AMOUNT.search(text)
            add(
                "small_fee",
                40 if tiny else 25,
                "The message asks you to pay a fee for a parcel, toll or fine through a link. "
                "Scammers use a small fee to get your card number. Check on the company's own "
                "site.",
                fee,
            )

        refund = _together(text, _REFUND, _CLAIM)
        if refund:
            add(
                "refund_lure",
                30,
                "The message offers money back if you follow a link. Real refunds don't need your "
                "card or bank login.",
                refund,
            )

        lose = _together(text, _LOSE, _THING, _DEADLINE, distance=160)
        if lose:
            add(
                "loss_threat",
                25,
                "The message says you will lose something soon unless you follow a link.",
                lose,
            )

        hidden = _together(text, _HIDDEN_FILE, _SIGN_IN)
        if hidden:
            add(
                "file_behind_login",
                25,
                "The message says a file or voicemail is waiting, and you have to sign in to see "
                "it. "
                "Fake sign-in pages often start this way.",
                hidden,
            )
        elif page and (hidden := find_request(_HIDDEN_FILE, text)):
            add(
                "file_behind_login",
                25,
                "A file or voicemail is waiting inside a web page attached to the message. Real "
                "ones "
                "come as a PDF or a sound file.",
                hidden,
            )

    def _money_stories(self, text: str, webmail: bool, official: bool, add) -> None:
        """Stories that also work without a link, because the scammer waits for a reply."""
        card = _asks_for(_CARD_SECRET, text)
        login = None if card else _asks_for(_LOGIN_SECRET, text)
        if card and not official:
            add(
                "asks_card_details",
                30,
                "The message asks for card details, a PIN, a code or a personal number. Don't send "
                "these or type them on a page you reached from an email.",
                card,
            )
        elif login and not official:
            add(
                "asks_password",
                20,
                "The message asks you to type your password or email login.",
                login,
            )

        cancel = _together(text, _CANCEL_BY_PHONE, _BILLED, _AMOUNT)
        # real companies also let you cancel online
        if cancel and not official and not _CANCEL_ONLINE.search(cancel.group(0)):
            add(
                "cancel_by_phone",
                40 if webmail else 30,
                "The message shows a charge you may not know and wants you to phone to cancel it. "
                "The person who answers may ask for your card or access to your computer.",
                cancel,
            )

        crypto = find_request(_CRYPTO, text)
        if crypto:
            around = text[max(0, crypto.start() - NEAR) : crypto.end() + NEAR]
            parts = [m for p in _THREAT_PARTS if (m := find_request(p, around))]
            if len(parts) >= 3:
                add(
                    "extortion",
                    45,
                    "The message threatens to publish something about you and wants "
                    "cryptocurrency. "
                    "This is almost always a bluff sent to thousands of people.",
                    parts[0],
                )

        fortune = _together(text, _FORTUNE, _REPLY_DETAILS)
        sad = fortune and find_request(_SAD_STORY, text)
        if fortune and (sad or webmail):
            add(
                "advance_fee",
                45 if sad else 30,
                "A stranger offers a lot of money and asks for your details. You will be asked to "
                "pay fees and never get anything.",
                fortune,
            )

        job = _together(text, _JOB_PAY, _EASY_JOB)
        if job and (chat := find_request(_CHAT_APP, text)):
            add(
                "job_scam",
                40,
                "The message offers easy pay and moves you to a chat app. Fake job offers work "
                "this "
                "way.",
                chat,
            )
        easy = find_request(_EASY_MONEY, text)
        upfront = easy and find_request(_UPFRONT, text)
        if easy:
            add(
                "easy_money",
                40 if upfront else 25,
                "The message promises a loan or a profit that sounds too easy.",
                easy,
            )

        records = _together(text, _RECORDS, _EVERYONE, _SEND_ME, distance=200)
        if records:
            add(
                "staff_records",
                45 if webmail else 40,
                "The message asks for the pay or personal records of all staff. Call the person "
                "before you send them, because scammers use these for tax fraud.",
                records,
            )

        registry = find_request(_FALSE_REGISTRY, text)
        if registry:
            add(
                "false_registry",
                30,
                "The message is about registering your name, domain or trademark. Many of these "
                "are "
                "fake bills. Ask your own registrar first.",
                registry,
            )


def _together(
    text: str, main: re.Pattern[str], *others: re.Pattern[str], distance: int = NEAR
) -> re.Match[str] | None:
    """The first match of the main pattern that has all the others close to it."""
    # a few tries are enough, and more would be slow on a message made to repeat itself
    for match in islice(find_requests(main, text), 20):
        around = text[max(0, match.start() - distance) : match.end() + distance]
        if all(find_request(p, around) for p in others):
            return match
    return None


def _asks_for(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """A request for a secret, but not advice to keep it to yourself."""
    for match in islice(find_requests(pattern, text), 20):
        before = re.split(r"[.!?,;\n]\s", text[max(0, match.start() - 60) : match.start()])[-1]
        if not _ADVICE.search(before) and not _ADVICE.search(match.group(0)):
            return match
    return None
