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

from phishanalyzer.analyzers.auth import parse_auth_results, written_by_receiver
from phishanalyzer.analyzers.content import CREDENTIAL_REQUEST
from phishanalyzer.analyzers.foreign_links import ForeignLink, foreign_links, link_signs
from phishanalyzer.analyzers.fraud import (
    _LOGIN,
    NEAR,
    any_of,
    find_request,
    find_requests,
    make_finding,
    split_quotes,
)
from phishanalyzer.analyzers.headers import brand_named, load_brands
from phishanalyzer.analyzers.pretexts import PAGE_ENDINGS, soft_stories
from phishanalyzer.domains import (
    domain_of_address,
    hostname_of_url,
    is_webmail,
    registrable_domain,
)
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
    r"\b(?:business|vehicle|trade|operating) (?:licen[cs]e|permit|registration)\b",
    r"\b(?:penalty charge|unpaid tolls?|toll road)\b",
    r"\b(?:colis|livraison|peage|amende|contravention)\b",
    r"\b(?:paquete|envio|entrega|multa|peaje)\b",
    r"\b(?:pacco|spedizione|consegna|pedaggio)\b",
    r"\b(?:paket\w*|sendung\w*|zustellung|lieferung|bussgeld\w*|maut\w*)\b",
)
_PARCEL_ONLY = any_of(
    r"\b(?:parcels?|packages?|shipments?|deliver\w*|colis|livraison|paquete|envio|pacco|spedizione"
    r"|consegna|paket\w*|sendung\w*|zustellung|lieferung)\b"
)
_FEE = any_of(
    r"\b(?:fees?|charges?|duty|duties|customs|postage|surcharge|unpaid|outstanding|balance|tolls?"
    r"|penalty|fine)\b",
    r"\b(?:reexpedition|relivraison)\b",
    r"\b(?:frais|droits de douane|douane|taxe|amende)\b",
    r"\b(?:tasas?|aduana\w*|gastos|importe|multa)\b",
    r"\b(?:dazio|dogana\w*|spese|tariffa|oneri|multa)\b",
    r"\b(?:\w*gebuhr\w*|zoll\w*|versandkosten|nachporto|bussgeld\w*)\b",
)
_STUCK = any_of(
    r"\b(?:on hold|held|waiting|pending|undelivered|incomplete|unpaid|overdue|suspended|missed)\b",
    r"\b(?:could not|couldn't|cannot|can't|unable to|failed to|tried to) (?:be )?"
    r"(?:deliver\w*|complete\w*|process\w*|release\w*)\b",
    r"\b(?:due for renewal|not renewed|may incur|reduced amount|was issued)\b",
    r"\b(?:return(?:ed)? to (?:the )?sender|before (?:it is|we can|release)|to (?:avoid|release)"
    r"|further (?:fees|penalties|action)|late fees?|reschedule|redeliver\w*)\b",
    r"\bn'a (?:pas )?pu etre\b|\bretourne\b|\bsinon\b|\bsans interruption\b",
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
    r"\b(?:sent you (?:money|[$\u20ac\u00a3])|paid twice|credit (?:available|returned))\b",
    r"\bsent you [$\u20ac\u00a3] ?\d",
    r"\b(?:tax|toll|council tax|energy|customs|income|overpayment|gst|hst) "
    r"(?:\w+ )?(?:refunds?|rebates?|credits?|returns? payment)\b",
    r"\b(?:owed|entitled|eligible|due|qualify|approved|issued)\b[^.?!\n]{0,60}"
    r"\b(?:refund|rebate|reimbursement|credit|compensation|payment of|benefit|grant)\b",
    r"\b(?:refund|rebate|reimbursement|deposit|credit|e-?transfer|payment) of "
    r"(?:[a-z]{2,3} ?)?[$\u20ac\u00a3]? ?\d",
    r"\b(?:overpaid|overcharged|billed twice|charged twice|unclaimed)\b",
    r"\b(?:interac )?e-?transfers?\b",
    r"\b(?:repayment|overpayment of|(?:shows|found) an overpayment)\b",
    r"\b(?:remboursement|trop[- ]percu)\b",
    r"\b(?:reembolso|devolucion)\b",
    r"\brimborso\b",
    r"\b(?:steuer|ruck|steuerruck)?erstattung\w*\b",
)
# a real refund comes by itself
_BY_ITSELF = any_of(
    r"\b(?:refund\w*|credit\w*|money|deposit\w*|paid|sent"
    r"|issued)\b[^.?!\n]{0,60}\bautomatic(?:ally)?\b"
    r"|\bautomatic(?:ally)? (?:refund|credit)\w*\b",
    r"\b(?:no need to|don't (?:need|have) to|do not (?:need|have) to|nothing (?:else |more )?to) "
    r"(?:claim|do|apply|take|request)\b",
    r"\b(?:refund|payment|money)\b[^.?!\n]{0,30}\bhas been (?:sent|issued|processed)\b"
    r"|\bback to (?:your|the) original\b",
    r"\b(?:rien a faire|aucune action|no hace falta|no tiene que|non (?:deve|devi|serve)"
    r"|nichts (?:weiter )?(?:tun|unternehmen))\b|\b(?:automatiquement|automaticamente"
    r"|automatisch)\b",
)
_CLAIM = any_of(
    r"\bto have (?:the|your) (?:credit|refund|money) (?:returned|paid|sent)\b",
    r"\b(?:indique|facilite|introduzca|rellene)\b|\brecibirla\b",
    r"\b(?:bestatigen|verfallt|einreichen|ausfullen)\b",
    r"\bto (?:receive|get) it\b|\bconfirm (?:the|your) (?:\w+ )?bank account\b",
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
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp|cad)) ?\d[\d.,]{0,12}\d|\b\d[\d.,]{0,12}\d ?"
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

# fake "your antivirus was renewed" bills that want you to phone them
_RENEWED = any_of(
    r"\b(?:subscription|membership|plan|antivirus|protection|auto-?renewal)\b[^.?!\n]{0,60}"
    r"\b(?:renewed|charged|debited|activated)\b",
    r"\b(?:did not|didn't) (?:authori[sz]e|make|place) this\b",
)
_CALL_US = re.compile(
    r"\b(?:call|phone|dial|contact|ring|telephone)\b[^.?!\n]{0,60}?\+?\(?\d[\d ().-]{6,16}\d", re.I
)
_CANCEL_ONLINE = any_of(
    r"\b(?:in|from|under|visit|open|go to|log ?in to|sign in to) (?:your |the |our |my )?(?:\w+ )?"
    r"(?:settings|account|profile|dashboard|customer area|website)\b|\breply to this email\b"
)

# ------------------------------------------------------------------ blackmail
_CRYPTO = any_of(r"\b(?:bitcoins?|btc|usdt|ethereum|monero|crypto\w*)\b", r"\bbc1[a-z0-9]{20,60}\b")
_BLACKMAIL = any_of(
    r"\b(?:i|we)(?:'ve| have)? (?:recorded|filmed|hacked|infected) (?:you|your)\b",
    r"\b(?:i|we)(?:'ve| have)? (?:had |got |gained |full )?access to your "
    r"(?:device|computer|webcam|camera)\b",
    r"\bti ho (?:registrat|filmat)\w\b", r"\bje vous ai (?:filme|enregistre)\w{0,2}\b",
    r"\bte he (?:grabado|filmado)\b",
)  # fmt: skip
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
    r"(?<![\d.,])\d[\d.,]{0,20} ?(?:million|m) ?(?:us |u\.s\. |united states )?(?:dollars|usd"
    r"|euros?|pounds)\b",
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp) ?)\d[\d.,]{0,20} ?(?:million|m)\b",
    r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp) ?)\d{1,3}[.,]\d{3}[.,]\d{3}\b",
    r"\b(?:inherit\w*|next of kin|unclaimed (?:funds|estate)|jackpot|lottery|bequeath\w*|dormant"
    r"|compensation fund|heritage|herencia|eredita|erbschaft|lotterie)\b",
    r"\b(?:chosen|selected)\b[^.?!\n]{0,40}\bto (?:receive|inherit|get)\b[^.?!\n]{0,15}"
    r"\d{1,3}[.,]\d{3}(?:[.,]\d{3})?\b",
    r"\b(?:donat(?:e|ing|ion))\b[^.?!\n]{0,60}\b(?:to you|your favou?r|good person|charity work)\b",
)
# the money is for you, and not just a number in the news
_FOR_YOU = any_of(
    r"\b(?:give|donate|offer|transfer|leave|send|release|share|pay)\w*\b[^.?!\n]{0,60}\b(?:to you"
    r"|with you|your (?:account|favou?r|share))\b",
    r"\b(?:give|offer|grant|pay|award) you\b",
    r"\byou (?:are|were|have been) (?:the |our )?(?:beneficiary|chosen|selected|entitled"
    r"|next of kin"
    r"|a? ?winner)\b|\bchosen your (?:company|business|organi[sz]ation)\b|\byour (?:share"
    r"|inheritance|winnings)\b",
    r"\b\d\d ?(?:%|percent) (?:for|of)\b|\bpartner(?:ship)? (?:with|to)\b",
)
_SAD_STORY = any_of(
    r"\b(?:widow|late (?:husband|wife|father|client)|terminal\w*|cancer|dearest|beloved|god bless"
    r"|barrister|diplomat|united nations)\b",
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
    r"[$\u20ac\u00a3] ?\d[\d.,]{0,12}(?: ?(?:-|to) ?[$\u20ac\u00a3]? ?\d[\d.,]{0,12})? ?"
    r"(?:/|per|a|an|every|each|daily|weekly) ?(?:day|hour|week|task)?\b",
    r"\bearn\b[^.?!\n]{0,40}\d",
    r"\bdaily (?:pay|income|earnings|payout)\b",
)
_EASY_JOB = any_of(
    r"\b(?:no (?:prior |previous )?experience|work(?:ing)? from home|your own schedule"
    r"|from your (?:phone|sofa|couch)"
    r"|\d+ (?:minutes|hours) (?:a|per) day|(?:simple|easy|small|online) tasks)\b"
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
_LOAN = any_of(r"\b(?:loans?|funding|financing|credit)\b")
_UPFRONT = any_of(
    r"\b(?:processing|insurance|activation|admin\w*|release|arrangement|upfront|registration"
    r"|training|handling) (?:fee|deposit|payment|charge)\b",
    r"\b(?:refundable|small|first) (?:deposit|fee) (?:is|of|to|before|required)\b",
)

# ------------------------------------------------------------------ staff records
_RECORDS = any_of(
    r"\b(?:w-?2s?|t4s?|p60s?|p45s?|1099s?)\b",
    r"\b(?:pay ?slips?|pay ?stubs?|payroll (?:report|file|records|summary|list|register))\b",
    r"\b(?:employee|staff|personnel) (?:records?|data|details|files?|information)\b",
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
    r"|\bwith your (?:online )?bank(?:ing)? (?:login|credentials|password|account)\b"
    r"|\b(?:card|bank(?:ing)?) details (?:here|below|on|at|using|through|via)\b",
    re.I,
)
_TAX_NUMBER = re.compile(r"\b(?:social (?:security|insurance)|sin|ssn)\b", re.I)
_LOGIN_SECRET = re.compile(
    rf"\b{_TYPE_IN}\b[^.?!\n]{{0,60}}\b(?:password|passcode|credentials|login details"
    r"|e-?mail (?:account|login|address and)|mot de passe|identifiants|contrasena|credenciales"
    r"|credenziali|passwort|zugangsdaten|anmeldedaten)\b"
    r"|\b(?:log|sign) in (?:with|using) your (?:\w+ )?(?:e-?mail|work|office|microsoft|company)\b",
    re.I,
)
# Signing in to a stranger's site with your real mailbox gives them your password
_MAIL_LOGIN = any_of(
    r"\b(?:log|sign)(?:ging|ning)?[- ]?(?:in|on) (?:with|using) (?:your|the) (?:[\w-]+ ){0,3}"
    r"(?:e-?mail|mailbox|microsoft|google|outlook|office(?: 365)?|work|company)\b",
    r"\b(?:access|open|view|unlock|download)\w*\b[^.?!\n]{0,40}\b(?:with"
    r"|using) your (?:[\w-]+ ){0,3}"
    r"(?:e-?mail|mailbox|microsoft|google|outlook|office(?: 365)?)\b",
    r"\b(?:connecte[rz](?:[- ]vous)?|identifie[rz](?:[- ]vous)?) (?:avec|a l'aide de) (?:votre"
    r"|vos) "
    r"(?:[\w-]+ ){0,3}(?:e-?mail|messagerie|mail|identifiants|microsoft|google|mot de passe)\b",
    r"\b(?:inici\w+ sesion|acced\w+|entr[ea]r?|identifi\w+) con (?:su|tu) (?:[\w-]+ ){0,3}"
    r"(?:correo|e-?mail|clave|contrasena|microsoft|google)\b",
    r"\b(?:acced\w+|entr\w+) con (?:la |le |il )?(?:sua |tua |sue |tue |suo |tuo )?(?:[\w-]+ ){0,3}"
    r"(?:e-?mail|posta|credenziali|password|microsoft|google)\b",
    r"\bmit (?:ihre[mnr]?|deine[mnr]?) (?:[\w-]+ ){0,3}(?:e-?mail[\w-]*|kennwort|passwort"
    r"|zugangsdaten|microsoft[\w-]*|google[\w-]*|firmenkonto) (?:\w+ )?(?:an(?:melden)?"
    r"|ein(?:loggen)?)\b",
)
# A code to scan hides the address from you and moves you to your phone
_SCAN = any_of(
    r"\bscan(?:ning)?\b|\bscanne[rz]\b|\bflashe[rz]\b|\bescane\w+\b|\bscansion\w+\b"
    r"|\binquadr\w+\b|\bscannen\b"
)
_SCAN_FOR = any_of(
    r"\b(?:sign(?![- ]?(?:in|on|up)\b)|signature|fax|voice ?mail|document|pay|fine|fee|bank"
    r"|refund|confirm|verify"
    r"|claim|password"
    r"|benefits?"
    r"|payroll|salary|payslip|bonus)\b",
    r"\b(?:payer|regler|amende|banque|confirmer|verifier|remboursement|salaire)\b",
    r"\b(?:pagar|multa|banco|confirmar|verificar|reembolso|nomina)\b",
    r"\b(?:pagare|banca|confermare|verificare|rimborso|stipendio)\b",
    r"\b(?:bezahlen|bankverbindung|bestatigen|erstattung|gehalt\w*|dokument)\b",
)
# the buyer sends too much and wants the rest passed on, before the check bounces
_OVERPAY = any_of(
    r"\b(?:cashier'?s?|certified|bank|personal) (?:check|cheque|draft)\b",
    r"\b(?:send|mail|issue|post)\b[^.?!\n]{0,40}\b(?:cheques?"
    r"|checks?)\b[^.?!\n]{0,80}\b(?:extra|more than|on top|surplus)\b",
    r"\b(?:cheque|check|draft)\b[^.?!\n]{0,30}\b(?:bit|little) (?:more|extra)\b",
    r"\bcheques?\b[^.?!\n]{0,40}\b(?:covering|to cover)\b",
    r"\b(?:over ?paid|overpayment|sent too much|paid too much|extra funds)\b",
)
_PASS_ON = any_of(
    r"\b(?:forward|send|pass|wire|zelle|transfer|pay)\b[^.?!\n]{0,40}\b(?:difference|excess|balance"
    r"|remainder|rest|extra|remaining|[$\u20ac\u00a3] ?\d[\d.,]{0,12})\b[^.?!\n]{0,40}\b(?:to|for)"
    r" (?:my|the|our|a) (?:\w+ )?(?:mover|shipper|driver|agent|courier|carrier|assistant"
    r"|vendor|transport\w*|haulier|planner|caterer|furnisher|decorator|nanny|interpreter)s?\b",
    r"\bpay the \w+'s (?:fee|costs?|charge)s? (?:to (?:him|her|them)|directly)\b",
    r"\b(?:pass|forward|send)\b[^.?!\n]{0,20}\b\w+'s (?:share|part|fee"
    r"|money)\b[^.?!\n]{0,20}\b(?:to|on)\b",
)
_COPYRIGHT = any_of(
    r"\b(?:using|used|use|copied|stole|stolen|published?)\b[^.?!\n]{0,40}\b(?:my|our|the) "
    r"(?:\w+ )?(?:images?|photos?|pictures?|photographs?|work|content|video|music|font)\b",
    r"\bcopyright (?:infring\w+|violation|claim|complaint)\b",
    r"\bowns? (?:the )?(?:images?|photos?|pictures?|photographs?)\b",
    r"\b(?:mes|nos) (?:photos|images)\b[^.?!\n]{0,60}\bsans (?:autorisation|licence)\b",
)
# said as a threat, and not "no legal action needed"
_LEGAL = any_of(
    r"\b(?:my|our) (?:lawyer|attorney|legal team)\b|\b(?:this is|it is|it's) illegal\b",
    r"\b(?<!no )(?:legal action|lawsuit)\b(?! (?:is )?(?:needed|required))|\bsue you\b"
    r"|\bin court\b",
    r"\bcopyright (?:infring\w+|violation)\b|\b(?:avoid|legal|court) proceedings\b"
    r"|\bviolat(?:es|ing) (?:my|our) (?:rights|copyright)\b",
    r"\b(?:avocat|tribunal|abogado|avvocato|anwalt)\b",
)
_PROOF = any_of(
    r"\b(?:proof|evidence|download|see the (?:file|list|links)|attached|preuves?|pruebas|prove"
    r"|beweise)\b"
)
_GIFT_ONLY = any_of(
    r"\b(?:pay|paid|payment|payable|accept|donat\w+|settle)\b[^.?!\n]{0,50}\b(?:gift ?cards?"
    r"|itunes|steam|google play|vouchers?)\b"
)
_CODES = any_of(
    r"\b(?:send|reply with|share|text|email|scratch)\b[^.?!\n]{0,40}\b(?:codes?|numbers?|pins?)\b"
)
# "never enter your PIN" is advice
# the "never" has to belong to the request, so "do not delay and enter your PIN" still counts
_ADVICE = re.compile(
    r"\b(?:never|don't|do not|won't|will not|cannot|can't|no need to|should not|shouldn't|must not"
    r"|nobody (?:will|should)|instead of|rather than|jamais|nunca|niemals|nie|non (?:\w+ ){0,3}mai"
    r"|ne (?:\w+ ){0,3}(?:pas|jamais)) (?:(?!(?:and|then|but|just|so|delay|wait|hesitate|worry"
    r"|panic"
    r"|e|et|y|und)\b)[\w']+ ){0,4}$",
    re.I,
)
# "only enter your card number on our official site" is advice too
_ONLY = re.compile(r"\bonly $", re.I)
_ONLY_IF = re.compile(r"[^.?!\n]{0,60}\b(?:if|when|official)\b", re.I)
# in some languages it sits inside the request, like "geben Sie niemals Ihre PIN ein"
_ADVICE_INSIDE = any_of(r"\b(?:never|niemals|nie|jamais|nunca|mai)\b")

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
    r"\bwill be (?:hidden|taken down|rejected|held back|returned to the sender)\b",
    r"\bscheduled for (?:\w+ )?(?:removal|deletion|closure|suspension)\b",
    r"\b(?:zuruckgewiesen|abgewiesen|nicht mehr zugestellt)\b",
    r"\b(?:temporaneamente|temporalmente|temporairement) (?:limit|sospes|bloque|suspend)\w+\b",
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
    r"\b(?:pay ?slip|pay ?stub|statement|bonus letter)\b[^.?!\n]{0,20}\b(?:is ready"
    r"|is available)\b",
    r"\b(?:signature is (?:requested|required|needed)|please sign)\b",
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
    r"\b[^.?!\n]{0,80}\b(?:publication|registration|listing|inclusion|annual) (?:fee|charge"
    r"|payment)\b",
    r"\b(?:brand|trade ?mark|company) (?:name )?[^.?!\n]{0,40}\b(?:in china|asia|\.cn)\b",
)
# lists of companies or trademarks that send bills nobody asked for
_REGISTER = any_of(
    r"\b(?:trade ?marks?|patents?|(?:business|company(?:'s)?|corporate|trade|industry) (?:\w+ )?"
    r"(?:directory|register|registry|guide|listing)|domain (?:\w+ )?(?:listing|registration)"
    r"|annual (?:registry|register) listing)\b",
    r"\b(?:fiche entreprise|registre des entreprises)\b",
    r"\b(?:annuaire|registre) (?:des |du |de |professionnel|commercial)\w*|\bmarque deposee\b",
    r"\b(?:directorio|guia|registro) (?:de |mercantil|empresarial|comercial)\w*",
    r"\b(?:elenco|registro|annuario) (?:delle |degli |di |aziendale|imprese)\w*",
    r"\b(?:firmen|branchen|gewerbe|unternehmens|marken)(?:verzeichnis|register|eintrag|buch)\w*",
)
_BILL_FOR_IT = any_of(
    r"\b(?:fee|payable|past due|overdue|invoice|solicitation|annual|payment|zahlbar|berechnen"
    r"|rechnung|jahresbeitrag|jahresgebuhr"
    r"|gebuhr\w*|cotisation|frais|tarif|cuota|importe|tasa|canone|quota|costo)\b"
)
# an honest one waits until you say yes
_YOU_CHOOSE = any_of(
    r"\b(?:until you (?:confirm|agree)|if you(?:'d| would)? (?:want us|like us|like to (?:stop"
    r"|keep|renew))|only if you|nur auf ihren|si vous souhaitez)\b"
)
_HURRY_UP = any_of(
    r"\b(?:within|in|dans les|sous|entro|en|innerhalb|binnen) (?:\w+ )?\d+ (?:\w+ )?(?:days?|jours"
    r"|giorni|dias|tagen)\b",
    r"\b(?:past due|overdue|late fee|collections?|failure to|loss of|signed|sign and return"
    r"|frist|unterschrift|radiation|struck from|unterzeichnen|unterschrieben|unterzeichnet"
    r"|signee?|retourn\w+"
    r"|firmad[oa]|firmat[oa])\b",
)

_INSTITUTION = any_of(
    r"\b(?:bank|banking|banque|banco|banca|bankia|sparkasse|volksbank|credit union|caisse)\b",
    r"\b(?:revenue|tax(?:es|ation)?|customs|treasury|government|ministry|police|court|council"
    r"|hmrc|irs|cra|service canada|interac|social security)\b",
    r"\b(?:impots|tresor public|dgfip|assurance maladie|ameli|caf|gouvernement|prefecture|antai)\b",
    r"\b(?:hacienda|agencia tributaria|seguridad social|correos|dgt|policia)\b",
    r"\b(?:agenzia (?:delle )?entrate|inps|poste|polizia|comune di)\b",
    r"\b(?:finanzamt|zoll|bundes\w{1,20}|polizei|steuer\w{0,20}|krankenkasse)\b",
    r"\b(?:health card|assurance sante)\b",
)


# Stories that honest companies also tell. They only raise a warning when something else is off.
# the words around these can hold a real password or code
_SECRETS = {
    "asks_password",
    "asks_card_details",
    "mail_password",
    "asks_code",
    "card_failed",
    "security_alert",
}
_COMMON = {
    f"fraud.{name}"
    for name in (
        "small_fee", "refund_lure", "loss_threat", "file_behind_login", "mail_login",
        "asks_password", "mail_password", "mailbox_problem", "shared_document",
        "card_failed", "security_alert",
        "qr_request", "cancel_by_phone", "easy_money", "false_registry",
    )
}  # fmt: skip

# Scammers can't use the real name, so they build a domain out of words like these
_PLAIN_WORDS = {
    "access", "account", "accounts", "admin", "alert", "alerts", "amende", "app", "appeal",
    "appeals", "assure", "auth", "authority", "bank", "benefits", "billing", "biz", "bonus",
    "booking", "business", "cancel", "card", "case", "center", "centre", "claim", "claims",
    "client", "clients", "clientes", "cloud", "colis", "compta", "confirm", "copyright", "credit",
    "customer", "customs", "delivery", "department", "deposit", "desk", "device", "digital",
    "docs", "document", "documents", "domain", "domreg", "email", "enrolment", "enrollment",
    "erstattung", "espace", "evidence", "express", "fax", "file", "files", "fine", "fines",
    "finance", "form", "forms", "gov", "help", "helpdesk", "hr", "id", "identity", "info",
    "invoice", "invoices", "it", "konto", "legal", "library", "licence", "license", "livraison",
    "login", "mail", "mailbox", "mailserver", "manage", "member", "message", "messages", "mfa",
    "municipal", "notice", "notices", "notification", "notifications", "office", "official",
    "online", "order", "orders", "page", "parcel", "parking", "partner", "pay", "payment",
    "payments", "payroll", "paystubs", "permit", "permits", "policy", "portal", "post", "postal",
    "proof", "protection", "publication", "quota", "rebate", "redelivery", "refund", "refunds",
    "register", "registry", "relay", "release", "renew", "renewal", "review", "rewards", "safe",
    "secure", "security", "sign", "signin", "server", "service", "services", "share", "shared",
    "shipping", "signature", "staff", "statement", "storage", "suivi", "support", "system", "tax",
    "team", "toll", "tolls", "track", "tracking", "trademark", "transfer", "update", "updates",
    "user", "validation", "vault", "verification", "verify", "viewer", "voice", "voicemail",
    "wartung", "web", "webmail", "workplace",
    # words from the last scams we missed, and the same ones in other languages
    "amt", "archivo", "attestation", "aviso", "avisos", "avis", "casella", "certificata",
    "clearance", "conto", "correo", "cuenta", "declaration", "dokument", "dossier",
    "download", "employee", "entrega", "envelope", "envio", "facture", "factura", "fattura",
    "fiscal", "freight", "global", "income", "inbox", "join", "kunden", "listing", "meeting",
    "messagerie", "meet", "network", "now", "ops", "paiement", "pagamento", "pago", "paket",
    "posta", "postfach", "pro", "rechnung", "regler", "rinnovo", "rinnova", "sede", "sendung",
    "sicher", "spedizione", "tech", "tributaria", "verificacion", "verifica", "video", "virement",
    "apply", "approval", "check", "doc", "drop", "erneuern", "esign", "folder", "invite",
    "listings", "loan", "loans", "paystub", "payslip", "preview", "quote", "redeliver", "rfq",
    "salary", "scan", "send", "signing", "tan", "upload", "vendor", "view", "voicemails",
    "ack", "action", "archive", "asset", "assist", "banking", "bill", "board", "buchung", "call",
    "carta", "collect", "complete", "connect", "consegna", "consent", "consulta", "contract",
    "daten", "descarga", "details", "direct", "dokumente", "duty", "enligne", "entry", "exec",
    "facturas", "fatture", "freigabe", "held", "import", "kunde", "launcher", "letter", "ligne",
    "link", "marken", "media", "neu", "notifica", "notifiche", "open", "ordre", "payout",
    "payouts", "portail", "pushtan", "quarantine", "read", "receipt", "reglement",
    "reservas", "restore", "return", "scarica", "securite", "seguro", "settle", "sicherheit",
    "sicurezza", "signer", "site", "start", "status", "store", "sync", "telecharger", "tenant",
    "tramite", "unlock", "unterlagen", "valider", "verificar", "window", "zugang",
    "alojamiento", "annual", "annuaire", "archivio", "company", "corporate", "entreprise",
    "finanz", "finanzportal", "gsuite", "hiring", "hostpanel", "host", "hosting", "officiel",
    "panel", "procure", "remote", "statements", "tenants", "utility", "workspace",
    "zahlung", "zentral", "zentrale", "zustellen", "zustellung",
}  # fmt: skip


# More words that go with a company's name when a scammer uses it
_NAME_WORDS = {
    "e", "of", "the", "for", "no", "reply", "noreply", "com", "inc", "ltd", "canada", "usa", "uk",
    "france", "italia", "espana", "deutschland", "eu", "group", "via", "my", "new", "servicio",
    "seguridad", "sicurezza", "assistenza", "securite", "sicherheit", "kundenservice", "clienti",
    "avisos", "notificaciones", "care", "center", "fraud", "subscription", "message", "365",
}  # fmt: skip


def _fakes_company(email: Email) -> bool:
    """True when the sender's name is a big company's and nothing more, like "DocuSign Support"."""
    for display in (email.from_display, email.forwarded.from_display if email.forwarded else None):
        brand = brand_named(display, load_brands())
        if not brand:
            continue
        # "Meta Design Studio" is somebody else, so every other word has to be an everyday one
        words = re.findall(r"[a-z0-9]+", normalise(display).lower())
        extra = set(words) - set(re.findall(r"[a-z0-9]+", brand))
        if extra <= _PLAIN_WORDS | _NAME_WORDS:
            return True
    return False


def _is_plain(word: str) -> bool:
    """True for an everyday word, or two of them stuck together like "staffportal"."""
    if word in _PLAIN_WORDS:
        return True
    return any(
        word[:i] in _PLAIN_WORDS and word[i:] in _PLAIN_WORDS for i in range(3, len(word) - 2)
    )


def _invented_name(email: Email, with_links: bool = True) -> list[str] | None:
    """The words, when the sender's or a link's domain is nothing but everyday words."""
    hosts = [domain_of_address(email.from_addr)]
    if with_links:
        hosts += [hostname_of_url(u.url) for u in email.urls[:50]]
    return next((words for host in hosts if (words := _made_of_words(host))), None)


def _made_of_words(host: str | None) -> list[str] | None:
    words = (registrable_domain(host) or "").split(".")[0].split("-") if host else []
    # one real name in a domain is fine, like in "coastal-bank"
    if len(words) > 1 and sum(_is_plain(w) for w in words) >= max(2, len(words) - 1):
        return words[:5]
    return None


def _odd_link(links: list[ForeignLink]) -> ForeignLink | None:
    """The first link to a made-up looking site that has nothing to do with the sender."""
    for link in links:
        # one everyday word next to anything else is enough here, like "harborbank-verify"
        words = (registrable_domain(link.host) or "").split(".")[0].split("-")
        if len(words) > 1 and any(_is_plain(w) for w in words):
            return link
    return None


def _known_domain(email: Email) -> bool:
    """True when the sender writes from a domain of a known company or a government."""
    # a forwarded block is text that anyone can type, so only the outer sender counts
    domain = domain_of_address(email.from_addr)
    if not domain or is_webmail(email.from_addr):
        return False
    known = any(registrable_domain(domain) in real for real in load_brands().values())
    return known or bool(_GOVERNMENT.search(domain))


def is_official(email: Email) -> bool:
    """True when a known company or a government really sent this email."""
    # the address alone proves nothing, the email has to pass DMARC too
    results = parse_auth_results(email.header("Authentication-Results") or "")
    passed = (results.get("dmarc") or [("none", "")])[0][0] == "pass"
    return passed and _known_domain(email) and written_by_receiver(email)


class LureAnalyzer:
    name = "lures"

    async def analyze(self, email: Email) -> list[Finding]:
        own, everything = split_quotes(message_text(email))
        links = foreign_links(email)
        findings = self._stories(email, own, links)
        # like in fraud.py, a story that is only in the quoted part counts for half
        found = {f.signal for f in findings}
        for finding in self._stories(email, everything, links) if everything != own else []:
            if finding.signal not in found:
                finding.points //= 2
                finding.message += " This is in the quoted part of the message."
                findings.append(finding)
        return findings

    def _stories(self, email: Email, text: str, links: list[ForeignLink]) -> list[Finding]:
        findings: list[Finding] = []
        official = is_official(email)
        senders = [email.from_addr, email.forwarded.from_addr if email.forwarded else None]
        webmail = any(is_webmail(address) for address in senders)
        # somewhere to click: a link, a QR code or a web page as a file
        files = [(a.filename or "").lower() for a in email.attachments]
        page = any(name.endswith(PAGE_ENDINGS) for name in files)
        clicks = page or any(u.source in ("html", "text", "qr") for u in email.urls)

        def add(signal: str, points: int, message: str, phrase: re.Match[str]) -> None:
            severity = Severity.HIGH if points >= 30 else Severity.MEDIUM
            words = phrase.group(0).split()
            # what sits between "enter" and "password" could be a real password
            if signal in _SECRETS and len(words) > 2:
                words = [words[0], "...", words[-1]]
            # here the password is the last word, so nothing from the message is kept
            saved = {} if signal == "file_password" else {"phrase": " ".join(words)}
            findings.append(make_finding(signal, points, severity, message, **saved))

        # fraud.py already counts a code that leads to a sign-in
        if any(u.source == "qr" for u in email.urls) and not official and not _LOGIN.search(text):
            scan = _together(text, _SCAN, _SCAN_FOR)
            if scan:
                add(
                    "qr_request",
                    20,
                    "The message wants you to scan a code to pay, confirm or read something. A "
                    "code "
                    "hides the real address and moves you to your phone.",
                    scan,
                )
        if clicks and not official:
            self._link_stories(text, page, add)
        self._money_stories(text, webmail, official, clicks, add)
        soft_stories(text, webmail, official, clicks, files, add)
        # a file from a sender whose name or address is made up
        shared = find_request(_HIDDEN_FILE, text) if clicks and not _known_domain(email) else None
        if shared and (_fakes_company(email) or _invented_name(email)):
            add(
                "shared_document",
                15,
                "The message shares a document through a site we don't know. Ask the person who "
                "sent it if it's real.",
                shared,
            )

        # real companies tell these stories too, so telling two of them isn't twice as bad
        common = sorted((f for f in findings if f.signal in _COMMON), key=lambda f: -f.points)
        findings = [f for f in findings if f not in common[1:]]

        # the headers check gives points for the name, and a link makes it worse
        if clicks and not _known_domain(email) and _fakes_company(email):
            findings.append(
                make_finding(
                    "brand_link",
                    10,
                    Severity.MEDIUM,
                    "The sender uses the name of a known company, but not its address, and wants "
                    "you to follow a link.",
                )
            )
        if not official:
            findings += link_signs(email, links)
        odd = None if official else _odd_link(links)
        if odd:
            findings.append(
                make_finding(
                    "odd_link_domain",
                    odd.points(20),
                    Severity.MEDIUM,
                    "The link doesn't go to the sender's site or to a company we know. Its address "
                    "is made of everyday words, like the ones scammers register.",
                    host=odd.host[:100],
                )
            )
        # The rest only matters when the message also wants something from you
        wants = findings or find_request(CREDENTIAL_REQUEST, text)
        calls = any(f.signal == "fraud.bank_callback" for f in findings)
        if _known_domain(email) or not (clicks or calls) or not wants:
            return findings
        # the odd link was counted above, so now only the sender's own domain matters
        invented = _invented_name(email, with_links=not odd)
        if invented:
            findings.append(
                make_finding(
                    "invented_domain",
                    10,
                    Severity.LOW,
                    "The web address is made of everyday words like "
                    f"'{invented[0]}' instead of a company name.",
                    words=invented,
                )
            )
        # a bank or tax office that isn't on an official domain
        names = [email.from_display, email.forwarded.from_display if email.forwarded else None]
        claimed = any(n and _INSTITUTION.search(normalise(n)) for n in names)
        if claimed:
            findings.append(
                make_finding(
                    "claims_institution",
                    10,
                    Severity.MEDIUM,
                    "The sender says it's a bank or a public office, and we don't know its "
                    "address. Open their site or app yourself, and don't use the link.",
                )
            )
        return findings

    def _link_stories(self, text: str, page: bool, add) -> None:
        """Stories that end with a link, a QR code or a web page to open."""
        fee = _together(text, _PARCEL, _FEE, _STUCK, _PAY)
        if fee:
            tiny = _TINY_AMOUNT.search(text) and _PARCEL_ONLY.search(fee.group(0))
            add(
                "small_fee",
                30 if tiny else 20,
                "The message asks you to pay a fee for a parcel, toll or fine through a link. "
                "Scammers use a small fee to get your card number. Check on the company's own "
                "site.",
                fee,
            )

        refund = _together(text, _REFUND, _CLAIM)
        if refund and not _BY_ITSELF.search(
            text[max(0, refund.start() - 200) : refund.end() + 200]
        ):
            add(
                "refund_lure",
                20,
                "The message offers money back if you follow a link. Real refunds don't need your "
                "card or bank login.",
                refund,
            )

        lose = _together(text, _LOSE, _THING, _DEADLINE, distance=160)
        if lose:
            add(
                "loss_threat",
                20,
                "The message says you will lose something soon unless you follow a link.",
                lose,
            )

        theft = _together(text, _COPYRIGHT, _LEGAL, _PROOF)
        if theft:
            add(
                "copyright_threat",
                30,
                "The message accuses you of using someone's work and wants you to open the proof. "
                "This is a common way to spread viruses.",
                theft,
            )

        hidden = _together(text, _HIDDEN_FILE, _SIGN_IN)
        if hidden:
            add(
                "file_behind_login",
                20,
                "The message says a file or voicemail is waiting, and you have to sign in to see "
                "it. "
                "Fake sign-in pages often start this way.",
                hidden,
            )
        elif page and (hidden := find_request(_HIDDEN_FILE, text)):
            add(
                "file_behind_login",
                20,
                "A file or voicemail is waiting inside a web page attached to the message. Real "
                "ones "
                "come as a PDF or a sound file.",
                hidden,
            )

    def _money_stories(self, text: str, webmail: bool, official: bool, clicks: bool, add) -> None:
        """Stories that also work without a link, because the scammer waits for a reply."""
        card = _asks_for(_CARD_SECRET, text)
        login = None if card else _asks_for(_LOGIN_SECRET, text)
        if card and not official:
            add(
                "asks_card_details",
                # HR systems do ask for this one
                20 if _TAX_NUMBER.search(card.group(0)) else 30,
                "The message asks for card details, a PIN, a code or a personal number. Don't send "
                "these or type them on a page you reached from an email.",
                card,
            )
        elif clicks and not official and (mail := find_request(_MAIL_LOGIN, text)):
            add(
                "mail_login",
                20,
                "The message wants you to sign in to another site with your email or work account. "
                "That can hand your password to whoever runs the site.",
                mail,
            )
        elif login and not official:
            add(
                "asks_password",
                20,
                "The message asks you to type your password or email login.",
                login,
            )

        # real companies also let you cancel online
        cancel = _together(text, _CANCEL_BY_PHONE, _BILLED, _AMOUNT)
        if cancel and _CANCEL_ONLINE.search(cancel.group(0)):
            cancel = None
        # a bill from a free address with a phone number is enough on its own
        renewed = find_request(_RENEWED, text, near=_CALL_US) if webmail else None
        if cancel and not webmail:
            add(
                "cancel_by_phone",
                20,
                "The message shows a charge and wants you to phone to cancel it. If you don't know "
                "this charge, find the company's number yourself.",
                cancel,
            )
        elif cancel or renewed:
            add(
                "fake_renewal",
                40,
                "The message shows a charge you may not know and wants you to phone them. The "
                "person "
                "who answers may ask for your card or access to your computer.",
                renewed or cancel,
            )

        threat = find_request(_BLACKMAIL, text, near=_CRYPTO)
        crypto = None if threat else find_request(_CRYPTO, text)
        if crypto:
            around = text[max(0, crypto.start() - NEAR) : crypto.end() + NEAR]
            parts = [m for p in _THREAT_PARTS if (m := find_request(p, around))]
            threat = parts[0] if len(parts) >= 3 else None
        if threat:
            add(
                "blackmail",
                45,
                "The message claims to have recordings or files of yours and wants cryptocurrency. "
                "This is almost always a bluff sent to thousands of people.",
                threat,
            )

        fortune = _together(text, _FORTUNE, _REPLY_DETAILS, _FOR_YOU)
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
        # a loan you have to pay for first
        upfront = _LOAN.search(text) and find_request(_UPFRONT, text)
        if easy:
            add(
                "easy_money",
                40 if upfront else 20,
                "The message promises a loan or a profit that sounds too easy.",
                easy,
            )

        overpaid = _together(text, _OVERPAY, _PASS_ON)
        if overpaid:
            add(
                "overpayment",
                40,
                "Someone wants to pay you too much and have you send part of it on. The first "
                "payment bounces later and you lose what you sent.",
                overpaid,
            )

        cards = _together(text, _GIFT_ONLY, _CODES)
        if cards:
            add(
                "gift_card_payment",
                40,
                "The message wants to be paid in gift cards. No real company or charity does this.",
                cards,
            )

        records = _together(text, _RECORDS, _EVERYONE, _SEND_ME, distance=200)
        if records:
            add(
                "staff_records",
                45 if webmail else 25,
                "The message asks for the pay or personal records of all staff. Call the person "
                "before you send them, because scammers use these for tax fraud.",
                records,
            )

        # an amount and a deadline for a listing nobody ordered makes it worse
        bill = _together(text, _REGISTER, _BILL_FOR_IT, _AMOUNT, _HURRY_UP)
        if bill and find_request(_YOU_CHOOSE, text):
            bill = None
        registry = bill or find_request(_FALSE_REGISTRY, text)
        if registry and not official:
            add(
                "false_registry",
                30 if bill else 20,
                "The message is about registering your name, domain or trademark. Many of these "
                "are "
                "fake bills. Ask your own registrar first.",
                registry,
            )


def _together(
    text: str, main: re.Pattern[str], *others: re.Pattern[str], distance: int = NEAR
) -> re.Match[str] | None:
    """The first match of the main pattern that has all the others close to it."""
    checked = -distance
    for match in find_requests(main, text):
        # The text around the last match was looked at already. Moving on in steps keeps this fast
        # on a message that repeats one word, and still covers all of it.
        if match.start() < checked + distance // 2:
            continue
        checked = match.start()
        around = text[max(0, match.start() - distance) : match.end() + distance + distance // 2]
        if all(find_request(p, around) for p in others):
            return match
    return None


def _asks_for(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """A request for a secret, but not advice to keep it to yourself."""
    for match in find_requests(pattern, text):
        before = re.split(r"[.!?,;:\n]\s", text[max(0, match.start() - 60) : match.start()])[-1]
        if _ADVICE.search(before) or _ADVICE_INSIDE.search(match.group(0)):
            continue
        if _ONLY.search(before) and _ONLY_IF.match(text, match.end()):
            continue
        return match
    return None
