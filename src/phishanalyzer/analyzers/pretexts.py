"""Code Created by: Eric Bertero

2026-12-27
* pretexts.py
* Finds scams that sound polite: a fake boss who can't take calls, an order on credit from a
  free address, a full mailbox, a meeting that wants to install something.

lures.py looks for one loud story. Here most signs are weak on their own, so they are counted
together, or they need a second sign from another check.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from phishanalyzer.analyzers.content import CREDENTIAL_REQUEST
from phishanalyzer.analyzers.fraud import (
    _ASKS_NUMBER,
    _FAVOUR,
    _NO_CALLS,
    _SECRECY,
    any_of,
    find_request,
)
from phishanalyzer.analyzers.more_languages import MORE

Add = Callable[[str, int, str, re.Match[str]], None]

# ------------------------------------------------------------------ somebody you seem to know
# Each part is normal alone. A friend asks for help, but doesn't also refuse calls, write from
# a new address and promise to send the payment details later.
_AVAILABLE = any_of(
    r"\bare you (?:still )?(?:at your desk|at work|in the office|in today|around|available|free"
    r"|there|busy|online)\b",
    r"\b(?:once|when|if) (?:you're|you are) (?:at your desk|in the office|free|around|in)\b",
    r"\bdo you have a (?:moment|minute|second|few minutes)\b",
    r"\b(?:es-tu|tu es|etes-vous|vous etes|t'es) (?:disponible|dispo|au bureau|libre|la)\b",
    r"\b(?:sind sie|bist du)\b[^.?!\n]{0,30}\b(?:am platz|im buro|da|verfugbar|erreichbar)\b",
    r"\b(?:sei|e) (?:\w+ )?(?:in ufficio|disponibile|libero|libera|alla scrivania)\b",
    r"\b(?:estas|esta) (?:\w+ )?(?:disponible|en la oficina|libre|ocupad[oa]|por ahi)\b",
)
_BUSY = any_of(
    r"\b(?:i'm|i am|im|stuck|sitting|tied up|heading) (?:\w+ ){0,3}(?:in|into|with|on|at|to) "
    r"(?:\w+[ -]){0,4}(?:meetings?|auditors?|conference|flight|plane|court|seminar|call"
    r"|lawyers?|board)\b",
    r"\b(?:can't|cannot|won't be able to) (?:\w+ )?(?:be reached|pick up|answer)\b",
    r"\bje suis en (?:rendez-vous|reunion|deplacement|conference)\b",
    r"\b(?:in|im) (?:\w+ )?(?:terminen|besprechung(?:en)?|meetings?|sitzung(?:en)?)\b",
    r"\bsono (?:\w+ )?(?:in riunione|in viaggio|in conferenza|occupat[oa])\b",
    r"\bestoy (?:\w+ )?(?:en una reunion|reunid[oa]|de viaje|en una conferencia)\b",
)
_ONLY_WRITE = any_of(
    r"\b(?:just|only|please) (?:reply|answer|respond|write)(?: \w+)? (?:here|by e-?mail|to this"
    r"|via e-?mail)\b",
    r"\b(?:par|via) (?:mail|e-?mail) (?:seulement|uniquement)\b|\buniquement par (?:e-?)?mail\b",
    r"\b(?:nur|bitte nur|ausschliesslich) (?:per|via) (?:e-?)?mail\b",
    r"\b(?:solo|soltanto|solamente) (?:via|per|por|tramite) (?:e-?mail|mail|correo)\b",
    r"\b(?:e-?mail|mail) is (?:easiest|best)\b",
    _NO_CALLS.pattern,
)
_HELP = any_of(
    r"\b(?:need|want|like) (?:a hand|your help|you to (?:please )?(?:handle|take care|do|help"
    r"|sort|run))\b",
    r"\b(?:something|a few things) (?:done|handled|sorted)\b",
    r"\b(?:operation|affaire|dossier) a (?:regler|traiter)\b",
    r"\b(?:something|a (?:quick |small )?(?:thing|job)) (?:for me|i need|you can)\b",
    r"\b(?:une )?petite? (?:course|service|tache|mission)\b|\b(?:te|vous) confier\b",
    r"\b(?:kurze bitte|kleine(?:n|r)? (?:aufgabe|gefallen|bitte))\b",
    r"\b(?:una|un) (?:piccol[oa] |pequen[oa] )?(?:commissione|incarico|cortesia|encargo|recado"
    r"|gestion|tarea)\b",
    _FAVOUR.pattern,
)
_EXCUSE = any_of(
    r"\b(?:lost|dropped|broke|broken|damaged) my (?:phone|mobile|cell)\b",
    r"\b(?:my|a) (?:new|temporary|temp) (?:number|e-?mail|address)\b",
    r"\bfrom my (?:personal|private|home|other)\b",
    r"\b(?:work|office|company) (?:account|e-?mail|laptop)\b[^.?!\n]{0,60}\b(?:kicking|locked"
    r"|down|working|playing up|acting up|out|access)\b",
    r"\blocked out of\b",
    r"\b(?:perdu|casse) mon (?:telephone|portable)\b|\bmon adresse (?:perso|personnelle)\b",
    r"\b(?:handy|telefon) (?:\w+ )?(?:verloren|kaputt)\b|\bprivaten? (?:e-?mail|adresse)\b",
    r"\b(?:perso|rotto) il (?:telefono|cellulare)\b|\b(?:mail|indirizzo) personale\b",
    r"\b(?:perdido|roto) (?:el|mi) (?:telefono|movil|celular)\b|\bcorreo personal\b",
)
_WANTS_MONEY = any_of(
    r"\b(?:cover|lend me|spot me|borrow|transfer|wire|send) (?:about |around |[$\u20ac\u00a3] ?)?"
    r"\d{2}",
    # "get a payment out today", and not "did the transfer arrive"
    r"\b(?:get|push|make|send|put|need|do|process|arrange|approve) (?:an? |the |this |out )?"
    r"(?:[\w-]+ ){0,3}(?:payment|transfer|wire)\b",
    r"\b(?:buy|get|pick up|order|for the|about)\b[^.?!\n]{0,40}\b(?:client|customer"
    r"|staff) gifts?\b",
    r"\bzahlung\b[^.?!\n]{0,60}\bveranlassen\b",
    r"\bpour les cadeaux\b|\bcadeaux? (?:clients?|du personnel)\b",
    r"\b(?:serve|servono|fare|fai|faccia|besoin|faire|fais|faites|brauche|machen|necesito|hacer"
    r"|haz|haga)\b[^.?!\n]{0,60}\b(?:virement|bonifico|uberweisung|transferencia)\b",
)
_LATER = any_of(
    r"\b(?:i'll|i will|i can|let me) (?:then )?(?:send|share|forward|give|pass|text|email)"
    r"(?: you)?(?: over)? (?:the |where |my |all )?(?:\w+ )?(?:details|to pay|info|information"
    r"|account|iban|instructions|sort code)\b",
    r"\bje (?:t'|vous |te )(?:envoie|enverrai|transmets)\w* (?:les |le )?(?:\w+ )?"
    r"(?:details|coordonnees|rib)\b",
    r"\b(?:ti|vi|le) (?:mando|invio|mandero|inviero) (?:i |le |l')?(?:dati|dettagli|coordinate"
    r"|iban)\b",
    r"\b(?:te|le|les) (?:mando|envio|paso|enviare) (?:los |el )?(?:datos|detalles|iban)\b",
    r"\b(?:schicke|sende) (?:ich )?(?:ihnen|dir) (?:\w+ ){0,3}(?:daten|details|iban)\b",
)
_QUIETLY = any_of(r"\b(?:diskret|discretamente|discretement|con discrezione)\b", _SECRECY.pattern)
# only somebody planning a theft asks what is on the account
_BALANCE = any_of(
    r"\b(?:how much|what)\b[^.?!\n]{0,40}\b(?:available|left|have)\b[^.?!\n]{0,30}"
    r"\b(?:account|bank)\b",
    r"\b(?:solde|saldo) (?:\w+ )?(?:du|sur le|del|de la|auf dem|des) (?:\w+ )?(?:compte|conto"
    r"|cuenta"
    r"|kontos?)\b|\bkontostand\b|\b(?:the|our) (?:current |bank |available )?balance (?:on|in|of)"
    r" (?:the|our) (?:\w+ )?account\b",
    r"\bquanto\b[^.?!\n]{0,40}\bsul conto\b|\bcombien\b[^.?!\n]{0,40}\bsur le compte\b",
    r"\bcuanto\b[^.?!\n]{0,40}\ben la cuenta\b|\bwie ?viel\b[^.?!\n]{0,40}\bauf dem konto\b",
)

# ------------------------------------------------------------------ mailbox trouble
_MAILBOX = any_of(
    r"\b(?:mailbox|inbox|mail (?:server|storage|quota|account)|webmail|e-?mail (?:account"
    r"|storage|quota|server|service))\b",
    r"\bvotre boite\b|\b(?:boite (?:de reception|mail|aux lettres|e-?mail)|messagerie"
    r"|compte (?:e-?)?mail)\b",
    r"\b(?:casella(?: \w+)?(?: pec| di posta)?|posta elettronica|spazio (?:mail|di posta))\b",
    r"\b(?:buzon|bandeja de entrada|cuenta de correo|correo (?:electronico|corporativo))\b",
    r"\b(?:postfach|e-?mail-?(?:konto|speicher)|mailkonto|speicherplatz)\b",
    # the English one is in content.py
    r"\b(?:push-?tan|tan-verfahren|token|dispositivo de firma|firma digital|certificado digital"
    r"|certificat (?:numerique|electronique)|authenticator)\b",
    r"\b(?:mot de passe|contrasena|clave de acceso|passwort|kennwort|wachtwoord|senha)\b"
    r"|\b(?:sua|tua|la) password\b",
    r"\b(?:caixa de (?:entrada|correio)|postvak|mailbox)\b",
    *MORE["mailbox"],
)
_MAILBOX_TROUBLE = any_of(
    r"\b(?:(?:almost|nearly|is|are) full|out of (?:space|storage)|(?:over|exceed\w*|reached)"
    r" (?:the |your |its )?(?:\w+ )?(?:quota|limit)|migrat\w+|(?:new|moving to) (?:\w+ )?"
    r"(?:mail )?server|will expire|expires?|held back|on hold|undelivered|not be delivered"
    r"|incoming (?:mail|messages) (?:is|are)|re-?validat\w+|upgrade[sd]?)\b",
    r"\b(?:presque pleine?|atteint (?:sa|la) limite|saturee?|espace insuffisant|faute d'espace"
    r"|quota|migration|expire\w*"
    r"|messages? (?:\w+ )?(?:bloques?|en attente))\b",
    r"\b(?:quasi pien[ao]|spazio esaurito|scad\w+|in scadenza|migrazione|messaggi (?:\w+ )?"
    r"(?:bloccati|in attesa|sospesi))\b",
    r"\b(?:casi llen[oa]|llen[oa]|sin espacio|cuota|caduca\w*|vence\w*|(?:ha )?superado"
    r"|dejara de|migracion|mensajes (?:\w+ )?"
    r"(?:retenidos|bloqueados|pendientes))\b",
    r"\b(?:fast voll|voll|speicherlimit|kontingent|lauft (?:\w+ ){0,3}ab|migration|umstellung"
    r"|nachrichten (?:\w+ )?(?:zuruckgehalten|blockiert))\b",
    r"\b(?:quase cheia|bijna vol|verloopt|expira)\b",
    *MORE["mailbox_trouble"],
)
# do something about it on a page
_FIX_IT = any_of(
    r"\b(?:sign|log)(?:ging|ning)?[- ]?(?:in|on)\b|\b(?:click|release|re-?activate|keep|renew"
    r"|re-?validate|validate|verify|confirm|upgrade|increase|update|review|restore|migrate)\b",
    r"\b(?:reconnect\w+|connect(?:ez|ant)|cliquez|augmentez|liberez|renouvel\w+|confirmez"
    r"|validez|recuper\w+|debloqu\w+)\b",
    r"\b(?:acced\w+|clicc\w+|rinnov\w+|conferm\w+|verific\w+|aggiorn\w+|sblocc\w+|liber\w+)\b",
    r"\b(?:inici\w+ sesion|haga clic|haz clic|renuev\w+|confirm\w+|verifi\w+|ampli\w+|actuali\w+"
    r"|recuper\w+)\b",
    r"\b(?:anmeld\w+|klicken|bestatig\w+|erweiter\w+|verlanger\w+|aktualisier\w+|freigeben)\b",
    r"\b(?:clique|renove|inloggen|klik|vernieuw\w*)\b",
    *MORE["fix_it"],
)
# the password of your mailbox opens everything else, and nobody else needs it
_MAIL_PASSWORD = any_of(
    r"\b(?:with|using|enter|confirm|type|provide)\b[^.?!\n]{0,30}\byour (?:[\w-]+ ){0,2}(?:e-?mail"
    r"|mailbox|webmail) (?:login|password|passcode|credentials)\b",
    r"\b(?:using|with) your (?:[\w-]+ ){0,2}(?:e-?mail|mailbox) (?:address )?and password\b",
    r"\bcon su (?:contrasena|clave) (?:actual|habitual|de siempre)\b"
    r"|\bcon la (?:sua |tua )?password (?:attuale|abituale)\b"
    r"|\bavec votre mot de passe (?:actuel|habituel)\b"
    r"|\bmit (?:ihrem|dem) (?:aktuellen|gewohnten|bisherigen) (?:passwort|kennwort)\b",
    r"\bpassword is your (?:e-?mail|work|mailbox|office) (?:password|one|login)\b",
    r"\b(?:avec|entrez|saisissez)\b[^.?!\n]{0,30}\bmot de passe (?:de (?:votre |la )?)?"
    r"(?:messagerie|e-?mail|mail|boite)\b",
    r"\b(?:con|inserisc\w+)\b[^.?!\n]{0,30}\bpassword (?:della|di) (?:sua |tua )?"
    r"(?:casella|posta|e-?mail|mail)\b",
    r"\b(?:con|introduzca)\b[^.?!\n]{0,30}\b(?:contrasena|clave) (?:de|del) (?:su |tu )?"
    r"(?:correo|e-?mail|buzon)\b",
    r"\b(?:mit|geben sie)\b[^.?!\n]{0,30}\b(?:e-?mail-?|postfach-?|mail)(?:passwort|kennwort)\b",
)

# ------------------------------------------------------------------ cards and warnings
_CARD_FAILED = any_of(
    r"\b(?:could not|couldn't|unable to|failed to|can't|cannot) (?:charge|process|bill|renew|debit"
    r"|collect)\b[^.?!\n]{0,60}\b(?:card|payment|renewal|subscription|plan|invoice)\b",
    r"\b(?:card|payment|renewal) (?:\w+ ){0,3}(?:declined|failed|rejected|expired)\b",
    r"\b(?:paiement|carte|prelevement) (?:\w+ ){0,2}(?:refusee?|rejetee?|echoue|expiree?)\b",
    r"\b(?:pago|tarjeta|cobro) (?:\w+ ){0,3}(?:rechazad[oa]|fallid[oa]|caducad[oa])\b",
    r"\b(?:pagamento|carta|addebito) (?:\w+ ){0,3}(?:rifiutat[oa]|fallit[oa]|scadut[oa]"
    r"|non riuscit[oa])\b",
    r"\b(?:zahlung|karte|lastschrift|abbuchung) (?:\w+ ){0,3}(?:abgelehnt|fehlgeschlagen"
    r"|abgelaufen|nicht moglich)\b",
    *MORE["card_failed"],
)
_NEW_CARD = any_of(
    r"\b(?:update|replace|enter|add|change|confirm)\b[^.?!\n]{0,40}\b(?:card|payment|billing|it at"
    r"|details)\b",
    r"\b(?:mettre a jour|mettez a jour|actuali[cz]\w+|aggiorn\w+|aktualisier\w+)\b",
    *MORE["new_card"],
)
# somebody did something to your account, so hurry to the link
_WARNED = any_of(
    r"\b(?:new|unknown|unrecogni[sz]ed|unusual|suspicious)\b[^.?!\n]{0,30}\b(?:payee|sign-?in"
    r"|log-?in|device|location|activity|forwarding|rule|recipient|user|admin)\b[^.?!\n]{0,60}"
    r"\b(?:added|created|detected|blocked|noticed|found|registered|account|mailbox)\b",
    r"\b(?:payee|rule|device|recipient|user|administrator)\b[^.?!\n]{0,40}\bwas (?:added|created"
    r"|registered|changed)\b",
    r"\b(?:nouvel appareil|nouveau beneficiaire|connexion (?:inhabituelle|suspecte))\b",
    r"\b(?:nuevo (?:dispositivo|beneficiario)|acceso (?:inusual|sospechoso))\b",
    r"\b(?:nuovo (?:dispositivo|beneficiario)|accesso (?:insolito|sospetto|anomalo))\b",
    r"\b(?:neues gerat|neuer empfanger|(?:ungewohnliche|verdachtige)r? (?:anmeldung|zugriff))\b",
    *MORE["warned"],
)
_UNDO = any_of(
    r"\b(?:secure|protect|cancel|block|review|check|remove|dispute|recover)\b[^.?!\n]{0,20}"
    r"\b(?:account|it|payee|activity|now|here|this|device|payment)\b",
    r"\b(?:not you|wasn't you|don't recogni[sz]e|did not (?:do|make|add) this)\b",
    r"\b(?:ce n'etait pas vous|securis\w+|no (?:fue|ha sido) usted|proteg\w+|bloque\w+"
    r"|non (?:e stato|sei stato|era) lei|blocc\w+|waren sie (?:das )?nicht|schutzen|sperren)\b",
    *MORE["undo"],
)

# ------------------------------------------------------------------ codes and fake bank calls
# the code that arrives on your phone is the last lock on your account
_CODE = any_of(
    r"\b(?:\d|six|four|eight)[- ]?digit (?:\w+ )?(?:code|number)\b",
    r"\b(?:verification|security|one[- ]time|sms|authenticat\w+|login|access|confirmation) code\b",
    r"\bcode (?:a \d chiffres|de (?:verification|securite|validation)|sms|recu)\b",
    r"\bcodigo (?:de \d (?:cifras|digitos)|de (?:verificacion|seguridad)|sms)\b",
    r"\bcodice (?:a \d cifre|di (?:verifica|sicurezza)|sms|otp)\b",
    r"\b(?:\d-?stellige[nr]? code|bestatigungscode|sicherheitscode|sms-code|tan)\b",
)
_GIVE_CODE = any_of(
    r"\b(?:reply|respond|write back|get back to me|text me|send me|send us|email me) (?:\w+ ){0,3}"
    r"(?:with )?(?:it|the code|that code|this code|the number)\b",
    r"\b(?:send|forward|read|share|give|tell|pass) (?:me |us |it )?(?:the |that |this )?(?:code"
    r"|it) "
    r"(?:to me|to us|back|over|here|as soon)\b",
    r"\b(?:envoyez|transmettez|communiquez|renvoyez)[- ](?:le[- ])?(?:moi|nous)\b"
    r"|\b(?:envie|mande|reenvie)(?:me|nos)lo\b|\b(?:mandami|inviami|mi (?:invii|mandi|comunichi))\b"
    r"|\b(?:schicken|senden|leiten|nennen) sie (?:mir|uns) (?:den|diesen) code\b",
)
_ODD_PAYMENT = any_of(
    r"\b(?:paused|blocked|stopped|held|unusual|suspicious|unauthori[sz]ed|new|attempted)\b"
    r"[^.?!\n]{0,40}\b(?:payment|transfer|transaction|payee|purchase|charge)\b",
)
_CALL_BANK = any_of(
    r"\b(?:call|ring|phone|dial)\b[^.?!\n]{0,50}\b(?:fraud|security|line|team|department|us)\b"
    r"[^.?!\n]{0,40}\+?\d[\d ().-]{6,18}\d",
)
_HAVE_READY = any_of(
    r"\b(?:have|with) your (?:\w+ ){0,3}(?:details|card|pin|password|code|account number|number)"
    r"(?: \w+){0,3} (?:ready|to hand|at hand|handy)\b"
)

# ------------------------------------------------------------------ files and programs
PAGE_ENDINGS = (".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml", ".svg")
_OPEN_FILE = any_of(
    r"\b(?:open|view|see|play|download|launch|check|use|review)\b[^.?!\n]{0,60}\b(?:attach\w+"
    r"|file|browser|enclosed)\b",
    r"\b(?:attached|enclosed) (?:\w+ ){0,2}(?:file|document|form|page|player|invoice|copy"
    r"|statement|notice)\b",
    r"\b(?:ouvr\w+|consult\w+|telecharg\w+)\b[^.?!\n]{0,60}\b(?:joint\w*|fichier|navigateur)\b",
    r"\b(?:abr\w+|descarg\w+|consult\w+)\b[^.?!\n]{0,60}\b(?:adjunt\w+|archivo|navegador)\b",
    r"\b(?:apr\w+|scaric\w+|consult\w+)\b[^.?!\n]{0,60}\b(?:allegat\w+|file|browser)\b",
    r"\b(?:offn\w+|anhang|beigefugt\w*|angehangt\w*|im anhang)\b",
)
_MACROS = any_of(
    r"\b(?:enable|allow|activate|turn on) (?:the )?(?:content|macros?)\b",
    r"\b(?:activez?|activer|autoris\w+) (?:le |les )?(?:contenu|macros?)\b",
    r"\b(?:habilit\w+|activ\w+|abilit\w+|attiv\w+) (?:el |las |la |il |le )?(?:contenido|macros?"
    r"|contenuto)\b",
    r"\b(?:makros|inhalte?) (?:\w+ )?(?:aktivier\w+|zulassen)\b",
)
_FILE_PASSWORD = any_of(
    r"\b(?:password|passcode|pass|pw|mot de passe|contrasena|clave|passwort|kennwort)"
    r"(?: (?:is|for|to|est|es|e|ist|lautet|the|file|zip|archive|open|it)){0,5}"
    r" ?:? ?[\"']?\w*\d\w*\b"
)
_ARCHIVES = (".zip", ".rar", ".7z", ".iso", ".img", ".gz", ".cab")
_MEETING = any_of(
    r"\b(?:meeting|video ?call|conference call|webinar|invitation|zoom|teams|webex|reunion"
    r"|visioconference|riunione|videochiamata|videollamada|besprechung|videokonferenz)\b"
)
_INSTALL = any_of(
    r"\b(?:install|download|update|run|get)\b[^.?!\n]{0,40}\b(?:client|app|plugin|plug-in"
    r"|version|software|viewer|add-on|extension|driver)\b",
    r"\b(?:install\w+|telecharg\w+|descarg\w+|instal\w+|scaric\w+|installier\w+)\b[^.?!\n]{0,40}"
    r"\b(?:client\w*|appli\w*|version\w*|logiciel|software|programm\w*|extension)\b",
)

# ------------------------------------------------------------------ bills and orders
_ORDER = any_of(
    r"\b(?:request for (?:a )?(?:quote|quotation)|rfq|purchase order|(?:wish|like|want|need"
    r"|looking|plan) to (?:order|purchase|buy)|bulk order|urgent order|place an order)\b",
    r"\b(?:demande de devis|bon de commande|passer (?:une )?commande)\b",
    r"\b(?:solicitud de (?:presupuesto|cotizacion)|orden de compra|hacer un pedido)\b",
    r"\b(?:richiesta di preventivo|ordine di acquisto|effettuare un ordine)\b",
    r"\b(?:angebotsanfrage|bestellung aufgeben|bestellen mochten)\b",
)
_ON_CREDIT = any_of(
    r"\bnet[ -]?(?:15|30|45|60|90)\b|\bcredit (?:application|terms|account|form|line|facility)\b",
    r"\b(?:30|45|60|90)[- ]days? (?:terms|credit|payment|account|net|after)\b",
    r"\b(?:paiement|pagamento|pago|zahlung\w*) (?:a|in|dans|auf|innerhalb|binnen) (?:\w+ )?"
    r"(?:30|45|60|90)\b|\bauf rechnung\b",
)
# Goods that go to a stranger's warehouse are gone. A cafe that collects its cups is fine.
_SHIP_IT = any_of(
    r"\b(?:ship\w*|freight|forwarder|forwarding|warehouse|purchasing (?:officer|manager|department)"
    r"|procurement|university|credit application|livraison|expedi\w+|entrepot|almacen|magazzino"
    r"|spedi\w+|versand|lager)\b"
)
_UNTRACEABLE = any_of(
    r"\b(?:pay\w*|settle\w*|send|remit|transfer|deposit|purchase|buy)\b[^.?!\n]{0,60}"
    r"\b(?:pre-?paid (?:voucher|card)s?|western union|moneygram|paysafe\w*|neosurf|transcash"
    r"|ukash|usdt|bitcoin)\b",
    r"\b(?:payer|regler|pagar|pagare|abonar|bezahlen|zahlen)\b[^.?!\n]{0,60}\b(?:western union"
    r"|moneygram|paysafe\w*|neosurf|transcash|bitcoin|coupon prepaye)\b",
    r"\b(?:con|tramite|via|par|por|per|mit) (?:una? |une )?(?:ricarica|recarga|recharge"
    r"|aufladung)\b[^.?!\n]{0,40}\b(?:cart[ae]|tarjeta|postepay"
    r"|prepagat\w+|prepago|prepayee|karte)\b",
)
_OWED = any_of(
    r"\b(?:fees?|dut(?:y|ies)|charges?|fines?|customs|taxes|penalty|overdue|held|hold|release"
    r"|clearance|deposit|caparra|acconto|fianza|arrhes|caution|kaution|anzahlung|frais|douane"
    r"|amende|aduana\w*|multa|tasas|dogana\w*|sanzione|zoll\w*|gebuhr\w*"
    r"|strafe)\b"
)
# and it has to be now, or something bad happens
_PRESSED = any_of(
    r"\b(?:held|on hold|release|avoid|today|immediately|within|penalty|arrest|overdue|seiz\w+"
    r"|aujourd'hui|immediatement|sous \d+|hoy|inmediat\w+|retenid[oa]|oggi|entro|trattenut[oa]"
    r"|heute|sofort|innerhalb)\b"
)
_NOT_WANTED = any_of(r"\b(?:don't|do not|never|won't|no longer|not) (?:\w+ ){0,4}$")


def soft_stories(
    text: str,
    webmail: bool,
    official: bool,
    clicks: bool,
    files: list[str],
    add: Add,
) -> None:
    """Adds a finding for each polite scam. `files` are the names of the attachments."""
    _known_person(text, webmail, add)

    page = any(name.endswith(PAGE_ENDINGS) for name in files)
    if not official and (clicks or page):
        password = find_request(_MAIL_PASSWORD, text)
        if password:
            add(
                "mail_password",
                25,
                "The message wants the password of your mailbox on another page. Whoever gets it "
                "can read your email and reset your other passwords.",
                password,
            )
        trouble = find_request(_MAILBOX_TROUBLE, text, near=_MAILBOX)
        if trouble and find_request(_FIX_IT, text, near=_MAILBOX):
            add(
                "mailbox_problem",
                20,
                "The message says something is wrong with your mailbox and wants you to fix it "
                "through a link. Ask the person who runs your email first.",
                trouble,
            )
        failed = find_request(_CARD_FAILED, text)
        if clicks and failed and find_request(_NEW_CARD, text, near=_CARD_FAILED):
            add(
                "card_failed",
                10,
                "The message says a payment failed and wants your card again through a link. Open "
                "the company's site yourself and check there.",
                failed,
            )
        warned = find_request(_WARNED, text, near=_UNDO) if clicks else None
        # content.py already counts the plain "verify your account"
        if warned and not find_request(CREDENTIAL_REQUEST, text):
            add(
                "security_alert",
                15,
                "The message warns about something on your account and sends you to a link. Open "
                "the company's site or app yourself instead.",
                warned,
            )
        installer = find_request(_INSTALL, text, near=_MEETING)
        if installer:
            add(
                "meeting_install",
                15,
                "The message invites you to a meeting and wants you to install something. Get "
                "meeting apps only from the company that makes them.",
                installer,
            )

    if files:
        opens = find_request(_OPEN_FILE, text) if page else None
        if opens:
            add(
                "open_web_page",
                15,
                "The message wants you to open a web page that came as a file. Companies send "
                "documents as a PDF. A page as a file is often a fake sign-in.",
                opens,
            )
        macros = find_request(_MACROS, text)
        if macros:
            add(
                "enable_content",
                25,
                "The message wants you to allow content or macros in a file. That's how a "
                "document installs a virus.",
                macros,
            )
        locked = any(name.endswith(_ARCHIVES) for name in files)
        secret = find_request(_FILE_PASSWORD, text) if locked else None
        if secret:
            add(
                "file_password",
                25,
                "The password for a locked file is in the same message. Scammers lock files so "
                "virus scanners can't look inside.",
                secret,
            )

    code = find_request(_CODE, text) and find_request(_GIVE_CODE, text, near=_CODE, but=_NOT_WANTED)
    if code:
        add(
            "asks_code",
            40,
            "The message asks for a code that you get on your phone. That code lets someone into "
            "your account. No real helper needs it.",
            code,
        )
    caller = find_request(_CALL_BANK, text, near=_ODD_PAYMENT)
    if caller and not official:
        ready = find_request(_HAVE_READY, text)
        add(
            "bank_callback",
            30 if ready else 20,
            "The message warns about a payment and gives you a number to call. Call the number on "
            "the back of your card instead.",
            caller,
        )

    credit = find_request(_ON_CREDIT, text, near=_ORDER) if webmail else None
    if credit and find_request(_SHIP_IT, text):
        add(
            "order_on_credit",
            35,
            "A buyer with a free email address wants goods now and to pay later. Scammers use a "
            "school's or company's name for this. Call the buyer on the number from its site.",
            credit,
        )
    untraceable = find_request(_UNTRACEABLE, text, near=_OWED, but=_NOT_WANTED)
    if untraceable and not official and find_request(_PRESSED, text):
        add(
            "odd_payment",
            40,
            "The message wants a fee paid in a way that can't be traced or undone. No customs "
            "office, police or real company asks for that.",
            untraceable,
        )


def _known_person(text: str, webmail: bool, add: Add) -> None:
    """A boss, coworker or friend writing from a free address that anyone can open."""
    if not webmail:
        return
    money = find_request(_WANTS_MONEY, text)
    help_me = find_request(_HELP, text)
    balance = find_request(_BALANCE, text)
    wish = money or help_me or balance
    if not wish:
        return
    others = (_AVAILABLE, _BUSY, _ONLY_WRITE, _EXCUSE, _LATER, _QUIETLY, _ASKS_NUMBER)
    signs = [m for m in (money, help_me, balance, *(find_request(p, text) for p in others)) if m]
    # "are you free, I need a hand" is a normal message from a friend
    # nobody outside has to know what the company has in the bank
    sure = (money and len(signs) >= 3) or (balance and len(signs) >= 2)
    if sure or len(signs) >= 3:
        add(
            "person_in_a_hurry",
            # three signs can still be a friend who wants 20 for dinner
            40
            if balance or (sure and len(signs) >= 4)
            else 30
            if sure
            else 25
            if len(signs) >= 4
            else 20,
            "Someone writes from a free email address, wants a favour or money, and gives "
            "reasons why you can't reach them the usual way. Call them on a number you already "
            "have.",
            wish,
        )
