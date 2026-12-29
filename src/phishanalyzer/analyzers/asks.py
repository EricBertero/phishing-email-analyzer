"""Code Created by: Eric Bertero

2026-12-29
* asks.py
* Finds out if an email asks you to pay, sign in, send something private or install something.

Normal mail asks for these things all the time, so this is worth nothing on its own. It only counts
when the word model already thinks the email sounds like phishing (see scoring.py). Phishing always
wants something, so an email that sounds bad but wants nothing doesn't get a warning.
"""

from __future__ import annotations

from phishanalyzer.analyzers.fraud import any_of, find_request, split_quotes
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import message_text, normalise

SIGNAL = "content.asks_something"
POINTS = 15

# up to a few words between the two halves of a phrase, but never past the end of the sentence
_GAP = r"[^.?!\n]{0,60}"

_PAY = any_of(
    # pay the fee, send the balance to this account
    r"\b(?:pay|paying|remit|settle|settling|wire|transfer|top up)\b",
    rf"\b(?:send|sending|move|deposit|payment|donat\w+|gift)\b{_GAP}\b(?:account|balance|money|funds"
    r"|sort code|iban|bitcoin|btc|crypto|wallet|wire)\b",
    r"\b(?:fee|charge|fine|levy)\b" + _GAP + r"\b(?:due|applies|outstanding|card|today)\b",
    r"\b(?:buy|get|pick up|purchase)\b" + _GAP + r"\b(?:gift ?cards?|vouchers?)\b",
    r"\b(?:payer|payez|virez|verser|versez|regler|reglez|reglement|virement|abonner)\b",
    r"\b(?:pagar|pague|paga|abone|abonar|ingrese|ingresa|ingreso|transferencia|tarjetas? regalo)\b",
    r"\b(?:pagare|paghi|pagate|versi|versare|versate|saldi|saldare|bonifico|ricarica"
    r"|buoni regalo)\b",
    r"\b(?:zahlen|bezahlen|uberweisen|uberweise|uberweisung|begleichen|guthabenkarten"
    r"|geschenkkarten|gutscheinkarten)\b",
    r"\b\d[\d.,]{0,20} ?(?:btc|bitcoin)\b",
)
_SIGN_IN = any_of(
    rf"\b(?:sign|log|signing|logging) ?in\b|\b(?:verify|confirm|validate|re-?validate|update)\b"
    rf"{_GAP}\b(?:account|identity|details|mailbox|password|login|credentials|owner|listing"
    r"|profile|card)\b|\bcredentials\b",
    r"\b(?:connectez|identifiez|authentifiez)[- ]vous\b|\bvos identifiants\b",
    rf"\b(?:confirmez|verifiez|validez)\b{_GAP}\b(?:compte|identite|boite|messagerie|adresse"
    r"|coordonnees)\b",
    r"\b(?:inicie|inicia|iniciar) sesion\b|\bidentifiquese\b|\bacced[ae]\b|\bverifique\b",
    r"\b(?:acceda|accedi|accedete|autentichi|autenticati)\b|\b(?:confermi|conferma|verifichi"
    rf"|verifica)\b{_GAP}\b(?:account|identita|casella|dati|profilo|credenziali)\b",
    r"\b(?:melden sie sich|loggen sie sich|einloggen|anmelden)\b",
    rf"\b(?:konto|postfach|identitat|daten)\b{_GAP}\b(?:bestatigen|verifizieren|entsperren)\b",
)
_PRIVATE = any_of(
    rf"\b(?:send|reply|share|give|tell|text|email|upload|provide|enter|read|fill in)\b{_GAP}"
    r"\b(?:card (?:number|details|picture)|card|id|passport|bank details|bank statements?"
    r"|bank logins?|login|password|codes?|pin|account details|recovery words|payroll records)\b",
    rf"\b(?:envoy\w+|renvoyez|transmet\w+|renseignez|indiquez|communiquez|joindre)\b{_GAP}"
    r"\b(?:rib|carte|coordonnees|codes?|piece d'identite|mot de passe)\b",
    rf"\b(?:envi\w+|mande\w*|indique|facilite|rellene|complete)\b{_GAP}"
    r"\b(?:tarjeta|dni|iban|datos|codigos?|clave|contrasena)\b",
    rf"\b(?:mand\w+|invi\w+|compil\w+|inserisc\w+|fornisc\w+|comunic\w+)\b{_GAP}"
    r"\b(?:carta|documento|iban|dati|codici|codice|password)\b",
    rf"\b(?:senden|schicken|schick|antworten|geben|teilen)\b{_GAP}"
    r"\b(?:kartendaten|kreditkarte|ausweis\w*|iban|codes?|pin|tan|passwort|zugangsdaten"
    r"|bankdaten)\b",
)
_INSTALL = any_of(
    rf"\b(?:install|download|run|open)\b{_GAP}\b(?:tool|app|program|software|update|evidence"
    r"|file|viewer|plug-?in|attachment|attached)\b",
    rf"\b(?:telechargez|installez|ouvrez)\b|\b(?:descargue|instale|abra|scarichi|scarica|installi"
    rf"|apri)\b|\b(?:laden sie|installieren|offnen sie)\b{_GAP}",
    r"\bremote (?:session|access|support)\b|\bhalten sie ihren rechner\b",
)
_QUIETLY = any_of(
    # the first message of a fake boss: are you there, keep it quiet, answer here only
    r"\b(?:quietly|discreet\w*|confidential\w*|between us|just between|keep (?:this|it) (?:quiet"
    r"|private|to yourself))\b",
    r"\b(?:text|call|message|whatsapp) me (?:on|at)\b|\b(?:reply|respond)\b"
    + _GAP
    + r"\b(?:by e-?mail|only|here)\b",
    r"\b(?:discret\w*|confidentiel\w*|n'en parle\w*|en parler a personne)\b",
    r"\b(?:confidencial\w*|no lo comentes|no lo comente|discrecion)\b",
    r"\b(?:riservat\w+|non parlarne|discrezione)\b",
    r"\b(?:vertraulich\w*|diskret\w*|nur per (?:e-?)?mail)\b",
)
# (what to look for, how the finding says it)
_ASKS = (
    (_PRIVATE, "send private details"),
    (_PAY, "pay or move money"),
    (_SIGN_IN, "sign in or confirm an account"),
    (_INSTALL, "open or install something"),
    (_QUIETLY, "keep something quiet or answer in private"),
)


def asked_for(email: Email) -> str | None:
    """What the email wants from you, or None."""
    # only what the sender wrote, an older message below it isn't their request
    text, _ = split_quotes(message_text(email))
    text = normalise(text)
    return next((what for pattern, what in _ASKS if find_request(pattern, text)), None)


class AskAnalyzer:
    name = "asks"

    async def analyze(self, email: Email) -> list[Finding]:
        what = asked_for(email)
        if not what:
            return []
        return [
            Finding(
                signal=SIGNAL,
                points=POINTS,
                severity=Severity.LOW,
                message=f"It asks you to {what}, and it sounds like phishing.",
            )
        ]
