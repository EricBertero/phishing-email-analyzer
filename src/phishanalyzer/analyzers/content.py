"""Social-engineering language in the subject and body (English, Italian, French, Spanish,
and the most common account threats in German, Portuguese, Dutch, Polish and
Chinese).

Patterns are written without accents, because the text is cleaned up first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import hide_codes, message_text


@dataclass(frozen=True)
class Category:
    signal: str
    points: int
    severity: Severity
    description: str
    patterns: tuple[str, ...]


# Each category scores once, however many of its phrases appear. Phrases, not single
# words: "account" alone is in every newsletter, "your account has been suspended" isn't.
CATEGORIES = (
    Category(
        "content.credential_request",
        15,
        Severity.MEDIUM,
        "asks you to verify, unlock or update account or payment details",
        (
            r"verify your (?:account|identity|email|information|details)",
            r"confirm your (?:account|identity|password|details|information)",
            # "my account" is somebody talking about their own problem, not a threat
            r"(?<!my )(?:account|mailbox) (?:has been |was |is |will be )?"
            r"(?:suspended|locked|limited|disabled|restricted|deactivated|closed)",
            r"unusual (?:sign[- ]?in|login|activity)",
            r"password (?:expires|will expire|has expired|expired)",
            r"update your (?:payment|billing|account|card) (?:information|details|method)",
            r"re-?enter your (?:password|credentials)",
            r"verifica(?:re)? (?:il tuo |la tua |i tuoi )?(?:account|identit[àa]|dati)",
            r"conferma(?:re)? (?:il tuo |la tua |i tuoi )?(?:account|identit[àa]|dati|password)",
            r"(?:account|conto|carta) (?:[èe] stat[oa] |verr[àa] )?"
            r"(?:sospes[oa]|bloccat[oa]|limitat[oa]|disattivat[oa])",
            r"aggiorna(?:re)? (?:i tuoi |i )?dati",
            r"accesso (?:insolito|sospetto|non autorizzato)",
            # French
            r"(?:votre|vos) (?:comptes?|boites? mail|carte) (?:a ete |est |sera |va etre )"
            r"(?:temporairement )?(?:suspendue?|bloquee?|desactivee?|limitee?|fermee?)",
            r"(?:verifie[rz]|confirme[rz]) (?:votre (?:compte|identite|mot de passe)"
            r"|vos (?:informations|donnees|identifiants))",
            r"activite (?:inhabituelle|suspecte)",
            r"mot de passe (?:expire|a expire|va expirer|expirera)",
            # Spanish
            r"(?:su|tu) (?:cuenta|buzon|tarjeta) (?:ha sido |esta |sera )"
            r"(?:temporalmente )?(?:suspendid[oa]|bloquead[oa]|desactivad[oa]|limitad[oa])",
            r"(?:verifi(?:que|ca|car)|confirm(?:e|a|ar)) (?:su|tu|sus|tus) "
            r"(?:cuenta|identidad|datos|contrasena)",
            r"actividad (?:inusual|sospechosa)",
            # German
            r"(?:ihr|dein) (?:konto|postfach|zugang) (?:wurde|wird|ist) (?:\w+ )?"
            r"(?:gesperrt|eingeschrankt|deaktiviert|geschlossen)",
            r"(?:bestatigen|verifizieren|aktualisieren) sie (?:ihr|ihre|ihren) "
            r"(?:konto|identitat|daten|passwort|kennwort|zugangsdaten|kontodaten)",
            # Portuguese
            r"(?:sua|a sua) conta (?:foi |esta |sera )(?:temporariamente )?"
            r"(?:suspensa|bloqueada|desativada|limitada|encerrada)",
            r"(?:verifique|confirme|atualize) (?:a sua|sua|os seus|seus) "
            r"(?:conta|identidade|dados|senha)",
            # Dutch
            r"uw (?:account|rekening|mailbox) (?:is|wordt|werd) (?:tijdelijk )?"
            r"(?:geblokkeerd|opgeschort|beperkt|gedeactiveerd|gesloten)",
            r"(?:bevestig|verifieer|controleer) uw (?:account|identiteit|gegevens|wachtwoord)",
            # Polish
            r"(?:twoje|panstwa) konto (?:zosta\w+|jest|bedzie) (?:\w+ )?"
            r"(?:zablokowane|zawieszone|ograniczone|zamkniete|usuniete)",
            r"(?:zweryfikuj|potwierdz|zaktualizuj) (?:swoje |swoj |swoja |twoje )?"
            r"(?:konto|tozsamosc|dane|haslo)\b",
            # Chinese, in the simple and the traditional letters
            "(?:账户|账号|帐户|帳戶|帳號|邮箱|郵箱)(?:(?!(?:设置|設置|設定)[中里裡])[^。.\n]){0,8}(?:暂停|暫停|冻结|凍結|停用|锁定|鎖定|限制|关闭|關閉)",
            "(?:验证|驗證|确认|確認|更新)(?:您|你)的(?:账户|账号|帐户|帳戶|帳號|密码|密碼|身份|信息|資料|资料)",
        ),
    ),
    Category(
        "content.urgency",
        8,
        Severity.LOW,
        "pressures you to act quickly",
        (
            r"\burgent\b",
            r"\bimmediately\b",
            r"within (?:24|48|72) hours",
            r"act now",
            r"ends soon",
            r"last chance",
            r"expires? (?:today|soon|in \d+)",
            r"final (?:notice|warning|reminder)",
            r"don[’']?t miss out",
            r"\burgente\b",
            r"\bimmediatamente\b",
            r"entro (?:24|48|72) ore",
            r"ultima possibilit[àa]",
            r"scade (?:oggi|a breve|presto)",
            r"ultimo avviso",
            r"(?:dans les|sous) (?:24|48|72) (?:h\b|heures)",
            r"dernier (?:avertissement|rappel)",
            r"\bimmediatement\b",
            r"en (?:un plazo de |las proximas )(?:24|48|72) horas",
            r"\binmediatamente\b",
            r"ultimo aviso\b",
        ),
    ),
    Category(
        "content.prize_lure",
        10,
        Severity.LOW,
        "promises a prize, gift or reward",
        (
            r"you(?:[’']ve| have)? (?:won|been selected)",
            r"\bcongratulations\b",
            r"claim your (?:prize|reward|gift|free)",
            r"\b(?:lucky|grand prize) (?:winner|few)\b",
            r"free gift",
            r"\bgiveaways?\b",
            r"hai vinto",
            r"\bcongratulazioni\b",
            r"sei stat[oa] selezionat[oa]",
            r"\b(?:ritira|riscatta) (?:il tuo |il )?(?:premio|regalo)",
            r"\bvincitore\b",
        ),
    ),
    Category(
        "content.payment_lure",
        10,
        Severity.MEDIUM,
        "talks about payments, invoices, gift cards or crypto",
        (
            r"wire transfer",
            r"gift ?cards?",
            r"\bbitcoin\b|\bbtc wallet\b|\bcrypto(?:currency)? wallet\b",
            r"payment (?:failed|declined|was unsuccessful)",
            r"outstanding (?:invoice|balance|payment)",
            r"refund (?:is )?(?:pending|available)",
            r"\bbonifico\b",
            r"pagamento (?:non riuscito|rifiutato|in sospeso)",
            r"fattura (?:in sospeso|scaduta|non pagata)",
            r"rimborso (?:disponibile|in attesa)",
            r"paiement (?:refuse|echoue)",
            r"cartes? cadeaux?",
            r"remboursement (?:disponible|en attente)",
            r"pago (?:rechazado|fallido)",
            r"tarjetas? (?:de )?regalo",
            r"reembolso (?:disponible|pendiente)",
        ),
    ),
)

_COMPILED = [(c, re.compile("|".join(f"(?:{p})" for p in c.patterns), re.I)) for c in CATEGORIES]


# Shared with the fraud check, which looks at who is asking.
CREDENTIAL_REQUEST = next(r for c, r in _COMPILED if c.signal == "content.credential_request")


class ContentAnalyzer:
    name = "content"

    async def analyze(self, email: Email) -> list[Finding]:
        text = message_text(email)
        findings: list[Finding] = []
        for category, regex in _COMPILED:
            matches = sorted({hide_codes(m.group(0).lower()) for m in regex.finditer(text)})
            if matches:
                findings.append(
                    Finding(
                        signal=category.signal,
                        points=category.points,
                        severity=category.severity,
                        message=f"The message {category.description}.",
                        evidence={"phrases": matches[:10]},
                    )
                )

        forms = [u for u in email.urls if u.source == "form"]
        if forms:
            findings.append(
                Finding(
                    signal="content.html_form",
                    points=20,
                    severity=Severity.HIGH,
                    message="The email contains an HTML form. Legitimate senders never ask "
                    "you to type data into an email.",
                    evidence={"actions": [f.url for f in forms]},
                )
            )
        return findings
