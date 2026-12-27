"""Code Created by: Eric Bertero

2026-12-27
* adverts.py
* Finds junk advertising: pills, casinos, dating, cheap loans, and cold sales pitches for
  things like search ranking, web design or lists of email addresses.

This is about spam, not theft. The points are low on purpose, so an advert alone never gets a
real warning. The signal mostly tells spam from phishing (see kinds.py).
"""

from __future__ import annotations

from phishanalyzer.analyzers.fraud import any_of, find_request, split_quotes
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import message_text

# what junk mail sells
_JUNK = {
    "pills or weight loss": any_of(
        r"\b(?:viagra|cialis|levitra|xanax|valium|vicodin|phentermine|hgh|human growth hormone"
        r"|testosterone|male enhancement|erectile|anti-?aging|online pharmacy|canadian pharmacy"
        r"|no prescription|prescription drugs|diet pills?|cbd (?:oil|gummies)|keto gummies)\b",
        r"\b(?:lose|losing|burn|perdre|perder|perdere) (?:\w+ ){0,3}(?:weight|pounds|lbs|kilos?|kg"
        r"|fat|poids|peso)\b",
        r"\b(?:weight loss|perte de poids|perdida de peso|abnehmen|dimagrir\w*|dimagrante)\b",
    ),
    "gambling": any_of(
        r"\b(?:online casino|casino bonus|free (?:spins|bets?)|spins gratuits|giros gratis"
        r"|giri gratis|freispiele|sportsbook|betting tips|no deposit bonus|bonus sans depot"
        r"|bonus sin deposito|willkommensbonus|bonus di benvenuto)\b",
        r"\bcasino\b[^.?!\n]{0,80}\b(?:bonus|win|play|jackpot|deposit)\b",
    ),
    "adult content or dating": any_of(
        r"\b(?:xxx|(?:free|teen) porn\w*|porn (?:site|video|pic)s?"
        r"|hot (?:girls|singles|women|moms)|nude|adult (?:site|dating|video)s?"
        r"|horny|singles (?:in|near) your|sexy (?:girls|singles|women)|live cams?|webcam girls"
        r"|meet (?:local |single |beautiful )?(?:singles|women|ladies)|rencontres? (?:coquines?"
        r"|adultes?)|citas (?:para adultos|calientes)|incontri (?:piccanti|per adulti))\b"
    ),
    "loans or debt": any_of(
        r"\b(?:refinance|lowest (?:mortgage )?rates?|mortgage rates?|debt (?:relief|consolidation"
        r"|free)|consolidate your|bad credit|no credit check|working capital|business (?:loan"
        r"|funding|cash advance)s?|merchant cash|credit line)\b",
        r"\b(?:pret (?:rapide|professionnel)|prestamos? (?:rapido|para)|prestito (?:veloce|rapido)"
        r"|sofortkredit|kredit ohne)\b",
    ),
    "search ranking or website work": any_of(
        r"\b(?:seo (?:services?|packages?|audit|expert|company|agency|report|team|specialist)"
        r"|backlinks?|link[- ]building|guest posts?|sponsored (?:post|article)s?|domain authority"
        r"|first page of google|page (?:one|1) of google|rank(?:ing)? (?:higher|on google)"
        r"|google rankings?|organic traffic|website (?:redesign|design|development) (?:services?"
        r"|company|agency)?)\b",
        r"\b(?:redesign|audit|improve|review(?:ed)?) (?:of )?your (?:web ?site|online presence)\b",
        r"\b(?:we (?:are|'re)|i am|i'm) an? (?:\w+ ){0,4}(?:web|app|software|mobile) (?:design"
        r"|development|developer)\w*\b",
        r"\b(?:referencement (?:naturel|google|seo)|premiere page (?:de )?google|primera pagina "
        r"(?:de )?google|posicionamiento (?:web|seo|en google)|prima pagina (?:di |su )?google"
        r"|posizionamento (?:seo|su google)|erste seite (?:bei |auf |von )?google"
        r"|suchmaschinenoptimierung|creation de sites?|diseno web|realizzazione siti)\b",
    ),
    "lists of customers or addresses": any_of(
        r"\b(?:(?:buy|purchase|targeted|fresh|opt-in) e?-?mail(?:ing)? lists?|contact lists?"
        r"|leads? lists?|attendees? lists?|database of"
        r"|verified (?:contacts|leads|emails)|qualified leads|more leads|targeted (?:leads|emails)"
        r"|bulk e?-?mail|lead generation|appointment setting)\b",
        r"\b(?:base de datos de|base de donnees de|liste de contacts|adressliste|firmenadressen"
        r"|elenco (?:di )?contatti)\b",
    ),
    "copies and discount goods": any_of(
        r"\b(?:replica (?:watches|bags|rolex)|rolex replicas?|designer (?:watches|bags) at"
        r"|cheap (?:software|cigarettes|meds)|wholesale prices?|factory (?:direct|price)|minimum "
        r"order|moq|oem (?:service|software|orders?)|our (?:factory|products? catalog(?:ue)?))\b",
        r"\bwe (?:are|'re) (?:a |an )?(?:leading |professional |the )?(?:\w+ ){0,3}(?:manufacturer"
        r"|supplier|factory|exporter)s?\b",
        r"\b(?:prix (?:d'usine|de gros)|precios? de (?:fabrica|mayorista)|prezzi di fabbrica"
        r"|grosshandelspreise|ab werk)\b",
    ),
    "easy money": any_of(
        r"\b(?:make money (?:fast|online|from)|extra income|financial freedom|be your own boss"
        r"|home[- ]based business|work (?:from|at) home|multi-?level|earn (?:up to )?\$|get rich"
        r"|passive income|free (?:money|cash|grants?)|stock (?:pick|alert|tip)s?|crypto (?:signals"
        r"|gains|presale)|next 100x)\b"
    ),
    "awards or conferences": any_of(
        r"\byou(?:r (?:company|business|firm))? (?:has|have) been (?:nominated|selected|shortlisted"
        r"|chosen)\b[^.?!\n]{0,80}\b(?:award|magazine|top \d+|best|excellence|who's who)\b",
        r"\b(?:invitation to (?:speak|exhibit|submit)|call for (?:papers|speakers)|book your booth"
        r"|exhibitor (?:package|list)|winner'?s package)\b",
    ),
}

# how it's sold to somebody who never asked
_PITCH = any_of(
    r"\b(?:just )?(?:following|follow|circling|bumping|checking) (?:up|back|in)\b",
    r"\b(?:quick|short|15[- ]minute|10[- ]minute|free) (?:call|chat|demo|consultation|quote|audit"
    r"|proposal|sample|trial|estimate)\b",
    r"\b(?:i (?:came across|found|visited|noticed|was (?:on|looking))|we noticed) (?:\w+ )?your "
    r"(?:web ?site|company|business|store|profile)\b",
    r"\b(?:would you be interested|are you interested|interested\?|let me know if you(?:'re| are)"
    r"|may i send|can i send|shall i send|happy to (?:send|share))\b",
    r"\b(?:order now|buy now|act now|call now|click here|click below|shop now|sign up|join now"
    r"|limited time|special offer|today only|\d\d ?% off|save (?:up to )?\d\d ?%|risk[- ]free"
    r"|money[- ]back|satisfaction guaranteed|100% (?:free|guaranteed)|free shipping)\b",
    r"\b(?:unsubscribe|opt[- ]out|to be removed|removed? (?:from|me)|remove your|stop receiving"
    r"|not interested)\b",
    r"\b(?:desabonner|desinscri\w+|offre (?:speciale|limitee)|profitez|devis gratuit|audit gratuit"
    r"|seriez-vous interesse\w*)\b",
    r"\b(?:darse de baja|oferta (?:especial|limitada)|aprovech\w+|presupuesto (?:gratis|gratuito"
    r"|sin compromiso)|auditoria gratuita|le interesa\w*)\b",
    r"\b(?:disiscri\w+|cancella\w* (?:dalla|l')|offerta (?:speciale|limitata)|approfitt\w+"
    r"|preventivo gratuito|consulenza gratuita)\b",
    r"\b(?:abmelden|abbestellen|sonderangebot|nur heute|jetzt (?:bestellen|sichern|anmelden)"
    r"|kostenlose\w* (?:beratung|angebot|analyse|erstgesprach)|unverbindlich\w*)\b",
)

_LEAVE = any_of(
    r"\b(?:unsubscribe|opt[- ]out|desabonner|desinscri\w+|darse de baja|disiscri\w+|abbestellen)\b"
)


class AdvertAnalyzer:
    name = "adverts"

    async def analyze(self, email: Email) -> list[Finding]:
        text, _ = split_quotes(message_text(email))
        pitch = find_request(_PITCH, text)
        topics = [topic for topic, pattern in _JUNK.items() if find_request(pattern, text)]
        if topics and (pitch or len(topics) > 1):
            return [
                Finding(
                    signal="spam.advert",
                    points=15,
                    severity=Severity.LOW,
                    message=f"It looks like junk advertising, about {topics[0]}.",
                    evidence={"topics": topics[:5]},
                )
            ]
        # normal newsletters and shops are adverts too, and nothing is wrong with them
        if email.header("List-Unsubscribe") or _LEAVE.search(text):
            return [
                Finding(
                    signal="spam.bulk",
                    points=0,
                    severity=Severity.INFO,
                    message="It was sent to a list of people, like a newsletter.",
                )
            ]
        return []
