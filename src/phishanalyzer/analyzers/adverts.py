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
        r"|pharmacy prices"
        r"|no prescription|prescription drugs|diet pills?|cbd (?:oil|gummies)|keto gummies)\b",
        r"\b(?:lose|losing|burn|perdre|perder|pierda|pierde|perdere"
        r"|perdi) (?:\w+ ){0,3}(?:weight|pounds|lbs|kilos?|kg"
        r"|fat|poids|peso)\b",
        r"\b(?:weight loss|perte de poids|perdida de peso|abnehmen|dimagrir\w*|dimagrante)\b",
    ),
    "gambling": any_of(
        r"\b(?:online casino|casino bonus|free (?:spins|bets?)|(?:spins|tours) gratuits"
        r"|giros gratis"
        r"|giri gratis|freispiele|sportsbook|betting tips|no deposit bonus|bonus sans depot"
        r"|bonus sin deposito|willkommensbonus|bonus di benvenuto)\b",
        r"\bcasino\b[^.?!\n]{0,80}\b(?:bonus|win|play|jackpot|deposit)\b",
    ),
    "adult content or dating": any_of(
        r"\b(?:adults only|grown-up company|solo adultos|nur fur erwachsene|solo adulti)\b",
        r"\b(?:xxx|(?:free|teen) porn\w*|porn (?:site|video|pic)s?"
        r"|hot (?:girls|singles|women|moms)|nude|adult (?:site|dating|video)s?"
        r"|horny|singles (?:in|near) you\w*|sexy (?:girls|singles|women)|live cams?|webcam girls"
        r"|meet (?:local |single |beautiful )?(?:singles|women|ladies)|rencontres? (?:coquines?"
        r"|adultes?)|citas (?:para adultos|calientes)|incontri (?:piccanti|per adulti))\b",
    ),
    "loans or debt": any_of(
        r"\b(?:refinance|lowest (?:mortgage )?rates?|mortgage rates?|debt (?:relief|consolidation"
        r"|free)|consolidate your|bad credit|no credit check|working capital|(?:unsecured "
        r"|small )?business (?:loan"
        r"|funding|cash advance)s?|merchant cash|credit line)\b",
        r"\b(?:prestamos? para (?:pymes|empresas|autonomos)|finanziament\w+ (?:per|alle|alla)"
        r"|credit (?:pro|professionnel))\b",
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

# Signs that somebody is selling. Each one is normal alone, so two different ones are needed.
_SELLING = {
    "offers a service": any_of(
        r"\bwe (?:can )?(?:help|produce|book|install|deliver|put|sell|compare|represent|build"
        r"|offer|provide|get you|design|make|create|develop|supply|speciali[sz]e|work with"
        r"|manufacture|connect|have pre-?screened|have (?:\w+ ){0,3}available)\b",
        r"\b(?:we're|we are|i'm|i am) (?:taking on new|a (?:leading |professional |small )?"
        r"(?:\w+ ){0,3}(?:agency|manufacturer|supplier|studio|developer|consultant|freelancer"
        r"|factory|company))\b",
        r"\b(?:our (?:packages?|plans?|prices|rates|services|fee|platform|solution|software"
        r"|products?|catalog(?:ue)?)) (?:start|is|are|include|can|lets?|helps?|range)\b",
        r"\bnous (?:aidons|accompagnons|proposons|creons|concevons|realisons|offrons|fabriquons)\b",
        r"\b(?:ayudamos|ofrecemos|creamos|disenamos|hacemos|fabricamos|mejoramos|le invitamos"
        r"|somos (?:una? )?(?:\w+ )?(?:empresa|agencia|fabricantes?))\b",
        r"\b(?:aiutiamo|offriamo|realizziamo|creiamo|produciamo|siamo un'?a? ?(?:azienda"
        r"|agenzia))\b",
        r"\bwir (?:helfen|bieten|bringen|vermitteln|gestalten|erstellen|entwickeln|unterstutzen"
        r"|produzieren|sind ein\w*"
        r" (?:\w+ )?(?:agentur|hersteller|unternehmen))\b",
    ),
    "a bargain": any_of(
        r"\b(?:\d+ ?% (?:off|discount|bonus|below|cheaper|rabatt|de (?:descuento|reduction|remise)"
        r"|di sconto)|half price|no setup fee|cancel any time|trade prices|keen rate|warranty"
        r"|\d+x1|(?:buy|get) (?:\d|one|two)[^.?!\n]{0,12}\bfree\b|\d for the price"
        r"|free (?:delivery|shipping|gift|trial|walkthrough|valuation|mock-?up|machine|training"
        r"|spins|sign-?up|estimate|sample|quote|audit|webinar|consultation|report"
        r"|keyword report|estimate|demo|bottle)|welcome bonus|money[- ]back|lowest prices?"
        r"|best prices?|clearance sale|flash sale|special offer|use code)\b",
        r"\b(?:from|only|just|starting at|start at|as low as) ?[$\u20ac\u00a3] ?\d",
        r"\b(?:devis|audit|essai|livraison) (?:est )?gratuit\w*|\bdes \d+ ?(?:euros?|\u20ac)"
        r"|\bpetits? prix\b|\bbonus de bienvenue\b|\bpromotions?\b|\bsoldes\b|\bprofitez\b",
        r"\b(?:presupuesto|consulta|envio|prueba|auditoria) (?:gratis|gratuit[oa])\b"
        r"|\bsin compromiso\b|\bmitad de precio\b|\bdescuentos?\b|\bliquidacion total\b"
        r"|\bbono de bienvenida\b|\bofertas?\b",
        r"\b(?:preventivo|consulenza|spedizione|prova|analisi) gratuit[oa]\b|\bsenza impegno\b"
        r"|\bmeta prezzo\b|\bsconti?\b|\bbonus di benvenuto\b|\bofferte?\b",
        r"\bkostenlose\w*\b|\bunverbindlich\w*\b|\bzum festpreis\b|\brabatt\w*\b"
        r"|\bsonderangebot\w*\b"
        r"|\bwillkommensbonus\b|\bab \d+ ?(?:euro|\u20ac)",
    ),
    "wants a sales call": any_of(
        r"\b(?:\d\d|quick|short|brief) ?-?(?:minutes?|min)? (?:chat|call|demo|intro)\b",
        r"\b(?:worth a|open to a|up for a|have time for a|shall we) (?:\w+[ -]){0,3}(?:chat"
        r"|call|look|demo)\b",
        r"\b(?:interested\?|would you be interested|are you interested|want to see (?:\w+ )?"
        r"(?:examples?|samples?|how)|yes or no is fine|would any be of interest|can i send"
        r"|may i send|shall i send|could i pop by|happy to (?:send|share)|send your (?:model"
        r"|enquiry|inquiry|requirements?)|(?:does|would) (?:\w+ ){1,3}(?:suit|work for) you)\b",
        r"\bseriez-vous (?:disponible|interesse\w*)\b|\bvous interesse\b|\bpuis-je vous\b",
        r"\b(?:le interesa\w*|te interesa\w*|(?:os|le|te) envio|espero su consulta"
        r"|cuando podriamos|confirme su asistencia|podemos hablar|una llamada|puedo enviar\w*)\b",
        r"\b(?:possiamo sentirci|le interessa\w*|ti interessa|una chiamata|posso (?:inviar|mandar)"
        r"\w*)\b",
        r"\b(?:darf ich ihnen|passt ihnen|nachhaken|haben sie (?:aktuell )?(?:interesse|bedarf)"
        r"|kurzes (?:gesprach|telefonat)"
        r"|hatten sie (?:zeit|interesse))\b",
    ),
    "keeps chasing": any_of(
        r"\b(?:following up on my|follow-?up to my|bumping this|top of your inbox"
        r"|haven't heard back"
        r"|did you (?:get a chance|see my)|close the loop|close your file|stop reaching out"
        r"|third time lucky|(?:written|emailed) (?:you )?a (?:couple of|few) times"
        r"|just reply with|my (?:last|previous|earlier) (?:note"
        r"|e-?mail|message)|one last (?:try|time)|last (?:email|note) from me|circling back)\b",
        r"\b(?:je reviens vers vous|je me permets de (?:vous )?relancer|mon (?:dernier|precedent)"
        r" (?:e-?)?mail)\b",
        r"\b(?:mi (?:ultimo|anterior) correo|la mia (?:ultima|precedente) (?:e-?)?mail"
        r"|meine (?:letzte|vorige) (?:e-?)?mail)\b",
    ),
    "a way out": any_of(
        r"\b(?:unsubscribe|opt[- ]out|to be removed|removed? (?:from|me)|remove your|stop receiving"
        r"|not interested|rather not hear|responde baja|no recibir mas|(?:just )?reply (?:stop"
        r"|no|remove)|won't (?:email|write)"
        r" (?:you )?again)\b",
        r"\b(?:desabonner|desinscri\w+|ne plus recevoir|darse de baja|cancelar (?:la )?suscripcion"
        r"|responda baja|disiscri\w+|non ricevere|rispond\w+ cancella|abmelden|abbestellen"
        r"|austragen|keine weiteren)\b",
    ),
    "hurry and buy": any_of(
        r"\b(?:order now|buy now|act now|call now|click here|click below|shop now|join (?:now|today"
        r"|us)|limited time|today only|seats are limited|limited (?:seats|spots|places|stock)|while"
        r" (?:stocks?|supplies) lasts?|order by|book your|offer ends|register (?:now|anyway)"
        r"|order yours|sign up (?:now|today)|save (?:up to )?(?:\d|[$\u20ac\u00a3])|risk[- ]free"
        r"|satisfaction guaranteed|flying off the shelves|everyone is talking about)\b",
        r"\b(?:inscrivez-vous|commandez|jusqu'a epuisement|hasta agotar|registrese|aproveche\w*"
        r"|iscriviti|ordina (?:ora|subito)|approfitt\w+|nur heute|jetzt (?:bestellen|sichern"
        r"|anmelden|registrieren)|solange der vorrat)\b",
    ),
}
# Words that sellers use and buyers don't. One or two prove nothing, several different ones do.
_SALES_WORDS = any_of(
    r"\b(?:discount\w*|deals?|clearance|bargain|sale|shop|browse|catalog(?:ue)?s?|brochure|samples?"
    r"|bulk|wholesale|premium|exclusive|limited|guarantee\w*|trial|bonus|webinar|masterclass"
    r"|training|early bird|free of charge|no obligation|low rates?|rates start|special price"
    r"|upgrade|subscribers?|save|savings?|overpaying|switching|suppliers?|manufacturers?|factory"
    r"|oem|moq|outsourc\w+|freelance\w*|developers?|designers?|redesign\w*|seo|leads|outreach"
    r"|marketing|branding|promotional|followers|traffic|investors?|token|altcoins?|rally|signals"
    r"|funding|capital|bad credit|estimate|adults only|18\+|gummies|capsules?|tablets|supplements?"
    r"|natural|nominat\w+|shortlisted|awards?|summit|speakers?|delegates?|trophy|gala|hire|staffing"
    r"|recruit\w+|candidates|assistants?|businesses like yours|small (?:firms|businesses|companies"
    r"|teams)|firms (?:your size|like yours)|your (?:website|site|business|company|team|office"
    r"|homepage|region|sector|industry)|crm|demo|courses?|certificates|enroll|brokers?"
    r"|electricity|contract renewal|compare|fuel card|mugs|hoodies|logos?|flyers|banners"
    r"|roll-ups|panels|lights|vitamins?|dating|matches|first deposit|new players|18\+|crews"
    r"|investors|valuation|buyers?|dear (?:sir|madam|friend"
    r"|business|purchasing|editor)|new customers|more customers|t&cs)\b",
    r"\b(?:promo\w*|remises?|destockage|soldes|boutique|catalogue|gratuit\w*|offerte?s?|places sont"
    r" limitees|tarifs?|tpe|pme|referencement|formation|webinaire|livraison offerte|j'en profite"
    r"|votre (?:site|entreprise|activite))\b",
    r"\b(?:descuentos?|ofertas?|rebajas?|catalogo|gratis|gratuit[oa]s?|comprar|garantia|envio"
    r"|pymes?|financi\w+|capsulas|galardon|gala|premios?|dossier|su (?:negocio|empresa|firma"
    r"|pagina web)|clientes|propuesta|disenamos|empresario|estimado (?:senor|empresario)"
    r"|fabrica|fabricante|muestras|pedido minimo|tarifa|plazas|liquidez|avales|limpieza"
    r"|proveedor)\b",
    r"\b(?:sconti?|offerte?|catalogo|promozional\w*|spedizione|prezzi|gratuit[aoie]|articoli"
    r"|preventivo|la (?:tua|vostra) attivita|vostr[oa] (?:logo|sito|azienda)|clienti|scopri"
    r"|sfoglia|bozza|piccole imprese|confezioni|linea|solo fino)\b",
    r"\b(?:rabatt\w*|mengenrabatt|angebote?|gratis|kostenlos\w*|zum shop|billiger|gunstig\w*"
    r"|hersteller|direkt vom|festpreis|kurzfristig|bedarf|ihr(?:en?)? (?:betrieb|unternehmen|firma"
    r"|logo)|vermitteln|fachkrafte|kundenanfragen|anfragen|neue kunden|kleine unternehmen"
    r"|webseiten?)\b",
    r"\b(?:up to|jusqu'a|hasta|fino al|bis zu) (?:- ?)?\d+ ?%|- ?\d+ ?%",
    r"\b(?:from|only|just|now|under|des|desde|dai?|ab|partire da) ?[$\u20ac\u00a3] ?\d",
)
# newsletters and shops say how to leave the list
_LEAVE = any_of(
    r"\b(?:unsubscribe|opt[- ]out|desabonner|desinscri\w+|darse de baja|cancelar suscripcion"
    r"|disiscri\w+|abbestellen)\b"
)
# how many different sales words it takes, and how much of the message to look at
_WORDS = 3
_START = 1500
# nobody asks for these, so they don't need to sound like a sale
_ALWAYS_JUNK = ("pills or weight loss", "gambling", "adult content or dating")


class AdvertAnalyzer:
    name = "adverts"

    async def analyze(self, email: Email) -> list[Finding]:
        text, _ = split_quotes(message_text(email))
        topics = [topic for topic, pattern in _JUNK.items() if find_request(pattern, text)]
        signs = [sign for sign, pattern in _SELLING.items() if find_request(pattern, text)]
        words = {m.group(0).lower() for m in _SALES_WORDS.finditer(text[:_START])}
        # "unsubscribe" is in every newsletter, so it can't be half of the proof
        real = [s for s in signs if s != "a way out"]
        sells = len(real) >= 2 or len(words) >= (_WORDS - 1 if signs else _WORDS)
        if (topics and (signs or len(words) > 1)) or sells:
            junk = any(topic in _ALWAYS_JUNK for topic in topics)
            about = f", about {topics[0]}" if topics else ""
            return [
                Finding(
                    signal="spam.advert",
                    points=20 if junk else 15,
                    severity=Severity.LOW,
                    message=f"It looks like unwanted advertising{about}.",
                    evidence={"topics": topics[:5], "signs": signs, "sales_words": len(words)},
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
