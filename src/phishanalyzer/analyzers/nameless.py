"""Code Created by: Eric Bertero

2026-12-29
* nameless.py
* Finds senders that never say who they are, like "Parcel Service" at parcel-redelivery.com.

A real company has a name. Scammers often register an address that only says what they pretend to
do, and write the same words as their name. So this check doesn't depend on the message itself.
"""

from __future__ import annotations

import re

from phishanalyzer.domains import domain_of_address, is_webmail, registrable_domain
from phishanalyzer.models import Email
from phishanalyzer.parsing.text import normalise

# Scammers can't use the real name, so they build a domain out of words like these
PLAIN_WORDS = {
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

# More words that say what a sender does and not who they are. On their own they're too common to
# mean much, so they only count when the whole name and address are made of words like these.
JOB_WORDS = {
    "ablauf", "abo", "abrechnung", "abteilung", "accountcare", "administrator", "ads", "aduana",
    "aduanas", "agency", "agenda", "agent", "aggiornamento", "alarm", "alertas", "allerta",
    "amendes", "anfrage", "annonces", "anrufbeantworter", "antwort", "appel", "archivos",
    "assistance", "assistenza", "atencion", "attente", "audit", "authentication", "authenticator",
    "auto", "autodeposit", "autorite", "award", "awards", "ayuda", "azienda", "aziendale",
    "aziendali", "backup", "beleg", "benachrichtigung", "benefit", "bescheid", "bestellung",
    "bewerbung", "bewertung", "bewertungen", "billetera", "boite", "boletin", "borsa", "bourse",
    "box", "briefing", "bulk", "bulletin", "bureau", "businesses", "bussgeld", "busta", "buyer",
    "buzon", "calendar", "calendario", "calendrier", "campaign", "campus", "capital", "cards",
    "cargo", "carte", "cartella", "cash", "cedolino", "central", "centralita", "centro",
    "certificado", "certificat", "certificate", "certificates", "certificato", "chat", "checkout",
    "citas", "city", "claimant", "cleanup", "cliente", "clienti", "cloudmail", "coin", "coins",
    "collection", "collections", "comercio", "commande", "communication", "communications",
    "compensation", "compliance", "compras", "comprobante", "comptabilite", "compte", "comptes",
    "comunicaciones", "comunicazioni", "condivisione", "condiviso", "conference", "connexion",
    "consegne", "console", "contabile", "contabilidad", "contabilita", "contact", "contacto",
    "contrato", "contratos", "contratti", "contratto", "controle", "convocation", "copy", "corp",
    "corporation", "corriere", "cotizacion", "council", "courier", "courrier", "court", "cpanel",
    "crediti", "credito", "crypto", "cuentas", "curriculum", "customers", "customerservice",
    "data", "datei", "dateien", "day", "deal", "deals", "debt", "departamento", "dept", "desktop",
    "dettagli", "deuda", "devolucion", "devoluciones", "dienst", "dienste", "digitale",
    "digitalen", "direccion", "direction", "director", "directory", "discount", "dispatch",
    "disponibile", "dispositivo", "dispositivos", "dispute", "distribution", "documentation",
    "documenti", "documento", "documentos", "dogana", "domaine", "domaines", "domains",
    "domiciliation", "domini", "dominio", "dominios", "donation", "donations", "donativos",
    "dringend", "due", "echeance", "echeances", "ecommerce", "efax", "einkauf", "einschreiben",
    "eintrag", "electronic", "electronico", "electronique", "elettronica", "empleado", "empleados",
    "empleo", "emploi", "employees", "employment", "empresa", "empresarial", "encargo", "encuesta",
    "encuestas", "energy", "enforcement", "enquiries", "enregistrement", "entreprises",
    "entsperren", "envelopes", "envoi", "errand", "escrow", "evaluation", "event", "events",
    "expediente", "expedition", "expiration", "expiry", "export", "extranet", "facilities",
    "facturacion", "facturation", "factures", "faktura", "fatturazione", "fee", "feedback", "fees",
    "fermo", "fichier", "fichiers", "filing", "filings", "financial", "financing", "finanzas",
    "finanze", "finanzen", "firma", "fiscale", "fiscali", "fisco", "formulaire", "fornitore",
    "fornitori", "fournisseur", "fournisseurs", "fraud", "fund", "funding", "fundraising", "funds",
    "garantie", "gateway", "gebuhr", "gehalt", "gehaltsabrechnung", "geraet", "gesperrt",
    "gestion", "gestione", "gewerbe", "giacenza", "gift", "giftcard", "gifts", "government",
    "grant", "grants", "guest", "hacienda", "handbook", "handler", "heute", "hilfe", "hinweis",
    "holiday", "home", "hotline", "hub", "human", "immediate", "imposta", "imposte", "impots",
    "impuesto", "impuestos", "informacion", "information", "informations", "infos", "ingreso",
    "inkasso", "innovation", "inspection", "inspector", "instant", "insurance", "internal",
    "international", "internet", "intranet", "investment", "investments", "invitacion",
    "invitation", "invitations", "invito", "iscrizione", "jetzt", "job", "jobs", "karte",
    "kontakt", "kontakte", "konten", "kontrolle", "kreditkarte", "kundencenter", "lager", "lavoro",
    "legale", "lieferant", "lieferung", "limited", "links", "list", "live", "lizenz", "loading",
    "locale", "log", "logs", "lohn", "mahnung", "maintenance", "maj", "management", "manager",
    "market", "marketing", "marketplace", "meetings", "members", "membership", "memo", "mensaje",
    "mensajes", "merchant", "messaggi", "messaggio", "mitarbeiter", "mitteilung", "mobil",
    "mobile", "monitor", "monitoring", "multa", "multas", "multe", "nachricht", "nachrichten",
    "national", "negocio", "negocios", "net", "news", "newsletter", "nom", "nota", "notariat",
    "note", "notes", "notificacion", "notificaciones", "notificazione", "notificazioni",
    "notifier", "notify", "nuage", "nube", "numerique", "numero", "numerodetelefono", "nummer",
    "oferta", "ofertas", "offer", "offers", "offerta", "offerte", "offre", "offres", "operations",
    "opinion", "opiniones", "ora", "orden", "ordine", "ordini", "ordnungsamt", "outlet", "pacchi",
    "pacco", "paga", "pagamenti", "paghe", "pagos", "paie", "paketdienst", "pakete", "paquete",
    "paquetes", "partage", "partager", "partners", "password", "passwords", "passwort", "payable",
    "payee", "pec", "pedido", "pedidos", "penalty", "pendiente", "pendientes", "pension", "people",
    "perk", "perks", "personal", "personalabteilung", "personale", "personnel", "phone", "pickup",
    "pin", "plan", "planning", "planung", "plateforme", "platform", "plus", "policies", "poliza",
    "poste", "preise", "premi", "premio", "premium", "press", "prestamo", "pret", "prime", "print",
    "prioridad", "priority", "private", "prix", "prize", "process", "processing", "procurement",
    "prodotti", "producto", "profil", "profile", "program", "programme", "project", "projects",
    "promo", "property", "proteccion", "protect", "protected", "protezione", "provider",
    "providers", "public", "punti", "purchase", "purchasing", "qr", "queue", "quick", "quotation",
    "quotes", "raccomandata", "rapida", "rapide", "rapido", "reader", "recall", "receivable",
    "recensione", "recensioni", "rechnungen", "recht", "reclamaciones", "reclamation", "reclami",
    "recordings", "records", "recouvrement", "recovery", "recruit", "recruiter", "recruiting",
    "recruitment", "recruta", "recrutement", "reembolso", "reembolsos", "referencement",
    "registration", "registre", "registro", "relations", "relief", "rembourse", "remboursement",
    "remboursements", "reminder", "reminders", "remittance", "removal", "renewals",
    "renouvellement", "renovacion", "renovar", "rental", "rentals", "report", "reporting",
    "reports", "reprise", "reputation", "request", "requests", "reschedule", "resenas", "reset",
    "resolution", "resolve", "resource", "resources", "response", "retail", "retards", "retenido",
    "retour", "retrait", "reunion", "revision", "reward", "rh", "richiesta", "rimborsi",
    "rimborso", "risorse", "ritiro", "room", "rota", "routing", "ruckerstattung", "ruckzahlung",
    "rueckerstattung", "rueckzahlung", "safety", "sale", "sales", "sanciones", "schedule",
    "scheduler", "schnell", "schutz", "secured", "securemail", "seguimiento", "seguridad",
    "selection", "selezione", "selfservice", "sender", "servicedesk", "servicio", "servicios",
    "servizi", "servizio", "session", "settlement", "settlements", "shop", "shopping",
    "sicherheits", "signalement", "signatures", "signed", "sistema", "sitio", "smart", "sms",
    "sofort", "software", "solidarite", "solution", "solutions", "soporte", "spende", "spenden",
    "sperre", "sponsor", "sso", "staffing", "steuer", "steuern", "stock", "strafzettel", "studio",
    "subito", "subscription", "subscriptions", "subsidy", "sumup", "supplier", "suppliers",
    "survey", "surveys", "suspension", "systems", "talent", "tarif", "tariff", "task", "tasks",
    "tasse", "taxe", "taxes", "taxpayer", "technical", "technik", "technique", "telefon",
    "telefonanlage", "telefono", "telephone", "termin", "termine", "ticket", "tickets", "today",
    "token", "tool", "tools", "tracciamento", "tracker", "traffic", "trafico", "training",
    "transaction", "transactions", "transferencia", "transferencias", "transit", "transport",
    "travel", "treasury", "tresorerie", "trust", "trusted", "turno", "ufficio", "umane", "umfrage",
    "unit", "upgrade", "urgent", "urgente", "urgenza", "urlaub", "users", "validacion", "validate",
    "validazione", "value", "vehicle", "vendors", "ventas", "verbale", "verbali", "verband",
    "verlaengert", "verlangert", "verlangerung", "vertraege", "vertrag", "vertrage", "verwaltung",
    "verzeichnis", "via", "virements", "virtual", "visa", "vocal", "vocale", "voicebox", "voucher",
    "vouchers", "voz", "wallet", "warehouse", "warenlager", "warning", "warnung", "warranty",
    "wartungs", "webform", "webinar", "webmaster", "webshop", "website", "wichtig", "wire", "work",
    "worker", "workers", "zahlungen", "zeiterfassung", "zentrum", "zoll", "zollamt", "zugestellt",
    "zustell",
}  # fmt: skip
SMALL_WORDS = {
    "24", "247", "24h", "365", "a", "al", "alla", "au", "aux", "canada", "co", "com", "da", "das",
    "de", "dei", "del", "della", "delle", "den", "der", "des", "deutschland", "di", "die", "dla",
    "do", "du", "e", "ein", "el", "en", "espana", "et", "eu", "europa", "europe", "for", "france",
    "fur", "gli", "group", "i", "ihr", "ihre", "il", "im", "in", "inc", "italia", "la", "las",
    "le", "les", "llc", "lo", "los", "ltd", "mi", "mia", "my", "new", "nicht", "no", "noreply",
    "not", "notre", "nouveau", "nouvelle", "nuevo", "nuova", "nuovo", "of", "on", "our", "para",
    "per", "por", "pour", "reply", "sin", "su", "sua", "sur", "the", "to", "tu", "uk", "un", "una",
    "und", "unser", "usa", "vom", "von", "votre", "y", "ya", "your", "zum", "zur",
}  # fmt: skip

_KNOWN = PLAIN_WORDS | JOB_WORDS


def _says_job(word: str) -> bool:
    """True for a word like "parcel" or "refunds", or two of them stuck together."""
    if word in _KNOWN or word.isdigit():
        return True
    # no real word is this long, and trying every way to split it would take ages
    if len(word) > 40:
        return False
    # an s in the middle is how German glues words together
    return any(
        word[:i] in _KNOWN and (word[i:] in _KNOWN or word[i:].removeprefix("s") in _KNOWN)
        for i in range(3, len(word) - 2)
    )


def nameless_words(email: Email) -> list[str] | None:
    """The words, when neither the sender's name nor their address says who they are."""
    if is_webmail(email.from_addr):
        return None
    host = registrable_domain(domain_of_address(email.from_addr) or "") or ""
    # "Parcel Service" at parcel-redelivery.com could be anybody, a real company has a name
    domain = host.split(".")[0].split("-")
    shown = re.findall(r"[a-z0-9]+", normalise(email.from_display or "").lower())
    jobs = [w for w in domain if _says_job(w)]
    if len(domain) < 2 or len(jobs) < 2:
        return None
    if all(w in SMALL_WORDS or _says_job(w) for w in domain + shown):
        return domain[:5]
    return None
