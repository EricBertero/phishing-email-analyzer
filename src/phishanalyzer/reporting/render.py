"""Render a verdict to a self-contained HTML report and (optionally) a PDF."""

from __future__ import annotations

import hashlib
import io
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from phishanalyzer import __version__
from phishanalyzer.domains import domain_of_address, hostname_of_url, registrable_domain
from phishanalyzer.models import Email, Level, Verdict
from phishanalyzer.reporting import fonts
from phishanalyzer.reporting.ai_summary import AiSummary
from phishanalyzer.reporting.redact import defang

MAX_URLS = 25
# Long tracking URLs can't wrap inside PDF table cells; the host is what matters.
MAX_URL_CHARS = 90

_env = Environment(
    loader=PackageLoader("phishanalyzer.reporting", "templates"),
    # Every value may come from an attacker (subject, display name, AI output derived
    # from the email): escape everything.
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)

_LEVEL_LABEL = {
    Level.CLEAN: "CLEAN",
    Level.LOW: "LOW RISK",
    Level.SUSPICIOUS: "SUSPICIOUS",
    Level.HIGH: "HIGH RISK",
    Level.CRITICAL: "CRITICAL",
}


def default_actions(verdict: Verdict) -> list[str]:
    """Rule-based advice, used when there is no AI summary."""
    signals = {f.signal for f in verdict.findings if f.points > 0 or f.force_critical}
    if verdict.level.rank <= Level.LOW.rank:
        return [
            "No action needed. If something about this email feels wrong, verify with the "
            "sender through a channel you already know."
        ]
    actions = ["Do not click links, open attachments or reply to this email."]
    if any(s.startswith("attachments.") for s in signals):
        actions.append(
            "If you opened an attachment, disconnect from the network and run a "
            "full antivirus scan."
        )
    if any("brand" in s or "lookalike" in s or "credential" in s for s in signals):
        actions.append(
            "If you need to check your account, open the company's website or app "
            "yourself instead of using the email."
        )
    actions.append(
        "If you already entered a password, change it now and enable two-factor authentication."
    )
    actions.append("Report the email as phishing in your mail app, then delete it.")
    return actions


def fallback_summary(verdict: Verdict) -> str:
    top = [f.message for f in verdict.findings if f.points > 0 or f.force_critical][:3]
    if not top:
        return "No significant warning signs were found."
    return "Main reasons: " + " ".join(top)


def build_context(
    email: Email,
    verdict: Verdict,
    provider: str,
    provider_id: str,
    ai: AiSummary | None,
    ai_note: str | None,
) -> dict[str, Any]:
    scored = [f for f in verdict.findings if f.points > 0 or f.force_critical]
    info = [f for f in verdict.findings if not (f.points > 0 or f.force_critical)]
    urls = [_shorten(defang(u.url)) for u in email.urls if u.source != "form" and u.url]
    hosts = {hostname_of_url(u.url) for u in email.urls if u.url}
    domains = {
        registrable_domain(h)
        for h in (
            *hosts,
            domain_of_address(email.from_addr),
            domain_of_address(email.reply_to),
            domain_of_address(email.return_path),
            domain_of_address(email.forwarded.from_addr) if email.forwarded else None,
        )
        if h
    }
    return {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__,
        "provider": provider.split(":")[0],
        "provider_id": provider_id,
        "level": verdict.level.value,
        "level_label": _LEVEL_LABEL[verdict.level],
        "score": verdict.score,
        "partial": verdict.partial,
        "subject": email.subject,
        "from_display": email.from_display,
        "from_addr": defang(email.from_addr or ""),
        "forwarded_from": defang(email.forwarded.from_addr or "") if email.forwarded else None,
        "reply_to": defang(email.reply_to) if email.reply_to else None,
        "return_path": defang(email.return_path) if email.return_path else None,
        "to": ", ".join(email.to),
        "sent_at": email.date.strftime("%Y-%m-%d %H:%M %Z").strip() if email.date else None,
        "message_id": email.message_id,
        "sender_ip": email.sender_ip,
        "sender_ip_defanged": defang(email.sender_ip or ""),
        "sender_rdns": email.sender_rdns,
        "ai": ai,
        "ai_note": ai_note,
        "fallback_summary": fallback_summary(verdict),
        "actions": ai.recommended_actions
        if ai and ai.recommended_actions
        else default_actions(verdict),
        "findings": scored,
        "info_findings": [f for f in info if not f.unavailable][:12],
        "ioc_domains": sorted(defang(d) for d in domains if d),
        "urls": urls[:MAX_URLS],
        "urls_truncated": max(0, len(urls) - MAX_URLS),
        "attachments": [
            {
                "filename": a.filename,
                "content_type": a.content_type,
                "size_kb": max(1, round(a.size / 1024)),
                "sha256": a.sha256,
            }
            for a in email.attachments
        ],
        "auth": email.header("Authentication-Results"),
        "hops": email.received[:8],
    }


def _shorten(url: str) -> str:
    return url if len(url) <= MAX_URL_CHARS else url[: MAX_URL_CHARS - 1] + "…"


def render_html(context: dict[str, Any]) -> str:
    return _env.get_template("report.html.j2").render(**context)


SCREEN_FONTS_START = "/* screen-fonts:start */"
SCREEN_FONTS_END = "/* screen-fonts:end */"


def without_screen_fonts(html: str) -> str:
    """Drop the template's web-font block: xhtml2pdf would try to fetch the dashboard's
    /static URLs, which don't exist on disk. The PDF uses Helvetica instead, plus the
    fonts from with_extra_fonts()."""
    start = html.find(SCREEN_FONTS_START)
    end = html.find(SCREEN_FONTS_END)
    if start == -1 or end < start:
        return html
    return html[:start] + html[end + len(SCREEN_FONTS_END) :]


MISSING_LETTERS = (
    '<p class="muted small">Some letters in this email don\'t look right in this PDF, or show '
    "as a question mark. The HTML report shows them correctly.</p>"
)

# How much of one piece of text fits in the PDF. A sender can write a name as long as a book,
# and that would take minutes to draw or not fit on a page.
MAX_PDF_CHARS = 500
MAX_PDF_PARAGRAPH = 2000
CUT = " ... (shortened, the HTML report has all of it)"


def shorten_long_text(html: str) -> str:
    """Cut very long text between two tags. Paragraphs and list items may be longer."""

    def cut(match: re.Match) -> str:
        tag, name, text = match.groups()
        limit = MAX_PDF_PARAGRAPH if name in ("p", "li") else MAX_PDF_CHARS
        if len(text) <= limit:
            return match.group()
        # Don't leave half of something like &amp; at the end
        return tag + re.sub(r"&[^;\s]*$", "", text[:limit]) + CUT

    head, body, rest = html.partition("<body>")
    return head + body + re.sub(r"(<(/?\w+)[^>]*>)([^<]+)", cut, rest)


def with_extra_fonts(html: str) -> tuple[str, list[Path]]:
    """Add the fonts this report needs for letters that Helvetica doesn't have."""
    html, extra_fonts, some_wrong = fonts.prepare(html)
    html = shorten_long_text(html)
    if some_wrong:
        # Email text is escaped, so the first real <h1> is the one from our template
        html = html.replace("<h1>", MISSING_LETTERS + "<h1>", 1)
    paths = []
    if extra_fonts:
        names = []
        css = ""
        for font in extra_fonts:
            name = f"extra-{font.path.stem.lower()}"
            names.append(f'"{name}"')
            for path, weight in ((font.path, "normal"), (font.bold, "bold")):
                if path:
                    paths.append(path)
                    css += f'@font-face {{ font-family: "{name}"; font-weight: {weight}; '
                    css += f'src: url("{path.as_uri()}"); }}\n'
        extra = ", ".join(names)
        # Each letter uses the first font in the list that has it
        css += f"body {{ font-family: Helvetica, {extra}; }}\n"
        css += f".mono {{ font-family: Courier, {extra}; }}\n"
        html = html.replace("</style>", css + "</style>", 1)
    return html, paths


def render_pdf(html: str) -> bytes:
    import logging

    # heavy imports, only when a PDF is wanted
    from xhtml2pdf import pisa
    from xhtml2pdf.config.resources import ResourceAccessPolicy

    # xhtml2pdf warns about every CSS property it can't render (the browser-only ones
    # in the shared template); that is expected and just noise in the CLI.
    logging.getLogger("xhtml2pdf").setLevel(logging.ERROR)

    buffer = io.BytesIO()
    html, paths = with_extra_fonts(without_screen_fonts(html))
    # The report holds text from an attacker, so it may only read our fonts and never go online
    policy = ResourceAccessPolicy(
        allow_remote=False,
        base_dir=None,
        extra_roots=tuple(path.resolve() for path in paths),
        # Give up on a PDF that takes too long. The HTML report is still there.
        max_render_seconds=20,
        max_document_bytes=5_000_000,
    )
    result = pisa.CreatePDF(html, dest=buffer, encoding="utf-8", resource_policy=policy)
    if result.err:
        raise RuntimeError(f"PDF rendering failed ({result.err} errors)")
    return buffer.getvalue()


def report_basename(provider: str, provider_id: str) -> str:
    """Stable, filesystem-safe name, so a regenerated report replaces the old one."""
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", provider_id).strip("_") or "message"
    if len(safe) > 40 or safe != safe.lower():
        # Outlook ids are long, start the same and differ only by case in places, which
        # Windows file names ignore. Cutting one short could overwrite another report.
        safe = hashlib.sha256(provider_id.encode()).hexdigest()[:32]
    name, _, account = provider.partition(":")
    if account:
        name += "-" + hashlib.sha256(account.encode()).hexdigest()[:8]
    return f"{name}-{safe}"


def write_report(
    directory: Path, basename: str, html: str, pdf: bytes | None
) -> tuple[Path, Path | None]:
    directory.mkdir(parents=True, exist_ok=True)
    html_path = directory / f"{basename}.html"
    html_path.write_text(html, encoding="utf-8")
    pdf_path = None
    if pdf is not None:
        pdf_path = directory / f"{basename}.pdf"
        pdf_path.write_bytes(pdf)
    return html_path, pdf_path
