"""Local web dashboard: inbox, scanned emails, sandbox approvals, reports, uploads."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import mimetypes
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from phishanalyzer import __version__
from phishanalyzer.analyzers import Analyzer, offline_analyzers
from phishanalyzer.config import MailboxKind, Settings, is_installed_app
from phishanalyzer.errors import describe_error
from phishanalyzer.intel.credits import CREDITS
from phishanalyzer.models import Email, Level, Verdict
from phishanalyzer.parsing import is_email, parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.providers import AuthRequired, MessageGone, ProviderError
from phishanalyzer.reporting.reporter import Reporter
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import JobStatus, ScannedEmail, Store
from phishanalyzer.storage.db import fingerprint
from phishanalyzer.updates import DOWNLOAD_PAGE, UpdateCheck
from phishanalyzer.web.explain import clean, explain
from phishanalyzer.web.inbox import TABS, build_inbox, is_out, make_item
from phishanalyzer.web.security import (
    REPORT_CSP,
    LocalOnlyMiddleware,
    csrf_ok,
    new_csrf_token,
)
from phishanalyzer.web.sender_checks import sender_checks
from phishanalyzer.web.setup import MailboxSetup, save_choices

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
# Windows' registry often lacks woff2, so the bundled Geist fonts would go out as
# application/octet-stream. Register the proper type once.
mimetypes.add_type("font/woff2", ".woff2")
PAGE_SIZE = 50
# The verdict filters on the All emails page
SHOW_KINDS = ("danger", "careful", "unchecked", "fine")
MAX_UPLOAD_BYTES = 25 * 1024 * 1024

# Notices are chosen from this fixed set by key; free text from the URL is never shown.
NOTICES = {
    "watching": ("ok", "Checking your latest emails now. Reload this page in a minute."),
    "saved": ("ok", "Saved."),
    "not-saved": ("error", "That couldn't be saved. Try again."),
    "restored": ("ok", "It's back in your inbox. Be careful with it."),
    "moved-out": ("ok", "It's out of your inbox. You can put it back from Moved out."),
    "done": ("ok", "Done. It's off your list."),
    "trusted": ("ok", "You trust this sender now."),
    "blocked": ("ok", "Blocked. New emails from this sender go straight to Moved out."),
    "blocked-dry-run": ("info", "Blocked, but the app is in test mode and doesn't move emails."),
    "blocked-later": ("ok", "Blocked. This starts working once your mailbox is connected."),
    "blocked-not-moved": ("error", "Blocked, but we couldn't move this email out. Try again."),
    "no-rule": ("ok", "The rule is gone. Emails we already moved stay where they are."),
    "bad-address": ("error", "That doesn't look like an email address."),
    "dry-run": ("info", "The app is in test mode, so it doesn't move emails."),
    "marked": ("ok", "Thanks, we've saved your answer."),
    "changed": ("error", "The result changed while you were looking. Read it again first."),
    "marked-not-moved": ("error", "Saved, but we couldn't move it back to your inbox."),
    "marked-not-out": ("error", "Saved, but we couldn't move it out of your inbox."),
    "rescanned": ("ok", "The email was analysed again."),
    "reported": ("ok", "The report was written."),
    "no-report": ("error", "The result is saved, but the report couldn't be written."),
    "uploads-off": ("info", "Attachment scanning is turned off, so nothing can be sent."),
    "approved": ("ok", "Approved. If it isn't sent in a few minutes, restart the app."),
    "rejected": ("ok", "Upload declined."),
    "none": ("info", "Nothing was waiting for approval."),
    "unchecked": ("error", "This email still couldn't be checked. Don't trust it yet."),
    "gone": ("error", "The message no longer exists in the mailbox."),
    "mailbox": ("error", "The mailbox could not be reached. Try again later."),
    "auth": ("error", "We lost access to your mailbox. Close the app, open it and sign in again."),
    "no-mailbox": ("error", "This email's mailbox isn't connected right now."),
    "no-raw": ("error", "Uploaded files are not kept, so they can't be re-analysed."),
    "bad-csrf": ("error", "The form expired. Reload the page and try again."),
}

# One normal email address, without spaces or a second @
ADDRESS = re.compile(r"[^\s@<>,;]{1,64}@[^\s@<>,;]+\.[^\s@<>,;]{2,63}")

LEVEL_LABELS = {
    Level.CLEAN.value: "Clean",
    Level.LOW.value: "Low",
    Level.SUSPICIOUS.value: "Suspicious",
    Level.HIGH.value: "High",
    Level.CRITICAL.value: "Critical",
}


def is_address(text: str | None) -> bool:
    """True for one whole email address of a normal length."""
    return bool(text) and len(text) <= 320 and ADDRESS.fullmatch(text) is not None


@dataclass
class Services:
    settings: Settings
    store: Store
    upload_analyzers: list[Analyzer]
    reporter: Reporter | None = None
    # Present when the dashboard runs inside `phish run` (or `serve` with mailbox access).
    scanner: Scanner | None = None
    csrf_token: str = ""
    # Present when nobody is signed in yet, so the dashboard can do the sign-in
    setup: MailboxSetup | None = None
    # True only while something is really checking new mail
    watching: bool = False

    def __post_init__(self) -> None:
        self.csrf_token = self.csrf_token or new_csrf_token()


def _ago(value: datetime | None) -> str:
    if value is None:
        return ""
    value = value if value.tzinfo else value.replace(tzinfo=UTC)
    seconds = (datetime.now(UTC) - value).total_seconds()
    if seconds < 90:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 7 * 86400:
        return f"{int(seconds // 86400)} d ago"
    return value.strftime("%d %b %Y")


def _stamp(value: datetime | None) -> str:
    if value is None:
        return ""
    value = value if value.tzinfo else value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _filesize(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.0f} KB"
    return f"{size / 1024 / 1024:.1f} MB"


def _asset_version() -> str:
    """Content hash of the static files: browsers refetch them exactly when they change."""
    digest = hashlib.sha256()
    for path in sorted((HERE / "static").rglob("*")):
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()[:10]


def create_app(services: Services) -> FastAPI:
    app = FastAPI(title="Phishing Email Analyzer", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(LocalOnlyMiddleware)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["ago"] = _ago
    templates.env.filters["stamp"] = _stamp
    templates.env.filters["filesize"] = _filesize
    templates.env.filters["clean"] = clean
    templates.env.globals.update(
        version=__version__,
        asset_version=_asset_version(),
        level_labels=LEVEL_LABELS,
        levels=[lv.value for lv in Level],
    )
    store = services.store
    # from the source code, git does the updating
    updates = UpdateCheck() if is_installed_app() and services.settings.check_updates else None
    if updates:
        updates.newest()  # ask now, so the answer is there when the inbox opens
    if services.setup is not None:
        # if watching stops, forget the scanner so the pages stop saying "Watching"
        def stopped() -> None:
            services.scanner, services.watching = None, False

        services.setup.on_stopped = stopped
        # from the sign-in on, hide what an earlier account left behind
        services.setup.on_signed_in = store.set_current_mailbox
        if services.setup.state == "signed_in":
            store.set_current_mailbox(services.setup.provider.mailbox())

    def page(request: Request, name: str, **context) -> HTMLResponse:
        notice = NOTICES.get(request.query_params.get("notice", ""))
        return templates.TemplateResponse(
            request,
            name,
            {
                "csrf": services.csrf_token,
                "notice": notice,
                "has_mailbox": services.scanner is not None,
                "mailbox_name": services.scanner.provider.name.title() if services.scanner else "",
                "awaiting": store.count_jobs(JobStatus.AWAITING_APPROVAL, shown_mailbox()),
                **context,
            },
        )

    def back(path: str, notice: str) -> RedirectResponse:
        return RedirectResponse(f"{path}?{urlencode({'notice': notice})}", status_code=303)

    def shown_mailbox() -> str | None:
        """Only this mailbox's emails are shown, so changing the account doesn't mix them.

        Without a sign-in it's the last one that had one. None before the first one.
        """
        return services.scanner.mailbox if services.scanner else store.current_mailbox()

    def is_shown(provider: str) -> bool:
        return shown_mailbox() in (None, provider) or provider == "upload"

    def find_email(row_id: int) -> ScannedEmail:
        row = store.get_row_by_id(row_id)
        if row is None or not is_shown(row.provider):
            raise HTTPException(404, "No such email")
        return row

    def upload_mode() -> str:
        # the installed app has no scanner, so it must not offer to send a file
        return "never" if is_installed_app() else services.settings.sandbox_upload.value

    def check_csrf(token: str | None) -> bool:
        return csrf_ok(services.csrf_token, token)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/", response_class=HTMLResponse)
    def inbox(request: Request, show: str = "look", id: int | None = None, p: int = 1):
        # A brand new install has nothing to show, so start with the setup screen
        first_run = services.setup is not None and services.scanner is None
        if first_run and store.search(None, None, offset=0, limit=1)[1] == 0:
            return RedirectResponse("/setup", status_code=303)
        show = show if show in TABS else "look"  # anything else shows the normal list
        box = build_inbox(store, show, min(max(1, p), 100_000), shown_mailbox())
        # the picked email, or else the first one on the list
        picked = store.get_row_by_id(id) if id and 0 < id < 2**63 else None
        if picked is not None and not is_shown(picked.provider):
            picked = None  # it's from another account
        row = picked or (box.rows[0] if box.rows else None)
        return page(
            request,
            "inbox.html",
            nav="home",
            box=box,
            show=show,
            row=row,
            # on a phone a picked email takes the place of the list
            picked=picked is not None,
            item=make_item(row) if row else None,
            seen=fingerprint(row) if row else "",
            out=row is not None and is_out(row),
            rule=store.sender_rule(row.provider, row.from_addr) if row else None,
            can_move=row is not None and can_move(row),
            can_restore=row is not None and can_restore(row),
            can_trust=row is not None and can_trust(row),
            can_block=row is not None and can_block(row),
            checked_at=store.last_checked(shown_mailbox()),
            new_version=updates.newest() if updates else None,
            download_page=DOWNLOAD_PAGE,
            # Show a way back to setup if the mailbox isn't connected
            needs_setup=first_run,
            watching=services.watching,
            # Only ask about the scanner when scanning is turned on
            scan_allowed=upload_mode() != "never",
            has_scans=bool(store.jobs(limit=1, mailbox=shown_mailbox())),
        )

    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request):
        # Nothing to set up if the app already started with a mailbox
        if services.setup is None:
            return RedirectResponse("/", status_code=303)
        return page(request, "setup.html", nav="home", setup=services.setup)

    @app.post("/setup/sign-in")
    def setup_sign_in(mailbox: Annotated[str, Form()], csrf: Annotated[str | None, Form()] = None):
        if not check_csrf(csrf):
            return back("/setup", "bad-csrf")
        if services.setup is None or mailbox not in [kind.value for kind in MailboxKind]:
            raise HTTPException(400, "Unknown mailbox")
        services.setup.sign_in(MailboxKind(mailbox))
        return RedirectResponse("/setup", status_code=303)

    @app.post("/setup/start")
    async def setup_start(
        dangerous: Annotated[str, Form()], csrf: Annotated[str | None, Form()] = None
    ):
        if not check_csrf(csrf):
            return back("/setup", "bad-csrf")
        if services.setup is None:
            raise HTTPException(400, "Nothing to set up")
        try:
            scanner = await services.setup.start_watching(quarantine=dangerous == "move")
        except (ProviderError, OSError):
            log.exception("Could not start watching")
            return back("/setup", "mailbox")
        if scanner is None:
            return RedirectResponse("/setup", status_code=303)
        services.scanner, services.watching = scanner, True
        return back("/", "watching")

    def setting_up() -> bool:
        # saving settings halfway through setup would skip the "Start checking" step
        return services.setup is not None and services.setup.state != "watching"

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        if setting_up():
            return RedirectResponse("/setup", status_code=303)
        return page(
            request,
            "settings.html",
            nav="settings",
            quarantine=services.settings.quarantine_critical,
            watching=services.watching,
        )

    @app.post("/settings")
    def settings_save(
        dangerous: Annotated[str, Form()], csrf: Annotated[str | None, Form()] = None
    ):
        if not check_csrf(csrf):
            return back("/settings", "bad-csrf")
        if dangerous not in ("move", "label"):
            raise HTTPException(400, "Unknown choice")
        if setting_up():
            return RedirectResponse("/setup", status_code=303)
        before = services.settings.quarantine_critical
        # the checker reads this same object, so it takes effect right away
        services.settings.quarantine_critical = dangerous == "move"
        try:
            save_choices(services.settings)
        except OSError:
            # don't pretend it changed if it would be forgotten at the next start
            services.settings.quarantine_critical = before
            return back("/settings", "not-saved")
        return back("/settings", "saved")

    @app.get("/emails", response_class=HTMLResponse)
    def emails(request: Request, show: str = "", q: str | None = None, p: int = 1):
        # Anything that isn't a known verdict means "show all"
        show = show if show in SHOW_KINDS else ""
        # Keep huge numbers and very long searches from crashing the database
        p = min(max(1, p), 100_000)
        q = q[:200] if q else q
        start = (p - 1) * PAGE_SIZE
        rows, total = store.search(
            None,
            q,
            offset=start,
            limit=PAGE_SIZE,
            mailbox=shown_mailbox(),
            result=show or None,
        )
        items = [make_item(row) for row in rows]
        pages = max(1, -(-total // PAGE_SIZE))

        def link(**changes) -> str:
            params = {"show": show, "q": q or None, "p": p}
            params.update(changes)
            # Leave out empty values and page 1, to keep the address short
            return "/emails?" + urlencode(
                {k: v for k, v in params.items() if v not in (None, "", 1)}
            )

        return page(
            request,
            "emails.html",
            nav="emails",
            items=items,
            total=total,
            show=show,
            q=q or "",
            p=p,
            pages=pages,
            link=link,
        )

    @app.get("/emails/{row_id}", response_class=HTMLResponse)
    def email_detail(request: Request, row_id: int):
        row = find_email(row_id)
        scored = [f for f in row.findings if f.get("points", 0) > 0 or f.get("force_critical")]
        # the raw sender results have their own card, so leave them out of this list
        other = [f for f in row.findings if f not in scored and f.get("signal") != "auth.checks"]
        return page(
            request,
            "email.html",
            nav="emails",
            row=row,
            subject=clean(row.subject),
            sender=clean(row.from_display),
            address=clean(row.from_addr, keep_end=True),
            x=explain(row),
            seen=fingerprint(row),
            auth_checks=sender_checks(row.findings),
            scan_allowed=upload_mode() != "never",
            scored=scored,
            other=other,
            report=store.get_report(row.provider, row.provider_id),
            jobs=store.jobs_for_message(row.provider, row.provider_id),
            can_rescan=services.scanner is not None and row.provider == services.scanner.mailbox,
            can_restore=can_restore(row),
        )

    async def save_report(provider: str, email: Email, verdict: Verdict) -> bool:
        """False when the report couldn't be written. The verdict is already saved by then."""
        assert services.reporter
        try:
            await services.reporter.report(provider, email, verdict)
        except Exception as exc:
            log.error("Failed to write a report: %s", describe_error(exc))
            return False
        return True

    async def _reanalyse(row_id: int, write_report: bool) -> str:
        row = find_email(row_id)
        if row.provider == "upload":
            return "no-raw"
        scanner = services.scanner
        if scanner is None or row.provider != scanner.mailbox:
            return "no-mailbox"
        try:
            if write_report and services.reporter:
                # Same as `phish report`: re-analyse once, store, report whatever the level.
                raw = await asyncio.to_thread(scanner.provider.get_raw, row.provider_id)
                try:
                    email = parse_message(raw, provider_id=row.provider_id)
                    verdict = await analyze_email(email, services.settings, scanner.analyzers)
                    row = store.save_result(row.provider, email, verdict)
                    verdict = row.verdict()  # can be the earlier one, if this check was incomplete
                except Exception as exc:
                    error = describe_error(exc)
                    store.save_error(row.provider, row.provider_id, error, row.rechecks)
                    return "unchecked"
                if not await save_report(row.provider, email, verdict):
                    return "no-report"
            else:
                # Starts the count of automatic rechecks again, because the user asked for this one
                scanned = await scanner.scan_message(row.provider_id)
                if scanned.error:
                    return "unchecked"
        except MessageGone:
            return "gone"
        except AuthRequired:
            return "auth"
        except ProviderError:
            return "mailbox"
        return "reported" if write_report else "rescanned"

    def can_restore(row) -> bool:
        # only emails we really moved, in the mailbox we're connected to now
        scanner = services.scanner
        return bool(
            scanner
            and row.provider == scanner.mailbox
            and is_out(row)
            and not services.settings.dry_run
        )

    def can_move(row) -> bool:
        # the same, but for emails that are still in the inbox
        scanner = services.scanner
        return bool(
            scanner
            and row.provider == scanner.mailbox
            and not is_out(row)
            and not services.settings.dry_run
        )

    def has_sign(row: ScannedEmail, signal: str) -> bool:
        return any(f.get("signal") == signal for f in row.findings or [])

    def can_trust(row: ScannedEmail) -> bool:
        # only when the address is proven real, because anyone can type somebody's address
        return (
            row.provider != "upload"
            and is_address(row.from_addr)
            and explain(row).kind == "fine"
            and has_sign(row, "auth.dmarc_pass")
            # with two From lines we can't know which of them passed
            and not has_sign(row, "headers.unclear_sender")
        )

    def can_block(row: ScannedEmail) -> bool:
        # a forged address belongs to a real person, and blocking it would only hurt them
        return (
            row.provider != "upload"
            and is_address(row.from_addr)
            and row.marked != "safe"
            and not has_sign(row, "auth.dmarc_fail")
        )

    def after(row_id: int, tab: str | None, notice: str) -> RedirectResponse:
        """Go back to the page the button was on."""
        if tab not in TABS:
            return back(f"/emails/{row_id}", notice)
        query = {"show": tab, "notice": notice}
        # keep the email open if something went wrong, or if it's still on the list
        if NOTICES[notice][0] != "ok" or tab == "all":
            query["id"] = str(row_id)
        return RedirectResponse(f"/?{urlencode(query)}", status_code=303)

    def saved_rule(rule: str) -> str:
        """The notice for a new rule. It must not promise a move that can't happen now."""
        if rule == "blocked" and services.settings.dry_run:
            return "blocked-dry-run"
        if rule == "blocked" and services.scanner is None:
            return "blocked-later"
        return rule

    async def take_out(scanner: Scanner, row: ScannedEmail) -> str | None:
        """Move one email out of the inbox. Call it while holding `moving`.

        Returns the notice that says what went wrong, or None when it worked.
        """
        try:
            await asyncio.to_thread(scanner.provider.move_out, row.provider_id)
        except MessageGone:
            return "gone"
        except AuthRequired:
            return "auth"
        except ProviderError:
            return "mailbox"
        return None

    @app.post("/emails/{row_id}/move-out")
    async def move_out(
        row_id: int,
        csrf: Annotated[str | None, Form()] = None,
        tab: Annotated[str | None, Form()] = None,
    ):
        if not check_csrf(csrf):
            return after(row_id, tab, "bad-csrf")
        find_email(row_id)
        scanner = services.scanner
        if scanner is None:
            return after(row_id, tab, "no-mailbox")
        if services.settings.dry_run:
            return after(row_id, tab, "dry-run")
        # one move at a time, same as for moving it back
        async with scanner.moving:
            row = find_email(row_id)  # it may have moved while we waited
            if is_out(row):
                # the checker moved it first, but now it's also what the person wants
                if row.provider == scanner.mailbox:
                    store.mark_moved_out(row_id)
                return after(row_id, tab, "moved-out")
            if not can_move(row):
                return after(row_id, tab, "no-mailbox")
            problem = await take_out(scanner, row)
            if problem:
                return after(row_id, tab, problem)
            store.mark_moved_out(row_id)
        return after(row_id, tab, "moved-out")

    @app.post("/emails/{row_id}/done")
    async def done(
        row_id: int,
        csrf: Annotated[str | None, Form()] = None,
        tab: Annotated[str | None, Form()] = None,
        seen: Annotated[str | None, Form(max_length=4000)] = None,
    ):
        if not check_csrf(csrf):
            return after(row_id, tab, "bad-csrf")
        find_email(row_id)
        # async, so the checker can't save a new verdict in the middle of this
        # a verdict that changed since is one they haven't read yet
        saved = store.mark_handled(row_id, seen or "")
        return after(row_id, tab, "done" if saved else "changed")

    @app.post("/emails/{row_id}/sender")
    async def email_sender(
        row_id: int,
        rule: Annotated[str, Form()],
        csrf: Annotated[str | None, Form()] = None,
        tab: Annotated[str | None, Form()] = None,
    ):
        """Trust or block the person who sent this email."""
        if not check_csrf(csrf):
            return after(row_id, tab, "bad-csrf")
        row = find_email(row_id)
        allowed = {"trusted": can_trust(row), "blocked": can_block(row)}
        if rule not in allowed:
            raise HTTPException(400, "Unknown rule")
        if not allowed[rule]:  # the button was there, so a new check must have found something
            return after(row_id, tab, "changed")
        scanner = services.scanner
        if rule == "trusted" or scanner is None or row.provider != scanner.mailbox:
            store.set_sender_rule(row.provider, row.from_addr or "", rule)
            return after(row_id, tab, saved_rule(rule))
        # one lock for both steps, so the checker sees the rule and the move together
        async with scanner.moving:
            store.set_sender_rule(row.provider, row.from_addr or "", rule)
            row = find_email(row_id)  # it may have moved while we waited
            out = is_out(row)  # the checker may have moved it out before
            if can_move(row):
                if await take_out(scanner, row):
                    return after(row_id, tab, "blocked-not-moved")
                out = True
            if out:
                store.mark_moved_out(row_id)
        return after(row_id, tab, saved_rule("blocked"))

    @app.post("/senders")
    def save_sender(
        address: Annotated[str, Form(max_length=1000)],
        rule: Annotated[str, Form()],
        csrf: Annotated[str | None, Form()] = None,
    ):
        """Add or remove a rule on the My senders list."""

        def answer(notice: str) -> RedirectResponse:
            return RedirectResponse(f"/?show=senders&notice={notice}", status_code=303)

        if not check_csrf(csrf):
            return answer("bad-csrf")
        if rule not in ("trusted", "blocked", "none"):
            raise HTTPException(400, "Unknown rule")
        mailbox = shown_mailbox()
        if mailbox is None:
            return answer("no-mailbox")
        address = address.strip()
        # a rule is always for one address, never for a whole company like "@example.com"
        if rule != "none" and not is_address(address):
            return answer("bad-address")
        store.set_sender_rule(mailbox, address, None if rule == "none" else rule)
        return answer("no-rule" if rule == "none" else saved_rule(rule))

    @app.post("/emails/{row_id}/restore")
    async def restore(
        row_id: int,
        csrf: Annotated[str | None, Form()] = None,
        tab: Annotated[str | None, Form()] = None,
    ):
        if not check_csrf(csrf):
            return after(row_id, tab, "bad-csrf")
        row = find_email(row_id)
        scanner = services.scanner
        if scanner is None:
            return after(row_id, tab, "no-mailbox")
        # one move at a time, so the checker can't move it out while we bring it back
        async with scanner.moving:
            # read it again, another click may have finished while we waited
            row = store.get_row_by_id(row_id)
            # a second click after it worked is not an error
            if row.restored:
                return after(row_id, tab, "restored")
            if not can_restore(row):
                return after(row_id, tab, "no-mailbox")
            try:
                await asyncio.to_thread(scanner.provider.restore, row.provider_id)
            except MessageGone:
                return after(row_id, tab, "gone")
            except AuthRequired:
                return after(row_id, tab, "auth")
            except ProviderError:
                return after(row_id, tab, "mailbox")
            # only mark it once it really moved, so a failure keeps the button
            store.mark_restored(row_id)
        return after(row_id, tab, "restored")

    @app.post("/emails/{row_id}/mark")
    async def mark_email(
        row_id: int,
        mark: Annotated[str, Form()],
        csrf: Annotated[str | None, Form()] = None,
        seen: Annotated[str | None, Form(max_length=4000)] = None,
        tab: Annotated[str | None, Form()] = None,
        move: Annotated[bool, Form()] = False,
    ):
        if not check_csrf(csrf):
            return after(row_id, tab, "bad-csrf")
        if mark not in ("safe", "phishing", "none"):
            raise HTTPException(400, "Unknown choice")
        row = find_email(row_id)
        # an email we couldn't check has no verdict to correct
        if row.level is None:
            raise HTTPException(400, "Nothing to correct")
        choice = None if mark == "none" else mark
        # taking an answer back is always fine, a new answer has to match what they saw
        saw = None if choice is None else seen or ""
        scanner = services.scanner
        # uploads and other mailboxes have nothing in the mailbox for us to change
        if scanner is None or row.provider != scanner.mailbox:
            saved = store.set_mark(row_id, choice, saw)
            return after(row_id, tab, "marked" if saved else "changed")
        # one lock for all of it, so the checker can't move the email in between
        async with scanner.moving:
            if not store.set_mark(row_id, choice, saw):
                return after(row_id, tab, "changed")
            try:
                moved = await scanner.follow_mark(store.get_row_by_id(row_id))
            except AuthRequired:
                return after(row_id, tab, "auth")
            # "This is a scam" also takes it out of the inbox, whatever the settings say
            row = find_email(row_id)
            if move and choice == "phishing" and can_move(row):
                if await take_out(scanner, row):
                    return after(row_id, tab, "marked-not-out")
                # not "moved out by hand", so taking the answer back also brings it back
                store.mark_quarantined(row_id)
        return after(row_id, tab, "marked" if moved else "marked-not-moved")

    @app.post("/emails/{row_id}/rescan")
    async def rescan(row_id: int, csrf: Annotated[str | None, Form()] = None):
        if not check_csrf(csrf):
            return back(f"/emails/{row_id}", "bad-csrf")
        return back(f"/emails/{row_id}", await _reanalyse(row_id, write_report=False))

    @app.post("/emails/{row_id}/report")
    async def make_report(row_id: int, csrf: Annotated[str | None, Form()] = None):
        if not check_csrf(csrf):
            return back(f"/emails/{row_id}", "bad-csrf")
        return back(f"/emails/{row_id}", await _reanalyse(row_id, write_report=True))

    @app.get("/lists", response_class=HTMLResponse)
    def lists(request: Request):
        # the credits and licenses of the lists have to be readable inside the app
        return page(request, "lists.html", nav="lists", credits=CREDITS)

    @app.get("/sandbox", response_class=HTMLResponse)
    def sandbox(request: Request, show: str = "open"):
        statuses = (
            None
            if show == "all"
            else (JobStatus.AWAITING_APPROVAL, JobStatus.PENDING, JobStatus.SUBMITTED)
        )
        jobs = store.jobs(statuses=statuses, limit=200, mailbox=shown_mailbox())
        rows = {(j.provider, j.provider_id): store.get_row(j.provider, j.provider_id) for j in jobs}
        return page(
            request,
            "sandbox.html",
            nav="sandbox",
            jobs=list(reversed(jobs)),
            rows=rows,
            show=show,
            upload_mode=upload_mode(),
            installed_app=is_installed_app(),
        )

    @app.post("/sandbox/decide")
    def decide(
        action: Annotated[str, Form()],
        csrf: Annotated[str | None, Form()] = None,
        job_id: Annotated[int | None, Form()] = None,
        next_path: Annotated[str, Form(alias="next")] = "/sandbox",
    ):
        target = next_path if next_path.startswith("/") and not next_path.startswith("//") else "/"
        if not check_csrf(csrf):
            return back(target, "bad-csrf")
        if action not in ("approve", "reject"):
            raise HTTPException(400, "Unknown action")
        # hiding the button isn't enough, an old open page could still send this
        if action == "approve" and upload_mode() == "never":
            return back(target, "uploads-off")
        count = store.decide_jobs(
            action == "approve", None if job_id is None else [job_id], shown_mailbox()
        )
        if count == 0:
            return back(target, "none")
        return back(target, "approved" if action == "approve" else "rejected")

    @app.get("/upload", response_class=HTMLResponse)
    def upload_form(request: Request):
        return page(
            request,
            "upload.html",
            nav="upload",
            intel_enabled=len(services.upload_analyzers)
            > len(offline_analyzers(services.settings)),
            error=None,
        )

    @app.post("/upload", response_class=HTMLResponse)
    async def upload(
        request: Request,
        file: Annotated[UploadFile, File()],
        csrf: Annotated[str | None, Form()] = None,
        offline: Annotated[bool, Form()] = False,
        report: Annotated[bool, Form()] = False,
    ):
        def fail(message: str, status: int = 400) -> HTMLResponse:
            response = page(request, "upload.html", nav="upload", intel_enabled=True, error=message)
            response.status_code = status
            return response

        if not check_csrf(csrf):
            return fail("The form expired. Reload the page and try again.", 403)
        raw = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            return fail("That file is larger than 25 MB.", 413)
        if not raw.strip():
            return fail("That file is empty.")
        provider_id = hashlib.sha256(raw).hexdigest()[:16]
        email = None
        try:
            email = parse_message(raw, provider_id=provider_id)
            if not is_email(email):
                return fail("That doesn't look like an email (.eml) file.")
            analyzers = (
                offline_analyzers(services.settings) if offline else services.upload_analyzers
            )
            verdict = await analyze_email(email, services.settings, analyzers)
            # A local check leaves out the online ones, so it can't clear an earlier warning
            row = store.save_result("upload", email, verdict, incomplete=offline)
        except Exception as exc:
            # Same as for the mailbox: save it as not checked, and never show it as safe
            error = describe_error(exc)
            log.error("Failed to analyse an uploaded file: %s", error)
            row = store.save_error("upload", provider_id, error, email=email)
            return RedirectResponse(f"/emails/{row.id}", status_code=303)
        if report and services.reporter and not await save_report("upload", email, row.verdict()):
            return back(f"/emails/{row.id}", "no-report")
        return RedirectResponse(f"/emails/{row.id}", status_code=303)

    def _report_file(report_id: int, pdf: bool) -> Path:
        report = store.get_report_by_id(report_id)
        if report and not is_shown(report.provider):
            report = None
        raw_path = (report.pdf_path if pdf else report.html_path) if report else None
        if not raw_path:
            raise HTTPException(404, "No such report")
        path = Path(raw_path).resolve()
        reports_dir = services.settings.paths.reports.resolve()
        if not path.is_relative_to(reports_dir) or not path.is_file():
            raise HTTPException(404, "Report file not found")
        return path

    @app.get("/reports/{report_id}")
    def report_html(report_id: int) -> Response:
        path = _report_file(report_id, pdf=False)
        return FileResponse(
            path, media_type="text/html", headers={"Content-Security-Policy": REPORT_CSP}
        )

    @app.get("/reports/{report_id}/pdf")
    def report_pdf(report_id: int) -> Response:
        path = _report_file(report_id, pdf=True)
        return FileResponse(
            path,
            media_type="application/pdf",
            headers={"Content-Disposition": f'inline; filename="{path.name}"'},
        )

    return app
