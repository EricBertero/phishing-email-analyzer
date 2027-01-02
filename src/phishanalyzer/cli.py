"""Command-line entry point: `phish ...`."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.text import Text

from phishanalyzer import __version__, notify
from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.cleanup import delete_everything, saved_places
from phishanalyzer.config import Settings
from phishanalyzer.config import load_settings as read_settings
from phishanalyzer.errors import describe_error
from phishanalyzer.intel import Intel
from phishanalyzer.models import Email, Kind, Level, Verdict
from phishanalyzer.parsing import is_email, parse_file, parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.providers import (
    AuthRequired,
    MailProvider,
    MessageGone,
    ProviderError,
    connect,
)
from phishanalyzer.reporting.ai_summary import Summarizer
from phishanalyzer.reporting.reporter import Reporter
from phishanalyzer.sandbox_worker import SandboxWorker
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import ACTIVE_JOB_STATUSES, JobStatus, Store
from phishanalyzer.web.explain import clean
from phishanalyzer.web.setup import is_half_done, load_choices, was_set_up

app = typer.Typer(help="Phishing Email Analyzer", no_args_is_help=True)

ConfigOption = Annotated[
    Path | None, typer.Option("--config", "-c", help="Path to config.yaml", exists=True)
]


def _version(value: bool) -> None:
    if value:
        typer.echo(f"phishanalyzer {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version")
    ] = False,
) -> None:
    """Phishing Email Analyzer."""
    # Email subjects are full of emoji and exotic characters; a Windows console or a
    # pipe with a legacy code page must print '?' for them, never crash.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


_LEVEL_STYLE = {
    Level.CLEAN: "green",
    Level.LOW: "cyan",
    Level.SUSPICIOUS: "yellow",
    Level.HIGH: "red",
    Level.CRITICAL: "bold white on red",
}
_KIND_WORDS = {
    Kind.PHISHING: "likely phishing",
    Kind.SPAM: "likely spam",
    Kind.UNSURE: "could be spam or phishing",
}


def _plain(text: str | None, style: str = "", limit: int = 1000) -> Text:
    """Text from an email, shown as plain text.

    Rich reads things like [red] in a normal string as formatting, and a terminal follows
    hidden control characters. An email must not be able to use either.
    """
    return Text(clean(text or "", limit=limit), style=style)


def _ending(text: str | None) -> Text:
    """For the lists: the end of a long address or file name, which is the part that matters."""
    return Text(clean(text or "", keep_end=True, limit=100))


@app.command("scan-eml")
def scan_eml(
    files: Annotated[
        list[Path], typer.Argument(help=".eml files to analyse", exists=True, dir_okay=False)
    ],
    config_path: ConfigOption = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print verdicts as JSON")] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Also show passed/informational checks")
    ] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Skip threat-intel lookups and AI summaries: nothing leaves this machine",
        ),
    ] = False,
    report: Annotated[
        bool,
        typer.Option("--report", help="Also write an HTML/PDF report for each file"),
    ] = False,
) -> None:
    """Analyse local .eml files and print the score breakdown.

    Configured threat-intel services are queried with the email's indicators (URLs,
    domains, IPs, attachment hashes) unless --offline is given. With --report, the AI
    summary (if configured) receives the findings and a short redacted excerpt.
    """
    settings = load_settings(config_path)
    load_choices(settings)  # the names added on the Settings page count here too
    console = Console()
    results = asyncio.run(_scan_files(files, settings, offline, report))

    if as_json:
        payload = [
            {
                "file": str(path),
                "subject": email.subject,
                "from": email.from_addr,
                # likely phishing or spam, or null when the email looks fine
                "kind": verdict.kind,
                **verdict.model_dump(mode="json"),
                **({"report_error": error} if error else {}),
            }
            if email and verdict
            else {"file": str(path), "error": error}
            for path, email, verdict, error in results
        ]
        # Anything unusual is written like \\u202e here, so it can't control the terminal either
        typer.echo(json.dumps(payload, indent=2))
    else:
        for path, email, verdict, error in results:
            console.rule(_plain(path.name, "bold"))
            if email and verdict:
                _show_result(console, email, verdict, verbose)
                if error:
                    console.print(Text(f"The report couldn't be written: {error}", style="red"))
            else:
                console.print(Text.assemble(("NOT CHECKED ", "bold red"), error or ""))
                console.print("We couldn't read this file, so don't trust it.")
    if any(error for *_, error in results):
        raise typer.Exit(1)


def _show_result(console: Console, email: Email, verdict: Verdict, verbose: bool) -> None:
    # Two columns, so a long subject can't start a new line that looks like our own verdict
    top = Table.grid(padding=(0, 1, 0, 0))
    top.add_column(style="dim", no_wrap=True)
    top.add_column(overflow="fold")  # the end of an address matters, so never cut it off

    def line(label: str, name: str | None, address: str | None = None, end: str = "") -> None:
        shown = _plain(name)
        if address is not None:
            shown.append(" <" if shown else "<").append_text(_plain(address)).append(f">{end}")
        top.add_row(label, shown)

    line("From:", email.from_display, email.from_addr or "no clear address")
    if original := email.forwarded:
        address = original.from_addr or "no clear address"
        line("Orig.:", original.from_display, address, " (forwarded)")
    line("Subject:", email.subject)
    console.print(top)
    style = _LEVEL_STYLE[verdict.level]
    console.print(
        f"[dim]Verdict:[/] [{style}] {verdict.level.upper()} [/] score {verdict.score}/100"
        + (f"  {_KIND_WORDS[verdict.kind]}" if verdict.kind else "")
        + ("  [yellow](partial: some checks unavailable)[/]" if verdict.partial else "")
    )
    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("pts", justify="right")
    table.add_column("signal")
    table.add_column("why", overflow="fold")
    for f in verdict.findings:
        if f.points == 0 and not f.force_critical and not verbose:
            continue
        table.add_row(
            "!" if f.force_critical else str(f.points),
            f.signal,
            _plain(f.message),
            style=("dim" if f.points == 0 else None),
        )
    console.print(table)


# `phish run` ends with this code when the mailbox stops accepting the saved sign-in
SIGN_IN_AGAIN = 3


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(rich_tracebacks=True, show_path=False)],
    )
    # Google's client logs every discovery/cache detail at INFO.
    logging.getLogger("googleapiclient").setLevel(logging.WARNING)


def _connect(settings: Settings, interactive: bool = False) -> MailProvider:
    try:
        provider = connect(settings, interactive=interactive)
        provider.mailbox()  # looks up the account now, so a dead connection fails here
        return provider
    except ProviderError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(1) from exc


def _wait_for_mailbox(settings: Settings) -> MailProvider:
    """Like _connect, but keeps trying while there is no internet, e.g. right after startup."""
    log = logging.getLogger("phishanalyzer")
    delay = 15
    while True:
        try:
            provider = connect(settings)
            provider.mailbox()
            return provider
        except AuthRequired:
            # Waiting won't fix this, the user has to sign in, so let `run` handle it
            raise
        except ProviderError as exc:
            log.warning("Can't reach the mailbox yet: %s (trying again in %ds)", exc, delay)
        time.sleep(delay)
        delay = min(delay * 2, 300)


async def _scan_files(
    files: list[Path], settings: Settings, offline: bool, report: bool
) -> list[tuple[Path, Email | None, Verdict | None, str | None]]:
    """The email and verdict of each file, or what went wrong when it can't be checked."""
    intel = None if offline else Intel(settings)
    analyzers = build_analyzers(settings, intel)
    reporter = (
        Reporter(settings, None, None if offline else Summarizer(settings)) if report else None
    )
    try:
        results: list[tuple[Path, Email | None, Verdict | None, str | None]] = []
        for path in files:
            try:
                email = parse_file(path)
                if not is_email(email):
                    results.append((path, None, None, "This doesn't look like an email."))
                    continue
                verdict = await analyze_email(email, settings, analyzers)
            except Exception as exc:  # one strange email must not stop the others
                results.append((path, None, None, describe_error(exc)))
                continue
            error = None
            if reporter:
                try:
                    written = await reporter.report("file", email, verdict, provider_id=path.stem)
                    typer.echo(f"Report: {written.html_path}", err=True)
                except Exception as exc:  # the verdict still counts
                    error = describe_error(exc)
            results.append((path, email, verdict, error))
        return results
    finally:
        if intel:
            await intel.aclose()
        if reporter:
            await reporter.aclose()


def load_settings(config_path: Path | None) -> Settings:
    """The settings, or a short message when something in config.yaml is wrong."""
    try:
        return read_settings(config_path)
    except ValidationError as error:
        # say where the mistake is, without printing the values
        for mistake in error.errors(include_input=False, include_url=False):
            place = ".".join(str(part) for part in mistake["loc"])
            typer.echo(f"config.yaml, {place}: {mistake['msg']}", err=True)
        raise typer.Exit(2) from None


@app.command()
def auth(config_path: ConfigOption = None) -> None:
    """Authorise access to your mailbox (opens a browser window)."""
    settings = load_settings(config_path)
    load_choices(settings)
    provider = _connect(settings, interactive=True)
    typer.echo(f"Authorised as {provider.account()} ({provider.name.title()})")


@app.command()
def run(
    config_path: ConfigOption = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Analyse and log, but never modify the mailbox")
    ] = False,
    once: Annotated[bool, typer.Option("--once", help="Poll a single time and exit")] = False,
    dashboard: Annotated[
        bool, typer.Option("--dashboard/--no-dashboard", help="Serve the web dashboard too")
    ] = True,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Watch the inbox: scan new mail as it arrives and label it with its verdict."""
    _setup_logging(verbose)
    settings = load_settings(config_path)
    if dry_run:
        settings.dry_run = True
    if dashboard and not once:
        _require_loopback(settings.dashboard.host)
    load_choices(settings)
    try:
        provider = _connect(settings) if once else _wait_for_mailbox(settings)
    except AuthRequired as exc:
        # Nobody is signed in yet, so open the dashboard and let them do it there
        if not dashboard:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(1) from exc
        typer.echo(
            f"Open http://{settings.dashboard.host}:{settings.dashboard.port} "
            "to connect your email."
        )
        if was_set_up(settings):
            notify.not_checking()
        _serve(settings, port=None, demo=False)
        return
    except KeyboardInterrupt:
        typer.echo("Stopped", err=True)
        raise typer.Exit(130) from None
    if dashboard and not once and is_half_done(settings):
        # they signed in last time but never pressed "Start checking".
        # This is after the wait above, so no internet at startup is already handled
        notify.not_checking()
        _serve(settings, port=None, demo=False)
        return
    store = Store(settings.paths.db)
    log = logging.getLogger("phishanalyzer")
    log.info(
        "Watching %s every %ds%s",
        provider.mailbox(),
        settings.poll_interval_seconds,
        " (dry run: the mailbox will not be modified)" if settings.dry_run else "",
    )

    async def main() -> None:
        intel = Intel(settings, cache=store.intel_cache())
        log.info("Threat intel: %s", ", ".join(intel.enabled) or "none configured (offline)")
        analyzers = build_analyzers(settings, intel, store, provider.mailbox())
        reporter = Reporter(settings, store, Summarizer(settings))
        scanner = Scanner(settings, provider, store, analyzers, reporter)
        worker = (
            SandboxWorker(settings, provider, store, intel.hybrid_analysis, scanner)
            if intel.hybrid_analysis
            else None
        )
        if worker:
            log.info("Sandbox: uploads %s", settings.sandbox_upload.value)
        try:
            if once:
                result = await scanner.poll_once()
                log.info(
                    "Scanned %d, skipped %d, failed %d, re-checked %d",
                    result.scanned,
                    result.skipped,
                    result.failed,
                    result.rechecked,
                )
                if worker:
                    sandbox = await worker.run_once()
                    log.info(
                        "Sandbox: %d submitted, %d finished, %d failed, %d re-scored",
                        sandbox.submitted,
                        sandbox.finished,
                        sandbox.failed,
                        sandbox.rescored,
                    )
            else:
                serve = None
                if dashboard:
                    from phishanalyzer.web.app import Services, create_app

                    web = create_app(
                        Services(
                            settings,
                            store,
                            upload_analyzers=build_analyzers(settings, intel),
                            reporter=reporter,
                            scanner=scanner,
                            watching=True,
                        )
                    )
                    serve = _dashboard_runner(web, settings)
                    log.info(
                        "Dashboard: http://%s:%d",
                        settings.dashboard.host,
                        settings.dashboard.port,
                    )
                await _run_until_stopped(scanner, worker, serve)
        finally:
            await intel.aclose()
            await reporter.aclose()

    try:
        asyncio.run(main())
    except AuthRequired as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(SIGN_IN_AGAIN) from exc
    except KeyboardInterrupt:
        log.info("Stopped")


async def _run_until_stopped(
    scanner: Scanner,
    worker: SandboxWorker | None,
    dashboard: Callable[[asyncio.Event], Awaitable[None]] | None = None,
) -> None:
    """Run the mailbox poller, sandbox worker and dashboard side by side.

    As soon as one of them ends, for any reason (mailbox access revoked, the dashboard
    stopped by Ctrl+C), the others are stopped too; a failure is re-raised.
    """
    stop = asyncio.Event()
    tasks = [asyncio.create_task(scanner.run_forever(stop))]
    if worker:
        tasks.append(asyncio.create_task(worker.run_forever(stop)))
    if dashboard:
        tasks.append(asyncio.create_task(dashboard(stop)))
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if not task.cancelled() and task.exception() is not None:
                raise task.exception()
    finally:
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)


def _require_loopback(host: str) -> None:
    from phishanalyzer.web.security import is_loopback

    if not is_loopback(host):
        typer.secho(
            f"Refusing to serve the dashboard on {host}: it has no login, so it must stay on "
            "this computer. Use 127.0.0.1 (dashboard.host in config.yaml).",
            fg="red",
            err=True,
        )
        raise typer.Exit(2)


def _dashboard_runner(app_, settings: Settings, port: int | None = None):
    """A coroutine factory serving `app_` with uvicorn until `stop` is set."""
    import uvicorn

    async def serve(stop: asyncio.Event) -> None:
        config = uvicorn.Config(
            app_,
            host=settings.dashboard.host,
            port=port or settings.dashboard.port,
            log_level="warning",
            lifespan="off",
        )
        server = uvicorn.Server(config)

        async def guarded() -> None:
            # uvicorn calls sys.exit() when it can't bind. SystemExit must be caught
            # inside the task: asyncio re-raises it straight out of the event loop.
            try:
                await server.serve()
            except SystemExit as exc:
                raise RuntimeError(
                    f"Could not start the dashboard on {config.host}:{config.port} "
                    "(port in use? set dashboard.port or use --no-dashboard)"
                ) from exc

        task = asyncio.create_task(guarded())
        stopper = asyncio.create_task(stop.wait())
        try:
            await asyncio.wait({task, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            server.should_exit = True
            stopper.cancel()
        await task

    return serve


@app.command()
def serve(
    config_path: ConfigOption = None,
    port: Annotated[int | None, typer.Option("--port", "-p", help="Port to listen on")] = None,
    demo: Annotated[
        bool,
        typer.Option("--demo", help="Serve generated example data from a temporary database"),
    ] = False,
) -> None:
    """Serve the web dashboard only (use `phish run` to also watch the inbox)."""
    _setup_logging()
    settings = load_settings(config_path)
    _require_loopback(settings.dashboard.host)
    if not demo:
        load_choices(settings)
    _serve(settings, port, demo)


def _serve(settings: Settings, port: int | None, demo: bool) -> None:
    """Run the dashboard. Without a signed-in mailbox it also shows the setup screen."""
    import tempfile

    from phishanalyzer.web.app import Services, create_app
    from phishanalyzer.web.setup import MailboxSetup

    log = logging.getLogger("phishanalyzer")
    if demo:
        from phishanalyzer.web.demo import seed_sync

        workdir = Path(tempfile.mkdtemp(prefix="phish-demo-"))
        settings.paths.db = workdir / "demo.db"
        settings.paths.reports = workdir / "reports"
        settings.reports.pdf = False
        settings.ai_summary.enabled = False
        store = Store(settings.paths.db)
        log.info("Generating demo data in %s", workdir)
        seed_sync(settings, store)
    else:
        store = Store(settings.paths.db)

    async def main() -> None:
        intel = Intel(settings, cache=store.intel_cache())
        reporter = Reporter(settings, store, Summarizer(settings))
        scanner = None
        setup = None

        def make_scanner(provider: MailProvider) -> Scanner:
            # same pieces `phish run` uses to watch a mailbox
            analyzers = build_analyzers(settings, intel, store, provider.mailbox())
            return Scanner(settings, provider, store, analyzers, reporter)

        if not demo:
            setup = MailboxSetup(settings, make_scanner)
            try:
                provider = connect(settings)
                if is_half_done(settings):
                    setup.resume(provider)
                else:
                    # `serve` only shows results here, `phish run` is what watches
                    scanner, setup = make_scanner(provider), None
            except AuthRequired as exc:
                log.info("No mailbox connected yet: %s", exc)
            except ProviderError as exc:
                log.info("Re-analysing from the dashboard is disabled: %s", exc)
                setup = None
        web = create_app(
            Services(
                settings,
                store,
                upload_analyzers=build_analyzers(settings, intel),
                reporter=reporter,
                scanner=scanner,
                setup=setup,
            )
        )
        log.info(
            "Dashboard: http://%s:%d", settings.dashboard.host, port or settings.dashboard.port
        )
        try:
            await _dashboard_runner(web, settings, port)(asyncio.Event())
        finally:
            await intel.aclose()
            await reporter.aclose()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Stopped")
    except RuntimeError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(1) from exc


@app.command("report")
def report_command(
    message_id: Annotated[str, typer.Argument(help="Message id (see `phish recent --ids`)")],
    config_path: ConfigOption = None,
) -> None:
    """Re-analyse one message and (re)write its report, whatever its level."""
    _setup_logging()
    settings = load_settings(config_path)
    load_choices(settings)
    provider = _connect(settings)
    store = Store(settings.paths.db)

    async def main():
        intel = Intel(settings, cache=store.intel_cache())
        reporter = Reporter(settings, store, Summarizer(settings))
        try:
            mailbox = provider.mailbox()
            store.claim_unowned(provider.name, mailbox)
            raw = await asyncio.to_thread(provider.get_raw, message_id)
            analyzers = build_analyzers(settings, intel, store, mailbox)
            try:
                email = parse_message(raw, provider_id=message_id)
                verdict = await analyze_email(email, settings, analyzers)
                row = store.get_row(mailbox, message_id)
                rechecks = row.rechecks if row else 0
                # Report what is saved. It can be the earlier verdict, if this check was incomplete.
                saved = store.save_result(mailbox, email, verdict, rechecks=rechecks)
            except Exception as exc:
                error = f"We couldn't check this email: {describe_error(exc)}"
                typer.secho(error, fg="red", err=True)
                raise typer.Exit(1) from None
            verdict = saved.verdict()
            note = " (partial: some checks unavailable)" if saved.partial else ""
            typer.echo(f"{verdict.level.value.upper()} {verdict.score}/100{note}")
            try:
                return await reporter.report(mailbox, email, verdict)
            except Exception as exc:  # the verdict is saved and still counts
                error = f"The report couldn't be written: {describe_error(exc)}"
                typer.secho(error, fg="red", err=True)
                raise typer.Exit(1) from None
        finally:
            await intel.aclose()
            await reporter.aclose()

    try:
        written = asyncio.run(main())
    except (AuthRequired, MessageGone, ProviderError) as exc:
        typer.secho(str(exc) or type(exc).__name__, fg="red", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"HTML: {written.html_path}")
    if written.pdf_path:
        typer.echo(f"PDF:  {written.pdf_path}")
    if written.ai_status != "ok":
        typer.echo(f"AI summary: {written.ai_status}")


sandbox_app = typer.Typer(help="Review and approve attachment uploads to the sandbox.")
app.add_typer(sandbox_app, name="sandbox")


@sandbox_app.command("list")
def sandbox_list(
    config_path: ConfigOption = None,
    all_jobs: Annotated[bool, typer.Option("--all", help="Include finished jobs")] = False,
    limit: Annotated[int, typer.Option("--limit", "-n")] = 50,
) -> None:
    """List sandbox jobs (by default only those still open)."""
    settings = load_settings(config_path)
    store = Store(settings.paths.db)
    jobs = store.jobs(statuses=None if all_jobs else ACTIVE_JOB_STATUSES, limit=limit)
    if not jobs:
        typer.echo("No sandbox jobs." if all_jobs else "No open sandbox jobs.")
        return
    table = Table(box=None, header_style="bold")
    for column in ("id", "status", "file", "size", "verdict", "from", "subject"):
        table.add_column(column, overflow="fold")
    for job in jobs:
        row = store.get_row(job.provider, job.provider_id)
        table.add_row(
            str(job.id),
            job.status.value,
            _ending(job.filename or job.sha256[:12]),
            f"{job.size / 1024:.0f} KB",
            f"{job.verdict} ({job.threat_score})" if job.verdict else "",
            _ending(row.from_addr if row else ""),
            _plain(row.subject if row else "", limit=50),
        )
    Console().print(table)
    waiting = sum(1 for j in jobs if j.status is JobStatus.AWAITING_APPROVAL)
    if waiting:
        typer.echo()
        typer.echo(
            f"{waiting} awaiting approval. Uploading makes a file visible to other users "
            "of the sandbox service."
        )
        typer.echo("Approve with `phish sandbox approve <id>` or `--all`; decline with reject.")


def _decide(approve: bool, ids: list[int] | None, all_jobs: bool, config_path: Path | None) -> None:
    if not ids and not all_jobs:
        typer.secho("Give job ids, or --all.", fg="red", err=True)
        raise typer.Exit(2)
    store = Store(load_settings(config_path).paths.db)
    count = store.decide_jobs(approve, None if all_jobs else ids)
    verb = "Approved" if approve else "Rejected"
    typer.echo(f"{verb} {count} job(s).")
    if approve and count:
        typer.echo("The running `phish run` will upload them within a poll interval.")


@sandbox_app.command("approve")
def sandbox_approve(
    ids: Annotated[
        list[int] | None, typer.Argument(help="Job ids from `phish sandbox list`")
    ] = None,
    all_jobs: Annotated[bool, typer.Option("--all")] = False,
    config_path: ConfigOption = None,
) -> None:
    """Allow the listed files to be uploaded to Hybrid Analysis."""
    _decide(True, ids, all_jobs, config_path)


@sandbox_app.command("reject")
def sandbox_reject(
    ids: Annotated[
        list[int] | None, typer.Argument(help="Job ids from `phish sandbox list`")
    ] = None,
    all_jobs: Annotated[bool, typer.Option("--all")] = False,
    config_path: ConfigOption = None,
) -> None:
    """Decline the upload of the listed files."""
    _decide(False, ids, all_jobs, config_path)


@app.command()
def recent(
    config_path: ConfigOption = None,
    limit: Annotated[int, typer.Option("--limit", "-n")] = 20,
    level: Annotated[Level | None, typer.Option("--level", case_sensitive=False)] = None,
    ids: Annotated[
        bool, typer.Option("--ids", help="Show message ids (for `phish report`)")
    ] = False,
) -> None:
    """List the most recently scanned emails."""
    settings = load_settings(config_path)
    rows = Store(settings.paths.db).recent(limit=limit, level=level)
    table = Table(box=None, header_style="bold")
    columns = ["scanned (UTC)", "level", "score", "from", "subject"]
    for column in ["id", *columns] if ids else columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        lvl = Level(row.level) if row.level else None
        table.add_row(
            *([row.provider_id] if ids else []),
            row.scanned_at.strftime("%Y-%m-%d %H:%M"),
            f"[{_LEVEL_STYLE[lvl]}]{lvl.value}[/]{' (partial)' if row.partial else ''}"
            if lvl
            else "[red]error[/]",
            "" if row.score is None else str(row.score),
            _ending(row.from_addr),
            _plain(row.subject or row.error, limit=70),
        )
    Console().print(table if rows else "No scanned emails yet. Run `phish run` first.")


@app.command()
def delete_data(
    config_path: ConfigOption = None,
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask first")] = False,
) -> None:
    """Delete every saved result, report and sign-in from this computer."""
    settings = load_settings(config_path)
    places = saved_places(settings)
    if not places:
        # Probably started in the wrong folder, so don't say that anything was deleted
        typer.echo(f"Found no saved data. Looked for {settings.paths.db.resolve()}")
        raise typer.Exit(1)
    typer.echo("This deletes all results, reports and saved sign-ins in:")
    for place in places:
        typer.echo(f"  {place}")
    typer.echo(
        "Your emails and their labels stay. So do config.yaml and your API keys.\n"
        "Close `phish run` and `phish serve` first, or they will save data again."
    )
    if not yes:
        typer.confirm("Delete it all?", abort=True)
    reports, problems = delete_everything(settings)
    if problems:
        typer.secho("Some things could not be deleted:", fg="red", err=True)
        for problem in problems:
            typer.echo(f"  {problem}", err=True)
        typer.echo("Close other programs that use them and run this again.", err=True)
        raise typer.Exit(1)
    typer.echo(
        f"Deleted all results, {reports} reports and the saved sign-ins. The app can still be "
        "listed in your Google or Microsoft account, and you can remove its access there."
    )


@app.command()
def doctor(config_path: ConfigOption = None) -> None:
    """Check that each configured threat-intel service is reachable and its key works."""
    from phishanalyzer.intel.doctor import run_checks

    settings = load_settings(config_path)

    async def main():
        intel = Intel(settings)
        try:
            return intel.enabled, await run_checks(intel)
        finally:
            await intel.aclose()

    enabled, results = asyncio.run(main())
    if ignored := settings.ignored_keys():
        typer.echo(
            "Off in the installed app, their free plans are for personal use only: "
            + ", ".join(ignored)
        )
    if not enabled and ignored:
        return
    if not enabled:
        typer.echo("No threat-intel services configured. Add API keys to .env (see .env.example).")
        return
    for result in results:
        mark = ("OK  ", "green") if result.ok else ("FAIL", "red")
        Console().print(Text.assemble(mark, f" {result.service}: ", _plain(result.detail)))
    missing = [n for n, on in settings.configured_integrations().items() if not on]
    if missing:
        typer.echo(f"Not configured: {', '.join(missing)}")
    if not all(r.ok for r in results):
        raise typer.Exit(1)


@app.command()
def config(config_path: ConfigOption = None) -> None:
    """Show the effective configuration and which integrations have API keys."""
    settings = load_settings(config_path)
    typer.echo(yaml.safe_dump(settings.model_dump(mode="json"), sort_keys=False).rstrip())
    typer.echo("\nintegrations:")
    for name, configured in settings.configured_integrations().items():
        typer.echo(f"  {name}: {'configured' if configured else 'not configured (disabled)'}")
