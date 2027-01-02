"""Poll a mailbox, analyse new messages, store verdicts and label them."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from phishanalyzer.analyzers import Analyzer, offline_analyzers
from phishanalyzer.cleanup import delete_old
from phishanalyzer.config import Settings
from phishanalyzer.errors import describe_error
from phishanalyzer.models import Level
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.providers import (
    AuthRequired,
    CursorExpired,
    MailProvider,
    MessageGone,
    ProviderError,
)
from phishanalyzer.storage import ScannedEmail, Store

if TYPE_CHECKING:
    from phishanalyzer.reporting.reporter import Reporter

log = logging.getLogger(__name__)

MAX_BACKOFF_SECONDS = 15 * 60
# After this many polls without getting an email, record it as not checked and move on
MAX_FETCH_TRIES = 3
CLEANUP_EVERY_SECONDS = 24 * 60 * 60


@dataclass
class PollResult:
    scanned: int = 0
    skipped: int = 0
    failed: int = 0
    cursor_advanced: bool = False
    rechecked: int = 0
    gave_up: int = 0  # could not be downloaded, recorded as not checked


class Scanner:
    def __init__(
        self,
        settings: Settings,
        provider: MailProvider,
        store: Store,
        analyzers: list[Analyzer] | None = None,
        reporter: Reporter | None = None,
    ):
        self.settings = settings
        self.provider = provider
        self.mailbox = provider.mailbox()
        self.store = store
        # moving mail out and moving it back must not happen at the same moment
        self.moving = asyncio.Lock()
        # Results from before mailboxes were kept apart belong to this account.
        store.claim_unowned(provider.name, self.mailbox)
        store.set_current_mailbox(self.mailbox)
        self.analyzers = analyzers if analyzers is not None else offline_analyzers(settings)
        self.reporter = reporter
        self._last_cleanup: float | None = None

    async def _call(self, fn, *args):
        # Provider SDKs are synchronous; keep the event loop responsive.
        return await asyncio.to_thread(fn, *args)

    async def poll_once(self) -> PollResult:
        """Scan everything that arrived since the last poll.

        The cursor only advances when every new message was fetched or recorded as not
        checked, so a network blip never loses mail: the next poll lists the same changes
        and skips what's done.
        """
        name = self.mailbox
        await self._clean_up()
        await self.retry_labels()
        cursor = self.store.get_cursor(name)
        only_recent = False  # True if we list the newest emails instead of all the changes
        if cursor is None:
            only_recent = True
            # Take the cursor *before* listing, so mail arriving meanwhile isn't missed.
            new_cursor = await self._call(self.provider.current_cursor)
            ids = await self._call(self.provider.recent_message_ids, self.settings.backfill_count)
            log.info("First run: scanning the %d most recent inbox messages", len(ids))
        else:
            try:
                ids, new_cursor = await self._call(self.provider.changes_since, cursor)
            except CursorExpired:
                log.warning("Change history expired; resyncing recent messages")
                only_recent = True
                new_cursor = await self._call(self.provider.current_cursor)
                ids = await self._call(
                    self.provider.recent_message_ids, self.settings.backfill_count
                )

        result = PollResult()
        # Saved, so `phish run --once` and a restart go on counting
        tries_before = self.store.failed_tries(name)
        tries_now: dict[str, int] = {}
        # Emails that failed before may not be in the list anymore, so add them
        for message_id in dict.fromkeys([*ids, *tries_before]):
            if self.store.is_scanned(name, message_id):
                result.skipped += 1
                continue
            try:
                await self.scan_message(message_id)
                result.scanned += 1
            except MessageGone:
                log.info("Message %s was deleted before it could be scanned", message_id)
            except AuthRequired:
                raise
            except ProviderError as exc:
                tries = tries_before.get(message_id, 0) + 1
                log.warning("Could not fetch message %s (try %d): %s", message_id, tries, exc)
                if tries < MAX_FETCH_TRIES:
                    tries_now[message_id] = tries
                    result.failed += 1
                    continue
                # One bad email must not hold back the rest. recheck_partial tries it again later.
                error = f"Could not download: {exc}"
                await self._label(self.store.save_error(name, message_id, error))
                result.gave_up += 1

        if tries_now != tries_before:
            self.store.save_failed_tries(name, tries_now)
        # After listing only the newest emails, always save the position. Otherwise the next
        # poll lists the newest ones again and misses what arrived in between. The emails that
        # failed are in tries_now, so they are not lost.
        if result.failed == 0 or only_recent:
            self.store.set_cursor(name, new_cursor)
            result.cursor_advanced = True
        result.rechecked = await self.recheck_partial()
        return result

    async def _clean_up(self) -> None:
        """Once a day, delete results and reports that are too old."""
        now = time.monotonic()
        if self._last_cleanup is not None and now - self._last_cleanup < CLEANUP_EVERY_SECONDS:
            return
        self._last_cleanup = now
        try:
            await asyncio.to_thread(delete_old, self.settings, self.store)
        except Exception:  # e.g. a report is open in another program. Scanning goes on.
            log.exception("Could not delete old results and reports")

    async def recheck_partial(self) -> int:
        """Re-analyse verdicts whose intel lookups were unavailable (quota, outage), and
        emails that couldn't be checked at all.

        A few attempts, spaced out; the verdict and label are updated if they change.
        """
        rechecked = 0
        for row in self.store.due_for_recheck(self.mailbox):
            try:
                again = await self.scan_message(row.provider_id, rechecks=row.rechecks + 1)
                if row.level is None and again.partial:
                    # Its first real verdict gets its own tries for the missing lookups
                    self.store.reset_rechecks(again.id)
                rechecked += 1
            except MessageGone:
                self.store.stop_rechecks(row.id)
            except AuthRequired:
                raise
            except ProviderError as exc:
                log.warning("Could not re-check %s: %s", row.provider_id, exc)
                # Count this try, so an email that never downloads doesn't hold back the others
                error = f"Could not download: {exc}"
                self.store.save_error(self.mailbox, row.provider_id, error, row.rechecks + 1)
        return rechecked

    async def scan_message(self, message_id: str, rechecks: int = 0) -> ScannedEmail:
        raw = await self._call(self.provider.get_raw, message_id)
        email = None
        try:
            email = parse_message(raw, provider_id=message_id)
            verdict = await analyze_email(email, self.settings, self.analyzers)
            row = self.store.save_result(self.mailbox, email, verdict, rechecks=rechecks)
            verdict = row.verdict()  # can be the earlier one, if this check was incomplete
        except Exception as exc:
            # A message we can't analyse must not block the queue; record it, label it as not
            # checked and move on. recheck_partial tries it again later.
            error = describe_error(exc)
            log.error("Failed to analyse message %s: %s", message_id, error)
            row = self.store.save_error(self.mailbox, message_id, error, rechecks, email)
            await self._label(row)
            return row

        log.info(
            "[%s %d]%s message %s",
            verdict.level.upper(),
            verdict.score,
            " (partial)" if verdict.partial else "",
            message_id,  # not the sender or subject, because logs are kept in a file
        )
        await self._label(row)
        if self.reporter:
            try:
                await self.reporter.maybe_report(self.mailbox, email, verdict)
            except Exception:  # a report is a by-product; never let it stop scanning
                log.exception("Could not write the report for %s", message_id)
        return row

    async def retry_labels(self) -> None:
        """Label results whose labelling failed earlier (or that were scanned in dry-run)."""
        if self.settings.dry_run:
            return
        for row in self.store.unlabeled(self.mailbox):
            await self._label(row)

    async def follow_mark(self, row: ScannedEmail) -> bool:
        """Make the mailbox match what the person said. Call it while holding `moving`.

        False if the email should be back in the inbox and we couldn't move it.
        """
        # without an answer it stays out if it's Critical, or if the person moved it out
        stays = row.level == Level.CRITICAL or row.moved_out
        dangerous = row.marked == "phishing" or (not row.marked and stays)
        moved = True
        # we moved it out earlier, but it isn't dangerous anymore
        if row.quarantined and not row.restored and not dangerous and not self.settings.dry_run:
            try:
                await self._call(self.provider.restore, row.provider_id)
            except AuthRequired:
                raise  # the page tells them to sign in again
            except (MessageGone, ProviderError):
                moved = False
            else:
                self.store.mark_moved_back(row.id)
        await self._label_now(row)
        return moved

    async def _label(self, row: ScannedEmail) -> None:
        async with self.moving:
            # read it again, the person may have moved it back while we were checking
            fresh = self.store.get_row_by_id(row.id) if row.id is not None else None
            if fresh:
                row.restored = fresh.restored
                row.marked = fresh.marked
            await self._label_now(row)

    async def _label_now(self, row: ScannedEmail) -> None:
        # An email that failed again already has its label
        if row.id is None or row.labeled:
            return
        level = Level(row.level) if row.level else None  # None means it couldn't be checked
        # if the person said what this email is, the label follows them
        if row.marked:
            level = Level.CRITICAL if row.marked == "phishing" else Level.CLEAN
        quarantine = self.settings.quarantine_critical and level is Level.CRITICAL
        # a blocked sender never stays in the inbox, unless the person said this one is safe
        rule = self.store.sender_rule(row.provider, row.from_addr)
        blocked = rule == "blocked" and row.marked != "safe" and not row.restored
        # the person already moved this one back, so leave it in their inbox
        quarantine = blocked or (quarantine and not row.restored)
        if self.settings.dry_run:
            log.info(
                "dry-run: would label %s as %s",
                row.provider_id,
                level.value if level else "not checked",
            )
            return
        try:
            await self._call(self.provider.apply_level, row.provider_id, level, quarantine)
        except MessageGone:
            self.store.mark_labeled(row.id)  # nothing left to label
        except AuthRequired:
            raise
        except ProviderError as exc:
            log.warning("Could not label %s (will retry): %s", row.provider_id, exc)
        else:
            # this one first, so a crash in between just means we label it again
            if blocked:
                self.store.mark_moved_out(row.id)  # they asked for it, so it's dealt with too
            elif quarantine:
                self.store.mark_quarantined(row.id)
            self.store.mark_labeled(row.id)

    async def run_forever(self, stop: asyncio.Event | None = None) -> None:
        """Poll until `stop` is set. Backs off exponentially while the provider is failing."""
        stop = stop or asyncio.Event()
        delay = self.settings.poll_interval_seconds
        while not stop.is_set():
            try:
                result = await self.poll_once()
                if result.scanned or result.failed or result.gave_up:
                    log.info(
                        "Poll: %d scanned, %d failed, %d given up",
                        result.scanned,
                        result.failed,
                        result.gave_up,
                    )
                delay = (
                    self.settings.poll_interval_seconds
                    if result.failed == 0
                    else min(delay * 2, MAX_BACKOFF_SECONDS)
                )
            except AuthRequired:
                raise
            except ProviderError as exc:
                delay = min(delay * 2, MAX_BACKOFF_SECONDS)
                log.warning("Poll failed: %s (retrying in %ds)", exc, delay)
            except Exception:
                # A bug must not silently stop protection; keep polling, loudly.
                delay = min(delay * 2, MAX_BACKOFF_SECONDS)
                log.exception("Unexpected error while polling (retrying in %ds)", delay)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=delay)
