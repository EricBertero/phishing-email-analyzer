"""Code Created by: Eric Bertero

[2026-12-27]
* setup.py
* The first run screens' logic: sign in to Gmail or Outlook from the browser, then start
* watching the mailbox without restarting the app.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Callable
from typing import Any

from phishanalyzer import notify
from phishanalyzer.config import MailboxKind, Person, Settings, choices_file
from phishanalyzer.providers import ApprovalNeeded, AuthRequired, connect
from phishanalyzer.providers.app_ids import google_client_id, microsoft_client_id

log = logging.getLogger(__name__)

# What we tell the user when this copy of the app can't do a sign-in yet
MISSING = {
    MailboxKind.GMAIL: "Gmail sign-in isn't set up in this copy of the app yet. "
    "The setup guide explains the one-time step.",
    MailboxKind.OUTLOOK: "Outlook sign-in isn't set up in this copy of the app yet. "
    "The setup guide explains the one-time step.",
}


def _read(settings: Settings) -> dict:
    try:
        saved = json.loads(choices_file(settings).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # no file yet, or a broken one
        return {}
    return saved if isinstance(saved, dict) else {}


def _damaged(settings: Settings) -> bool:
    """True if there is a choices file but we can't understand it."""
    path = choices_file(settings)
    return path.exists() and not _read(settings)


def load_choices(settings: Settings) -> None:
    """Use what was picked on the setup screen.

    The screen wins over config.yaml, because the example config file fills in both of
    these, and that would silently undo what the person picked.
    """
    saved = _read(settings)
    if _damaged(settings):
        # we don't know how long they wanted things kept, so delete nothing
        settings.keep_days = 0
        log.warning("Could not read %s, so nothing old gets deleted", choices_file(settings))
    if saved.get("mailbox") in [kind.value for kind in MailboxKind]:
        settings.mailbox = MailboxKind(saved["mailbox"])
    if isinstance(saved.get("quarantine_critical"), bool):
        settings.quarantine_critical = saved["quarantine_critical"]
    if isinstance(saved.get("people"), list):
        people = []
        for entry in saved["people"][:200]:
            try:
                people.append(Person.model_validate(entry))
            except ValueError:  # a damaged entry shouldn't stop the app
                log.warning("Skipped a damaged name in the saved choices")
        # if every entry is damaged, the list from config.yaml is better than nothing
        if people or not saved["people"]:
            settings.people[:] = people  # changed in place, the checks read this same list
    days = saved.get("keep_days")
    # a yes or no would count as a number in Python, so rule it out first
    if type(days) is int and 0 <= days <= 3650:
        settings.keep_days = days
    if saved:
        # say so, or someone editing config.yaml would wonder why nothing changes
        log.info("Using the setup screen's choices from %s", choices_file(settings))


def is_half_done(settings: Settings) -> bool:
    """True if they signed in but closed the app before answering step 2."""
    return _read(settings).get("started") is False


def was_set_up(settings: Settings) -> bool:
    """True if a mailbox was connected before, so its owner expects it to be checked."""
    paths = settings.paths
    signed_in = paths.gmail_token.exists() or paths.outlook_token.exists()
    # "started" is only written by setup, not by saving a name on the Settings page
    return "started" in _read(settings) or "mailbox" in _read(settings) or signed_in


def save_choices(settings: Settings, started: bool = True) -> None:
    """Remember the choices for the next time the app starts."""
    old = _current(settings)
    # keep what other parts of the Settings page saved
    data: dict = {key: old[key] for key in ("people", "keep_days") if key in old}
    data.update(mailbox=settings.mailbox.value, started=started)
    # before step 2 there's no new answer about dangerous mail, so keep any older one
    if started:
        data["quarantine_critical"] = settings.quarantine_critical
    elif "quarantine_critical" in old:
        data["quarantine_critical"] = old["quarantine_critical"]
    _write(settings, data)


def save_choice(settings: Settings, key: str, value: Any) -> None:
    """Save one setting and leave the others as they are."""
    _write(settings, {**_current(settings), key: value})


def _current(settings: Settings) -> dict:
    """What is saved now. A damaged file is replaced with what the app is using."""
    if not _damaged(settings):
        return _read(settings)
    # keep_days is 0 here, so saving something else can't start deleting things later
    return {
        "keep_days": settings.keep_days,
        "people": [p.model_dump() for p in settings.people],
        "quarantine_critical": settings.quarantine_critical,
    }


def _write(settings: Settings, data: dict) -> None:
    path = choices_file(settings)
    # make the data folder if this is the very first run
    path.parent.mkdir(parents=True, exist_ok=True)
    # write a second file and swap it in, so a crash can't leave half a list of names
    new = path.with_name(path.name + ".new")
    try:
        new.touch(mode=0o600)  # it holds names, so only this user may read it
        new.write_text(json.dumps(data), encoding="utf-8")
        new.replace(path)
    finally:
        new.unlink(missing_ok=True)  # only still there if something went wrong


class MailboxSetup:
    """Keeps track of where the user is in the setup."""

    def __init__(
        self,
        settings: Settings,
        make_scanner: Callable[[Any], Any],
        connector: Callable[..., Any] = connect,
    ):
        self.settings = settings
        # builds the scanner once we have a signed-in mailbox
        self.make_scanner = make_scanner
        self.connector = connector
        # one of: start, waiting, signed_in, watching
        self.state = "start"
        self.error = ""
        self.provider: Any = None
        self.account = ""
        # each try gets a number, so an old sign-in that finishes late is ignored
        self._attempt = 0
        self._task: asyncio.Task | None = None
        # the dashboard sets this, so it hears when watching stops
        self.on_stopped: Callable[[], None] = lambda: None
        # and this, so it knows whose emails to show
        self.on_signed_in: Callable[[str], None] = lambda mailbox: None

    def available(self, kind: MailboxKind) -> bool:
        """Can this copy of the app even try to sign in to this kind of mailbox?"""
        if kind is MailboxKind.OUTLOOK:
            return bool(microsoft_client_id(self.settings))
        paths = self.settings.paths
        return self._has_google_app() or paths.gmail_token.exists()

    def _has_google_app(self) -> bool:
        # a broken credentials.json counts too, and the log says what's wrong with it
        file = self.settings.paths.gmail_credentials
        return file.exists() or google_client_id(file) is not None

    def available_name(self, name: str) -> bool:
        """Same check, for the page, which only knows the mailbox by its name."""
        return self.available(MailboxKind(name))

    def move_is_picked(self) -> bool:
        """Which button step 2 starts on: their last answer, or "move" the first time."""
        return _read(self.settings).get("quarantine_critical", True) is True

    def missing(self) -> list[str]:
        """A sentence for each kind of mailbox this copy can't sign in to yet."""
        return [MISSING[kind] for kind in MailboxKind if not self.available(kind)]

    def sign_in(self, kind: MailboxKind) -> None:
        """Open the sign-in page in the browser, without freezing the dashboard."""
        # once we are watching, a new sign-in needs a restart
        if self.state == "watching":
            return
        if not self.available(kind):
            self.state, self.error = "start", MISSING[kind]
            return
        self._attempt += 1
        self.state, self.error = "waiting", ""
        self.settings.mailbox = kind
        # daemon means a sign-in nobody finishes won't stop the app from closing
        args = (self._attempt, kind)
        threading.Thread(target=self._wait_for_user, args=args, daemon=True).start()

    def _connect(self, kind: MailboxKind) -> tuple[Any, str]:
        """Sign in and return the mailbox with its address."""
        paths = self.settings.paths
        # check before trying, because another click might delete the file meanwhile
        had_token = paths.gmail_token.exists()
        try:
            provider = self.connector(self.settings, interactive=True)
            return provider, provider.account()
        except AuthRequired:
            # a saved Gmail sign-in that Google cancelled gets reused and fails every time,
            # so throw it away once and ask the person again
            stale = had_token and self._has_google_app()
            if kind is not MailboxKind.GMAIL or not stale:
                raise
            paths.gmail_token.unlink(missing_ok=True)
            provider = self.connector(self.settings, interactive=True)
            return provider, provider.account()

    def _wait_for_user(self, attempt: int, kind: MailboxKind) -> None:
        try:
            # this blocks until the user finishes in their browser
            provider, account = self._connect(kind)
        except Exception as exc:
            log.warning("Sign-in failed: %s", exc)
            # an old try failing doesn't matter if a newer one is still open
            if attempt == self._attempt and self.state == "waiting":
                self.state = "start"
                # the real error is technical, so it only goes to the log
                self.error = "The sign-in didn't finish. Try again."
                if isinstance(exc, ApprovalNeeded):
                    self.error = "Your company has to approve this app before you can connect."
            return
        # any finished sign-in for the picked mailbox counts, even from an earlier click
        if self.state == "waiting" and kind is self.settings.mailbox:
            self.provider, self.account = provider, account
            # remember we got this far, in case the app is closed before step 2
            save_choices(self.settings, started=False)
            self.on_signed_in(provider.mailbox())
            self.state = "signed_in"

    def resume(self, provider: Any) -> None:
        """Go straight to step 2, because they already signed in last time."""
        self.provider, self.account = provider, provider.account()
        self.state = "signed_in"

    def watch(self, scanner: Any) -> None:
        """Check the mailbox in the background until the app closes."""
        self.state = "watching"
        self._task = asyncio.create_task(scanner.run_forever(asyncio.Event()))
        self._task.add_done_callback(self._stopped)

    async def start_watching(self, quarantine: bool) -> Any:
        """Start checking the mailbox. Returns the scanner, or None if it isn't time yet."""
        if self.state != "signed_in":
            return None
        self.settings.quarantine_critical = quarantine
        save_choices(self.settings)
        # mark it before waiting, so a double click can't start two watchers
        self.state = "watching"
        try:
            # building the scanner asks the mailbox a question, so do it off the main loop
            scanner = await asyncio.to_thread(self.make_scanner, self.provider)
        except Exception:
            # go back a step so the button can be pressed again
            self.state = "signed_in"
            raise
        self.watch(scanner)
        return scanner

    def _stopped(self, task: asyncio.Task) -> None:
        # cancelled means the app is closing, anything else means something is wrong
        if task.cancelled():
            return
        log.error("Stopped watching the mailbox: %s", task.exception())
        self.state = "start"
        self.error = "We lost access to your mailbox. Sign in again."
        # tell the dashboard, so it stops saying it's watching
        self.on_stopped()
        notify.not_checking()
