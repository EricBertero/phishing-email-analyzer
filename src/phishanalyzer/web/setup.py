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
from pathlib import Path
from typing import Any

from phishanalyzer.config import MailboxKind, Settings
from phishanalyzer.providers import connect

log = logging.getLogger(__name__)

# What we tell the user when this copy of the app can't do a sign-in yet
MISSING = {
    MailboxKind.GMAIL: "Gmail sign-in isn't set up in this copy of the app yet. "
    "The setup guide explains the one-time step.",
    MailboxKind.OUTLOOK: "Outlook sign-in isn't set up in this copy of the app yet. "
    "The setup guide explains the one-time step.",
}


def _choices_file(settings: Settings) -> Path:
    # keep the choices next to the database, with the rest of the app's data
    return settings.paths.db.parent / "choices.json"


def load_choices(settings: Settings) -> None:
    """Use what was picked on the setup screen. config.yaml wins if it says something."""
    try:
        saved = json.loads(_choices_file(settings).read_text(encoding="utf-8"))
        # only take each choice if the config file didn't set it
        if "mailbox" not in settings.model_fields_set:
            settings.mailbox = MailboxKind(saved["mailbox"])
        if "quarantine_critical" not in settings.model_fields_set:
            settings.quarantine_critical = saved["quarantine_critical"] is True
    except (OSError, ValueError, KeyError, TypeError):
        # no file yet, or a broken one, so keep the normal settings
        return


def save_choices(settings: Settings) -> None:
    """Remember the choices for the next time the app starts."""
    path = _choices_file(settings)
    # make the data folder if this is the very first run
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "mailbox": settings.mailbox.value,
        "quarantine_critical": settings.quarantine_critical,
    }
    path.write_text(json.dumps(data), encoding="utf-8")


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

    def available(self, kind: MailboxKind) -> bool:
        """Can this copy of the app even try to sign in to this kind of mailbox?"""
        if kind is MailboxKind.OUTLOOK:
            return bool(self.settings.outlook.client_id)
        paths = self.settings.paths
        return paths.gmail_credentials.exists() or paths.gmail_token.exists()

    def available_name(self, name: str) -> bool:
        """Same check, for the page, which only knows the mailbox by its name."""
        return self.available(MailboxKind(name))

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
        threading.Thread(target=self._wait_for_user, args=(self._attempt,), daemon=True).start()

    def _wait_for_user(self, attempt: int) -> None:
        try:
            # this blocks until the user finishes in their browser
            provider = self.connector(self.settings, interactive=True)
            account = provider.account()
        except Exception as exc:
            log.warning("Sign-in failed: %s", exc)
            if attempt == self._attempt:
                self.state = "start"
                # the real error is technical, so it only goes to the log
                self.error = "The sign-in didn't finish. Try again."
            return
        if attempt == self._attempt:
            self.provider, self.account = provider, account
            self.state = "signed_in"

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
        self._task = asyncio.create_task(scanner.run_forever(asyncio.Event()))
        self._task.add_done_callback(self._stopped)
        return scanner

    def _stopped(self, task: asyncio.Task) -> None:
        # the watcher only ends on its own when something is wrong, like an expired sign-in
        if not task.cancelled() and task.exception() is not None:
            log.error("Stopped watching the mailbox: %s", task.exception())
            self.state = "start"
            self.error = "We lost access to your mailbox. Sign in again."
