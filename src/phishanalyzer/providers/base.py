"""Interface between the scanner and a mailbox (Gmail or Outlook)."""

from __future__ import annotations

from typing import Protocol

from phishanalyzer.models import Level


class ProviderError(Exception):
    """A mailbox operation failed, probably transiently (network, quota, 5xx)."""


class AuthRequired(ProviderError):
    """No valid credentials; the user has to (re-)authorise the app."""


class ApprovalNeeded(AuthRequired):
    """The company doesn't let this person connect the app until an admin approves it."""


class CursorExpired(ProviderError):
    """The saved change cursor is too old; a full resync is needed."""


class MessageGone(ProviderError):
    """The message was deleted before it could be fetched."""


def mailbox_key(name: str, account: str) -> str:
    """One key per account, so two accounts never share results or a cursor."""
    return f"{name}:{account.strip().lower()}"


def verdict_label(prefix: str, level: Level | None) -> str:
    """Name of the label for a verdict. None means the email couldn't be checked."""
    return f"{prefix}/{level.value.title() if level else 'Not checked'}"


class MailProvider(Protocol):
    """Synchronous mailbox operations; the scanner runs them in a worker thread.

    A *cursor* is an opaque bookmark in the mailbox's change log (Gmail: historyId).
    """

    name: str

    def account(self) -> str: ...

    def mailbox(self) -> str:
        """Key for everything stored about this mailbox, e.g. "gmail:me@example.com".

        It must be different for every account.
        """
        ...

    def current_cursor(self) -> str: ...

    def recent_message_ids(self, limit: int) -> list[str]:
        """Most recent inbox messages, oldest first."""
        ...

    def changes_since(self, cursor: str) -> tuple[list[str], str]:
        """Messages that arrived in the inbox after `cursor`, and the new cursor.

        Raises CursorExpired when the cursor is too old to resume from.
        """
        ...

    def get_raw(self, message_id: str) -> bytes: ...

    def restore(self, message_id: str) -> None:
        """Put a quarantined message back in the inbox."""
        ...

    def apply_level(self, message_id: str, level: Level | None, quarantine: bool = False) -> None:
        """Label the message with its verdict (replacing any earlier verdict label).

        A level of None labels it as not checked.
        """
        ...
