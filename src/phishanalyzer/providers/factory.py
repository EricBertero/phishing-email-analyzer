# Code Created by: Eric Bertero
#
# [2026-12-27]
# * factory.py
# * Connects to the mailbox picked in the settings, Gmail or Outlook.

from __future__ import annotations

from phishanalyzer.config import MailboxKind, Settings
from phishanalyzer.providers.base import MailProvider


def connect(settings: Settings, interactive: bool = False) -> MailProvider:
    """Open the configured mailbox. `interactive` allows a browser window for signing in."""
    # Import inside the function so only the library for this mailbox gets loaded
    if settings.mailbox is MailboxKind.OUTLOOK:
        from phishanalyzer.providers.outlook import OutlookProvider

        return OutlookProvider.from_settings(settings, interactive)

    from phishanalyzer.providers.gmail import GmailProvider

    return GmailProvider.from_settings(settings, interactive)
