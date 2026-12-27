"""Code Created by: Eric Bertero

[2026-12-27]
* approval.py
* Writes the message an employee sends when their company has to approve the app first.
"""

from __future__ import annotations

from urllib.parse import urlencode

from phishanalyzer.config import MailboxKind, Settings
from phishanalyzer.providers.app_ids import google_client_id, microsoft_client_id

GOOGLE = """\
Hi,

I'd like to use Phishing Email Analyzer, a program on my computer that checks my work email for \
phishing. Google says an admin has to allow it first. It only has to be done once for the whole \
company:

1. Sign in to https://admin.google.com
2. Go to Security > Access and data control > API controls > Manage app access.
3. Choose "Configure new app" and search for this ID:
   {client_id}
4. Pick the app and who may use it, then choose Trusted.

Each person still signs in on their own, and the app on their computer only opens their own \
mailbox. It reads, labels and moves email. Google's list also mentions writing and sending, \
because it has no smaller permission that can move email. The app never sends or deletes any.

Thank you!"""

MICROSOFT = """\
Hi,

I'd like to use Phishing Email Analyzer, a program on my computer that checks my work email for \
phishing. Microsoft says an admin has to allow it first. It only has to be done once for the \
whole company:

1. Open this link and sign in as an admin:
   {link}
2. Check that the page is on login.microsoftonline.com and that the only access to email it asks \
for is to read and write the signed-in person's own mail. Then choose Accept.
3. The next page may say it can't be reached. That's normal, the approval is already saved.

Each person still signs in on their own, and the app on their computer only opens their own \
mailbox. It reads, labels and moves email. It can't send any, and it never deletes any.

Thank you!"""


def admin_message(settings: Settings, kind: MailboxKind) -> str | None:
    """The message with our app's ID filled in, or None if this copy has no ID."""
    if kind is MailboxKind.OUTLOOK:
        client_id = microsoft_client_id(settings)
        if not client_id:
            return None
        # "organizations" means the company of whoever signs in, so one link fits everyone
        link = "https://login.microsoftonline.com/organizations/adminconsent?"
        return MICROSOFT.format(link=link + urlencode({"client_id": client_id}))
    client_id = google_client_id(settings.paths.gmail_credentials)
    return GOOGLE.format(client_id=client_id) if client_id else None
