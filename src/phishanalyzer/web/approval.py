"""Code Created by: Eric Bertero

[2026-12-27]
* approval.py
* Writes the message an employee sends when their company has to approve the app first.
"""

from __future__ import annotations

from urllib.parse import urlencode

from phishanalyzer.config import MailboxKind, Settings
from phishanalyzer.providers.app_ids import google_client_id, microsoft_client_id, shipped_id

# Anyone could send a message like this with their own app in it. So this comes before the steps,
# and has no link, because a scammer would change the link too.
CHECK = """

First check that this message is about the real app. On github.com, search for the project \
EricBertero/phishing-email-analyzer and open docs/COMPANY_SETUP.md. The ID there has to be the \
same as the one below."""

GOOGLE = """\
Hi,

I'd like to use Phishing Email Analyzer, a program on my computer that checks my work email for \
phishing. Google says an admin has to allow it first. It only has to be done once for the whole \
company.{check}

1. Sign in to https://admin.google.com
2. Go to Security > Access and data control > API controls > Manage app access.
3. Choose "Configure new app" and search for this ID:
   {client_id}
4. Pick the app, choose only the people who will use it, then choose Trusted. Trusted lets an app \
ask for any Google data, but this one only asks for email. If it ever asks for more, block it.

Each person still signs in on their own, and the app on their computer only opens their own \
mailbox. It reads, labels and moves email. Google's permission for that also allows \
sending and deleting, but the app does neither.

Thank you!"""

MICROSOFT = """\
Hi,

I'd like to use Phishing Email Analyzer, a program on my computer that checks my work email for \
phishing. Microsoft says an admin has to allow it first. It only has to be done once for the \
whole company.{check}

1. Open this link and sign in as an admin:
   {link}
2. Check that the page is on login.microsoftonline.com. It should ask to read and write the \
signed-in person's mail, sign them in, see their basic profile, and keep that access. If it asks \
for anything else, like files or everyone's mail, don't accept. Otherwise choose Accept.
3. The next page may say it can't be reached. That's normal, the approval is already saved.

Each person still signs in on their own, and the app on their computer only opens their own \
mailbox. It reads, labels and moves email. Microsoft's permission for that also allows \
deleting, but the app doesn't do it, and it can't send any.

Thank you!"""


def admin_message(settings: Settings, kind: MailboxKind) -> str | None:
    """The message with our app's ID filled in, or None if this copy has no ID."""
    if kind is MailboxKind.OUTLOOK:
        client_id, ours = microsoft_client_id(settings), shipped_id("microsoft")
    else:
        client_id, ours = google_client_id(settings.paths.gmail_credentials), shipped_id("google")
    if not client_id:
        return None
    # an ID they registered themselves isn't in our guide
    check = CHECK if client_id == ours else ""
    if kind is MailboxKind.GMAIL:
        return GOOGLE.format(client_id=client_id, check=check)
    # "organizations" means the company of whoever signs in, so one link fits everyone
    link = "https://login.microsoftonline.com/organizations/adminconsent?"
    return MICROSOFT.format(link=link + urlencode({"client_id": client_id}), check=check)
