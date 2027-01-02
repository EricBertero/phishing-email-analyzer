# Setting up a company

For whoever manages the company's email. You approve the app once, then each person installs it
and signs in. Nobody has to create anything in Google Cloud or Microsoft Entra.

This hasn't been tried on a real company account yet, so tell us where a screen looks different.

## 1. Approve the app

The easiest way to get the exact link or ID is from the app. Install it on one computer, and on
the first screen, "Connect your email", pick Gmail or Outlook in the line about admin approval.
It shows a message with everything filled in.

If someone sent you that message, compare its ID with this table first. Scammers can write a
message that looks the same with their own app in it. The address of this page should start with
`github.com/EricBertero/phishing-email-analyzer`. If the table has no ID yet, don't approve
anything.

| | Our app's ID |
|---|---|
| Google | Not registered yet |
| Microsoft | Not registered yet |

### Microsoft 365

1. Open the link from the message and sign in as an admin. A Cloud Application Administrator or
   a Global Administrator can approve it.
2. Check that the address starts with `https://login.microsoftonline.com/`. It
   should ask to read and write the signed-in person's mail, sign them in, see their basic profile
   and keep that access. If it asks for anything else, don't accept.
3. Choose **Accept**. The next page may say it can't be reached. The approval is already saved.

### Google Workspace

1. Sign in to the [Admin console](https://admin.google.com) and go to **Security > Access and
   data control > API controls > Manage app access**.
2. Choose **Configure new app** and search for the ID from the message.
3. Pick the app, choose only the people who will use it, then choose **Trusted**.

Trusted lets an app ask for any Google data, not only email. This app only asks for email, so if a
sign-in page with its name ever asks for Drive or anything else, refuse and block it. The smaller
choice, **Specific Google data**, may not work until Google has verified the app. After that, use it
with `https://www.googleapis.com/auth/gmail.modify` and Google's sign-in scopes.

Google can take up to 24 hours to apply it. Free @gmail.com accounts have no admin, so skip this
step. Until Google has verified the app, those people see "Google hasn't verified this app" when
they sign in.

### What you're approving

Each person signs in on their own, and the app on their computer can only open their own mailbox.
There's no key that opens every mailbox, and no server of ours that receives email.

The app reads, labels and moves email. It never sends or deletes any. The permissions allow more
than that, because there's no smaller one that can move email: Google's also covers sending and
deleting, and Microsoft's covers deleting.

## 2. Install it on each computer

Each person can run the installer without an admin password. To install it on many computers with
a management tool, run this **as the person who will use it**, not as the system account:

```
PhishingEmailAnalyzer-Setup-<version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS=startup
```

It starts the next time the person signs in to Windows.

## 3. Each person signs in

They open the app, click **Connect Gmail** or **Connect Outlook**, sign in, and choose what
happens to dangerous emails. After that, new email is checked while the app is running.

## Taking access away

- Microsoft 365: in the Entra admin center, open **Enterprise applications**, find the app and
  set **Enabled for users to sign in** to **No**.
- Google Workspace: on the same **Manage app access** page, change the app to **Blocked**.
- One person: they remove the app in their own Google or Microsoft account.
