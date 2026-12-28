# Privacy policy

**DRAFT. No lawyer has reviewed this. Don't publish it or rely on it yet.** Parts in
[BRACKETS] still need to be filled in. It was checked against the code on 2026-12-27.

Who we are: [COMPANY OR OWNER NAME], [ADDRESS]. Questions: [CONTACT EMAIL].
Effective date: [DATE].

## The short version

Phishing Email Analyzer runs on your computer. We don't receive your email, your results or
your passwords. We run no account system and collect no usage statistics. Some checks use
outside services, listed below, and those do receive parts of an email.

## Access to your mailbox

### Gmail

You sign in with Google and allow the app to read your mail and change its labels. Google
words this permission to also include sending mail. The app has no feature that sends or
deletes mail. You can remove its access at any time at
https://myaccount.google.com/permissions.

The app's use of information received from Google APIs follows the
[Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy),
including the Limited Use requirements.

### Outlook and Microsoft 365

You sign in with Microsoft and allow the app to read and change your mail. This permission
doesn't allow sending. The app sets categories and, if you turn on quarantine, moves Critical
mail to a "Phish Quarantine" folder. It has no feature that deletes mail. Remove its access in
your Microsoft account's app permissions, or ask your company's administrator.

## What is saved on your computer

| Saved | What's in it |
|---|---|
| Results database | Sender name, address and IP address, subject, dates, message ID, score and the reasons for it. Reasons can include links, domains, attachment names and short phrases from the email |
| Reports, for Critical emails | The above, plus who the email was sent to, its links, attachment names and fingerprints, and its delivery details. An AI summary if you turned that on |
| Lookup cache | Links, domains, IP addresses and attachment fingerprints that were checked, with the answers |
| Sandbox queue | Attachment name, size and fingerprint, and the result |
| Sign-in token and keys | What the app needs to reach your mailbox and any services you set up. The Outlook token is encrypted on Windows, and readable only by your user elsewhere |

The full message and its attachments are not saved. A file you upload to the dashboard is not
kept, but its results are.

The app also prints each scanned email's sender address and subject in its window.

Apart from the Outlook token on Windows, these files are not encrypted by the app. Anyone who can use your computer account may be able
to read them, and the dashboard has no password. It only accepts connections from your own
computer.

## What is sent to others

**Free threat lists (on unless you turn them off).** The app downloads lists from CERT Polska,
GitHub (file fingerprints published by ESET and Cisco Talos, collected by MicroHealth) and
Spamhaus, then compares on your computer. Nothing from your mail is sent. As with any
download, those sites see your computer's IP address.

**Everything below is off until you set it up.**

| Service | What it receives |
|---|---|
| URLhaus | Links and website names from the email |
| Spamhaus DQS | The sender's IP address and domains, through your DNS service |
| Passive Spam Block List | The sender's IP address, through your DNS service |
| AbuseIPDB | The sender's IP address |
| VirusTotal | Attachment fingerprints and some links |
| Hybrid Analysis | Attachment fingerprints. If you also turn on the sandbox, the file itself and its name, and other users of that service may see it |
| Anthropic (AI summary) | The findings, sender's name and domain, subject, website names from links, attachment names and sizes, and the start of the message (up to 1,500 characters unless you change it) with details like email addresses and card numbers masked |
| rspamd | **The whole email, including attachments**, sent to the server address you enter. Use a server you control |

The AI summary turns on when an Anthropic key, or an Anthropic sign-in already on your
computer, is available. Masking is automatic and can miss things.

Each service has its own privacy policy and terms, and may keep what it receives.

## Keeping and deleting

Results and reports stay until you delete them. The app doesn't delete old data by itself yet.
To remove everything, close the app and delete its `data` and `reports` folders, the sign-in
token file and your `.env` file, then remove the app's access in your Google or Microsoft
account. Labels and categories already added to your mail stay until you remove them in your mailbox.

## Other people's information

Emails contain information about the people who sent them. If you use the app for work, your
business decides how that information is handled and should tell its staff the app is in use.

## Your rights and changes

Because your data stays with you, you can see and delete it yourself. For anything about this
policy, write to [CONTACT EMAIL]. If the app starts collecting anything, for example to handle
payments or licences, this policy will be updated before that happens.

## For the lawyer and owner (remove before publishing)

- Check this against Canada's privacy law (PIPEDA) and the laws of wherever it is sold.
- Check that sending parts of an email to Anthropic and other services is allowed under
  Google's Limited Use rules, and what consent screen is needed.
- No data processing agreement is drafted, because we receive no customer data. Confirm that
  is right.
- Check what Microsoft requires of an app that asks for access to mail.
- Outlook support has never run on a real mailbox. Recheck this policy after it has.
