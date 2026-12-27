# Backlog

Ordered by priority. Work from the top. `PROCESS.md` says how items get picked.

Status is `todo`, `done` or `needs Eric`. "Fits" says whether an item is needed for a hosted
service, an installed app, or both.

## What the code review found (2026-12-27)

353 tests pass with 90% coverage, and about 3,000 randomly damaged emails went through the
parser without a crash. The base is solid. Detection is the weak spot. Four made-up attack
emails sent from an ordinary Gmail account, scored offline, all came out Clean:

| Email | Score |
|---|---|
| "CEO" asking for gift cards | 15 |
| Supplier asking to use a new IBAN | 5 |
| Account suspension notice in French | 5 |
| "Scan this QR code" with an image | 5 |

Passing SPF, DKIM and DMARC only proves the mail came from Gmail, and these have no bad link
or file for threat intel to catch.

## Decisions

| ID | Decision | Why it matters | Status |
|---|---|---|---|
| D1 | Hosted service or installed app | Decides everything in phase 3. Google requires a [yearly security assessment](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification) for apps that can access Gmail data through a server. | needs Eric |
| D2 | License, and permission from the hackathon team | The repo is public with no license file, and the README credits another team's project. Sort out who owns what before selling it. | needs Eric |
| D3 | Budget for threat intel | VirusTotal's free API [can't be used in commercial products](https://docs.virustotal.com/reference/public-vs-premium-api). AbuseIPDB's free plan is [non-commercial](https://www.abuseipdb.com/legal), and URLhaus [may need a paid subscription](https://urlhaus.abuse.ch/api/). The README lists Spamhaus DQS as non-commercial too. | needs Eric |
| D4 | Keep the repo public or make it private | Anyone can read the detection rules and this backlog. | needs Eric |

## Phase 1: detection you can trust

| ID | Item | Done when | Fits | Status |
|---|---|---|---|---|
| 1 | Detection benchmark | A labelled set of made-up phishing and normal emails runs in CI and prints catch rate and false alarm rate. A pull request that makes either worse fails. | both | todo |
| 2 | Catch business email compromise | Gift card, changed bank details and fake boss emails with no link score Suspicious or higher, and normal invoices in the benchmark don't. | both | todo |
| 3 | Protect names inside the company | The user can list VIPs and their real addresses. The same name from another address gets flagged. | both | todo |
| 4 | Flag first-time senders | A first message from a sender adds a small signal, stronger when combined with a payment request. | both | todo |
| 5 | Read QR codes | Links in QR images and PDFs go through the same checks as normal links. | both | todo |
| 6 | Don't hide emails that failed analysis | An email that breaks the analyzer gets a visible label and a retry. Today the error is saved, the email gets no label, and it's never scanned again. | both | todo |
| 7 | Check who wrote the authentication results | The top `Authentication-Results` header is trusted only if the mailbox provider's server wrote it. Uploaded `.eml` files can fake it today. | both | todo |
| 8 | More languages | Phrase checks cover French and Spanish as well as English and Italian. | both | todo |

## Phase 2: safe to use every day

| ID | Item | Done when | Fits | Status |
|---|---|---|---|---|
| 9 | Remove real addresses from test emails | The sample emails in `tests/fixtures` and `legacy` contain no real person's address. Old commits will still have them. | both | todo |
| 10 | Correct a wrong verdict | "Safe" and "Phishing" buttons fix the label and remember the sender. | both | todo |
| 11 | Undo quarantine | One click puts a quarantined email back in the inbox. | both | todo |
| 12 | Separate data per mailbox | Results and the Gmail position are stored per account. Today they're stored per provider, so switching Gmail accounts reuses the old account's position. | both | todo |
| 13 | Delete old data | Results and reports are removed after a set number of days, and "delete everything" works. | both | todo |
| 14 | Protect the Gmail token | `token.json` is no longer readable by other users of the computer. Today it's a plain file with default permissions. | both | todo |
| 15 | Versioned database updates | Upgrading an older database is tested. Today only adding columns is supported. | both | todo |
| 16 | Fixed library versions | A lock file makes every install and release use the same versions. | both | todo |
| 17 | Trial on real mailboxes | Five volunteers run it for a month in dry-run mode and report wrong verdicts. Needs items 1, 6, 10 and 14. | both | needs Eric |

## Phase 3: ready to sell

| ID | Item | Done when | Fits | Status |
|---|---|---|---|---|
| 18 | Microsoft 365 mailboxes | Scanning, labels and quarantine work through Microsoft Graph. Needs item 12. | both | todo |
| 19 | Setup without Google Cloud | The user clicks "Connect Gmail" and signs in. Needs D1 and Google's app verification. | both | todo |
| 20 | Alerts | The user gets a message when a Critical email arrives. | both | todo |
| 21 | Accounts and login | Sign-in with two-factor, and each customer sees only their own data. Needs D1. | hosted | todo |
| 22 | Server database and job queue | Many mailboxes scan at once on PostgreSQL. Needs D1. | hosted | todo |
| 23 | Business admin view | An admin sees all company mailboxes and sets the rules. Needs item 21. | hosted | todo |
| 24 | Deployment, backups and monitoring | A merge deploys to staging, and Eric approves production. Needs D1. | hosted | todo |
| 25 | Billing | Customers can subscribe, change plan and cancel. Needs D1 and pricing. | hosted | todo |
| 26 | Signed installer with updates | Windows and macOS installers that need no Python and update themselves. Needs D1. | installed | todo |
| 27 | Privacy policy, terms and data agreement | Reviewed by a lawyer and linked from the product. | both | needs Eric |
| 28 | Google security assessment | Passed and scheduled yearly. Needs D1. | hosted | needs Eric |
