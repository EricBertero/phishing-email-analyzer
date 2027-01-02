# Backlog

Ordered by priority. Each owner works from the top of their own items. `PROCESS.md` says how
items get picked, and `TEAM.md` says who the owners are.

Status is `todo`, `done`, `needs Eric` or `parked`. IDs never change, so they aren't always in
order.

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

Made by Eric on 2026-12-27.

| ID | Decision | What follows |
|---|---|---|
| D1 | Installed app, because it's simpler | No accounts, servers or customer mail to look after. Google still has to verify the app before strangers can connect Gmail. Its [yearly security assessment](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification) is described for apps that access data through a server, so an installed app may avoid it. Google has to confirm that. Changed on 2027-01-02, see D6. |
| D2 | New project, the hackathon code is only a starting point | Item 32 removes what's left of the old code. |
| D3 | Free, reputable threat intel | Sources are picked in [THREAT_INTEL.md](THREAT_INTEL.md). Items 29 to 31 build it. |
| D5 | First customer: a business of about 5 employees on Gmail and Outlook | Outlook moved up from phase 3. Each employee installs the app for their own mailbox, which is our assumption until Eric says otherwise. |
| D4 | The repo stays public for now, because it's simpler | CodeQL is free on public repos, so it keeps running. Anyone can read the detection rules, so look at this again before the first sale. If it goes private, CodeQL skips itself. |
| D6 | A small online service for the company part (2027-01-02) | It keeps the people, rules, counts and reported emails. Mail is still checked on each computer. Eric picks the hosting before anything goes online, and it may bring back the yearly assessment from D1. |

## Phase 1: detection you can trust

| ID | Item | Done when | Owner | Status |
|---|---|---|---|---|
| 1 | Detection benchmark | A labelled set of made-up phishing and normal emails runs in CI and prints catch rate and false alarm rate. A pull request that makes either worse fails. | Detection | done |
| 2 | Catch business email compromise | Gift card, changed bank details and fake boss emails with no link score Suspicious or higher, and normal invoices in the benchmark don't. | Detection | done |
| 29 | Second phishing list | Phishing.Database is checked on the computer after popular and shared sites are filtered out, following the rules in THREAT_INTEL.md. A normal Google Sites link isn't flagged. | Threat intel | done |
| 30 | Domain age | A link or sender domain registered in the last 30 days adds points. An unknown age adds none. | Threat intel | done |
| 3 | Protect names inside the company | The user can list VIPs and their real addresses. The same name from another address gets flagged. | Detection | done |
| 4 | Flag first-time senders | A first message from a sender adds a small signal, stronger when combined with a payment request. | Detection | done |
| 5 | Read QR codes | Links in QR images and PDFs go through the same checks as normal links. | Detection | done |
| 6 | Don't hide emails that failed analysis | An email that breaks the analyzer gets a visible label and a retry. Today the error is saved, the email gets no label, and it's never scanned again. | Engineering | done |
| 7 | Check who wrote the authentication results | The top `Authentication-Results` header is trusted only if the mailbox provider's server wrote it. Uploaded `.eml` files can fake it today. | Detection | done |
| 31 | Stronger local attachment checks | Macro code, PDF links and scripts, and disk images are inspected on the computer, without uploading anything. | Detection | done |
| 8 | More languages | Phrase checks cover French and Spanish as well as English and Italian. | Detection | done |
| 39 | Ask the computer's antivirus about attachments | On Windows, each attachment is checked by the installed antivirus through AMSI, in memory. The app uploads nothing. The EICAR test file is flagged. | Threat intel | done |
| 40 | Threat lists that work on the computer | CERT Polska, malware file hashes and Spamhaus DROP are downloaded, refreshed when mail is checked, and compared locally. An old or broken list makes the verdict partial. | Threat intel | done |
| 108 | Only trust spam marks from the mailbox's own server | A sender who writes `X-Spam-Flag: YES` into an email doesn't get the spam label. The points stay. | Threat intel | done |
| 107 | Use Microsoft's own answer | When Microsoft 365 wrote "phishing" or "spam" into an email it received, the verdict and the spam or phishing label use it. A scammer can't fake "spam" to hide phishing. | Threat intel | done |
| 106 | Links that imitate a company | A link such as `paypal.com.bad.example` or `usps-redelivery.example` adds points, and a popular real site never does. A link ending in the reader's own address adds points too. Real country sites such as walmart.ca can send mail without a warning. | Threat intel | done |
| 105 | Look inside links | A link rewritten by Microsoft Safe Links, Proofpoint, Cisco or Barracuda is checked as the original, and a link hidden in a redirect such as `google.com/url?q=` gets every link check. | Threat intel | done |
| 104 | More free hosts | Listed names on 23 more hosts, such as mooo.com and short.gy, are flagged. Popular names on them aren't. | Threat intel | done |
| 103 | Credits for the lists inside the app | A page linked from every screen names each list, who made it and its license, with the full text where the license asks for it. | Threat intel | done |
| 102 | Listed phishing sites on free hosting | A listed name on Weebly, GoDaddy, GitBook and similar hosts is flagged, and other names on them aren't. | Threat intel | done |
| 101 | New domains without asking anyone | A list of domains registered in the last week is kept on the computer. A sender or link domain on it adds points, and a missing day makes the verdict partial. | Threat intel | done |
| 43 | Scams from the scammer's own domain | At least 70% of a newly written set of phishing emails is caught and at most 4% of the normal ones are flagged. The latest try, on 60 attacks and 130 normal emails and adverts that nobody working on the checks has read, caught 34 (57%) when the sender is new and 29 (48%) when the sender isn't compared. It flagged none of the normal ones. The same emails gave 30 and 26 before the changes. The word model notices 20 of the 26 it missed with a new sender, but it can't cause a warning by itself, and they have no strong second sign. | Detection | todo |
| 44 | Read links the way a browser does | Links like `https:/site`, `b%61d.example` and full-width letters give the same site name a browser would open. The threat intel branch already has working code. | Detection | done |
| 45 | Requests for staff records | An email asking for everyone's tax forms or payslips gets flagged. | Detection | done |
| 46 | Measure on real normal mail | One command downloads the public SpamAssassin emails, scores them and prints the false alarm rate. No real email goes in the repo. On 2026-12-31 it flagged 24 of 4,150 (0.6%). The emails are from 2002 and 2003 and have no sender checks. | Detection | done |
| 47 | Brand names that are also normal words | A newsletter called "The Weekly Ledger" isn't treated as the company Ledger. | Detection | done |
| 201 | Check attachments that have no file name | A program, script or web page sent without a file name gets the same checks as a named one. Pictures and meeting invites inside a message stay out. | Detection | done |
| 202 | Show the real reason for a scam warning | The saved evidence keeps the site the reader would sign in to, however many normal looking decoy links there are, and shows the whole amount asked for. Up to 20 sites are saved, and more decoys than that can still hide the real one when they look just like it. Amounts in words, and from a million up without dots or commas, are left out, because such a long number can be a bank account. | Detection | done |
| 203 | Bank detail scams in German | An email in German asking to pay to a new account gets flagged. | Detection | done |
| 204 | Scams in more languages | The scam story checks also work in Portuguese, Dutch, Chinese and other common languages. Today only account threats are known in those. | Detection | todo |
| 205 | Say if a bad email is spam or phishing | A warning says likely phishing, likely spam or unsure, apart from the score. An advert is never called phishing on the test emails, and at least 60% of adverts nobody has read before are recognised when the sender is new. | Detection | done |
| 206 | Record every sender check | SPF, DKIM and DMARC results are saved with each email, also the ones that passed or can't be trusted, so the email page can explain them. | Detection | done |
| 207 | Recognise adverts from a new mailbox | The app also says likely spam before it knows who usually writes, and when the same company writes again. Today only 2 of 40 are recognised then. | Detection | todo |
| 208 | Learn the wording of phishing | A small word model that runs on the computer adds up to 25 points. It never causes a warning by itself or pushes an email to High or Critical, and it adds no warnings to normal test emails that nobody has read before. | Detection | done |
| 209 | Find senders without a name | A sender whose name and address are only everyday words, like Parcel Service at parcel-redelivery.com, gets 15 points. No unread normal email gets flagged because of it. | Detection | done |
| 210 | Damaged PDFs that hide a newer version | A PDF with a broken list of contents either has its newest version read or is marked as not fully checked. QR codes on sharp scans of a whole page are read. | Detection | done |

## Phase 2: safe to use every day

| ID | Item | Done when | Owner | Status |
|---|---|---|---|---|
| 12 | Separate data per mailbox | Results and the Gmail position are stored per account. | Engineering | done |
| 18 | Outlook and Microsoft 365 mailboxes | Scanning, labels and quarantine work through Microsoft Graph. | Engineering | done |
| 501 | Try Outlook on a real mailbox | Eric registers the app with Microsoft, signs in, and one real mailbox is scanned, labelled and quarantined. | Engineering | needs Eric |
| 32 | Remove the old hackathon code | `legacy/` is gone, and anything in `src` copied from it is rewritten. | Engineering | done |
| 9 | Remove real addresses from test emails | The sample emails in `tests/fixtures` contain no real person's address. Old commits will still have them. | Detection | todo |
| 10 | Correct a wrong verdict | "Safe" and "Phishing" buttons fix the label and remember the sender. | Design | done |
| 11 | Undo quarantine | One click puts a quarantined email back in the inbox. | Design | done |
| 13 | Delete old data | Results and reports are removed after a set number of days, and "delete everything" works. | Engineering | done |
| 14 | Protect the Gmail token | `token.json` is no longer readable by other users of the computer. Today it's a plain file with default permissions. | Engineering | done |
| 15 | Versioned database updates | Databases from every older version open without losing anything, and a failed upgrade changes nothing. An older app refuses a newer database instead of damaging it. | Engineering | done |
| 16 | Fixed library versions | A lock file makes every install and release use the same versions. | Engineering | done |
| 17 | Trial on real mailboxes | Five volunteers run it for a month in dry-run mode and report wrong verdicts. Needs items 1, 6, 10 and 14. | Product information | needs Eric |
| 41 | Email page in plain words | Opening an email shows one of three verdicts, what to do and what gave it away, with no technical words outside the details. | Design | done |
| 42 | Home and email list in plain words | Home lists only the emails that need a decision, and the list uses the same three verdicts as the email page. | Design | done |
| 506 | Home and list stay fast with lots of mail | The verdict is saved with each email, so Home and the filtered list don't re-read every email. 50,000 emails load in under a second. | Engineering | done |

## Phase 3: ready to sell

| ID | Item | Done when | Owner | Status |
|---|---|---|---|---|
| 33 | No non-commercial services in the paid version | VirusTotal, AbuseIPDB, URLhaus, Spamhaus DQS and Hybrid Analysis can't be turned on in the version we sell. Needs items 29 to 31. | Threat intel | done |
| 511 | Releases with the installer | Every release has the tested Windows installer, and the installed app says on Home when a newer version is out. | Engineering | done |
| 26 | Signed installer with updates | The installer is signed, so Windows doesn't warn about it, and the app updates itself. macOS follows. Signing needs a certificate from Eric. | Engineering | needs Eric |
| 508 | Windows installer | An installer that needs no Python or admin password. The app starts with Windows, has an icon next to the clock, and keeps its data in the user's own folder. Every build is installed and tried on a real Windows machine. | Engineering | done |
| 301 | My inbox | The first page shows the emails that need a look next to the chosen one. The user can move an email out of the inbox and back, and trust or block a sender. Trust only counts for a proven address and never hides a dangerous file or link. | Design | done |
| 302 | People and invites | An admin invites people with a code, they sign in with Google or Microsoft, and the admin never sees anyone's mail. Needs the small online service, and hosting chosen by Eric. | Engineering | todo |
| 303 | Company rules and overview | The admin sets rules for everyone and sees counts per person. Needs item 302. | Design | todo |
| 304 | Ask the admin | A user sends one email to the admin to judge, and the answer shows in their inbox. Needs item 302. | Design | todo |
| 305 | Pull a scam from every inbox | One click by the admin moves the same scam out of everyone's inbox. Needs item 304. | Engineering | todo |
| 34 | Setup and settings in the dashboard | Everything in `config.yaml` and `.env` that a customer needs can be changed in the browser. No terminal. | Design | todo |
| 19 | Setup without Google Cloud | The user clicks "Connect Gmail" and signs in. Needs Google's app verification. | Engineering | todo |
| 20 | Alerts | The user gets a message when a Critical email arrives. | Design | todo |
| 35 | Licence keys and payment | A customer can buy, activate and cancel. Needs pricing from Eric. | Engineering | needs Eric |
| 27 | Privacy policy, terms and data agreement | Reviewed by a lawyer and linked from the product. | Product information | needs Eric |
| 36 | Google app verification | Google approves the app, and says in writing whether the security assessment applies. Needs item 27 and a website. | Engineering | needs Eric |
| 502 | Microsoft publisher verification | Microsoft shows the app as coming from a verified publisher. A company admin still approves it once. | Engineering | needs Eric |
| 503 | Start without internet | `phish run` waits for the connection when the computer starts offline. Today it stops with an error. | Engineering | done |
| 504 | One email that never downloads | After a few failed tries the email is recorded as an error and shown, and scanning goes on at normal speed. Today it holds back the position and slows checks to every 15 minutes. | Engineering | done |
| 507 | A second check never hides a threat | When a service is down during a second check, the earlier, worse verdict and its label stay until a complete check says otherwise. | Engineering | done |
| 509 | Give up on a broken email with `--once` | `phish run --once` also moves on after three tries. The count is saved, so a restart goes on counting too. | Engineering | done |
| 510 | Reports in every language | The PDF report shows Chinese, Arabic and other scripts, using the fonts on the computer. A character no font has shows as a question mark, with a note that the HTML report has it. | Engineering | done |
| 512 | Odd headers can't stop the scan | An email with very long or oddly written headers is read about as fast as any other, and nothing in it is left out of the checks. | Engineering | done |
| 513 | Odd emails can't upset the terminal or the upload page | `phish` shows names and subjects as plain text, without formatting or control codes from the email. An email that can't be read is shown as not checked, and the other files still get their result. | Engineering | done |
| 505 | Show one mailbox at a time | After changing account, the dashboard shows only the current mailbox's emails, reports and scan requests, and the uploaded files. The upload page explains Outlook too. | Engineering | done |
| 37 | Setup guide and help pages | A non-technical person sets it up using only the guide. Needs items 26 and 34. | Product information | todo |
| 38 | Product website text | A page says what it does, for whom, what it can't do and how data is handled. Every claim is true today. | Product information | done |

## Parked: only for a hosted version

| ID | Item | Done when | Owner | Status |
|---|---|---|---|---|
| 21 | Accounts and login | Sign-in with two-factor, and each customer sees only their own data. | Engineering | parked |
| 22 | Server database and job queue | Many mailboxes scan at once on PostgreSQL. | Engineering | parked |
| 23 | Business admin view | An admin sees all company mailboxes and sets the rules. Needs item 21. | Engineering | parked |
| 24 | Deployment, backups and monitoring | A merge deploys to staging, and Eric approves production. | Engineering | parked |
| 25 | Billing | Customers can subscribe, change plan and cancel. | Engineering | parked |
| 28 | Google security assessment | Passed and scheduled yearly. | Engineering | parked |
