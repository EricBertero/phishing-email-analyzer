# Phishing Email Analyzer

Watches your inbox and scores every incoming email for phishing risk. It combines
several signals: authentication results (SPF/DKIM/DMARC), header anomalies, a spam score,
URL and IP/hostname reputation, and attachment analysis (file type, VirusTotal, and
Hybrid Analysis sandboxing). Each email gets a Gmail label (`Phish/Clean` …
`Phish/Critical`). Critical cases also get an HTML/PDF report with an AI-written summary.

> **Status: feature-complete rebuild, not yet battle-tested on real mailboxes.** It needs a
> trial on real mailboxes before you rely on it.

## Roadmap

- [x] **1. Foundation**: package layout, config, core models, CLI, CI
- [x] **2. Offline core**: email parser and static analyzers, scoring, `phish scan-eml`
- [x] **3. Gmail**: OAuth, History API polling, labels, SQLite storage
- [x] **4. Threat intel**: URLhaus, Spamhaus DQS, AbuseIPDB, VirusTotal, optional rspamd
- [x] **5. Sandbox**: Hybrid Analysis detonation with async re-scoring
- [x] **6. Reports**: HTML/PDF plus a Claude-written summary for Critical emails
- [x] **7. Dashboard**: FastAPI web UI

## Install on Windows

1. Open the newest run in
   [this list](https://github.com/EricBertero/phishing-email-analyzer/actions/workflows/windows-app.yml?query=branch%3Amain+event%3Apush+is%3Asuccess), download `windows-installer` at the bottom of the page and unzip it.
2. Run `PhishingEmailAnalyzer-Setup`. The installer isn't signed yet, so Windows may warn about
   it. Choose **More info**, then **Run anyway**.
3. The app opens in your browser. Its icon is next to the clock, with **Open**, **Open data
   folder** and **Quit**. To look around first, start **Phishing Email Analyzer (example data)**
   from the Start menu.

On the first screen, connect Gmail or Outlook by signing in. The buttons need our app IDs, which are
added when the installer is built ([how](docs/REGISTER_APPS.md)). A company's admin may have to
approve the app once, and [COMPANY_SETUP.md](docs/COMPANY_SETUP.md) explains that.

Settings, results and sign-ins are in `%LOCALAPPDATA%\Phishing Email Analyzer`. Put
`credentials.json`, `config.yaml` and `.env` there if you use them. If something goes wrong, the
reason is in `app.log` in the same folder.

## Setup from the source code

Requires Python 3.12+.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows; use `source .venv/bin/activate` elsewhere
python -m pip install --require-hashes -r requirements.txt   # the versions we test with
python -m pip install --no-deps --no-build-isolation -e .
```

Configure:

1. `cp .env.example .env` and add the API keys you have. Every integration is optional,
   and a missing key simply disables that check.
2. Optionally, `cp config.example.yaml config.yaml` to tune thresholds, weights and polling.
3. Run `phish config` to see the effective configuration and which integrations are active.

## Watching Gmail

One-time setup:

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and
   enable the **Gmail API**.
2. Configure the **OAuth consent screen** (External, in testing mode), then add your own
   Gmail address as a test user.
3. Under **Credentials**, create an **OAuth client ID** of type **Desktop app**. Download
   the JSON and save it as `credentials.json` in the project folder.
4. Run `phish auth`. A browser window opens for you to sign in and approve access, and
   the token is saved to `token.json`.

The app asks only for the `gmail.modify` scope, which lets it read mail and change
labels. It never sends or deletes mail.

Answers given on the setup screen are saved in `data/choices.json` and win over `config.yaml`.
Delete that file to go back to what the config says.

```bash
phish run --dry-run --once   # scan the latest emails once, change nothing in Gmail
phish run                    # keep watching and labelling; dashboard on http://127.0.0.1:8000
phish recent                 # verdicts stored in data/phishanalyzer.db
phish recent --level critical
```

On the first run it scans the `backfill_count` most recent inbox messages. After that it
reads Gmail's change history, so only new mail is scanned, and restarts don't rescan old
mail. Each message gets one of the labels `Phish/Clean`, `Phish/Low`, `Phish/Suspicious`,
`Phish/High` or `Phish/Critical`. An email that can't be checked gets `Phish/Not checked`, and
the scanner tries it again for about 10 hours. Set `quarantine_critical: true` to also move
Critical mail out of the inbox. If the mailbox can't be reached, nothing is skipped: the
scanner backs off and resumes from where it stopped. The database stores only headers, scores
and findings, never full message bodies or attachments. A finding can include a link or the
short phrase that triggered it. Results are stored per mailbox, but if you change account the
dashboard still lists the old account's results too.

## Watching Outlook

Works with Microsoft 365 and Outlook.com. It hasn't been tried on a real mailbox yet.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/), open **App
   registrations** and choose **New registration**. For the account types, pick any
   organizational directory and personal Microsoft accounts.
2. Under **Authentication**, add the platform **Mobile and desktop applications** with the
   redirect address `http://localhost`.
3. Under **API permissions**, add the delegated Microsoft Graph permission `Mail.ReadWrite`.
4. Copy the **Application (client) ID** into `config.yaml`:

   ```yaml
   mailbox: outlook
   outlook:
     client_id: 00000000-0000-0000-0000-000000000000
   ```

5. Run `phish auth` and sign in. In a company, a Microsoft 365 admin usually has to approve
   the app first, because Microsoft's
   [recommended settings](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies)
   don't let employees give an app access to their mail.

Verdicts show up as categories such as `Phish/Critical`. With `quarantine_critical: true`,
Critical mail moves to a folder called `Phish Quarantine`. The app can't send mail.

## Dashboard

`phish run` also serves a local web dashboard at **http://127.0.0.1:8000**
(`--no-dashboard` to turn it off). To browse the results without watching the mailbox:

```bash
phish serve           # dashboard only, on the existing database
phish serve --demo    # generated example data in a temporary database; try it first
```

- **Overview**: verdict counts and scanned emails per day for the last 14 days, the
  latest high-risk emails, the domains sending them, and the most common warning signs.
- **Emails**: every scanned email, filterable by verdict and searchable by subject or
  sender. Each email shows its score breakdown, report (HTML/PDF) and sandbox jobs, with
  buttons to analyse it again or (re)write its report.
- **Sandbox**: approve or decline attachment uploads when `sandbox_upload: ask`.
- **Upload**: drop in an `.eml` file to check it; the file itself is not kept.

The dashboard has no login, so it is built to stay on your computer. It refuses to
start on any address but loopback, rejects requests whose `Host` isn't local (DNS
rebinding) and cross-site form posts (CSRF token plus Origin check), and sends a strict
Content-Security-Policy. Reports are served with a policy that allows no scripts at all.

## Scanning files

Analyse saved emails (`.eml`: in Gmail, use ⋮ → *Download message*):

```bash
phish scan-eml suspicious.eml            # score breakdown
phish scan-eml *.eml --verbose           # include passed checks
phish scan-eml suspicious.eml --json     # machine-readable
phish scan-eml suspicious.eml --offline  # no threat-intel lookups: nothing leaves the machine
```

Forwarded emails work too: the original sender in the forwarded block is analysed as well.

### Checks

| Area | What it looks at |
|---|---|
| Authentication | SPF, DKIM (and alignment with From), DMARC, from the recipient server's `Authentication-Results` |
| Sender identity | brand impersonation in the display name, lookalike domains (`paypa1`, `paypal-secure`), display name showing another address, Reply-To to another organisation, machine-generated domains, abused TLDs, punycode |
| Origin | real sending IP taken from the trusted `Received` hop; residential/dynamic IPs |
| Spam filters | SpamAssassin/rspamd `X-Spam-*` and Exchange SCL verdicts (spam-positive only) |
| Content | credential requests, urgency, prize lures, payment lures (English and Italian); HTML forms |
| Links | shown vs. real destination, raw IPs, shorteners, free hosting used for phishing pages, punycode, `user@host` tricks. Links are never opened |
| Attachments | executables and scripts, double extensions, content that doesn't match its extension, Office macros and what they do, links, scripts and hidden files in PDFs, programs in disk images, HTML/SVG pages, archives containing executables, password-protected archives |
| Threat intel | see below: link, domain, IP and attachment reputation; a real spam score |

## Threat intel

Four free lists work without a key: phishing and scam sites from CERT Polska, more phishing sites
from Phishing.Database, malware file hashes published by ESET and Cisco Talos, and criminal
networks from Spamhaus DROP. A list of popular websites keeps those from being flagged by mistake. They're
downloaded to `data/lists`, refreshed when mail is checked, and compared on your computer, so nothing about your mail is sent
out. The app also keeps the list of domains
registered in the last week from [smet.cz](https://smet.cz/) (CC BY 4.0), because most scam sites are only days old. Turn them all off with `intel.blocklists: false`. Sources and terms are in
[docs/THREAT_INTEL.md](docs/THREAT_INTEL.md).

The services below are optional and free for personal use. They only work when you run the code
yourself: the installed Windows app never uses them, because their free plans don't allow it. Add the keys you have to `.env`
(see `.env.example`), then check everything:

```bash
phish doctor
```

`doctor` queries each configured service with a known test indicator: the EICAR test file
on VirusTotal, and Spamhaus's permanent test listings.

| Service | What it checks | Free tier |
|---|---|---|
| [URLhaus](https://auth.abuse.ch/) | links and their hosts against known malware-distribution URLs. A **live** URL forces Critical | generous |
| [Spamhaus DQS](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/) | sending IP (ZEN) and sender/link domains (DBL) over DNS. A link domain listed for phishing or malware forces Critical, and so does a DBL-listed sender that also fails DMARC | non-commercial use |
| [AbuseIPDB](https://www.abuseipdb.com/account/api) | community abuse reports for the sending IP | 1,000/day |
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | attachment hashes first, then up to `vt_max_urls_per_email` links. An attachment or link flagged by `vt_malicious_threshold` engines forces Critical | 4/min, 500/day |
| [Hybrid Analysis](https://www.hybrid-analysis.com/my-account?tab=%23api-key-tab) | existing sandbox reports for attachment hashes (a private lookup); also the sandbox itself, see below | free key |
| [PSBL](https://psbl.org/) | if the sending IP recently mailed a spam trap, over DNS. Off by default, turn it on with `intel.psbl: true` | no key needed |
| Domain age | how long ago the sender's and link domains were registered, asked from the domain registries. Off by default, turn it on with `intel.domain_age: true` | no key needed, 300/day |
| Your antivirus (Windows) | attachments, checked in memory by the antivirus already on the computer. Malware forces Critical. On by default, turn it off with `intel.antivirus: false` | no key needed |
| rspamd (self-hosted) | a real spam score from a full spam filter: Bayes, fuzzy hashes, RBLs | unlimited |

Results are cached in the database (`intel.cache_hours`), so restarts don't use up quota.
Registration dates are kept for 30 days.
When a service is down or its quota is used up, the verdict is marked *partial*. Partial
verdicts are re-checked automatically (up to 3 times over the next two days), and the
label is updated if the verdict changes.

### Sandbox

An attachment that neither VirusTotal nor Hybrid Analysis has ever seen is the case a
hash lookup can't help with. Such files can be detonated in the Hybrid Analysis sandbox,
which reports a verdict (`malicious` forces **Critical**, `suspicious` adds points).

**Uploading a file makes it visible to other users of the service**, and attachments are
often private documents, so this is controlled by `sandbox_upload` in `config.yaml`:

| Setting | What happens to an unknown attachment |
|---|---|
| `never` (default) | nothing is uploaded; the email is scored on the static checks and lookups |
| `ask` | the file is queued and waits until you approve it |
| `always` | the file is uploaded automatically |

```bash
phish sandbox list          # jobs waiting for approval (or in progress)
phish sandbox approve 3     # or: approve --all
phish sandbox reject 4      # or: reject --all
```

What is never uploaded: files VirusTotal already knows (their verdict comes from
VirusTotal), images and plain text, files over `sandbox.max_file_mb`, files from local
`.eml` scans, and anything during `--dry-run`. Samples are sent with Hybrid Analysis's
"do not share with third parties" flag and without community access, unless you set
`sandbox.share_third_party: true`. The original file name is sent, since the analysis
depends on the extension.

The email is scored right away with what is known and labelled as usual. The sandbox
takes minutes; when it finishes, `phish run` re-scores the email and updates its Gmail
label, so a file that turns out to be malware moves the email to `Phish/Critical`.
Attachments are never stored: the worker fetches the message again from Gmail when it is
time to upload, and keeps the file in memory only.

Run `phish doctor` to check the key. This part of the client was written from the API
documentation and integrations that use it, and has not yet been run against a live key.

To get a real spam score, run rspamd in Docker and point the analyzer at it:

```bash
docker run -d --name rspamd -p 11333:11333 rspamd/rspamd
```

```yaml
# config.yaml
intel:
  rspamd_url: http://localhost:11333
```

## Reports

Every email at or above `reports.min_level` (default: Critical) gets an incident report
in `reports/`, as HTML and PDF. A report has the verdict, what to do, every finding with
its points, the indicators of compromise, attachment hashes, authentication results and
the delivery path. Links, domains and addresses are **defanged** (`hxxps://evil[.]com`),
so nothing in a report can be clicked by accident. A report is rewritten when the
evidence changes, for example when a sandbox verdict arrives, and not otherwise.

```bash
phish recent --ids               # find a message id
phish report 18c2f0a9b1d3e4f5    # (re)write the report for any message, whatever its level
phish scan-eml mail.eml --report # report for a saved email
```

### AI summary

With `ANTHROPIC_API_KEY` set in `.env` (or an `ant auth login` profile), each report
opens with a short plain-language summary and advice written by Claude (default model
`claude-opus-5-5`, see `ai_summary` in `config.yaml`).

- **The verdict never comes from Claude.** It explains the findings from the
  deterministic checks; it cannot change the level or score, and the report says so.
- **What is sent**: the verdict and findings, the sender's display name and domains, the
  subject, defanged link hosts, attachment names and sizes, and the first
  `max_excerpt_chars` of the body with email addresses, phone numbers, account and card
  numbers, codes and links masked. **Never** attachments or full URLs.
- The email text is marked as untrusted data, and instructions inside it are ignored, so
  a phishing email can't talk the summary into calling it safe. All output is escaped
  in the report.
- The request enables the API's server-side fallback, so if the model declines a request
  (security content can trigger safety filters) it's retried on another model instead
  of producing nothing.
- Without credentials, or if the API is down, the report is still written, with
  rule-based advice and a note saying why there is no summary. `scan-eml --offline`
  never calls it.

## Scoring

Each check emits *findings*, and each finding carries its own points and evidence. The
score is their sum, capped at 100:

| Level      | Score  |
|------------|--------|
| Clean      | 0–19   |
| Low        | 20–39  |
| Suspicious | 40–59  |
| High       | 60–79  |
| Critical   | 80–100 |

Some indicators force **Critical** whatever the score: an attachment or link flagged by
several VirusTotal engines or by the computer's own antivirus, a URL that is live in URLhaus, a link domain listed by Spamhaus
for phishing or malware, a DBL-listed sender that also fails DMARC, or a malicious
sandbox verdict.
Thresholds and per-signal weights can be changed in `config.yaml`.

Scammers like to write as the boss. List the people in your company with their real addresses under
`people` in `config.yaml`, and an email that uses one of those names from another address gets flagged:

```yaml
people:
  - name: Hannah Cole
    emails: [hannah@example.com, hannah.cole@example.org]
```

## Privacy

- Results and reports are deleted after 90 days while `phish run` is on. Change `keep_days` in
  `config.yaml`, or set it to 0 to keep them. Sender addresses are kept longer, so the app can
  tell strangers from people who wrote before.
- `phish delete-data` deletes all results, reports and saved sign-ins from this computer. Your
  emails and their labels stay. Close `phish run` and `phish serve` first.
- The saved sign-in can only be read by your user account. On Windows it's encrypted.
- Uploading a file to VirusTotal or Hybrid Analysis makes it visible to other users of
  those services. Uploads are **off by default** (`sandbox_upload: never`); hash lookups
  are always private.
- The installed app asks GitHub once a day for the newest version number. GitHub sees your
  internet address, and nothing about you or your mail. `check_updates: false` turns it off.
- Links in emails are never opened. URL checks are reputation lookups only.
- Threat-intel lookups send indicators only: URLs, domains, the sending IP and attachment
  hashes. They never get message text or attachments. Use `scan-eml --offline` to keep
  everything local.
- On Windows, the antivirus already on your computer checks attachments. The app uploads
  nothing, but the antivirus follows its own settings, and some send suspicious files to their
  maker. Turn the check off with `intel.antivirus: false`.
- The sandbox receives an attachment only if you allow it (`sandbox_upload`, default
  `never`). It never gets message text. See [Sandbox](#sandbox).
- Links found inside attached PDFs and Office files are treated like links in the message. If you
  turned on an online link check such as VirusTotal, they go there too. The files don't.
- The AI summary gets the findings, sender, subject and a short redacted body excerpt,
  never attachments or full links. See [AI summary](#ai-summary).

## Development

```bash
pytest
ruff check . && ruff format --check .
```

What the product is for: [docs/PRODUCT.md](docs/PRODUCT.md). What's next:
[docs/BACKLOG.md](docs/BACKLOG.md). How changes get built, checked and released:
[docs/PROCESS.md](docs/PROCESS.md). Who does what:
[docs/TEAM.md](docs/TEAM.md).

## Credits

Built on a hackathon project by the original team:
[NobodyKnowNothing/phishing-email-detector](https://github.com/NobodyKnowNothing/phishing-email-detector).
