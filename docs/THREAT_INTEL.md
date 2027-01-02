# Threat intel for the paid product

Checked on 2026-12-27. Goal: free sources that allow commercial use, for an app installed on
the customer's computer. Terms change, so check them again before the first sale.

## In the app now

These are downloaded and compared on the customer's computer. No link, IP or file hash is sent
out. All of them are on by default (`intel.blocklists`).

| Source | Covers | Terms | Measured |
|---|---|---|---|
| [CERT Polska Warning List](https://cert.pl/en/warning-list/) | Phishing and scam sites | "may be used by any user for any purpose, including commercial purposes" | 129,646 domains. None of the 100,000 popular sites I compared are on it. Run by Poland's national security team, aimed at sites that target Polish users, but it lists scams in other languages too |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Phishing sites and pages, links only. Weaker than CERT Polska (25 points instead of 50) | MIT. It takes reports from volunteers and I couldn't find out where all the older entries come from, so ask the project in writing before the first sale | 393,281 domains and 60,560 pages, and only 16 domains are also on CERT Polska |
| [Chrome's most visited sites](https://developer.chrome.com/docs/crux/methodology) | Not a threat list. Stops popular sites from being flagged by Phishing.Database | CC BY 4.0, needs credit. Downloaded from [a public copy](https://github.com/zakird/crux-top-lists) | 1,000,000 sites, updated monthly |
| [Threat Signatures](https://github.com/MicroHealthLLC/threat-signatures) hash list | Malware files | ESET's hashes are BSD-2-Clause and Cisco Talos's are CC0, per its [notice](https://github.com/MicroHealthLLC/threat-signatures/blob/main/dist/NOTICE.md) | 13,288 file hashes. That's small, so most new malware won't match |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | Networks run by criminals, for the sending IP | "available at no cost, regardless of size or business type", with credit. The [terms](https://www.spamhaus.org/drop/terms/) don't allow the Spamhaus name in marketing | 1,769 IPv4 and 91 IPv6 ranges. Ask Spamhaus in writing before the first sale |

### How Phishing.Database is filtered

It lists popular sites and shared ones by mistake, so a match on a domain only counts if neither
that domain nor anything below it is among Chrome's million most visited sites. A listed page with
its full address counts anywhere, however the link is written, so a fake page on `telegra.ph` is flagged and the page next to
it isn't.

Measured on 2026-12-27 against 100,000 popular sites: 40 matched before the filter and 26 after,
such as `getpocket.com` and `angelfire.com`. Those 26 get 25 points, which is Low by itself.
The filter drops about 2,500 of the 393,281 domains. Listed names on 62 free hosts, such as
`paypal-login.weebly.com`, are kept because each one belongs to a single customer.
`app.link` stays out, because some listed names on it look like real companies.
The three new files add about 170 MB of memory while the app runs.

Senders aren't compared with this list. Many entries are small companies whose website was hacked,
and their own mail is fine.

One more is built but off by default (`intel.psbl`), because it sends the sending IP out over
DNS: [PSBL](https://psbl.org/howto/), which lists servers that recently mailed a spam trap.
Its site says "Anybody is free to use PSBL". It hasn't been tried against the live service yet,
so run `phish doctor` with it turned on first.

### What Microsoft already decided

Microsoft 365 checks every email it receives and writes the answer into the
[headers](https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo). The app reads
it from the email, so it's free and nothing is sent out. It's the only source here that says
"spam" or "phishing" directly.

| Microsoft says | Points | Counts as |
|---|---|---|
| Surely phishing, or a harmful file | 40 | Phishing |
| Phishing, or pretends to be a person, brand or domain | 25 | Phishing |
| Faked sender (`SPOOF`) | 10, or 20 if it's also rated spam | A sender problem, like a failed DMARC check. Forwarded mail can look the same |
| Spam | 20 | Spam |
| Mass mail with [many complaints](https://learn.microsoft.com/defender-office-365/anti-spam-bulk-complaint-level-bcl-about) | 5 or 10 | Spam |

These points are added to those of the other checks. "Phishing" alone is Low, and the app never
puts the phishing label on a Low email, so it takes a second sign to show it.

Anyone can write these headers into an email. So "spam" only counts for the spam label if
Microsoft's servers received the email and there's a single answer in it that nothing else in the
headers contradicts. Otherwise it still adds its points, and of several numbers the highest counts.
Phishing always counts, because faking that only hurts the sender.

- Microsoft [renames](https://learn.microsoft.com/en-us/answers/questions/5107611/eop-headers) a
  report that was already in the email, by adding `-Untrusted` to its name. The source is a tested
  answer on its forum, not its documentation. The app ignores the renamed ones.
- The same rule goes for the `X-Spam` headers of other filters. They only count for the spam label
  if the mailbox's own server wrote them, and never in Gmail or Outlook, which don't use them.
  Some servers write them below the sender's lines. Those can't be told from fakes, so they add
  points but no label.
- If the app can't read the address of the server that sent the email, it shows none. A guess could
  be wrong, and the spam label and the sign-in results depend on it.
- It rarely helps in a Gmail mailbox, because Gmail doesn't write its own answer into the email.
- Microsoft moves most of what it catches to Junk or its own quarantine, and the app reads the
  inbox. So this mostly helps with uploaded emails and companies with looser settings.
- It's tested with made-up emails that follow Microsoft's documentation, not with real ones.

### The computer's own antivirus

On Windows, attachments (up to 100 per email) are checked by the antivirus that's already installed, through
[AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal), the
scan service Microsoft made for other apps to use. It's on by default (`intel.antivirus`), free, and
covers far more than the hash list. A file it calls malware forces Critical.

Tested with Microsoft Defender on GitHub's Windows machine: it flagged the EICAR test file, plain
and inside a zip, and passed a text file. A 25 MB file took 0.09 seconds. With real-time protection
off, Windows gives an error, so the verdict is partial. It hasn't been tested with other brands or
real malware.

- The app keeps the file in memory. The antivirus follows its own settings, and some send
  suspicious files to their maker. Windows may also show its own alert.
- A file it called malware is remembered for 7 days, so turning the antivirus off doesn't clear the
  verdict.
- `phish doctor` checks it with the EICAR test file.
- Mac and Linux have no such service, so nothing is checked there.

### Domains registered in the last week

On by default (`intel.new_domains`, needs `intel.blocklists`). The app downloads the list of
[newly registered domains by smet.cz](https://smet.cz/nrd/), one file per day, and looks up sender
and link domains on the customer's computer. Nothing about the email is sent out. A match adds 40
points, unless the domain is one of Chrome's most visited sites.

- Terms: CC BY 4.0, "free for commercial and non-commercial use" with credit to smet.cz. The credit is in
  the README and on the app's "Lists we use" page.
- Size: about 3 million domains, 55 MB on disk and almost no memory. The first download took 8
  seconds here. After that it's one new file a day, plus today's file every 6 hours.

Measured on 2026-12-27:

| Question | Result |
|---|---|
| Are new scam sites on it? | 412 of the 501 domains CERT Polska listed in the last two days (82%) |
| Are normal sites on it? | 73 of the 759,515 domains among Chrome's most visited sites, and those are skipped |
| Are the dates right? | 44 of 48 random `.com` and `.net` names were registered within a day of their date. The other 4 were 1 to 16 years old |

What it can't do:

- One person or a small group runs it, with no promise that it stays up. If a day is missing, the
  verdict is partial.
- It doesn't say how it collects the names, so ask before the first sale.
- A real business that writes in its first week is marked Suspicious. So is an old small one that
  the list has by mistake, because only popular sites are skipped.

### Domain age

Built, but off by default (`intel.domain_age`). It asks the registry that runs `.com`, `.net` and
so on when a domain was registered, through RDAP, the official replacement for WHOIS. IANA's
[public file](https://data.iana.org/rdap/dns.json) says which registry to ask. It covers 1,203
endings, and an ending without a lookup service counts as unknown.

I looked up 50 random `.com` and `.net` domains that CERT Polska had listed in the last two days.
46 of them were 7 days old or less when they were listed. That's one list and two endings on two
days, so the share will differ elsewhere. How often real companies get flagged hasn't been
measured on real mail yet.

- 7 days or less adds 40 points, enough for Suspicious alone. 8 to 30 days adds 25.
- One email can cause at most 10 questions. If there are more domains, the verdict is partial and
  the next check looks up the rest. Someone sending many emails full of made-up domains could use
  up the day's 300 questions. Verdicts are then partial, not clean.
- It sends the domain names of senders and links to the registries, so the user has to turn it on.
- [Verisign's terms](https://www.verisign.com/domain-names/registration-data-access-protocol/terms-service/index.xhtml)
  for `.com` and `.net` forbid "high volume, automated, electronic processes". The app asks at
  most 300 times a day and remembers each date for a month (`scan-eml` remembers nothing between
  runs). Ask Verisign in writing if that's
  fine in a paid product before turning it on for customers. Other registries have their own terms.

## Next

1. Ask Verisign about domain age lookups (see above). They'd add the domains that are 8 to 30 days
   old, which the list of the last week doesn't have.

## Possible later

| Source | Why it's waiting |
|---|---|
| [Google Web Risk](https://cloud.google.com/web-risk/pricing) | First 100,000 lookups a month are free, then $0.50 per 1,000. Sends the link to Google and needs a billing account |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup) | Knows normal software files, so it lowers false alarms. It isn't a malware list |
| [NetAPI compromised websites](https://netapi.com/compromised-urls/) | CC BY 4.0, 280,319 domains, but part of it is the CERT Polska list. I couldn't tell who runs it |
| [phishunt](https://github.com/0xDanielLopez/phishunt-feed) | CC0, 751 domains. Uses OpenPhish and PhishTank data, so ask how it cleared those |
| Malware rules (YARA) in Threat Signatures | About 7,500 rules with free licenses. They need testing for false alarms and speed |

## Don't ship

The services with a key below are switched off in the installed app, even if someone fills in a key.
They still work for people who run the code themselves. The list is `NON_COMMERCIAL` in `config.py`.

| Source | Why |
|---|---|
| [PhishIndex](https://github.com/PhishIndex/phishindex-blocklist) | It says MIT, but it copies in PhishTank and URLAbuse data. [URLAbuse becomes non-commercial on 2027-01-01](https://urlabuse.com/terms.html). I couldn't read PhishTank's terms |
| URLAbuse | Same change: a paid membership for commercial use |
| VirusTotal public API | [Must not be used in commercial products](https://docs.virustotal.com/reference/public-vs-premium-api) |
| AbuseIPDB free plan | [Non-commercial only](https://www.abuseipdb.com/legal) |
| URLhaus and MalwareBazaar | [Commercial use may need a paid subscription](https://bazaar.abuse.ch/faq/) |
| Free hash lists that repackage MalwareBazaar | An MIT label on the copy doesn't change the original terms |
| Spamhaus DQS free plan | Non-commercial, per our README |
| Google Safe Browsing | [Non-commercial only](https://developers.google.com/safe-browsing/reference/Appropriate.Usage) |
| Team Cymru malware hashes | [Free for non-commercial use](https://team-cymru.com/mhr) |
| IPsum and NetAPI's IP list | They list servers that attack websites and logins, not ones that send phishing |
| [UCEPROTECT Level 1](https://www.uceprotect.net/en/index.php?m=13&s=0) (spam senders) | The license allows any use, but the [download](https://www.uceprotect.net/en/index.php?m=6&s=9) only works without encryption, so anyone on the network could change the list on its way. I couldn't download it to measure how many normal senders are on it. The network is also criticized for charging for faster removal |
| [blocklist.de](https://www.blocklist.de/en/export.html) mail list (spam senders) | No license, and it's about attacks on mail servers more than spam |
| [joewein.net](https://joewein.de/sw/bl-text.htm) (spam domains) | "for research and non-commercial use" |
| [Mailspike](https://mailspike.io/ip_verify/usage) (spam senders) | Doesn't say if commercial use is fine. Only works by sending each IP out over DNS |
| Spam sender lists on GitHub | The ones I found are small collections by single people, or lists of throwaway addresses and copied data |
| Hybrid Analysis | Terms not confirmed. Treat as not allowed until they are |

## Rules for using the lists

- Download the lists and compare on the customer's computer. No link or domain leaves it.
- Check where a list gets its data. A free license on a copy means nothing if the original
  doesn't allow it.
- A list match adds points. It doesn't force Critical by itself, because lists have mistakes.
- A listed domain also covers its subdomains, never the domain above it or a shared ending such
  as `web.app`.
- If a list is too old, stops being updated or has no copy, mark the verdict partial. A new
  download with less than half the entries is thrown away and the old copy stays.
- Every list has its credit and license in `intel/credits.py`, shown on the app's "Lists we use"
  page. A test fails when a new list has no credit.
