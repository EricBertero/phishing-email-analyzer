# Threat intel for the paid product

Checked on 2026-12-27. Goal: free sources that allow commercial use, for an app installed on
the customer's computer. Terms change, so check them again before the first sale.

## Use

| Source | Covers | Terms | Notes |
|---|---|---|---|
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Phishing domains and links | MIT | 393,373 active domains in the download I tested |
| [PhishIndex](https://github.com/PhishIndex/phishindex-blocklist) | Phishing and malware domains | MIT, README allows commercial use | 251,446 domains, says it updates every 2 hours. Only 8,657 overlap with Phishing.Database |
| [Google Web Risk](https://cloud.google.com/web-risk/pricing) | Links and hosts | Google's [commercial option](https://developers.google.com/safe-browsing/v4/usage-limits) next to Safe Browsing | First 100,000 lookups a month free, then $0.50 per 1,000. Sends the link to Google. Needs a key and billing account, so it can't be built into the installer as is |
| RDAP, through the [IANA bootstrap files](https://about.rdap.org/) | Age of a domain | Public registry data, each registry sets its own limits | A sender or link domain registered days ago is a strong sign. Not every country domain has it |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup) | Known files, mostly from software distributions | CC BY, commercial use allowed | Lowers false alarms on known files. It isn't a malware list |
| [Spamhaus DROP](https://www.spamhaus.com/faqs/drop/) | IP ranges run by criminals | "Free for any use", but the same page points commercial users to a paid dataset | Ask Spamhaus in writing first. Download at most once an hour |
| rspamd on the customer's computer | Spam score | Already supported | Some of the lists rspamd queries by default have their own terms |

## Possible later

[phishunt](https://github.com/0xDanielLopez/phishunt-feed) is CC0 and had 751 fresh domains.
It says it takes data from OpenPhish and PhishTank, so ask how it cleared those first.

## Don't ship

| Source | Why |
|---|---|
| VirusTotal public API | [Must not be used in commercial products](https://docs.virustotal.com/reference/public-vs-premium-api) |
| AbuseIPDB free plan | [Non-commercial only](https://www.abuseipdb.com/legal) |
| URLhaus and MalwareBazaar | [Commercial use may need a paid subscription](https://urlhaus.abuse.ch/api/) |
| Spamhaus DQS free plan | Non-commercial, per our README |
| Google Safe Browsing | [Non-commercial only](https://developers.google.com/safe-browsing/v4/usage-limits) |
| Team Cymru malware hashes | [Free for non-commercial use](https://team-cymru.com/mhr) |
| Hybrid Analysis | Terms not confirmed. Treat as not allowed until they are |

## What this doesn't cover

I found no free malware hash list that clearly allows commercial use. Attachments would rely
on the checks that run locally (file type, macros, archives, HTML files), so backlog item 31
makes those stronger. Sender IP reputation also gets thinner without AbuseIPDB and Spamhaus.

## Rules for using the lists

- Download the lists and compare on the customer's computer. No link or domain leaves it.
- A list match adds points. It doesn't force Critical by itself, because the lists have
  mistakes: Phishing.Database lists `sites.google.com` and `firebasestorage.googleapis.com`,
  which also host normal pages. Match those by full link, never by domain.
- If a list is too old or fails to download, mark the verdict partial.
- Ship each list's license text with the app.
