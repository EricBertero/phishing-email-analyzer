# Product description

Phishing Email Analyzer watches a Gmail or Outlook inbox and scores every incoming email for phishing
risk. It's an app installed on the user's own computer, for small and medium businesses and
private users who don't have a security team.

## First customer

Eric chose this on 2026-12-27: a business of 5 employees that uses Gmail and Outlook. Nobody
there does IT full time, and one fake payment request can cost them real money.

What this customer needs before we can sell to them:

- Outlook as well as Gmail (backlog items 12 and 18). Built, but never run on a real Outlook
  mailbox.
- Fake boss and changed bank details emails get caught (items 1 and 2). The common kinds are
  flagged now, but it hasn't been measured on real mail.
- Each employee can install and connect it without help (items 19, 26 and 34).

We're assuming each employee installs the app on their own computer, so the owner doesn't get
one view of all five mailboxes. That view is parked as item 23.

## What it checks

It checks sender authentication (SPF, DKIM, DMARC), lookalike domains and brand
impersonation, misleading links, risky attachments, and phishing lists from reputable
sources. Each email gets a label from Clean to Critical. Critical ones also get a report with
an optional AI-written summary, and can be moved out of the inbox automatically.

Full email bodies and attachments are never stored, and attachments are checked on the
computer. The text for the product page is in [WEBSITE.md](WEBSITE.md). Drafts of the
[privacy policy](PRIVACY.md) and [terms](TERMS.md) are waiting for a lawyer's review.

## Goal

Turn the current single-user version into a product that a non-technical person can set up,
trust and pay for.

## Ready for market means

1. Detection is measured on a labelled set of emails, and the numbers are published.
2. A non-technical person gets from download to a protected inbox in 10 minutes, without
   Google Cloud.
3. It works with Gmail and Outlook.
4. A wrong verdict can be corrected in one click, and quarantined mail can be put back.
5. Every service it calls is licensed for commercial use.
6. Privacy policy, terms and data deletion are in place.
7. At least five real mailboxes have used it for a month.
