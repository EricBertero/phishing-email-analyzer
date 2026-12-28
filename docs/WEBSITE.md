# Website text

Draft for the product page, not published. Eric decides when it goes live and what the
product is called on it. Every line was checked against the code on 2026-12-27. When a feature
changes, change this page in the same pull request.

---

## Know why an email looks wrong before you click

Phishing Email Analyzer checks new mail in your Gmail or Outlook inbox and gives each message
a label, from Clean to Critical. It runs on your own computer, and we never receive your email.

*Early version. Setup takes some technical skill, and it hasn't been tested on real mailboxes
yet. Outlook support is new and has never run on a real Outlook mailbox.*

## Who it's for

It's for tiny businesses, around five people, with no IT team to ask "is this real?" It works
for a personal Gmail or Outlook.com inbox too. Each person installs it on their own computer.

Today you need to be comfortable with a command line to install it. We're working on a normal
installer.

## What it does

Each new email is checked for the signs phishing leaves behind:

- a sender who fails the checks that prove where an email came from
- a name you trust on an address that doesn't belong to it, like "PayPal Support" writing from
  an unrelated domain
- a link that shows one address and opens another
- attachments that can run code or hide what they are
- wording that pushes you to hurry, share a password or claim a prize
- common scams with no bad link at all, like a fake boss asking for gift cards or a supplier
  with new bank details
- QR codes that lead to a sign-in page
- links and files that appear on published lists of known threats

The wording checks work in English, Italian, French and Spanish.

The result is a label in Gmail, or a category in Outlook, so you see it wherever you read your
mail. A dashboard on your
computer shows the points behind every score.

### An example

We made up an email from "PayPal Support" saying an account would be suspended within 24
hours. It scored Critical, and these were some of the reasons given:

> The sender calls itself "PayPal Support" but sends from example.com, which is not a domain
> PayPal uses.
>
> A link displays https://www.paypal.com/signin but actually points to 203.0.113.9.

Critical emails also get a report you can save as a PDF. If you turn on quarantine, they're
moved out of your inbox too. In Gmail they stay in All Mail, and in Outlook they go to a
"Phish Quarantine" folder. Nothing is deleted.

## What it can't do yet

- It still misses some scams, especially ones that are only words and worded in ways we
  haven't seen.
- It can flag an honest email. A real change of bank details looks the same as a fake one, so
  both get a warning.
- Connecting Outlook takes extra setup today. You register the app with Microsoft yourself,
  and in a company an administrator usually has to approve it.
- It checks mail only while your computer is on and the app is running. An email can sit in
  your inbox for a minute or so before it gets its label.
- It will make mistakes in both directions. Clean means we found no strong warning signs. It
  doesn't mean the email is safe.

If an email asks for money or changes payment details, call the person on a number you already
have. Do that whatever the label says.

## What happens to your data

The app reads your mail on your computer. There's no account with us and no server of ours
that your email passes through.

Saved on your computer: the sender, subject, date, score and the reasons for it. The reasons can
include links from the email and the short phrases that set off a warning. The full message
and its attachments aren't saved.

A report for a Critical email is saved too. It also lists who the email was sent to, its links
and its attachment names.

The app also downloads free lists of known threats and compares them on your computer, so
nothing from your mail is sent for that check.

Other checks use outside services. They stay off until you set them up:

| If you turn on | What it receives |
|---|---|
| Reputation checks (URLhaus, Spamhaus, AbuseIPDB, VirusTotal, Hybrid Analysis) | Depending on the service: links, domains, the sender's IP address or a fingerprint of an attachment. Never the message text |
| AI summary in reports (Anthropic) | The findings, sender's name and domain, subject, website names from links, attachment names, and up to 1,500 characters of the message with details like email addresses and card numbers masked |
| Sandbox (Hybrid Analysis) | The attachment itself, with its file name. It also needs a second setting, and it can ask you about each file first |

Masking is automatic and can miss things, so leave the AI summary off if your mail is too
sensitive for that.

With Gmail, the app asks Google for permission to read your mail and change its labels.
Google's permission also covers sending mail, but the app has no feature that sends or deletes
it. With Outlook, it asks Microsoft for permission to read and change your mail. That
permission doesn't allow sending, and the app has no feature that deletes mail.

## Common questions

### Doesn't Gmail or Outlook already block phishing?

They block a lot, and you should leave their filters on. This app checks what still reaches your inbox and
shows you its reasons. We haven't measured how much it catches beyond them, so we don't quote
a number.

### Does it open the links in my email?

No. It reads the address and can look up its reputation, but it never visits the page.

### Does AI decide what's phishing?

No. Fixed checks set the score. If you turn on the AI summary, it explains the result in plain
language and can't change it.

### How much does it cost?

It isn't on sale yet.
