---
name: check-email
description: Use when you need to see how the product scores a made-up phishing or normal email.
---

# Check an email

Write the email to a temporary folder, not into the repo. Use reserved domains such as
`example.com`, never a real person's mail.

```bash
mkdir -p /tmp/mail && cat > /tmp/mail/case.eml <<'MAIL'
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
From: "Pat Boss" <pat.boss@example.org>
To: sam@example.com
Subject: Quick favour
Content-Type: text/plain; charset=utf-8

Are you free? I need gift cards for a client today. Keep this between us.
MAIL
phish scan-eml /tmp/mail/case.eml --offline --verbose
```

- Pass several files to one command to compare them in one run.
- `--json` is for scripts. It's much longer, so don't use it just to read a score.
- Always try a normal email that looks like the phishing one. A catch that also flags the
  normal one isn't a fix.
- On Windows, write the file with an editor and use any temporary folder.
