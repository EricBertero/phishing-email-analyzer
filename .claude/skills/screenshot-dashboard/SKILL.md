---
name: screenshot-dashboard
description: Use when a dashboard page changed or needs a visual check, in wide and narrow windows.
---

# Screenshot the dashboard

Run the script. Don't write a new browser script each time.

```bash
python .claude/skills/screenshot-dashboard/shoot.py / /emails /emails/1
```

It starts `phish serve --demo`, saves each page at 1100 and 390 px in light and dark, prints the
file paths, and stops the server. Open only the images your change can affect.

Needs `pip install playwright` once. On your own computer also run `playwright install chromium`.
In a cloud session the browser is already there, so don't install it.
