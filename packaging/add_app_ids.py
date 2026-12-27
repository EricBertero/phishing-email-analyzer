"""Code Created by: Eric Bertero

[2026-12-27]
* add_app_ids.py
* Puts our Google and Microsoft app IDs in the app, right before the installer is built.
* They come from the repo's secrets. docs/REGISTER_APPS.md says how to get them.
"""

import json
import os
import re
import sys
from pathlib import Path

TARGET = Path(__file__).parent.parent / "src" / "phishanalyzer" / "data" / "app_ids.json"
# Admins compare the ID they were sent with the ones in this guide
GUIDE = Path(__file__).parent.parent / "docs" / "COMPANY_SETUP.md"
# What each ID looks like, to catch a value pasted in the wrong place
GOOGLE_ID = re.compile(r"[\w-]+\.apps\.googleusercontent\.com", re.ASCII)
# So a different, really private key never ends up in the installer
GOOGLE_SECRET = re.compile(r"GOCSPX-[\w-]+", re.ASCII)
MICROSOFT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def collect(env: dict[str, str]) -> dict[str, dict[str, str]]:
    """Read the IDs from the environment. Stops if one looks wrong, without printing it."""
    # pasted values often bring a space or a new line along
    google = env.get("GOOGLE_CLIENT_ID", "").strip()
    secret = env.get("GOOGLE_CLIENT_SECRET", "").strip()
    microsoft = env.get("MICROSOFT_CLIENT_ID", "").strip()
    ids = {}
    if google or secret:
        if not GOOGLE_ID.fullmatch(google):
            sys.exit("GOOGLE_CLIENT_ID should end with .apps.googleusercontent.com")
        if not GOOGLE_SECRET.fullmatch(secret):
            sys.exit("GOOGLE_CLIENT_SECRET should start with GOCSPX-")
        ids["google"] = {"client_id": google, "client_secret": secret}
    if microsoft:
        if not MICROSOFT_ID.fullmatch(microsoft):
            sys.exit("MICROSOFT_CLIENT_ID should look like 00000000-0000-0000-0000-000000000000")
        ids["microsoft"] = {"client_id": microsoft}
    return ids


def main() -> None:
    ids = collect(dict(os.environ))
    # a warning that shows up on the build's page in GitHub
    for name in ("google", "microsoft"):
        if name not in ids:
            print(f"::warning::No {name} app ID, so that Connect button stays off")
    guide = GUIDE.read_text(encoding="utf-8")
    for name, values in ids.items():
        if values["client_id"] not in guide:
            sys.exit(f"The {name} client ID isn't the one in docs/COMPANY_SETUP.md")
    # never keep the IDs of an older build
    TARGET.unlink(missing_ok=True)
    if ids:
        TARGET.write_text(json.dumps(ids), encoding="utf-8")


if __name__ == "__main__":
    main()
