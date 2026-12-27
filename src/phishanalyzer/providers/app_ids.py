"""Code Created by: Eric Bertero

[2026-12-27]
* app_ids.py
* Finds the IDs that tell Google and Microsoft which app is asking to sign in.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from phishanalyzer.config import Settings

log = logging.getLogger(__name__)

# The installer build writes this file (see packaging/add_app_ids.py). It isn't in the repo, so a
# copy of the code has no IDs. They don't open any mailbox, the person still has to sign in.
SHIPPED = Path(__file__).parent.parent / "data" / "app_ids.json"


def _shipped(name: str) -> dict[str, Any]:
    """The IDs of "google" or "microsoft" that came with the installer, or an empty dict."""
    try:
        found = json.loads(SHIPPED.read_text(encoding="utf-8")).get(name)
    except FileNotFoundError:
        # normal when the app runs from the code
        return {}
    except (OSError, ValueError, AttributeError):
        log.warning("The app's sign-in IDs can't be read. Install the app again.")
        return {}
    return found if isinstance(found, dict) else {}


def shipped_id(name: str) -> str | None:
    """Our own app's ID at "google" or "microsoft", also when the user has another one."""
    return _shipped(name).get("client_id")


def google_client(credentials_path: Path) -> dict[str, Any] | None:
    """What Google's sign-in needs. The user's own credentials.json wins over ours."""
    if credentials_path.exists():
        return json.loads(credentials_path.read_text(encoding="utf-8"))
    ours = _shipped("google")
    if not ours.get("client_id"):
        return None
    # the same shape as the file Google lets you download
    return {
        "installed": {
            "client_id": ours["client_id"],
            "client_secret": ours.get("client_secret", ""),
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    }


def google_client_id(credentials_path: Path) -> str | None:
    """Only the ID, which a company's admin needs to find the app."""
    try:
        client = google_client(credentials_path) or {}
        return client.get("installed", {}).get("client_id")
    except (OSError, ValueError, AttributeError):
        # their own file is broken, and signing in will say so
        return None


def microsoft_client_id(settings: Settings) -> str | None:
    """The ID from config.yaml if there is one, otherwise ours."""
    return settings.outlook.client_id or shipped_id("microsoft")
