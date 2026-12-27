# Code Created by: Eric Bertero
#
# [2026-12-27]
# * token_file.py
# * Keeps a saved sign-in private, so other people on the same computer can't read it.

from __future__ import annotations

import logging
import stat
import sys
from pathlib import Path

from msal_extensions import FilePersistence, FilePersistenceWithDataProtection
from msal_extensions.persistence import PersistenceDecryptionError, PersistenceNotFound

log = logging.getLogger(__name__)


def private_file(path: Path) -> FilePersistence:
    """A file only this user can read. On Windows it's encrypted for the signed-in user."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        return FilePersistenceWithDataProtection(str(path))
    # New files are made private already. Fix one that an older version left open to others.
    if path.exists() and stat.S_IMODE(path.stat().st_mode) & 0o077:
        try:
            path.chmod(0o600)
        except OSError as exc:  # it still works, but tell the user it isn't private
            log.warning("Other users of this computer can read %s: %s", path, exc.strerror)
    return FilePersistence(str(path))


def read_private(path: Path) -> str | None:
    """The saved text, or None if there is nothing we can read."""
    store = private_file(path)
    try:
        return store.load()
    except PersistenceNotFound:
        return None
    except PersistenceDecryptionError:
        # Older versions saved plain text on Windows. Encrypt it now.
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return None  # encrypted for another user, or damaged
        store.save(text)
        return text
    except UnicodeDecodeError:
        return None
