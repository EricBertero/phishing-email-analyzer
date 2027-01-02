# Code Created by: Eric Bertero
#
# [2026-12-27]
# * outlook.py
# * Reads, labels and quarantines mail in Outlook and Microsoft 365 through Microsoft Graph.

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import msal
import requests
from msal_extensions import (
    CrossPlatLock,
    FilePersistence,
    LockError,
    PersistedTokenCache,
)
from msal_extensions.persistence import PersistenceDecryptionError, PersistenceNotFound

from phishanalyzer.config import Settings
from phishanalyzer.models import Level
from phishanalyzer.providers.base import (
    AuthRequired,
    CursorExpired,
    MessageGone,
    ProviderError,
    mailbox_key,
    verdict_label,
)
from phishanalyzer.providers.token_file import private_file

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com/v1.0"
INBOX = f"{GRAPH}/me/mailFolders/inbox"
# "common" lets both company accounts and personal Outlook.com accounts sign in
AUTHORITY = "https://login.microsoftonline.com/common"
# Read mail, set categories and move messages. It can't send mail.
SCOPES = ["Mail.ReadWrite"]
# Ids normally change when a message moves to another folder. This header asks for ids that stay.
PREFER = 'IdType="ImmutableId", odata.maxpagesize=500'
# These answers mean "try again soon"
RETRY_STATUSES = {429, 502, 503, 504}
MAX_TRIES = 3
# Never wait longer than this between tries. The scanner has its own longer pauses.
MAX_WAIT_SECONDS = 10.0

NOT_SIGNED_IN = "Outlook is not authorised. Run `phish auth` first."
NO_CLIENT_ID = (
    "outlook.client_id is not set. Register an app in the Microsoft Entra admin center and copy "
    "its Application (client) ID into config.yaml. The README has the steps."
)


def build_app(client_id: str, token_path: Path) -> msal.PublicClientApplication:
    """Microsoft's sign-in helper, with the saved sign-in loaded from disk."""
    store = private_file(token_path)
    if _is_damaged(store):
        # Maybe another `phish` was saving it just now. Wait for its lock, then look again.
        try:
            with CrossPlatLock(f"{token_path}.lockfile"):
                if _is_damaged(store):
                    # It would crash every command, even the one that signs in again
                    log.warning("The saved Outlook sign-in is damaged. Run `phish auth`.")
                    store.save("{}")
        except LockError as exc:
            raise ProviderError("The saved Outlook sign-in is in use. Try again.") from exc
    try:
        # This already asks Microsoft for its sign-in addresses, so it can fail without internet
        return msal.PublicClientApplication(
            client_id, authority=AUTHORITY, token_cache=PersistedTokenCache(store)
        )
    except (requests.RequestException, ValueError) as exc:
        raise ProviderError(f"Could not reach Microsoft's sign-in: {exc}") from exc


def _is_damaged(store: FilePersistence) -> bool:
    """True if the saved sign-in can't be read. A missing file is fine, nobody signed in yet."""
    try:
        saved = json.loads(store.load())
    except PersistenceNotFound:
        return False
    except (ValueError, PersistenceDecryptionError):
        return True
    # It should be a dict of dicts, like {"Account": {...}, "AccessToken": {...}}
    return not isinstance(saved, dict) or not all(isinstance(v, dict) for v in saved.values())


class OutlookSession:
    """Hands out a valid access token and knows which account is signed in."""

    def __init__(self, app: msal.PublicClientApplication):
        self._app = app
        self._account_id: str | None = None

    def _accounts(self) -> list[dict[str, Any]]:
        try:
            # This goes online when nobody is signed in
            return self._app.get_accounts()
        except (requests.RequestException, OSError) as exc:
            raise ProviderError(f"Network error signing in to Microsoft: {exc}") from exc

    def _account(self) -> dict[str, Any]:
        """The signed-in account. Stays the same one for as long as this session lives."""
        for account in self._accounts():
            if self._account_id in (None, account["home_account_id"]):
                self._account_id = account["home_account_id"]
                return account
        if self._account_id is None:
            raise AuthRequired(NOT_SIGNED_IN)
        # Somebody ran `phish auth` with another account while this was running. Stop, because
        # their mail would get saved under the first account.
        raise AuthRequired("The Outlook account was changed. Start the app again to use it.")

    def account(self) -> str:
        return self._account()["username"]

    def account_id(self) -> str:
        """Microsoft's own id for the account. Two accounts can share an address, but not this."""
        return self._account()["home_account_id"]

    def token(self) -> str:
        account = self._account()
        try:
            # Uses the saved token, or gets a new one if it ran out
            result = self._app.acquire_token_silent_with_error(SCOPES, account=account)
        except (requests.RequestException, OSError) as exc:
            raise ProviderError(f"Network error signing in to Microsoft: {exc}") from exc
        if result and "access_token" in result:
            return result["access_token"]
        error = (result or {}).get("error")
        # Microsoft having a bad moment is not a reason to ask the user to sign in again
        if error in ("temporarily_unavailable", "server_error"):
            raise ProviderError(f"Microsoft sign-in is unavailable: {error}")
        raise AuthRequired("Outlook access expired or was revoked. Run `phish auth`.")

    def sign_in(self) -> None:
        """Open the browser and let the user sign in."""
        try:
            result = self._app.acquire_token_interactive(SCOPES, prompt="select_account")
        except (requests.RequestException, OSError) as exc:
            raise AuthRequired(f"Could not sign in to Microsoft: {exc}") from exc
        if "access_token" not in result:
            detail = result.get("error_description") or result.get("error") or "unknown error"
            raise AuthRequired(
                f"Microsoft did not allow the sign-in: {detail}\nIf it says approval is needed, "
                "a Microsoft 365 admin of the company has to approve the app once."
            )
        claims = result.get("id_token_claims") or {}
        name = (claims.get("preferred_username") or "").lower()
        # The account id ends with the id of the company, or of Microsoft's personal accounts.
        # That tells a work and a personal account with the same address apart.
        ending = f".{claims.get('tid')}"
        accounts = self._accounts()
        same_name = [a for a in accounts if a["username"].lower() == name]
        keep = [a for a in same_name if a["home_account_id"].endswith(ending)] or same_name
        # Keep one account only, otherwise the app could keep watching the old mailbox
        for account in accounts:
            if keep and account not in keep:
                self._app.remove_account(account)
        self._account_id = None


class OutlookProvider:
    name = "outlook"

    def __init__(
        self,
        session: OutlookSession,
        http: httpx.Client | None = None,
        label_prefix: str = "Phish",
        sleep: Callable[[float], None] = time.sleep,
    ):
        self._session = session
        self._http = http or httpx.Client(timeout=30, follow_redirects=False)
        self._label_prefix = label_prefix
        self._sleep = sleep
        self._inbox_id: str | None = None  # looked up once and then remembered

    @classmethod
    def from_settings(cls, settings: Settings, interactive: bool = False) -> OutlookProvider:
        if not settings.outlook.client_id:
            raise AuthRequired(NO_CLIENT_ID)
        session = OutlookSession(
            build_app(settings.outlook.client_id, settings.paths.outlook_token)
        )
        if interactive:
            session.sign_in()
        session.account()  # stops here with a clear message if nobody signed in
        return cls(session, label_prefix=settings.label_prefix)

    # --- talking to Microsoft Graph -------------------------------------------------------
    def _request(
        self,
        method: str,
        url: str,
        gone: type[ProviderError] = ProviderError,
        **kwargs: Any,
    ) -> httpx.Response:
        # Page links come from saved data and from answers, so check where the token is going
        if urlsplit(url).scheme != "https" or urlsplit(url).hostname != "graph.microsoft.com":
            raise ProviderError("Refusing to send the Outlook token to another server")
        for attempt in range(1, MAX_TRIES + 1):
            headers = {"Authorization": f"Bearer {self._session.token()}", "Prefer": PREFER}
            try:
                response = self._http.request(method, url, headers=headers, **kwargs)
            except httpx.HTTPError as exc:
                raise ProviderError(f"Network error talking to Outlook: {exc!r}") from exc
            if response.status_code not in RETRY_STATUSES or attempt == MAX_TRIES:
                break
            # Wait as long as Microsoft asks, or 1, 2 seconds if it doesn't say
            try:
                wait = float(response.headers.get("Retry-After", ""))
            except ValueError:
                wait = float(attempt)
            if wait > MAX_WAIT_SECONDS:
                break
            self._sleep(max(wait, 0.0))

        status = response.status_code
        if status < 300:
            return response
        if status == 401:
            raise AuthRequired("Outlook rejected the sign-in. Run `phish auth`.")
        if status in (404, 410):
            raise gone(f"Outlook answered {status}")
        # A saved position Microsoft can't use anymore comes back as a 400 too
        if status == 400 and gone is CursorExpired:
            raise CursorExpired("Outlook no longer accepts the saved position")
        raise ProviderError(f"Microsoft Graph error {status}: {_error_code(response)}")

    def _json(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        try:
            return self._request(method, url, **kwargs).json()
        except ValueError as exc:
            raise ProviderError("Outlook sent an answer that isn't valid JSON") from exc

    @staticmethod
    def _message_url(message_id: str) -> str:
        # Ids can contain characters like "/" and "=", so escape all of them
        return f"{GRAPH}/me/messages/{quote(message_id, safe='')}"

    # --- reading --------------------------------------------------------------------------
    def account(self) -> str:
        return self._session.account()

    def mailbox(self) -> str:
        # Not the address, because a work and a personal account can have the same one
        return mailbox_key(self.name, self._session.account_id())

    def current_cursor(self) -> str:
        """A bookmark for "now". Microsoft only gives one after listing the whole inbox."""
        # Only the ids are downloaded, 500 at a time. A date filter would be faster, but then
        # Microsoft stops reporting after 5,000 messages.
        url = f"{INBOX}/messages/delta?changeType=created&$select=id"
        return self._follow(url)[1]

    def recent_message_ids(self, limit: int) -> list[str]:
        ids: list[str] = []
        url: str | None = f"{INBOX}/messages"
        params: dict[str, Any] | None = {
            "$select": "id,isDraft",
            "$orderby": "receivedDateTime desc",
            "$top": max(1, min(limit, 500)),
        }
        while url and len(ids) < limit:
            page = self._json("GET", url, params=params)
            ids += [m["id"] for m in page.get("value", []) if not m.get("isDraft")]
            # The next link already has the search options in it
            url, params = page.get("@odata.nextLink"), None
        return list(reversed(ids[:limit]))  # Outlook sends the newest first

    def changes_since(self, cursor: str) -> tuple[list[str], str]:
        return self._follow(cursor, gone=CursorExpired)

    def _follow(self, url: str, gone: type[ProviderError] = ProviderError) -> tuple[list[str], str]:
        """Read every page of changes. Returns the new message ids and the next bookmark."""
        ids: dict[str, None] = {}  # a dict keeps the order and drops doubles
        while True:
            page = self._json("GET", url, gone=gone)
            for message in page.get("value", []):
                # "@removed" means it was deleted or moved out of the inbox
                if "@removed" not in message:
                    ids[message["id"]] = None
            if "@odata.nextLink" in page:
                url = page["@odata.nextLink"]
            elif "@odata.deltaLink" in page:
                return list(ids), page["@odata.deltaLink"]
            else:
                raise ProviderError("Outlook's list of changes ended without a bookmark")

    def get_raw(self, message_id: str) -> bytes:
        # "$value" gives the original email with all its headers
        return self._request(
            "GET", f"{self._message_url(message_id)}/$value", gone=MessageGone
        ).content

    # --- changing -------------------------------------------------------------------------
    def label_name(self, level: Level | None) -> str:
        return verdict_label(self._label_prefix, level)

    def apply_level(self, message_id: str, level: Level | None, quarantine: bool = False) -> None:
        url = self._message_url(message_id)
        message = self._json(
            "GET", url, params={"$select": "categories,parentFolderId"}, gone=MessageGone
        )
        # Take off an older verdict but keep the user's own categories
        ours = {self.label_name(lvl).lower() for lvl in (*Level, None)}
        old = message.get("categories") or []
        new = [c for c in old if c.lower() not in ours] + [self.label_name(level)]
        if new != old:
            self._request("PATCH", url, json={"categories": new}, gone=MessageGone)
        if quarantine:
            self._leave_inbox(url, message)

    def move_out(self, message_id: str) -> None:
        url = self._message_url(message_id)
        message = self._json("GET", url, params={"$select": "parentFolderId"}, gone=MessageGone)
        self._leave_inbox(url, message)

    def _leave_inbox(self, url: str, message: dict[str, Any]) -> None:
        # Only move it out of the inbox. If the user already moved it, leave it there.
        if message.get("parentFolderId") == self._inbox():
            move = {"destinationId": self._quarantine_folder()}
            self._request("POST", f"{url}/move", json=move, gone=MessageGone)

    def restore(self, message_id: str) -> None:
        url = self._message_url(message_id)
        message = self._json("GET", url, params={"$select": "parentFolderId"}, gone=MessageGone)
        # "inbox" is a name Microsoft understands. Skip the move if it's already there
        if message.get("parentFolderId") != self._inbox():
            move = {"destinationId": "inbox"}
            self._request("POST", f"{url}/move", json=move, gone=MessageGone)

    def _inbox(self) -> str:
        if self._inbox_id is None:
            self._inbox_id = self._json("GET", INBOX, params={"$select": "id"})["id"]
        return self._inbox_id

    def _quarantine_folder(self) -> str:
        """Id of the quarantine folder, created if it isn't there.

        Looked up every time, because the user can delete it. This list only has the top
        folders, so one that was moved into Deleted Items isn't used anymore.

        Not Junk Email, because Outlook deletes old mail from there and a wrong verdict
        would then lose a real email.
        """
        name = f"{self._label_prefix} Quarantine"
        folders = f"{GRAPH}/me/mailFolders"
        # A quote inside a Graph filter is written as two quotes
        found = self._json(
            "GET",
            folders,
            params={"$filter": f"displayName eq '{name.replace(chr(39), chr(39) * 2)}'"},
        ).get("value", [])
        folder = found[0] if found else self._json("POST", folders, json={"displayName": name})
        return folder["id"]


def _error_code(response: httpx.Response) -> str:
    """Microsoft's short error name, without the rest of the answer."""
    try:
        return str(response.json()["error"]["code"])[:100]
    except (ValueError, KeyError, TypeError):
        return "unknown"
