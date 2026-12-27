# Code Created by: Eric Bertero
#
# [2026-12-27]
# * fake_graph.py
# * A small pretend version of Microsoft Graph, so the Outlook tests never go online.

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"


class FakeSession:
    """Stands in for the Microsoft sign-in."""

    def __init__(self, email_address: str = "Me@Example.com"):
        self.email_address = email_address

    def account(self) -> str:
        return self.email_address

    def account_id(self) -> str:
        return "User-Id.Company-Id"

    def token(self) -> str:
        return "test-token"


class FakeGraph:
    def __init__(self, page_size: int = 2):
        self.page_size = page_size
        self.messages: dict[str, dict[str, Any]] = {}  # id -> message, oldest first
        self.changes: list[dict[str, Any]] = []  # everything that happened in the inbox
        self.folders: dict[str, str] = {"inbox-id": "Inbox"}
        self.answers: list[httpx.Response] = []  # sent once each, before anything else
        self.requests: list[httpx.Request] = []
        self.oldest_token = 0  # bookmarks before this one are refused

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    # --- helpers for the tests ------------------------------------------------------------
    def deliver(self, message_id: str, raw: bytes = b"x", categories: tuple[str, ...] = ()) -> None:
        self.messages[message_id] = {
            "raw": raw,
            "categories": list(categories),
            "parentFolderId": "inbox-id",
        }
        self.changes.append({"id": message_id})

    def remove(self, message_id: str) -> None:
        del self.messages[message_id]
        self.changes.append({"id": message_id, "@removed": {"reason": "deleted"}})

    def folder_of(self, message_id: str) -> str:
        return self.folders[self.messages[message_id]["parentFolderId"]]

    # --- the pretend server ---------------------------------------------------------------
    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.answers:
            return self.answers.pop(0)
        # raw_path keeps "%2F" as it was sent, so ids with a slash are tested for real
        path = request.url.raw_path.decode().split("?")[0].removeprefix("/v1.0/me/")
        query = request.url.params
        body = json.loads(request.content) if request.content else {}

        if path == "mailFolders/inbox/messages/delta":
            return self._delta(query)
        if path == "mailFolders/inbox/messages":
            return self._list(query)
        if path == "mailFolders/inbox":
            return httpx.Response(200, json={"id": "inbox-id"})
        if path == "mailFolders":
            return self._folders(request.method, query, body)

        message_id, _, action = path.removeprefix("messages/").partition("/")
        message = self.messages.get(unquote(message_id))
        if message is None:
            return httpx.Response(404, json={"error": {"code": "ErrorItemNotFound"}})
        if action == "$value":
            return httpx.Response(200, content=message["raw"])
        # Microsoft also accepts the plain name "inbox" for the inbox folder
        if body.get("destinationId") == "inbox":
            body["destinationId"] = "inbox-id"
        if action == "move" and body["destinationId"] not in self.folders:
            return httpx.Response(404, json={"error": {"code": "ErrorItemNotFound"}})
        if action == "move":
            message["parentFolderId"] = body["destinationId"]
            return httpx.Response(201, json={})
        if request.method == "PATCH":
            message.update(body)
        shown = {k: message[k] for k in ("categories", "parentFolderId")}
        return httpx.Response(200, json=shown)

    def _delta(self, query: httpx.QueryParams) -> httpx.Response:
        start = int(query.get("$deltatoken") or query.get("$skiptoken") or 0)
        if "$deltatoken" in query and start < self.oldest_token:
            return httpx.Response(410, json={"error": {"code": "syncStateNotFound"}})
        end = start + self.page_size
        kind = "nextLink" if end < len(self.changes) else "deltaLink"
        token = "$skiptoken" if kind == "nextLink" else "$deltatoken"
        position = min(end, len(self.changes))
        link = f"{GRAPH}/me/mailFolders/inbox/messages/delta?{token}={position}"
        return httpx.Response(200, json={"value": self.changes[start:end], f"@odata.{kind}": link})

    def _list(self, query: httpx.QueryParams) -> httpx.Response:
        ids = [i for i, m in self.messages.items() if m["parentFolderId"] == "inbox-id"][::-1]
        start = int(query.get("$skip", 0))
        page: dict[str, Any] = {"value": [{"id": i} for i in ids[start : start + self.page_size]]}
        if start + self.page_size < len(ids):
            page["@odata.nextLink"] = (
                f"{GRAPH}/me/mailFolders/inbox/messages?$skip={start + self.page_size}"
            )
        return httpx.Response(200, json=page)

    def _folders(self, method: str, query: httpx.QueryParams, body: dict) -> httpx.Response:
        if method == "POST":
            folder_id = f"folder-{len(self.folders)}"
            self.folders[folder_id] = body["displayName"]
            return httpx.Response(201, json={"id": folder_id})
        wanted = query["$filter"].removeprefix("displayName eq '").removesuffix("'")
        wanted = wanted.replace("''", "'")
        found = [{"id": i} for i, name in self.folders.items() if name == wanted]
        return httpx.Response(200, json={"value": found})
