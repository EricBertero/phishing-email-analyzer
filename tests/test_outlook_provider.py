# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_outlook_provider.py
# * Tests reading, labelling and quarantining Outlook mail against a pretend server.

from __future__ import annotations

import asyncio
import os
import sys
import time
from contextlib import contextmanager

import httpx
import pytest
import requests
from conftest import build_eml, make_email, run, signals
from fake_graph import GRAPH, FakeGraph, FakeSession

from phishanalyzer.analyzers.auth import AuthAnalyzer
from phishanalyzer.config import MailboxKind
from phishanalyzer.models import Level
from phishanalyzer.parsing.received import parse_hop
from phishanalyzer.providers import (
    ApprovalNeeded,
    AuthRequired,
    CursorExpired,
    MessageGone,
    ProviderError,
    connect,
)
from phishanalyzer.providers.outlook import SCOPES, OutlookProvider, OutlookSession, build_app
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import Store


@pytest.fixture
def graph() -> FakeGraph:
    return FakeGraph()


@pytest.fixture
def waits() -> list[float]:
    return []


@pytest.fixture
def provider(graph, waits) -> OutlookProvider:
    # Write down the waits instead of really waiting
    return OutlookProvider(FakeSession(), graph.client(), sleep=waits.append)


def test_mailbox_key_uses_microsofts_account_id(provider):
    assert provider.account() == "Me@Example.com"
    assert provider.mailbox() == "outlook:user-id.company-id"


def test_every_request_asks_for_ids_that_survive_a_move(graph, provider):
    graph.deliver("a")
    provider.recent_message_ids(1)
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    assert len(graph.requests) > 3
    for request in graph.requests:
        assert 'IdType="ImmutableId"' in request.headers["Prefer"]
        assert request.headers["Authorization"] == "Bearer test-token"


def test_recent_messages_oldest_first_across_pages(graph, provider):
    for i in range(5):
        graph.deliver(f"m{i}")
    assert provider.recent_message_ids(3) == ["m2", "m3", "m4"]
    assert provider.recent_message_ids(10) == ["m0", "m1", "m2", "m3", "m4"]
    assert provider.recent_message_ids(0) == []


def test_changes_after_the_bookmark_only(graph, provider):
    for i in range(5):
        graph.deliver(f"old{i}")
    cursor = provider.current_cursor()
    for i in range(3):
        graph.deliver(f"new{i}")
    graph.remove("old1")
    ids, new_cursor = provider.changes_since(cursor)
    assert ids == ["new0", "new1", "new2"]
    assert provider.changes_since(new_cursor) == ([], new_cursor)


@pytest.mark.parametrize("status", [400, 404, 410])
def test_refused_bookmark_means_start_over(graph, provider, status):
    cursor = provider.current_cursor()
    graph.answers = [httpx.Response(status, json={"error": {"code": "syncStateNotFound"}})]
    with pytest.raises(CursorExpired):
        provider.changes_since(cursor)


def test_get_raw_with_a_difficult_id(graph, provider):
    raw = build_eml(subject="Hi")
    graph.deliver("AAk/x+y==", raw)
    assert provider.get_raw("AAk/x+y==") == raw
    with pytest.raises(MessageGone):
        provider.get_raw("nope")


def test_new_verdict_replaces_the_old_one_and_keeps_user_categories(graph, provider):
    graph.deliver("a", categories=("Clients",))
    provider.apply_level("a", Level.SUSPICIOUS)
    assert graph.messages["a"]["categories"] == ["Clients", "Phish/Suspicious"]
    provider.apply_level("a", Level.CRITICAL)
    assert graph.messages["a"]["categories"] == ["Clients", "Phish/Critical"]


def test_quarantine_moves_out_of_the_inbox_and_makes_one_folder(graph, provider):
    graph.deliver("a")
    graph.deliver("b")
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    # A second start of the app has to find the folder again
    again = OutlookProvider(FakeSession(), graph.client())
    again.apply_level("b", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("a") == graph.folder_of("b") == "Phish Quarantine"
    assert len(graph.folders) == 2


def test_quarantine_leaves_mail_the_user_already_moved(graph, provider):
    graph.deliver("a")
    graph.folders["mine"] = "Kept"
    graph.messages["a"]["parentFolderId"] = "mine"
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("a") == "Kept"


@pytest.mark.parametrize("moved_to_deleted_items", [True, False])
def test_deleted_quarantine_folder_is_made_again(graph, provider, moved_to_deleted_items):
    graph.deliver("a")
    graph.deliver("b")
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    old = graph.messages["a"]["parentFolderId"]
    if moved_to_deleted_items:
        # The folder keeps its id but is not one of the top folders anymore
        graph.folders[old] = "Deleted Items/Phish Quarantine"
    else:
        del graph.folders[old]
    provider.apply_level("b", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("b") == "Phish Quarantine"


def test_failed_quarantine_is_reported_so_it_gets_retried(graph, provider, monkeypatch):
    graph.deliver("a")
    with monkeypatch.context() as broken:
        broken.setattr(provider, "_quarantine_folder", lambda: "gone")
        with pytest.raises(ProviderError):
            provider.apply_level("a", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("a") == "Inbox"
    provider.apply_level("a", Level.CRITICAL, quarantine=True)
    assert graph.folder_of("a") == "Phish Quarantine"


def test_busy_server_is_tried_again(graph, provider, waits):
    graph.deliver("a", b"mail")
    graph.answers = [httpx.Response(429, headers={"Retry-After": "3"}), httpx.Response(503)]
    assert provider.get_raw("a") == b"mail"
    assert waits == [3.0, 2.0]


def test_long_wait_is_left_to_the_scanner(graph, provider, waits):
    graph.answers = [httpx.Response(429, headers={"Retry-After": "300"})]
    with pytest.raises(ProviderError, match="429"):
        provider.current_cursor()
    assert waits == []


def test_errors_become_our_own_errors(graph, provider):
    graph.answers = [httpx.Response(401)]
    with pytest.raises(AuthRequired):
        provider.current_cursor()
    graph.answers = [httpx.Response(403, json={"error": {"code": "ErrorAccessDenied"}})]
    with pytest.raises(ProviderError, match="ErrorAccessDenied"):
        provider.current_cursor()
    graph.answers = [httpx.Response(200, content=b"<html>")]
    with pytest.raises(ProviderError, match="JSON"):
        provider.current_cursor()

    def offline(request):
        raise httpx.ConnectError("no internet")

    broken = OutlookProvider(FakeSession(), httpx.Client(transport=httpx.MockTransport(offline)))
    with pytest.raises(ProviderError, match="Network"):
        broken.current_cursor()


@pytest.mark.parametrize(
    "url", ["https://evil.example/delta", "http://graph.microsoft.com/v1.0/me", "nonsense"]
)
def test_token_is_never_sent_to_another_server(graph, provider, url):
    with pytest.raises(ProviderError, match="Refusing"):
        provider.changes_since(url)
    assert graph.requests == []


def test_scanner_works_with_outlook(settings, graph, provider):
    settings.quarantine_critical = True
    store = Store(":memory:")
    phish = build_eml(
        from_="PayPal Security <alert@paypal-secure-login.com>",
        subject="Urgent: your account has been suspended",
        html='<a href="http://185.12.4.9/login">https://www.paypal.com/signin</a>',
        headers=[("Reply-To", "x@mail-help.example")],
        authenticated=False,
    )
    scanner = Scanner(settings, provider, store)
    graph.deliver("old", build_eml())
    assert asyncio.run(scanner.poll_once()).scanned == 1
    graph.deliver("new", phish)
    assert asyncio.run(scanner.poll_once()).scanned == 1
    assert asyncio.run(scanner.poll_once()).scanned == 0
    assert graph.messages["old"]["categories"] == ["Phish/Clean"]
    assert store.get_row("outlook:user-id.company-id", "new").labeled

    # A bookmark Microsoft threw away: start over without scanning anything twice
    graph.oldest_token = 99
    graph.deliver("later", build_eml())
    assert asyncio.run(scanner.poll_once()).scanned == 1


# --- signing in ---------------------------------------------------------------------------


COMPANY = "company-id"
PERSONAL = "personal-id"


def account(username: str, tenant: str = COMPANY) -> dict:
    return {"username": username, "home_account_id": f"{username}-{tenant}.{tenant}"}


def signed_in_as(username: str, tenant: str = COMPANY) -> dict:
    claims = {"preferred_username": username, "tid": tenant}
    return {"access_token": "t", "id_token_claims": claims}


class FakeApp:
    """Pretend version of Microsoft's sign-in library."""

    def __init__(self, *accounts: dict, silent=None, interactive=None):
        self.accounts = list(accounts)
        self.silent = silent
        self.interactive = interactive

    def get_accounts(self):
        return list(self.accounts)

    def remove_account(self, account):
        self.accounts.remove(account)

    def acquire_token_silent_with_error(self, scopes, account):
        if isinstance(self.silent, Exception):
            raise self.silent
        return self.silent

    def acquire_token_interactive(self, scopes, prompt):
        claims = self.interactive.get("id_token_claims")
        if claims:
            self.accounts.append(account(claims["preferred_username"], claims["tid"]))
        return self.interactive


def test_token_is_reused_and_problems_are_told_apart():
    assert (
        OutlookSession(FakeApp(account("a@x.example"), silent={"access_token": "t"})).token() == "t"
    )
    for app in (
        FakeApp(),
        FakeApp(account("a@x.example"), silent=None),
        FakeApp(account("a@x.example"), silent={"error": "invalid_grant"}),
    ):
        with pytest.raises(AuthRequired):
            OutlookSession(app).token()
    # No internet or a Microsoft outage must not ask the user to sign in again
    for silent in (requests.ConnectionError("down"), {"error": "temporarily_unavailable"}):
        with pytest.raises(ProviderError) as caught:
            OutlookSession(FakeApp(account("a@x.example"), silent=silent)).token()
        assert not isinstance(caught.value, AuthRequired)


def test_signing_in_as_somebody_else_forgets_the_old_account():
    app = FakeApp(account("old@x.example"), interactive=signed_in_as("new@x.example"))
    session = OutlookSession(app)
    session.sign_in()
    assert session.account() == "new@x.example"
    assert len(app.accounts) == 1


def test_work_and_personal_account_with_the_same_address():
    app = FakeApp(
        account("me@x.example", PERSONAL), interactive=signed_in_as("me@x.example", COMPANY)
    )
    OutlookSession(app).sign_in()
    assert app.accounts == [account("me@x.example", COMPANY)]


def test_same_address_does_not_mean_same_stored_data():
    keys = {
        OutlookProvider(OutlookSession(FakeApp(account("me@x.example", kind)))).mailbox()
        for kind in (PERSONAL, COMPANY)
    }
    assert len(keys) == 2


def test_losing_the_connection_while_signed_out_is_a_normal_error(monkeypatch):
    def offline():
        raise requests.ConnectionError("no internet")

    app = FakeApp()
    monkeypatch.setattr(app, "get_accounts", offline)
    with pytest.raises(ProviderError, match="Network"):
        OutlookSession(app).account()


def test_changing_account_while_running_stops_the_old_session():
    app = FakeApp(account("alice@x.example"), silent={"access_token": "t"})
    running = OutlookSession(app)
    assert running.account() == "alice@x.example"
    app.accounts = [account("bob@x.example")]
    # Bob's mail must never be saved as Alice's
    with pytest.raises(AuthRequired, match="changed"):
        running.token()


DAMAGED = ['{"AccessToken": {"abc": {"cred', "", "null", "[]", '{"Account": []}']


@pytest.mark.parametrize("content", DAMAGED)
def test_damaged_sign_in_file_can_be_repaired(tmp_path, monkeypatch, content):
    monkeypatch.setattr(
        "phishanalyzer.providers.outlook.msal.PublicClientApplication", lambda *a, **k: "app"
    )
    path = tmp_path / "outlook_token.bin"
    path.write_text(content)
    assert build_app("client", path) == "app"
    if sys.platform != "win32":
        assert path.read_text() == "{}"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows encrypts the file instead")
def test_half_saved_sign_in_is_not_erased(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "phishanalyzer.providers.outlook.msal.PublicClientApplication", lambda *a, **k: "app"
    )
    path = tmp_path / "outlook_token.bin"
    path.write_text('{"Account": {"half')
    healthy = '{"Account": {}}'

    @contextmanager
    def other_program_finishes(lock_path):
        # By the time we get the lock, the other program is done saving
        path.write_text(healthy)
        yield

    monkeypatch.setattr("phishanalyzer.providers.outlook.CrossPlatLock", other_program_finishes)
    build_app("client", path)
    assert path.read_text() == healthy


def test_no_internet_at_start_is_a_normal_error(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        raise requests.ConnectionError("no internet")

    monkeypatch.setattr("phishanalyzer.providers.outlook.msal.PublicClientApplication", offline)
    with pytest.raises(ProviderError, match="reach"):
        build_app("client", tmp_path / "outlook_token.bin")


def test_refused_sign_in_mentions_the_company_admin():
    answer = {"error": "access_denied", "error_description": "AADSTS90094: approval required"}
    with pytest.raises(ApprovalNeeded, match=r"(?s)AADSTS90094.*admin"):
        OutlookSession(FakeApp(interactive=answer)).sign_in()


def test_connect_explains_what_is_missing(settings, tmp_path):
    settings.mailbox = MailboxKind.OUTLOOK
    settings.paths.outlook_token = tmp_path / "outlook_token.bin"
    with pytest.raises(AuthRequired, match="client_id"):
        connect(settings)


def test_app_asks_only_for_mail_access():
    assert SCOPES == ["Mail.ReadWrite"]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows encrypts the file instead")
def test_saved_sign_in_is_private(tmp_path, monkeypatch):
    # Building the real app asks Microsoft for its addresses, so skip that part here
    made = {}
    monkeypatch.setattr(
        "phishanalyzer.providers.outlook.msal.PublicClientApplication",
        lambda client_id, authority, token_cache: made.update(cache=token_cache),
    )
    path = tmp_path / "new" / "outlook_token.bin"
    build_app("client", path)
    made["cache"]._persistence.save("{}")
    assert os.stat(path).st_mode & 0o077 == 0


# --- Microsoft's email headers ------------------------------------------------------------

EXCHANGE_HOPS = [
    "from VI1P194MB0544.EURP194.PROD.OUTLOOK.COM (2603:10a6:800:144::18) by "
    "AM0P194MB0498.EURP194.PROD.OUTLOOK.COM with HTTPS; Mon, 1 Sep 2025 17:00:03 +0000",
    "from AS9PR06CA0104.eurprd06.prod.outlook.com (2603:10a6:20b:465::16) by "
    "VI1P194MB0544.EURP194.PROD.OUTLOOK.COM (2603:10a6:800:144::18) with Microsoft SMTP Server",
    "from VI1EUR06FT036.eop-eur06.prod.protection.outlook.com (2603:10a6:20b:465:cafe::72) by "
    "AS9PR06CA0104.outlook.office365.com (2603:10a6:20b:465::16) with Microsoft SMTP Server",
]
EDGE = "by VI1EUR06FT036.mail.protection.outlook.com (10.13.6.1) with Microsoft SMTP Server"
FORGED = "from trusted.example (trusted.example [8.8.8.8]) by mail.sender.example"


def exchange_email(*hops: str, auth: str | None = None):
    headers = [("Received", hop) for hop in hops]
    if auth:
        headers.append(("Authentication-Results", auth))
    return make_email(authenticated=False, headers=headers)


@pytest.mark.parametrize("ip", ["52.10.20.30", "2a00:1450:4864:20::62d"])
def test_sender_ip_is_the_one_microsoft_received_from(ip):
    email = exchange_email(*EXCHANGE_HOPS, f"from mail.sender.example ({ip}) {EDGE}", FORGED)
    assert email.sender_ip == ip


def test_a_line_full_of_colons_is_quick():
    colons = ":" * 200_000
    start = time.perf_counter()
    parse_hop(f"from a.example ({colons}x) by b.example")
    parse_hop(f"from a.example ([{colons}x) by b.example")
    assert time.perf_counter() - start < 1


def test_mail_inside_one_company_has_no_outside_sender():
    assert exchange_email(*EXCHANGE_HOPS, FORGED).sender_ip is None


def test_microsoft_authentication_results_are_read():
    passed = (
        "spf=pass (sender IP is 52.10.20.30) smtp.mailfrom=example.com; dkim=pass (signature was "
        "verified) header.d=example.com;dmarc=pass action=none header.from=example.com;"
        "compauth=pass reason=100"
    )
    assert signals(run(AuthAnalyzer(), exchange_email(auth=passed))) == set()
    failed = passed.replace("=pass", "=fail")
    assert signals(run(AuthAnalyzer(), exchange_email(auth=failed))) == {
        "auth.spf_fail",
        "auth.dkim_fail",
        "auth.dmarc_fail",
    }


def test_the_fake_server_matches_the_real_address():
    assert GRAPH == "https://graph.microsoft.com/v1.0"
