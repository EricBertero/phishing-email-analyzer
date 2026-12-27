# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_failed_emails.py
# * Tests that an email we can't check is labelled, tried again and never holds back the others.

import asyncio
import re
from datetime import timedelta

import pytest
from conftest import build_eml
from fake_gmail import FakeGmail
from fake_graph import FakeGraph, FakeSession
from fastapi.testclient import TestClient
from google.auth.exceptions import TransportError
from sqlmodel import Session, select
from typer.testing import CliRunner

from phishanalyzer import cli
from phishanalyzer import scanner as scanner_module
from phishanalyzer.config import Settings
from phishanalyzer.models import Level
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.providers import AuthRequired, ProviderError
from phishanalyzer.providers import gmail as gmail_module
from phishanalyzer.providers.gmail import GmailProvider
from phishanalyzer.providers.outlook import OutlookProvider
from phishanalyzer.scanner import MAX_FETCH_TRIES, Scanner
from phishanalyzer.storage import ScannedEmail, Store
from phishanalyzer.storage.db import AppState, utcnow
from phishanalyzer.web import app as app_module

NOT_CHECKED = "Phish/Not checked"
MAIL = build_eml(subject="Team lunch", text="See you at noon.")


@pytest.fixture
def gmail():
    return FakeGmail()


@pytest.fixture
def store():
    return Store(":memory:")


@pytest.fixture
def scanner(settings, gmail, store):
    return Scanner(settings, GmailProvider(gmail), store)


def poll(scanner):
    return asyncio.run(scanner.poll_once())


def wait(store, minutes):
    """Pretend this much time went by since every email was last tried."""
    with Session(store.engine) as s:
        for row in s.exec(select(ScannedEmail)).all():
            row.scanned_at = utcnow() - timedelta(minutes=minutes)
            s.add(row)
        s.commit()


def break_analysis(patch):
    async def crash(*args):
        raise ValueError("cannot analyse")

    patch.setattr(scanner_module, "analyze_email", crash)


def test_email_that_breaks_the_analyzer_is_labelled_and_tried_again(
    scanner, gmail, store, monkeypatch
):
    gmail.deliver("m1", MAIL)
    with monkeypatch.context() as patch:
        break_analysis(patch)
        poll(scanner)
    [row] = store.recent()
    assert row.level is None and row.error and row.labeled
    assert row.subject == "Team lunch"  # so the user knows which email it is
    assert NOT_CHECKED in gmail.label_names_of("m1")

    assert poll(scanner).rechecked == 0  # too soon
    wait(store, 11)
    assert poll(scanner).rechecked == 1
    [row] = store.recent()
    assert row.level is Level.CLEAN and row.error is None
    assert gmail.label_names_of("m1") == {"INBOX", "Phish/Clean"}


def test_failed_check_keeps_the_earlier_verdict(scanner, gmail, store, monkeypatch):
    gmail.deliver("m1", MAIL)
    poll(scanner)
    break_analysis(monkeypatch)
    asyncio.run(scanner.scan_message("m1"))
    [row] = store.recent()
    # The old verdict stays, but we say that the newest check didn't finish
    assert row.level is Level.CLEAN and row.partial and row.error
    assert NOT_CHECKED not in gmail.label_names_of("m1")


def test_email_that_never_downloads_does_not_hold_back_the_others(scanner, gmail, store):
    poll(scanner)
    gmail.deliver("bad", MAIL)
    gmail.deliver("good", MAIL)
    gmail.broken.add("bad")
    for _ in range(MAX_FETCH_TRIES - 1):
        result = poll(scanner)
        assert result.failed == 1 and not result.cursor_advanced
    result = poll(scanner)
    assert result.gave_up == 1 and result.failed == 0 and result.cursor_advanced
    assert NOT_CHECKED in gmail.label_names_of("bad")
    assert "Phish/Clean" in gmail.label_names_of("good")

    # Once it downloads again, it gets checked like any other email
    gmail.broken.clear()
    wait(store, 11)
    poll(scanner)
    assert "Phish/Clean" in gmail.label_names_of("bad")
    assert NOT_CHECKED not in gmail.label_names_of("bad")


def test_giving_up_also_works_when_every_check_is_a_new_start(settings, gmail, tmp_path):
    # `phish run --once` starts, checks one time and stops
    def run_once():
        store = Store(tmp_path / "phish.db")
        try:
            return poll(Scanner(settings, GmailProvider(gmail), store))
        finally:
            store.engine.dispose()

    run_once()
    gmail.deliver("bad", MAIL)
    gmail.broken.add("bad")
    for _ in range(MAX_FETCH_TRIES - 1):
        assert run_once().failed == 1
    result = run_once()
    assert result.gave_up == 1 and result.cursor_advanced

    # the next broken email starts at zero
    gmail.deliver("bad2", MAIL)
    gmail.broken.add("bad2")
    assert run_once().failed == 1


def test_failure_in_the_first_check_does_not_skip_newer_emails(settings, gmail, store):
    settings.backfill_count = 2
    gmail.deliver("old", MAIL)
    gmail.deliver("bad", MAIL)
    gmail.broken.add("bad")
    scanner = Scanner(settings, GmailProvider(gmail), store)
    assert poll(scanner).failed == 1
    # more new emails than the first check looks at
    for number in range(4):
        gmail.deliver(f"new{number}", MAIL)
    gmail.broken.clear()
    assert poll(scanner).scanned == 5
    seen = {row.provider_id for row in store.recent()}
    assert seen == {"old", "bad", "new0", "new1", "new2", "new3"}


def test_email_is_tried_again_after_a_week_without_the_app(scanner, gmail, store):
    gmail.deliver("bad", MAIL)
    gmail.broken.add("bad")
    for _ in range(MAX_FETCH_TRIES):
        poll(scanner)
    gmail.broken.clear()
    wait(store, 7 * 24 * 60)
    assert poll(scanner).rechecked == 1
    assert "Phish/Clean" in gmail.label_names_of("bad")


def test_damaged_count_starts_again(scanner, gmail, store):
    for damaged in ("{bad", "[1]", '{"bad": "x"}', '{"bad": null}'):
        with Session(store.engine) as s:
            s.merge(AppState(key=f"tries:{scanner.mailbox}", value=damaged))
            s.commit()
        assert store.failed_tries(scanner.mailbox) == {}


def test_tries_are_spaced_out_and_stop(scanner, gmail, store):
    gmail.deliver("bad", MAIL)
    gmail.broken.add("bad")
    for _ in range(MAX_FETCH_TRIES):
        poll(scanner)
    for tries in range(6):
        wait(store, 10 * 2**tries - 1)
        poll(scanner)
        assert store.recent()[0].rechecks == tries  # not yet
        wait(store, 10 * 2**tries + 1)
        poll(scanner)
        assert store.recent()[0].rechecks == tries + 1
    wait(store, 24 * 60)
    downloads = gmail.calls.count("messages.get")
    poll(scanner)
    assert gmail.calls.count("messages.get") == downloads


def test_partial_email_that_stops_downloading_does_not_hold_back_failed_ones(
    scanner, gmail, store, monkeypatch
):
    gmail.deliver("partial", MAIL)
    poll(scanner)
    with monkeypatch.context() as patch:
        break_analysis(patch)
        asyncio.run(scanner.scan_message("partial"))  # keeps its verdict, now partial
        gmail.deliver("failed", MAIL)
        poll(scanner)
    gmail.broken.add("partial")
    wait(store, 11)
    poll(scanner)
    assert store.get_row(scanner.mailbox, "failed").level is Level.CLEAN


def test_recovered_email_gets_its_own_rechecks(scanner, gmail, store):
    class Offline:
        name = "lookup"

        async def analyze(self, email):
            raise ConnectionError("down")

    gmail.deliver("m1", MAIL)
    gmail.broken.add("m1")
    for _ in range(MAX_FETCH_TRIES):
        poll(scanner)
    wait(store, 11)
    poll(scanner)
    assert store.recent()[0].rechecks == 1
    gmail.broken.clear()
    scanner.analyzers = [*scanner.analyzers, Offline()]
    wait(store, 21)
    poll(scanner)
    [row] = store.recent()
    assert row.partial and row.rechecks == 0


# --- emails made to break the scanner ---------------------------------------------------------


def with_charset(charset: str, body: bytes) -> bytes:
    head = f"From: a@example.com\r\nSubject: Hi\r\nContent-Type: text/html; charset={charset}"
    return head.encode() + b"\r\n\r\n" + body


def test_impossible_date_does_not_stop_scanning(scanner, gmail, store):
    gmail.deliver("bad", b"Date: Fri, 31 Dec 9999 23:59:59 -1200\r\n" + with_charset("utf-8", b"x"))
    gmail.deliver("good", MAIL)
    assert poll(scanner).cursor_advanced
    assert {row.provider_id for row in store.recent() if row.level} == {"bad", "good"}


@pytest.mark.parametrize("charset", ["idna", "unicode_escape", "utf-7", "made-up"])
def test_strange_charset_cannot_dodge_the_verdict(charset):
    link = b'<a href="http://185.12.4.9/login">https://www.paypal.com/signin</a> http://ex\\ud800.com/a'
    email = parse_message(with_charset(charset, link))
    assert any("185.12.4.9" in url.url for url in email.urls)
    verdict = asyncio.run(analyze_email(email, Settings()))
    normal = parse_message(with_charset("utf-8", link))
    assert not verdict.partial
    assert verdict.score == asyncio.run(analyze_email(normal, Settings())).score > 0


def test_result_that_cannot_be_saved_does_not_stop_scanning(scanner, gmail, store, monkeypatch):
    def broken(*args, **kwargs):
        raise OverflowError("no")

    monkeypatch.setattr(store, "save_result", broken)
    gmail.deliver("m1", MAIL)
    assert poll(scanner).cursor_advanced
    assert store.recent()[0].error.startswith("OverflowError")


def test_email_text_is_never_saved_or_logged_with_an_error(
    scanner, gmail, store, monkeypatch, caplog
):
    class Crashing:
        name = "crashing"

        async def analyze(self, email):
            raise ValueError(email.text_body)

    async def crash(email, *args):
        raise ValueError(email.text_body)

    gmail.deliver("m1", build_eml(text="my private words"))
    scanner.analyzers = [Crashing()]
    poll(scanner)
    [finding] = [f for f in store.recent()[0].findings if f["signal"] == "crashing.error"]
    monkeypatch.setattr(scanner_module, "analyze_email", crash)
    gmail.deliver("m2", build_eml(text="my private words"))
    poll(scanner)
    [row] = [r for r in store.recent() if r.provider_id == "m2"]
    assert row.error.startswith("ValueError")
    assert "private" not in row.error + finding["message"] + caplog.text


def test_dashboard_says_when_a_check_fails_again(settings, scanner, gmail, store, monkeypatch):
    gmail.deliver("m1", MAIL)
    monkeypatch.setattr(app_module, "analyze_email", None)  # calling it fails
    break_analysis(monkeypatch)
    poll(scanner)
    services = app_module.Services(settings, store, [], reporter=object(), scanner=scanner)
    client = TestClient(app_module.create_app(services), base_url="http://127.0.0.1")
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/upload").text).group(1)
    for action in ("rescan", "report"):
        answer = client.post(
            f"/emails/{store.recent()[0].id}/{action}", data={"csrf": csrf}, follow_redirects=False
        )
        assert answer.headers["location"].endswith("notice=unchecked")


def test_outlook_shows_it_as_a_category():
    graph = FakeGraph()
    graph.deliver("a", categories=("Family",))
    provider = OutlookProvider(FakeSession(), graph.client())
    provider.apply_level("a", None)
    assert graph.messages["a"]["categories"] == ["Family", NOT_CHECKED]
    provider.apply_level("a", Level.CLEAN)
    assert graph.messages["a"]["categories"] == ["Family", "Phish/Clean"]


# --- starting without internet --------------------------------------------------------------


def test_run_waits_for_the_connection(settings, gmail, monkeypatch):
    answers = [ProviderError("no internet"), ProviderError("no internet"), GmailProvider(gmail)]
    waits = []

    def connect(*args):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(cli, "connect", connect)
    monkeypatch.setattr(cli.time, "sleep", waits.append)
    assert cli._wait_for_mailbox(settings).name == "gmail"
    assert waits == [15, 30]


@pytest.mark.parametrize(
    ("problem", "options"),
    [(AuthRequired("sign in"), ["--no-dashboard"]), (ProviderError("offline"), ["--once"])],
)
def test_run_does_not_wait_when_it_would_not_help(monkeypatch, tmp_path, problem, options):
    def connect(*args, **kwargs):
        raise problem

    monkeypatch.setattr(cli, "connect", connect)
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: pytest.fail("should not wait"))
    config = tmp_path / "config.yaml"
    config.write_text("{}")
    result = CliRunner().invoke(cli.app, ["run", "--config", str(config), *options])
    assert result.exit_code == 1 and str(problem) in result.output


def test_gmail_sign_in_without_internet_is_a_network_problem(tmp_path, monkeypatch):
    class Expired:
        valid, expired, refresh_token = False, True, "x"

        def has_scopes(self, scopes):
            return True

        def refresh(self, request):
            raise TransportError("no internet")

    token = tmp_path / "token.json"
    token.write_text("{}")
    monkeypatch.setattr(
        gmail_module.Credentials, "from_authorized_user_info", lambda info: Expired()
    )
    with pytest.raises(ProviderError, match="Network") as caught:
        gmail_module.load_credentials(tmp_path / "none.json", token, interactive=False)
    assert not isinstance(caught.value, AuthRequired)
