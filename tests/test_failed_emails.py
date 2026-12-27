# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_failed_emails.py
# * Tests that an email we can't check is labelled, tried again and never holds back the others.

import asyncio
from datetime import timedelta

import pytest
from conftest import build_eml
from fake_gmail import FakeGmail
from fake_graph import FakeGraph, FakeSession
from google.auth.exceptions import TransportError
from sqlmodel import Session, select
from typer.testing import CliRunner

from phishanalyzer import cli
from phishanalyzer import scanner as scanner_module
from phishanalyzer.models import Level
from phishanalyzer.providers import AuthRequired, ProviderError
from phishanalyzer.providers import gmail as gmail_module
from phishanalyzer.providers.gmail import GmailProvider
from phishanalyzer.providers.outlook import OutlookProvider
from phishanalyzer.scanner import MAX_FETCH_TRIES, Scanner
from phishanalyzer.storage import ScannedEmail, Store
from phishanalyzer.storage.db import utcnow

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
    ("problem", "options"), [(AuthRequired("sign in"), []), (ProviderError("offline"), ["--once"])]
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
        gmail_module.Credentials, "from_authorized_user_file", lambda path: Expired()
    )
    with pytest.raises(ProviderError, match="Network") as caught:
        gmail_module.load_credentials(tmp_path / "none.json", token, interactive=False)
    assert not isinstance(caught.value, AuthRequired)
