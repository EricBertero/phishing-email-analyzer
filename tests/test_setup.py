"""Code Created by: Eric Bertero

[2026-12-27]
* test_setup.py
* Checks the first run screens: sign in, pick a choice, start watching.
"""

import time

import pytest
from conftest import make_email
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from phishanalyzer import cli
from phishanalyzer.config import MailboxKind
from phishanalyzer.models import Level, Verdict
from phishanalyzer.providers import AuthRequired
from phishanalyzer.storage import Store
from phishanalyzer.web.app import Services, create_app
from phishanalyzer.web.setup import (
    MailboxSetup,
    is_half_done,
    load_choices,
    save_choices,
)


class FakeProvider:
    def account(self):
        return "me@example.com"

    def mailbox(self):
        return "gmail:me@example.com"


class FakeScanner:
    # stands in for the real watcher, which would loop forever
    mailbox = "gmail:me@example.com"
    provider = type("Named", (), {"name": "gmail"})()

    async def run_forever(self, stop):
        await stop.wait()


@pytest.fixture
def make(settings, tmp_path):
    # keep every file the setup touches inside the test folder
    settings.paths.db = tmp_path / "app.db"
    settings.paths.gmail_credentials = tmp_path / "credentials.json"
    settings.paths.gmail_token = tmp_path / "token.json"

    def build(connector):
        setup = MailboxSetup(settings, lambda provider: FakeScanner(), connector)
        services = Services(settings, Store(":memory:"), [], setup=setup)
        app = create_app(services)
        return setup, services, TestClient(app, base_url="http://127.0.0.1:8000")

    return build


def wait_for(setup, state):
    # the sign-in runs on another thread, so give it a moment
    for _ in range(200):
        if setup.state == state:
            return
        time.sleep(0.01)
    raise AssertionError(f"still {setup.state}")


@pytest.mark.parametrize("restarted", [False, True])
def test_emails_of_an_earlier_account_disappear_at_the_sign_in(make, settings, restarted):
    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    store = services.store
    email = make_email(subject="Salary talks")
    email.provider_id = "m1"
    row = store.save_result(
        "outlook:boss@example.com", email, Verdict(score=0, level=Level.CLEAN, findings=[])
    )
    store.set_current_mailbox("outlook:boss@example.com")
    if restarted:
        # they closed the app between the two steps
        setup.resume(FakeProvider())
        client = TestClient(create_app(services), base_url="http://127.0.0.1:8000")
    else:
        assert client.get(f"/emails/{row.id}").status_code == 200
        client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": services.csrf_token})
        wait_for(setup, "signed_in")
    assert client.get(f"/emails/{row.id}").status_code == 404
    assert "Salary" not in client.get("/emails").text


def test_first_run_opens_the_setup_screen(make):
    _, _, client = make(lambda s, interactive: FakeProvider())
    home = client.get("/", follow_redirects=False)
    assert home.headers["location"] == "/setup"
    html = client.get("/setup").text
    assert "Connect Gmail" in html and "Connect Outlook" in html


def test_sign_in_then_start_watching(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    with client:
        token = services.csrf_token
        client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": token})
        wait_for(setup, "signed_in")
        assert "me@example.com" in client.get("/setup").text
        client.post("/setup/start", data={"dangerous": "move", "csrf": token})
        assert setup.state == "watching" and services.scanner is not None
    assert settings.quarantine_critical is True


def test_missing_sign_in_file_is_said_in_plain_words(make):
    _, services, client = make(lambda s, interactive: FakeProvider())
    data = {"mailbox": "gmail", "csrf": services.csrf_token}
    client.post("/setup/sign-in", data=data)
    assert "isn&#39;t set up in this copy" in client.get("/setup").text


def test_failed_sign_in_can_be_tried_again(make, settings):
    settings.paths.gmail_credentials.write_text("{}")

    def refuse(s, interactive):
        raise AuthRequired("technical text")

    setup, services, client = make(refuse)
    client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": services.csrf_token})
    wait_for(setup, "start")
    html = client.get("/setup").text
    assert "didn&#39;t finish" in html and "technical text" not in html


def test_setup_forms_need_the_form_token(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    setup, _, client = make(lambda s, interactive: FakeProvider())
    client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": "wrong"})
    client.post("/setup/start", data={"dangerous": "move"})
    assert setup.state == "start"


def test_choices_are_remembered(settings, tmp_path):
    settings.paths.db = tmp_path / "app.db"
    chosen = settings.model_copy()
    chosen.mailbox, chosen.quarantine_critical = MailboxKind.OUTLOOK, True
    save_choices(chosen)
    fresh = type(settings)(paths={"db": tmp_path / "app.db"})
    load_choices(fresh)
    assert fresh.mailbox is MailboxKind.OUTLOOK and fresh.quarantine_critical is True
    # the screen's answer wins over the values the example config file fills in
    copied = type(settings)(
        mailbox="gmail", quarantine_critical=False, paths={"db": tmp_path / "app.db"}
    )
    load_choices(copied)
    assert copied.mailbox is MailboxKind.OUTLOOK and copied.quarantine_critical is True


def test_closing_before_step_two_is_remembered(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": services.csrf_token})
    wait_for(setup, "signed_in")
    assert is_half_done(settings)


def test_dashboard_stops_saying_watching_when_the_watcher_dies(make, settings):
    class Dies(FakeScanner):
        async def run_forever(self, stop):
            raise AuthRequired("revoked")

    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    setup.make_scanner = lambda provider: Dies()
    with client:
        token = services.csrf_token
        client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": token})
        wait_for(setup, "signed_in")
        client.post("/setup/start", data={"dangerous": "label", "csrf": token})
        wait_for(setup, "start")
        assert services.scanner is None
        assert "lost access" in client.get("/setup").text


def test_cancelled_gmail_sign_in_is_thrown_away_and_asked_again(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    settings.paths.gmail_token.write_text("old")

    def connector(s, interactive):
        # the saved sign-in no longer works
        if s.paths.gmail_token.exists():
            raise AuthRequired("revoked")
        return FakeProvider()

    setup, services, client = make(connector)
    client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": services.csrf_token})
    wait_for(setup, "signed_in")


def test_run_without_a_sign_in_serves_the_setup_screen(monkeypatch, tmp_path):
    served = []

    def refuse(settings, interactive=False):
        raise AuthRequired("Gmail is not authorised.")

    # don't really connect or start a web server
    monkeypatch.setattr(cli, "connect", refuse)
    monkeypatch.setattr(cli, "_serve", lambda settings, port, demo: served.append(demo))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.app, ["run"])
    assert result.exit_code == 0 and served == [False]
    assert "connect your email" in result.output


def test_screen_says_when_nothing_is_set_up_for_sign_in(make):
    # no credentials.json and no Outlook client id
    _, _, client = make(lambda s, interactive: FakeProvider())
    html = client.get("/setup").text
    assert "Gmail sign-in isn&#39;t set up" in html and "Outlook sign-in isn&#39;t set up" in html


def test_home_says_it_is_checking_right_after_setup(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    with client:
        token = services.csrf_token
        client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": token})
        wait_for(setup, "signed_in")
        client.post("/setup/start", data={"dangerous": "move", "csrf": token})
        html = client.get("/").text
    assert "Checking your email" in html and 'http-equiv="refresh"' in html


def test_run_waits_for_the_internet_before_finishing_a_half_done_setup(
    monkeypatch, tmp_path, settings
):
    served, waited = [], []
    monkeypatch.chdir(tmp_path)
    settings.paths.db = tmp_path / "data" / "phishanalyzer.db"
    save_choices(settings, started=False)
    monkeypatch.setattr(cli, "_wait_for_mailbox", lambda s: waited.append(1))
    monkeypatch.setattr(cli, "_serve", lambda settings, port, demo: served.append(1))
    assert CliRunner().invoke(cli.app, ["run"]).exit_code == 0
    assert waited == [1] and served == [1]


def test_dangerous_email_choice_can_be_changed_later(make, settings):
    _, services, client = make(lambda s, interactive: FakeProvider())
    services.setup = None
    client.post("/settings", data={"dangerous": "label", "csrf": services.csrf_token})
    assert settings.quarantine_critical is False
    client.post("/settings", data={"dangerous": "move", "csrf": services.csrf_token})
    assert settings.quarantine_critical is True
    assert 'value="move" checked' in client.get("/settings").text
    # without the form token nothing changes
    client.post("/settings", data={"dangerous": "label", "csrf": "wrong"})
    assert settings.quarantine_critical is True


def test_settings_cannot_skip_the_rest_of_setup(make, settings):
    settings.paths.gmail_credentials.write_text("{}")
    setup, services, client = make(lambda s, interactive: FakeProvider())
    token = services.csrf_token
    client.post("/setup/sign-in", data={"mailbox": "gmail", "csrf": token})
    wait_for(setup, "signed_in")
    post = client.post(
        "/settings", data={"dangerous": "move", "csrf": token}, follow_redirects=False
    )
    assert post.headers["location"] == "/setup" and is_half_done(settings)
