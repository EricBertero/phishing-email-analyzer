"""Code Created by: Eric Bertero

[2026-12-27]
* test_app_ids.py
* Checks that the installed app can sign in without setup files, and what a company's admin gets.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phishanalyzer.config import MailboxKind
from phishanalyzer.providers import ApprovalNeeded, AuthRequired, app_ids, connect, gmail, outlook
from phishanalyzer.storage import Store
from phishanalyzer.web.app import Services, create_app
from phishanalyzer.web.setup import MailboxSetup

GOOGLE = "123-abc.apps.googleusercontent.com"
SECRET = "GOCSPX-made-up"
MICROSOFT = "00000000-1111-2222-3333-444444444444"


def ship():
    # what the installer build would have written
    ids = {
        "google": {"client_id": GOOGLE, "client_secret": SECRET},
        "microsoft": {"client_id": MICROSOFT},
    }
    app_ids.SHIPPED.write_text(json.dumps(ids))


@pytest.fixture
def client(settings, tmp_path):
    # keep every file the setup looks for inside the test folder
    settings.paths.db = tmp_path / "app.db"
    settings.paths.gmail_credentials = tmp_path / "credentials.json"
    settings.paths.gmail_token = tmp_path / "token.json"
    settings.paths.outlook_token = tmp_path / "outlook_token.bin"

    def build(connector=None):
        setup = MailboxSetup(settings, lambda provider: None, connector or connect)
        services = Services(settings, Store(":memory:"), [], setup=setup)
        web = TestClient(create_app(services), base_url="http://127.0.0.1:8000")
        return web, setup

    return build


def test_connect_buttons_work_with_the_shipped_ids(client):
    ship()
    html = client()[0].get("/setup").text
    assert "isn&#39;t set up in this copy" not in html and "disabled" not in html


def test_google_sign_in_uses_the_shipped_id(monkeypatch, tmp_path):
    ship()
    used = {}

    def stop(client, scopes):
        # far enough, the next step would open a browser
        used.update(client["installed"])
        raise AuthRequired("stop")

    monkeypatch.setattr(gmail.InstalledAppFlow, "from_client_config", stop)
    with pytest.raises(AuthRequired, match="stop"):
        gmail.load_credentials(tmp_path / "credentials.json", tmp_path / "token.json", True)
    assert used["client_id"] == GOOGLE
    # Google's own library accepts it
    monkeypatch.undo()
    gmail.InstalledAppFlow.from_client_config({"installed": used}, gmail.SCOPES)


def test_outlook_sign_in_uses_the_shipped_id(monkeypatch, client, settings):
    client()
    settings.mailbox = MailboxKind.OUTLOOK
    ship()
    used = []

    def stop(client_id, token_path):
        used.append(client_id)
        raise AuthRequired("stop")

    monkeypatch.setattr(outlook, "build_app", stop)
    with pytest.raises(AuthRequired, match="stop"):
        connect(settings)
    assert used == [MICROSOFT]


def test_the_users_own_ids_win(settings, tmp_path):
    ship()
    own = tmp_path / "credentials.json"
    own.write_text(json.dumps({"installed": {"client_id": "mine"}}))
    settings.outlook.client_id = "mine too"
    assert app_ids.google_client_id(own) == "mine"
    assert app_ids.microsoft_client_id(settings) == "mine too"


@pytest.mark.parametrize("broken", ["{", "[]", '{"google": 1, "microsoft": []}'])
def test_a_damaged_id_file_turns_the_buttons_off(client, broken):
    app_ids.SHIPPED.write_text(broken)
    html = client()[0].get("/setup").text
    assert html.count("isn&#39;t set up in this copy") == 2


def test_admin_gets_a_message_with_our_id(client):
    ship()
    web, _ = client()
    google = web.get("/setup/approval?mailbox=gmail").text
    assert GOOGLE in google and "Trusted" in google
    microsoft = web.get("/setup/approval?mailbox=outlook").text
    link = f"https://login.microsoftonline.com/organizations/adminconsent?client_id={MICROSOFT}"
    assert link in microsoft
    # both can be reached from the setup page, also while it waits for the sign-in
    assert web.get("/setup").text.count("/setup/approval?mailbox=") == 2
    assert web.get("/setup/approval?mailbox=other").status_code == 422


def test_only_our_own_id_has_to_match_the_guide(client, settings):
    ship()
    web, _ = client()
    text = web.get("/setup/approval?mailbox=outlook").text
    # the check comes before the link to approve
    assert 0 < text.index("COMPANY_SETUP.md") < text.index("adminconsent")
    settings.outlook.client_id = "their-own"
    assert "COMPANY_SETUP.md" not in web.get("/setup/approval?mailbox=outlook").text


def test_no_message_without_an_id(client):
    web, _ = client()
    answer = web.get("/setup/approval?mailbox=gmail", follow_redirects=False)
    assert answer.headers["location"] == "/setup"
    assert "/setup/approval" not in web.get("/setup").text


@pytest.mark.parametrize("own", ["{", "", '{"web": {"client_id": "x"}}'])
def test_no_link_to_a_message_that_cannot_be_written(client, tmp_path, own):
    web, _ = client()
    (tmp_path / "credentials.json").write_text(own)
    assert "/setup/approval" not in web.get("/setup").text


def test_cancelled_sign_in_starts_over_with_the_shipped_id(client, settings):
    ship()
    settings.paths.gmail_token.write_text("old")

    def connector(s, interactive):
        # Google cancelled the saved sign-in
        if s.paths.gmail_token.exists():
            raise AuthRequired("revoked")
        return type("Mailbox", (), {"account": lambda self: "me@example.com"})()

    _, setup = client(connector)
    assert setup._connect(MailboxKind.GMAIL)[1] == "me@example.com"


def test_setup_says_when_the_company_has_to_approve(client, settings):
    ship()

    def refuse(s, interactive):
        raise ApprovalNeeded("technical text")

    web, setup = client(refuse)
    # call it directly instead of on its own thread, so there is nothing to wait for
    setup.state, setup._attempt = "waiting", 1
    setup._wait_for_user(1, MailboxKind.OUTLOOK)
    html = web.get("/setup").text
    assert "Your company has to approve this app" in html and "technical text" not in html


# --- the script that runs before the installer is built -----------------------------------

script = Path(__file__).parent.parent / "packaging" / "add_app_ids.py"
spec = importlib.util.spec_from_file_location("add_app_ids", script)
add_app_ids = importlib.util.module_from_spec(spec)
spec.loader.exec_module(add_app_ids)


def test_build_writes_ids_the_app_can_read(monkeypatch, settings, tmp_path):
    monkeypatch.setattr(add_app_ids, "TARGET", app_ids.SHIPPED)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", GOOGLE + "\n")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", SECRET)
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", MICROSOFT)
    guide = tmp_path / "guide.md"
    monkeypatch.setattr(add_app_ids, "GUIDE", guide)
    # admins compare the IDs with the guide, so it has to have them first
    guide.write_text("Not registered yet")
    with pytest.raises(SystemExit, match="COMPANY_SETUP"):
        add_app_ids.main()
    guide.write_text(f"{GOOGLE} {MICROSOFT}")
    add_app_ids.main()
    assert app_ids.google_client_id(tmp_path / "none") == GOOGLE
    assert app_ids.microsoft_client_id(settings) == MICROSOFT


def test_build_without_ids_removes_old_ones(monkeypatch, capsys):
    ship()
    monkeypatch.setattr(add_app_ids, "TARGET", app_ids.SHIPPED)
    # GitHub gives an empty text for a secret that isn't there
    for name in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "MICROSOFT_CLIENT_ID"):
        monkeypatch.setenv(name, "")
    add_app_ids.main()
    assert not app_ids.SHIPPED.exists() and capsys.readouterr().out.count("::warning::") == 2


@pytest.mark.parametrize(
    "env",
    [
        {"GOOGLE_CLIENT_ID": "wrong-value", "GOOGLE_CLIENT_SECRET": SECRET},
        {"GOOGLE_CLIENT_ID": GOOGLE, "GOOGLE_CLIENT_SECRET": "wrong-value"},
        {"GOOGLE_CLIENT_ID": GOOGLE},
        {"GOOGLE_CLIENT_SECRET": "wrong-value"},
        {"MICROSOFT_CLIENT_ID": "wrong-value"},
    ],
)
def test_build_stops_on_a_wrong_id_without_showing_it(env):
    with pytest.raises(SystemExit) as stopped:
        add_app_ids.collect(env)
    assert "wrong-value" not in str(stopped.value)
