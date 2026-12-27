# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_private_data.py
# * Tests that saved sign-ins stay private, and that old data and "delete everything" work.

import asyncio
import json
import os
import sys
from datetime import UTC, datetime, timedelta

import pytest
from conftest import build_eml, make_email
from fake_gmail import FakeGmail
from sqlalchemy import text
from sqlmodel import Session, SQLModel, select
from typer.testing import CliRunner

from phishanalyzer import cli
from phishanalyzer import scanner as scanner_module
from phishanalyzer.cleanup import delete_everything, delete_old
from phishanalyzer.models import Level, Verdict
from phishanalyzer.providers import token_file
from phishanalyzer.providers.gmail import SCOPES, GmailProvider, load_credentials
from phishanalyzer.scanner import Scanner
from phishanalyzer.storage import Report, ScannedEmail, Store

NOW = datetime.now(UTC)
REPORT = "<html><title>Phishing report: Critical (90/100)</title></html>"
SIGN_IN = {
    "token": "t",
    "refresh_token": "r",
    "client_id": "c",
    "client_secret": "s",
    "scopes": SCOPES,
    "expiry": "2099-01-01T00:00:00Z",
}


# --- the saved Gmail sign-in ----------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="Windows encrypts the file instead")
def test_gmail_sign_in_left_open_by_an_older_version_is_closed(tmp_path):
    token = tmp_path / "token.json"
    token.write_text(json.dumps(SIGN_IN))
    token.chmod(0o644)
    assert load_credentials(tmp_path / "none.json", token, False).token == "t"
    assert token.stat().st_mode & 0o077 == 0


@pytest.mark.skipif(sys.platform == "win32", reason="Windows encrypts the file instead")
def test_new_sign_in_is_private(tmp_path):
    path = tmp_path / "new" / "token.json"
    token_file.private_file(path).save("secret")
    assert path.stat().st_mode & 0o077 == 0
    assert token_file.read_private(path) == "secret"


def test_plain_sign_in_gets_encrypted_on_windows(tmp_path, monkeypatch):
    class Encrypted:
        """Pretend version of Windows encryption."""

        def __init__(self, path):
            self.path = path

        def load(self):
            with open(self.path, encoding="utf-8") as file:
                content = file.read()
            if not content.startswith("locked:"):
                raise token_file.PersistenceDecryptionError("not encrypted", self.path)
            return content.removeprefix("locked:")

        def save(self, content):
            with open(self.path, "w", encoding="utf-8") as file:
                file.write("locked:" + content)

    monkeypatch.setattr(token_file.sys, "platform", "win32")
    monkeypatch.setattr(token_file, "FilePersistenceWithDataProtection", Encrypted)
    token = tmp_path / "token.json"
    token.write_text(json.dumps(SIGN_IN))
    for _ in range(2):  # the first read encrypts it, the second reads it back
        assert load_credentials(tmp_path / "none.json", token, False).token == "t"
        assert token.read_text().startswith("locked:")


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b"{}", b"\xff\xfe\x00"])
def test_damaged_gmail_sign_in_asks_to_sign_in_again(tmp_path, content):
    token = tmp_path / "token.json"
    token.write_bytes(content)
    with pytest.raises(cli.AuthRequired, match="phish auth"):
        load_credentials(tmp_path / "none.json", token, False)


# --- deleting data --------------------------------------------------------------------------


@pytest.fixture
def store(settings, tmp_path):
    settings.paths.db = tmp_path / "data" / "phish.db"
    settings.paths.reports = tmp_path / "reports"
    settings.paths.gmail_token = tmp_path / "token.json"
    settings.paths.outlook_token = tmp_path / "outlook_token.bin"
    settings.paths.reports.mkdir()
    return Store(settings.paths.db)


def add(settings, store, name, days_old):
    """Save one result with a report, as if it was scanned some days ago."""
    when = NOW - timedelta(days=days_old)
    email = make_email(subject=f"secret-subject-{name}")
    email.provider_id = name
    store.save_result(
        "gmail:me@gmail.com", email, Verdict(score=90, level=Level.CRITICAL, findings=[])
    )
    html = settings.paths.reports / f"gmail-1a2b3c4d-{name}.html"
    for file in (html, html.with_suffix(".pdf")):
        file.write_text(REPORT)
        os.utime(file, (when.timestamp(), when.timestamp()))
    store.save_report(
        Report(
            provider="gmail:me@gmail.com",
            provider_id=name,
            html_path=str(html),
            level=Level.CRITICAL,
            score=90,
            fingerprint="x",
        )
    )
    with Session(store.engine) as s:
        for table, field in ((ScannedEmail, "scanned_at"), (Report, "updated_at")):
            row = s.exec(select(table).where(table.provider_id == name)).one()
            setattr(row, field, when)
            s.add(row)
        s.commit()


def test_only_old_results_and_reports_are_deleted(settings, store):
    settings.keep_days = 30
    add(settings, store, "old", 31)
    add(settings, store, "new", 29)
    delete_old(settings, store)
    assert [row.provider_id for row in store.recent()] == ["new"]
    assert [report.provider_id for report in store.reports()] == ["new"]
    files = sorted(file.name for file in settings.paths.reports.iterdir())
    assert files == ["gmail-1a2b3c4d-new.html", "gmail-1a2b3c4d-new.pdf"]


def test_zero_days_keeps_everything(settings, store):
    settings.keep_days = 0
    add(settings, store, "old", 5000)
    delete_old(settings, store)
    assert len(store.recent()) == 1


def test_other_files_in_the_reports_folder_are_left_alone(settings, store):
    mine = [settings.paths.reports / n for n in ("notes.html", "gmail-notes.html", "gmail-x.pdf")]
    for file in mine:
        file.write_text("<title>My own notes</title>")
    delete_everything(settings, store)
    assert all(file.exists() for file in mine)


def test_delete_everything_leaves_nothing_behind(settings, store):
    add(settings, store, "m1", 1)
    store.set_cursor("gmail:me@gmail.com", "5")
    store.intel_cache().set("ip:192.0.2.1", 1, 1000)
    for token in (settings.paths.gmail_token, settings.paths.outlook_token):
        token.write_text("secret")
    assert delete_everything(settings, store) == 1
    with store.engine.connect() as conn:
        for table in SQLModel.metadata.sorted_tables:
            assert conn.execute(text(f"SELECT count(*) FROM {table.name}")).scalar() == 0
    assert list(settings.paths.reports.iterdir()) == []
    assert not settings.paths.gmail_token.exists() and not settings.paths.outlook_token.exists()
    # Deleted text can stay inside a database file, so look at the raw bytes too
    for file in settings.paths.db.parent.iterdir():
        assert b"secret-subject" not in file.read_bytes()


def test_scanner_cleans_up_once_a_day_and_survives_a_problem(settings, store, monkeypatch):
    runs = []

    def broken(*args):
        runs.append(1)
        raise PermissionError("report is open in another program")

    monkeypatch.setattr(scanner_module, "delete_old", broken)
    gmail = FakeGmail()
    gmail.deliver("m1", build_eml())
    scanner = Scanner(settings, GmailProvider(gmail), store)
    assert asyncio.run(scanner.poll_once()).scanned == 1
    asyncio.run(scanner.poll_once())
    assert len(runs) == 1
    scanner._last_cleanup -= scanner_module.CLEANUP_EVERY_SECONDS
    asyncio.run(scanner.poll_once())
    assert len(runs) == 2


def test_delete_command_asks_first(settings, store, monkeypatch):
    add(settings, store, "m1", 1)
    monkeypatch.setattr(cli, "load_settings", lambda path: settings)
    runner = CliRunner()
    assert runner.invoke(cli.app, ["delete-data"], input="n\n").exit_code == 1
    assert len(store.recent()) == 1
    result = runner.invoke(cli.app, ["delete-data"], input="y\n")
    assert result.exit_code == 0 and "1 reports" in result.output
    assert store.recent() == []
