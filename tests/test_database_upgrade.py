# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_database_upgrade.py
# * Opens databases from every older version and checks that nothing gets lost.

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError

from phishanalyzer.cleanup import delete_everything
from phishanalyzer.config import Settings
from phishanalyzer.models import Level
from phishanalyzer.storage import Store
from phishanalyzer.storage import db as storage

# Each file has the tables of one older version and one made-up email. After changing the
# tables, add the old version here before releasing the new one.
OLD = sorted((Path(__file__).parent / "fixtures" / "databases").glob("*.sql"))


def shape(path: Path) -> dict:
    """The columns and indexes of every table."""
    with closing(sqlite3.connect(path)) as conn:
        names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return {
            name: (
                {row[1] for row in conn.execute(f"PRAGMA table_info({name})")},
                {row[1] for row in conn.execute(f"PRAGMA index_list({name})")},
            )
            for name in names
        }


@pytest.fixture(params=OLD, ids=lambda path: path.stem)
def old_db(request, tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(request.param.read_text(encoding="utf-8"))
    return path


def test_there_are_old_databases():
    assert len(OLD) >= 4


def test_old_database_is_brought_up_to_date(old_db, tmp_path):
    for _ in range(2):  # opening it again must not change anything
        store = Store(old_db)
        [row] = store.recent()
        assert (row.subject, row.level, row.labeled, row.rechecks) == (
            "Lunch",
            Level.CLEAN,
            True,
            0,
        )
        assert store.get_cursor("gmail") == "123"
        assert store.knows_sender("gmail", "ann@example.com")
        store.engine.dispose()
    Store(tmp_path / "new.db").engine.dispose()
    assert shape(old_db) == shape(tmp_path / "new.db")


def test_failed_upgrade_leaves_the_old_database_alone(old_db, monkeypatch):
    before = shape(old_db)
    # The first change works and the second one doesn't
    steps = ["ALTER TABLE scanned_emails ADD COLUMN half INTEGER", "ALTER TABLE nothing"]
    with monkeypatch.context() as patch:
        patch.setattr(storage, "_missing_parts", lambda conn: steps)
        with pytest.raises(OperationalError):
            Store(old_db)
    assert shape(old_db) == before
    assert Store(old_db).recent()[0].subject == "Lunch"


@pytest.mark.parametrize(
    "change",
    [
        "findings = NULL",
        "findings = '{bad'",
        "findings = '[1]'",
        "level = 'WAT'",
        "scanned_at = 'x'",
    ],
)
def test_damaged_result_does_not_stop_the_upgrade(old_db, change):
    # A second email like the first one, with something broken in it
    names = shape(old_db)["scanned_emails"][0] - {"id", "provider_id", "from_addr"}
    same = ", ".join(sorted(names))
    with closing(sqlite3.connect(old_db)) as conn, conn:
        conn.execute(
            f"INSERT INTO scanned_emails (id, provider_id, from_addr, {same}) "
            f"SELECT 2, 'm2', 'bob@other.example', {same} FROM scanned_emails"
        )
        conn.execute(f"UPDATE scanned_emails SET {change} WHERE id = 2")
    store = Store(old_db)
    assert store.knows_sender("gmail", "ann@example.com")
    assert not store.knows_sender("gmail", "bob@other.example")


def test_newer_app_can_upgrade_while_we_wait(old_db, monkeypatch):
    real = storage._missing_parts

    def slow(conn):
        # Another program finishes its upgrade between our two looks
        with closing(sqlite3.connect(old_db)) as other, other:
            other.execute(f"PRAGMA user_version = {storage.SCHEMA_VERSION + 1}")
        return real(conn)

    Store(old_db).engine.dispose()
    with closing(sqlite3.connect(old_db)) as conn, conn:
        conn.execute("DROP INDEX ix_scanned_emails_level")
    monkeypatch.setattr(storage, "_missing_parts", slow)
    with pytest.raises(storage.NewerDatabase):
        Store(old_db)


def test_database_from_a_newer_version_is_not_touched(tmp_path):
    path = tmp_path / "newer.db"
    Store(path).engine.dispose()
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"PRAGMA user_version = {storage.SCHEMA_VERSION + 1}")
        conn.execute("DROP TABLE reports")
    with pytest.raises(storage.NewerDatabase, match="newer version"):
        Store(path)
    assert "reports" not in shape(path)
    # Deleting everything still has to work
    settings = Settings(
        paths={"db": path, "reports": tmp_path / "r", "gmail_token": tmp_path / "g"}
    )
    settings.paths.outlook_token = tmp_path / "o"
    assert delete_everything(settings) == (0, [])
    assert not path.exists()


def test_opening_does_not_wait_for_another_program(tmp_path):
    path = tmp_path / "busy.db"
    Store(path).engine.dispose()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("BEGIN IMMEDIATE")  # the scanner is saving something
        assert Store(path).recent() == []
