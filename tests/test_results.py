"""Code Created by: Eric Bertero

[2026-12-27]
* test_results.py
* Checks that the result saved with each email always matches what the email's page says.
"""

import itertools
import sqlite3
from contextlib import closing

import pytest
from conftest import make_email
from sqlmodel import Session

from phishanalyzer.models import Finding, Level, Severity, Verdict
from phishanalyzer.results import RESULTS
from phishanalyzer.storage import ScannedEmail, Store
from phishanalyzer.storage import db as storage
from phishanalyzer.web.explain import explain
from phishanalyzer.web.home import build_home

BAD = {"signal": "urls.odd", "points": 25, "message": "x", "evidence": {}}
FINDINGS = [
    [],
    [{**BAD, "points": 5}],
    [BAD],
    [{**BAD, "unavailable": True}],
    [{**BAD, "points": 0, "force_critical": True}],
]


def fill(store):
    """Save one email for every mix of level, partial and findings."""
    with Session(store.engine) as s:
        mixes = itertools.product([None, *Level], [False, True], FINDINGS)
        for number, (level, partial, findings) in enumerate(mixes):
            s.add(
                ScannedEmail(
                    provider="t",
                    provider_id=str(number),
                    level=level,
                    partial=partial,
                    findings=findings,
                )
            )
        s.commit()


def test_saved_result_matches_the_email_page():
    store = Store(":memory:")
    fill(store)
    rows, total = store.search(limit=None)
    assert total == 60 and {row.result for row in rows} == set(RESULTS)
    assert [row.result for row in rows] == [explain(row).kind for row in rows]
    home = build_home(store)
    assert home.checked == 60
    for name in RESULTS:
        assert home.counts[name] == store.search(result=name)[1]
    assert {item.x.kind for item in home.danger} == {"danger"}


def test_upgrade_works_out_the_same_results(tmp_path):
    path = tmp_path / "old.db"
    store = Store(path)
    fill(store)
    expected = {row.id: row.result for row in store.search(limit=None)[0]}
    store.engine.dispose()
    with closing(sqlite3.connect(path)) as conn, conn:
        # the way version 1 left it
        conn.execute("DROP INDEX ix_scanned_emails_result_scanned_at")
        conn.execute("ALTER TABLE scanned_emails DROP COLUMN result")
        conn.execute("PRAGMA user_version = 1")
        assert storage.SCHEMA_VERSION > 1
    store = Store(path)
    assert {row.id: row.result for row in store.search(limit=None)[0]} == expected


@pytest.mark.parametrize("findings", ["NULL", "'{bad'", "'[1]'"])
def test_damaged_result_never_becomes_fine(tmp_path, findings):
    path = tmp_path / "old.db"
    store = Store(path)
    store.save_result("t", make_email(), Verdict(score=0, level=Level.CLEAN, findings=[]))
    store.engine.dispose()
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"UPDATE scanned_emails SET findings = {findings}, result = 'fine'")
        conn.execute("PRAGMA user_version = 1")
    Store(path).engine.dispose()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT result FROM scanned_emails").fetchall() == [("unchecked",)]


def test_result_follows_every_change():
    store = Store(":memory:")
    email = make_email()
    email.provider_id = "m1"
    fine = Verdict(score=0, level=Level.CLEAN, findings=[])
    bad = Finding(signal="urls.odd", points=60, severity=Severity.HIGH, message="x")
    danger = Verdict(score=60, level=Level.HIGH, findings=[bad])
    unsure = fine.model_copy(update={"partial": True})

    assert store.save_error("t", "m1", "broke").result == "unchecked"
    assert store.save_result("t", email, fine).result == "fine"
    # a later failure means we aren't sure anymore
    assert store.save_error("t", "m1", "broke").result == "unchecked"
    assert store.save_result("t", email, danger).result == "danger"
    # an unfinished check doesn't make it look safer
    assert store.save_result("t", email, unsure).result == "danger"
    assert store.save_result("t", email, fine).result == "fine"
