"""Code Created by: Eric Bertero

[2026-12-27]
* test_results.py
* Checks that the result saved with each email always matches what the email's page says.
"""

import itertools
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

import pytest
from conftest import make_email
from sqlmodel import Session

from phishanalyzer.models import Finding, Level, Severity, Verdict
from phishanalyzer.results import RESULTS
from phishanalyzer.storage import ScannedEmail, Store
from phishanalyzer.storage import db as storage
from phishanalyzer.web.explain import explain
from phishanalyzer.web.inbox import build_inbox

BAD = {"signal": "urls.odd", "points": 25, "message": "x", "evidence": {}}
LONG_AGO = datetime(2000, 1, 1, tzinfo=UTC)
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
    store.count_results(LONG_AGO)
    rows, total = store.search(limit=None)
    assert total == 60 and {row.result for row in rows} == set(RESULTS)
    assert [row.result for row in rows] == [explain(row).kind for row in rows]
    counts = store.count_results(LONG_AGO)
    assert sum(counts.values()) == 60
    for name in RESULTS:
        assert counts[name] == store.search(result=name)[1]
    box = build_inbox(store, "look")
    assert box.look == 60 - counts["fine"]
    # the dangerous ones come first, and there are more of them than fit on one page
    first = min(len(box.items), counts["danger"])
    assert {item.x.kind for item in box.items[:first]} == {"danger"}


def results(path):
    with closing(sqlite3.connect(path)) as conn:
        return [r[0] for r in conn.execute("SELECT result FROM scanned_emails ORDER BY id")]


def test_upgrade_works_out_the_same_results(tmp_path):
    path = tmp_path / "old.db"
    store = Store(path)
    fill(store)
    build_inbox(store, "look")
    store.engine.dispose()
    expected = results(path)
    assert None not in expected
    with closing(sqlite3.connect(path)) as conn, conn:
        # the way the version before left it
        conn.execute("DROP TRIGGER scanned_emails_verdict_changed")
        conn.execute("DROP INDEX ix_scanned_emails_result_scanned_at")
        conn.execute("ALTER TABLE scanned_emails DROP COLUMN result")
    store = Store(path)
    build_inbox(store, "look")
    store.engine.dispose()
    assert results(path) == expected


@pytest.mark.parametrize(
    "findings",
    ["NULL", "'{bad'", "'[1]'", "CAST(x'ff' AS TEXT)", f"'{'[' * 200_000}'"],
    ids=["empty", "bad json", "not a finding", "bad letters", "too deep"],
)
def test_damaged_result_never_becomes_fine(tmp_path, findings):
    path = tmp_path / "old.db"
    store = Store(path)
    store.save_result("t", make_email(), Verdict(score=0, level=Level.CLEAN, findings=[]))
    assert store.count_results(LONG_AGO)["fine"] == 1
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"UPDATE scanned_emails SET findings = {findings}")
    assert store.count_results(LONG_AGO)["unchecked"] == 1
    store.engine.dispose()


def test_older_app_that_keeps_running_cannot_hide_a_dangerous_email(tmp_path):
    path = tmp_path / "shared.db"
    store = Store(path)
    fine = Verdict(score=0, level=Level.CLEAN, findings=[])
    store.save_result("t", make_email(), fine)
    assert store.count_results(LONG_AGO)["fine"] == 1
    # An older app doesn't know the result column, so it only writes the ones it knows
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE scanned_emails SET level = 'CRITICAL', score = 95")
        conn.execute(
            "INSERT INTO scanned_emails (provider, provider_id, subject, scanned_at, level, "
            "partial, findings, labeled, rechecks, restored, quarantined) SELECT provider, 'm2', "
            "subject, scanned_at, level, partial, findings, 0, 0, 0, 0 FROM scanned_emails"
        )
    assert store.count_results(LONG_AGO)["danger"] == 2
    store.engine.dispose()


def test_verdict_that_changes_while_we_work_it_out(tmp_path, monkeypatch):
    path = tmp_path / "shared.db"
    store = Store(path)
    store.save_result("t", make_email(), Verdict(score=0, level=Level.CLEAN, findings=[]))
    real = storage.result_of

    def slow(level, partial, findings):
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("UPDATE scanned_emails SET level = 'CRITICAL'")
        return real(level, partial, findings)

    with monkeypatch.context() as patch:
        patch.setattr(storage, "result_of", slow)
        counts = store.count_results(LONG_AGO)
    assert counts["fine"] == 0 and counts["unchecked"] == 1
    assert len(store.search(result="unchecked")[0]) == 0  # worked out by now
    assert store.count_results(LONG_AGO)["danger"] == 1
    store.engine.dispose()


def test_result_follows_every_change():
    store = Store(":memory:")
    email = make_email()
    email.provider_id = "m1"
    fine = Verdict(score=0, level=Level.CLEAN, findings=[])
    bad = Finding(signal="urls.odd", points=60, severity=Severity.HIGH, message="x")
    danger = Verdict(score=60, level=Level.HIGH, findings=[bad])
    unsure = fine.model_copy(update={"partial": True})

    def now():
        [(name, _)] = [(k, n) for k, n in store.count_results(LONG_AGO).items() if n]
        return name

    store.save_error("t", "m1", "broke")
    assert now() == "unchecked"
    store.save_result("t", email, fine)
    assert now() == "fine"
    # a later failure means we aren't sure anymore
    store.save_error("t", "m1", "broke")
    assert now() == "unchecked"
    store.save_result("t", email, danger)
    assert now() == "danger"
    # an unfinished check doesn't make it look safer
    store.save_result("t", email, unsure)
    assert now() == "danger"
    store.save_result("t", email, fine)
    assert now() == "fine"
