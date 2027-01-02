"""SQLite persistence: scan results, the mailbox change cursor and the intel cache.

Only metadata and findings are stored, never message bodies or attachments.
Datetimes are timezone-aware UTC.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON,
    Column,
    Index,
    Row,
    UniqueConstraint,
    and_,
    case,
    delete,
    event,
    func,
    insert,
    inspect,
    or_,
    text,
    update,
)
from sqlalchemy.pool import StaticPool
from sqlalchemy.schema import CreateIndex
from sqlmodel import Field, Session, SQLModel, create_engine, select

from phishanalyzer.config import NON_COMMERCIAL_SIGNALS, is_installed_app
from phishanalyzer.domains import is_webmail, sender_domain
from phishanalyzer.models import Email, Finding, Level, Verdict
from phishanalyzer.results import RESULTS, counted, result_of

log = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:  # e.g. "Date: ... -0000" means "UTC, origin unknown"
        return value.replace(tzinfo=UTC)
    try:
        return value.astimezone(UTC)
    except OverflowError:  # the sender wrote a date like the end of year 9999
        return None


class ScannedEmail(SQLModel, table=True):
    __tablename__ = "scanned_emails"
    __table_args__ = (
        UniqueConstraint("provider", "provider_id"),
        Index("ix_scanned_emails_result_scanned_at", "result", "scanned_at"),
        Index("ix_scanned_emails_quarantined", "quarantined"),
    )

    id: int | None = Field(default=None, primary_key=True)
    provider: str = Field(index=True)
    provider_id: str
    message_id: str | None = None
    subject: str = ""
    from_addr: str | None = None
    from_display: str | None = None
    sender_ip: str | None = None
    sent_at: datetime | None = None
    scanned_at: datetime = Field(default_factory=utcnow, index=True)
    score: int | None = None
    level: Level | None = Field(default=None, index=True)
    partial: bool = False
    findings: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    labeled: bool = False
    error: str | None = None
    # Times a partial verdict (some intel lookups unavailable) has been re-analysed.
    rechecks: int = 0
    # True once the person moved it back to the inbox, so we never move it out again
    restored: bool = False
    # True once we really asked the mailbox to move it out of the inbox
    quarantined: bool = False
    # True when it's out because the person wanted that, so only they can bring it back
    # an older app that's still running doesn't fill these two in, so the database does
    moved_out: bool = Field(default=False, sa_column_kwargs={"server_default": text("0")})
    # True once the person dealt with it, so it leaves the "Needs a look" list
    handled: bool = Field(default=False, sa_column_kwargs={"server_default": text("0")})
    # What the person said this email is: "safe", "phishing", or empty if they didn't say
    marked: str | None = None
    # When they said it, so the newest answer about a sender wins
    marked_at: datetime | None = None
    # Dangerous, careful, not checked or fine, so lists can filter and count without reading the
    # findings of every email. Empty means not worked out yet, see Store._fill_results
    result: str | None = None

    def verdict(self) -> Verdict:
        """The saved verdict. Only for emails that could be checked."""
        return Verdict(
            score=self.score or 0,
            level=Level(self.level),
            findings=[Finding.model_validate(f) for f in self.findings],
            partial=self.partial,
        )


# Empties the saved result whenever a verdict changes, so it can never be out of date. It lives
# in the database, so it also works when an older copy of the app is still running.
_TRIGGER = "scanned_emails_verdict_changed"
_CREATE_TRIGGER = """
CREATE TRIGGER scanned_emails_verdict_changed
AFTER UPDATE OF level, partial, findings ON scanned_emails
BEGIN UPDATE scanned_emails SET result = NULL WHERE id = NEW.id; END
"""


class Sighting(SQLModel, table=True):
    """Who sent an email and when it was first seen. Used to tell strangers from known senders.

    `first_seen` never changes, so checking an email again later gives the same answer.
    """

    __tablename__ = "sender_sightings"

    provider: str = Field(primary_key=True)
    provider_id: str = Field(primary_key=True)
    address: str = Field(index=True)
    # The company domain, or empty when a match on the domain would prove nothing: free
    # webmail, or mail that didn't pass DMARC and could be forged
    domain: str = Field(default="", index=True)
    first_seen: datetime = Field(index=True)
    # False when the email looked bad, so a scammer doesn't become a known sender
    fine: bool = False


class SenderRule(SQLModel, table=True):
    """A sender the person trusts or blocks."""

    __tablename__ = "sender_rules"

    provider: str = Field(primary_key=True)  # the mailbox this rule is for
    address: str = Field(primary_key=True)  # always in small letters
    rule: str  # "trusted" or "blocked"
    added_at: datetime = Field(default_factory=utcnow)


class PollState(SQLModel, table=True):
    __tablename__ = "poll_state"

    provider: str = Field(primary_key=True)
    cursor: str
    updated_at: datetime = Field(default_factory=utcnow)


class AppState(SQLModel, table=True):
    """Small things the app has to remember, one per row."""

    __tablename__ = "app_state"

    key: str = Field(primary_key=True)
    value: str


class JobStatus(StrEnum):
    AWAITING_APPROVAL = (
        "awaiting_approval"  # sandbox_upload: ask; waits for `phish sandbox approve`
    )
    PENDING = "pending"  # approved / allowed; waiting to be uploaded
    SUBMITTED = "submitted"  # uploaded; waiting for the sandbox to finish
    DONE = "done"
    FAILED = "failed"
    REJECTED = "rejected"  # the user declined the upload


ACTIVE_JOB_STATUSES = (JobStatus.AWAITING_APPROVAL, JobStatus.PENDING, JobStatus.SUBMITTED)
# Jobs that changed the picture of an email and whose message must be re-analysed once.
SETTLED_JOB_STATUSES = (JobStatus.DONE, JobStatus.FAILED, JobStatus.REJECTED)


class SandboxJob(SQLModel, table=True):
    """One attachment of one email queued for sandbox detonation.

    The file itself is never stored: the worker re-fetches the message from the mailbox
    and picks the attachment by its sha256 when it is time to upload.
    """

    __tablename__ = "sandbox_jobs"
    __table_args__ = (UniqueConstraint("provider", "provider_id", "sha256"),)

    id: int | None = Field(default=None, primary_key=True)
    provider: str = Field(index=True)
    provider_id: str
    sha256: str = Field(index=True)
    filename: str | None = None
    size: int = 0
    status: JobStatus = Field(default=JobStatus.PENDING, index=True)
    environment_id: int | None = None
    sandbox_job_id: str | None = None  # Hybrid Analysis job id
    created_at: datetime = Field(default_factory=utcnow)
    submitted_at: datetime | None = None
    finished_at: datetime | None = None
    verdict: str | None = None
    threat_score: int | None = None
    result: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON))
    error: str | None = None
    # True once the email was re-analysed with this job's outcome.
    applied: bool = False


class Report(SQLModel, table=True):
    """The latest incident report for an email (regenerated in place when it changes)."""

    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("provider", "provider_id"),)

    id: int | None = Field(default=None, primary_key=True)
    provider: str = Field(index=True)
    provider_id: str
    html_path: str
    pdf_path: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow, index=True)
    level: Level
    score: int
    # Hash of the scored findings: identical evidence never triggers a new (paid) summary.
    fingerprint: str
    ai_status: str = "disabled"
    ai_model: str | None = None
    ai_summary: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON))


class IntelCacheEntry(SQLModel, table=True):
    __tablename__ = "intel_cache"

    key: str = Field(primary_key=True)
    value: Any = Field(sa_column=Column(JSON))
    expires_at: datetime = Field(index=True)


# Goes up when a new version changes the tables in a way older versions can't work with. The
# number is saved in the database, so an older app refuses to open it instead of damaging it.
SCHEMA_VERSION = 1

# How long to wait when another program is writing to the database
BUSY_TIMEOUT_MS = 15_000


class SqlIntelCache:
    """Persistent cache for threat-intel lookups, so restarts don't burn API quota."""

    def __init__(self, engine):
        self.engine = engine

    def get(self, key: str) -> Any | None:
        with Session(self.engine) as s:
            entry = s.get(IntelCacheEntry, key)
            if entry is None or entry.expires_at < utcnow():
                return None
            return entry.value

    def set(self, key: str, value: Any, ttl_seconds: float) -> None:
        with Session(self.engine) as s:
            entry = s.get(IntelCacheEntry, key) or IntelCacheEntry(
                key=key, value=value, expires_at=utcnow()
            )
            entry.value = value
            entry.expires_at = utcnow() + timedelta(seconds=ttl_seconds)
            s.add(entry)
            s.commit()


def _sqlite_pragmas(dbapi_connection, _record) -> None:
    """WAL lets the dashboard read while the poller writes, instead of 'database is locked'."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
    cursor.execute("PRAGMA secure_delete=ON")  # overwrite deleted rows with zeros
    cursor.close()


class NewerDatabase(RuntimeError):
    """The database was saved by a newer version of the app."""


def _missing_parts(conn) -> list[str]:
    """The SQL that adds the columns and indexes a table from an older version doesn't have yet.

    Only columns that can be empty or have a default are ever added, which SQLite does in place.
    """
    inspector = inspect(conn)
    statements = []
    for table in SQLModel.metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue  # create_all makes new tables
        existing = {c["name"] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in existing:
                continue
            ddl = column.type.compile(dialect=conn.dialect)
            default = column.default.arg if column.default is not None else None
            if isinstance(default, bool):
                default = int(default)
            clause = f" DEFAULT {default!r}" if isinstance(default, int | str) else ""
            statements.append(f'ALTER TABLE {table.name} ADD COLUMN "{column.name}" {ddl}{clause}')
            if (table.name, column.name) == ("scanned_emails", "handled"):
                # an email they put back before this version is one they already dealt with
                statements.append("UPDATE scanned_emails SET handled = 1 WHERE restored = 1")
        indexes = {i["name"] for i in inspector.get_indexes(table.name)}
        statements += [
            str(CreateIndex(index).compile(dialect=conn.dialect))
            for index in sorted(table.indexes, key=lambda index: index.name)
            if index.name not in indexes
        ]
    trigger = "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?"
    if not conn.exec_driver_sql(trigger, (_TRIGGER,)).scalar():
        statements.append(_CREATE_TRIGGER)
    return statements


def _upgrade(engine) -> None:
    """Create the tables, or bring a database from an older version up to date.

    It all happens in one step. If the power goes out halfway, the old database is still there.
    """
    tables = SQLModel.metadata.tables
    # We start and end the transaction ourselves, because Python's SQLite driver doesn't start
    # one for changes to tables
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:

        def version() -> int:
            number = conn.exec_driver_sql("PRAGMA user_version").scalar()
            if number > SCHEMA_VERSION:
                raise NewerDatabase(
                    "Your saved results come from a newer version of this app. "
                    "Install the newest version to open them."
                )
            return number

        if version() == SCHEMA_VERSION and not (
            set(tables) - set(inspect(conn).get_table_names()) or _missing_parts(conn)
        ):
            return  # nothing to do, so don't wait for another program that is saving something
        conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            version()  # a newer app could have upgraded it while we waited
            # Old enough to have results, but no list of known senders yet
            fill = not inspect(conn).has_table(Sighting.__tablename__)
            SQLModel.metadata.create_all(conn)
            for statement in _missing_parts(conn):
                conn.exec_driver_sql(statement)
            if fill:
                _fill_sightings(conn)
            conn.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.exec_driver_sql("COMMIT")
        except BaseException:
            conn.exec_driver_sql("ROLLBACK")
            raise


def _fill_sightings(conn) -> None:
    """Fill the sender history once from emails scanned before it existed."""
    emails = select(ScannedEmail.__table__)
    damaged = (ValueError, LookupError, TypeError, AttributeError)
    try:
        found = [_sighting(row) for row in conn.execute(emails).all()]
    except damaged:
        # At least one row is damaged, so go one by one and leave those out. One forgotten
        # sender is better than an app that never starts.
        found = []
        for number in conn.execute(select(ScannedEmail.id)).scalars().all():
            try:
                found.append(_sighting(conn.execute(emails.where(ScannedEmail.id == number)).one()))
            except damaged:
                log.warning("Skipped a damaged result while upgrading the database")
    found = [sighting.model_dump() for sighting in found if sighting]
    if found:
        conn.execute(insert(Sighting.__table__), found)


def _shown(provider, mailbox: str | None) -> list:
    """The condition for what one mailbox's owner sees: its emails and uploaded files.

    Without a mailbox, everything is shown.
    """
    return [] if mailbox is None else [provider.in_((mailbox, "upload"))]


def _sighting(row: ScannedEmail | Row) -> Sighting | None:
    """The sender history entry for one scanned email, or None without a usable address."""
    domain = sender_domain(row.from_addr)
    if not domain or row.level is None or not row.provider_id:
        return None
    signals = {f.get("signal") for f in row.findings}
    marked = getattr(row, "marked", None)  # rows from a very old database don't have it
    fine = Level(row.level).rank <= Level.LOW.rank
    if marked == "phishing":
        fine = False
    elif marked == "safe" and _proven(row.findings):  # anyone can type an address
        fine = True
    proven = "auth.dmarc_pass" in signals and not is_webmail(row.from_addr)
    return Sighting(
        provider=row.provider,
        provider_id=row.provider_id,
        address=row.from_addr.lower(),
        domain=domain if proven else "",
        first_seen=row.scanned_at,
        # a forged email must not make the real sender's name trusted
        fine=fine and "auth.dmarc_fail" not in signals,
    )


def _proven(findings: list[dict[str, Any]]) -> bool:
    """True when the sender's address passed DMARC, so it wasn't made up."""
    return any(f.get("signal") == "auth.dmarc_pass" for f in findings)


def _signals(findings: list[dict[str, Any]]) -> set[str]:
    """The names of the findings that speak against an email."""
    return {str(f.get("signal")) for f in counted(findings)}


def fingerprint(row: ScannedEmail) -> str:
    """A short text that changes when the verdict changes, to spot an out of date page."""
    text = f"{row.level}|{row.score}|{','.join(sorted(_signals(row.findings)))}"
    # scrambled, so the page doesn't show the check names outside the technical details
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _needs_missing_service(row: ScannedEmail) -> bool:
    """True if the saved verdict has bad news from a service that the installed app can't use."""
    return is_installed_app() and any(
        f.get("points", 0) > 0 and NON_COMMERCIAL_SIGNALS.search(f.get("signal", ""))
        for f in row.findings or []
    )


class Store:
    def __init__(self, db_path: Path | str):
        if str(db_path) == ":memory:":
            # One shared connection: each new connection to :memory: would be a separate,
            # empty database (the dashboard serves requests from worker threads).
            self.engine = create_engine(
                "sqlite://",
                hide_parameters=True,
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
        else:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            self.engine = create_engine(
                f"sqlite:///{db_path}",
                connect_args={"check_same_thread": False, "timeout": 15},
                hide_parameters=True,  # errors get logged, and subjects don't belong in there
            )
            event.listen(self.engine, "connect", _sqlite_pragmas)
        try:
            _upgrade(self.engine)
        except BaseException:
            self.engine.dispose()  # Windows can't delete the file while it's still open
            raise

    def claim_unowned(self, name: str, mailbox: str) -> None:
        """Give rows saved under a bare provider name ("gmail") to one mailbox.

        Older versions stored them that way. A row the mailbox already has is left alone.
        """
        with self.engine.begin() as conn:
            for table in (ScannedEmail, SandboxJob, Report, PollState, Sighting, SenderRule):
                rows = table.__table__
                conn.execute(
                    update(rows)
                    .prefix_with("OR IGNORE")
                    .where(rows.c.provider == name)
                    .values(provider=mailbox)
                )

    def delete_before(self, before: datetime) -> int:
        """Delete what was saved before this time. Returns how many emails were deleted."""
        with self.engine.begin() as conn:
            # Lookup answers say which sites and servers showed up in the user's mail
            conn.execute(delete(IntelCacheEntry).where(IntelCacheEntry.expires_at < utcnow()))
            conn.execute(delete(SandboxJob).where(SandboxJob.created_at < before))
            conn.execute(delete(Report).where(Report.updated_at < before))
            return conn.execute(
                delete(ScannedEmail).where(ScannedEmail.scanned_at < before)
            ).rowcount

    def delete_all(self) -> bool:
        """Empty every table, and clean the file so nothing can be recovered from it.

        False means another program was reading, so old text can still be in the -wal file.
        """
        with self.engine.begin() as conn:
            for table in SQLModel.metadata.sorted_tables:
                conn.execute(delete(table))
        with self.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text("VACUUM"))
            busy = conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)")).scalar()
        return not busy

    def intel_cache(self) -> SqlIntelCache:
        return SqlIntelCache(self.engine)

    # --- cursor -------------------------------------------------------------------------
    def set_current_mailbox(self, mailbox: str) -> None:
        """Remember who is signed in, so the dashboard shows only their emails."""
        with Session(self.engine) as s:
            s.merge(AppState(key="mailbox", value=mailbox))
            s.commit()

    def current_mailbox(self) -> str | None:
        """The mailbox that was signed in last, or None before the first one."""
        with Session(self.engine) as s:
            state = s.get(AppState, "mailbox")
            return state.value if state else None

    def failed_tries(self, mailbox: str) -> dict[str, int]:
        """How often each new email could not be downloaded so far."""
        with Session(self.engine) as s:
            state = s.get(AppState, f"tries:{mailbox}")
        try:
            return {str(name): int(tries) for name, tries in json.loads(state.value).items()}
        except (ValueError, TypeError, AttributeError):
            return {}  # nothing saved, or damaged. Counting starts again

    def save_failed_tries(self, mailbox: str, tries: dict[str, int]) -> None:
        with Session(self.engine) as s:
            s.merge(AppState(key=f"tries:{mailbox}", value=json.dumps(tries)))
            s.commit()

    def get_cursor(self, provider: str) -> str | None:
        with Session(self.engine) as s:
            state = s.get(PollState, provider)
            return state.cursor if state else None

    def last_checked(self, provider: str | None) -> datetime | None:
        """When we last looked for new email in this mailbox."""
        with Session(self.engine) as s:
            state = s.get(PollState, provider) if provider else None
            return state.updated_at if state else None

    def set_cursor(self, provider: str, cursor: str) -> None:
        with Session(self.engine) as s:
            state = s.get(PollState, provider) or PollState(provider=provider, cursor=cursor)
            state.cursor, state.updated_at = cursor, utcnow()
            s.add(state)
            s.commit()

    # --- results ------------------------------------------------------------------------
    def is_scanned(self, provider: str, provider_id: str) -> bool:
        with Session(self.engine) as s:
            return s.exec(self._by_id(provider, provider_id)).first() is not None

    def save_result(
        self,
        provider: str,
        email: Email,
        verdict: Verdict,
        rechecks: int = 0,
        incomplete: bool = False,
    ) -> ScannedEmail:
        """Save a verdict and return what is stored now.

        An incomplete check never makes an email look safer: when a service is down, a lower
        score can just mean that the bad news is missing. Then the earlier verdict stays.
        `incomplete` says that checks were left out on purpose.
        """
        self._drop_outdated_mark(provider, email.provider_id or "", verdict)
        kept = self._keep_worse(provider, email, verdict, rechecks, incomplete)
        if kept:
            self._remember_sender(kept)  # a dropped "safe" must not leave the sender trusted
            return kept
        row = ScannedEmail(
            provider=provider,
            provider_id=email.provider_id or "",
            message_id=email.message_id,
            subject=email.subject,
            from_addr=email.from_addr,
            from_display=email.from_display,
            sender_ip=email.sender_ip,
            sent_at=_to_utc(email.date),
            score=verdict.score,
            level=verdict.level,
            partial=verdict.partial,
            findings=[f.model_dump(mode="json") for f in verdict.findings],
            rechecks=rechecks,
        )
        saved = self._upsert(row)
        self._remember_sender(saved)
        return saved

    def _drop_outdated_mark(self, provider: str, provider_id: str, verdict: Verdict) -> None:
        """Forget a "safe" or "done" answer when a new check finds something they hadn't seen."""
        with Session(self.engine) as s:
            old = s.exec(self._by_id(provider, provider_id)).first()
            if old is None or not (old.marked == "safe" or old.handled):
                return
            found = _signals([f.model_dump(mode="json") for f in verdict.findings])
            worse = (
                old.level is None  # it couldn't be checked before, so everything is new
                or verdict.level.rank > Level(old.level).rank
                or verdict.score > (old.score or 0)
                or found - _signals(old.findings)  # a new warning sign
            )
            if worse and old.handled and not old.moved_out:
                old.handled = False  # show it in "Needs a look" again
                s.add(old)
                s.commit()
            if worse and old.marked == "safe":
                old.marked, old.marked_at, old.result = None, None, None
                old.labeled = False  # the mailbox label says it's safe, so change it
                s.add(old)
                s.commit()

    def set_mark(self, row_id: int, mark: str | None, seen: str | None = None) -> bool:
        """Save what the person says an email is. None takes their answer back.

        `seen` is the fingerprint of the verdict on their screen. If the verdict changed since,
        nothing is saved and False comes back.
        """
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row is None or (seen is not None and seen != fingerprint(row)):
                return False
            row.marked, row.marked_at = mark, utcnow() if mark else None
            row.handled = mark is not None  # an answer means they dealt with it
            row.result = None  # work it out again for the lists
            row.labeled = False  # the label in the mailbox needs to change too
            if mark == "phishing" and row.restored:
                # this answer is newer than "move it back", so it may be moved out again
                row.restored, row.quarantined = False, False
            s.add(row)
            s.commit()
            s.refresh(row)
        self._remember_sender(row)
        if mark == "phishing":
            self._end_trust(row)  # this answer is newer
        return True

    def _end_trust(self, row: ScannedEmail) -> None:
        """Stop trusting the sender of this email."""
        old = delete(SenderRule).where(
            SenderRule.address == (row.from_addr or "").lower(), SenderRule.rule == "trusted"
        )
        if row.provider != "upload":  # a file belongs to no mailbox, so it counts for all
            old = old.where(SenderRule.provider == row.provider)
        with self.engine.begin() as conn:
            conn.execute(old)

    def mark_moved_back(self, row_id: int) -> None:
        """We put an email back ourselves, so it can be moved out again later."""
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.quarantined, row.moved_out = False, False
                s.add(row)
                s.commit()

    def mark_moved_out(self, row_id: int) -> None:
        """Remember that this email is out of the inbox because the person wanted that."""
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.quarantined, row.restored = True, False
                row.moved_out, row.handled = True, True
                s.add(row)
                s.commit()

    def mark_handled(self, row_id: int, seen: str) -> bool:
        """Remember that the person is done with this email.

        False if the verdict isn't the one they saw, see `set_mark`.
        """
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row is None or seen != fingerprint(row):
                return False
            row.handled = True
            s.add(row)
            s.commit()
            return True

    def sender_rule(self, provider: str, address: str | None) -> str | None:
        """ "trusted", "blocked", or None when there's no rule for this sender."""
        with Session(self.engine) as s:
            rule = s.get(SenderRule, (provider, (address or "").lower()))
            return rule.rule if rule else None

    def set_sender_rule(self, provider: str, address: str, rule: str | None) -> None:
        """Trust or block a sender. None removes the rule."""
        key = address.lower()  # the same address can be typed with capital letters
        with Session(self.engine) as s:
            if rule is None:
                old = s.get(SenderRule, (provider, key))
                if old:
                    s.delete(old)
            else:
                # merge replaces an earlier rule for the same sender
                s.merge(SenderRule(provider=provider, address=key, rule=rule))
            s.commit()

    def sender_rules(self, mailbox: str | None = None) -> list[SenderRule]:
        """Every sender rule of one mailbox, newest first. Without a mailbox, all of them."""
        query = select(SenderRule).order_by(SenderRule.added_at.desc())  # type: ignore[attr-defined]
        if mailbox is not None:
            query = query.where(SenderRule.provider == mailbox)
        with Session(self.engine) as s:
            return list(s.exec(query))

    def sender_marked_phishing(self, provider: str, address: str, provider_id: str | None) -> bool:
        """True when the newest answer about another email from this address was "phishing"."""
        query = (
            select(ScannedEmail)
            # files the person uploaded count for every mailbox
            .where(ScannedEmail.provider.in_((provider, "upload")))  # type: ignore[attr-defined]
            .where(ScannedEmail.provider_id != (provider_id or ""))
            .where(ScannedEmail.marked != None)  # noqa: E711 (SQL expression)
            .order_by(ScannedEmail.marked_at.desc())  # type: ignore[union-attr]
        )
        address = address.lower()
        with Session(self.engine) as s:
            for row in s.exec(query):
                # compared here, because SQLite can't make letters like Ö lower case
                if (row.from_addr or "").lower() != address:
                    continue
                if row.marked == "phishing":
                    return True
                # A "safe" answer only clears it when the sender proved who they are. Everything
                # in an uploaded file can be made up, so those never clear a warning
                if row.provider == provider and _proven(row.findings):
                    return False
        return False

    def _keep_worse(
        self, provider: str, email: Email, new: Verdict, rechecks: int, incomplete: bool
    ) -> ScannedEmail | None:
        """Keep the saved verdict if it's worse than the new one. None if it isn't."""
        with Session(self.engine) as s:
            row = s.exec(self._by_id(provider, email.provider_id or "")).first()
            if row is None or row.level is None:
                return None
            # not partial, so it only stays if it needed a service that this version can't ask
            if not (new.partial or incomplete or _needs_missing_service(row)):
                return None
            if (Level(row.level).rank, row.score or 0) <= (new.level.rank, new.score):
                return None
            # Marked partial, so the missing checks are tried again later
            row.partial = row.partial or new.partial
            row.rechecks, row.scanned_at, row.error = rechecks, utcnow(), None
            s.add(row)
            s.commit()
            s.refresh(row)
            return row

    def save_error(
        self,
        provider: str,
        provider_id: str,
        error: str,
        rechecks: int = 0,
        email: Email | None = None,
    ) -> ScannedEmail:
        """Record that a message couldn't be checked. An earlier verdict is kept, as partial."""
        try:
            return self._save_error(provider, provider_id, error, rechecks, email)
        except Exception:  # the subject or sender can't be saved, so leave them out
            return self._save_error(provider, provider_id, error, rechecks, None)

    def _save_error(
        self, provider: str, provider_id: str, error: str, rechecks: int, email: Email | None
    ) -> ScannedEmail:
        with Session(self.engine) as s:
            row = s.exec(self._by_id(provider, provider_id)).first()
            if row is None:
                row = ScannedEmail(provider=provider, provider_id=provider_id)
                if email:  # it was readable, so show which email this is
                    row.subject, row.message_id = email.subject, email.message_id
                    row.from_addr, row.from_display = email.from_addr, email.from_display
                    row.sent_at = _to_utc(email.date)
            row.error, row.rechecks, row.scanned_at = error, rechecks, utcnow()
            row.partial = row.level is not None
            s.add(row)
            s.commit()
            s.refresh(row)
            return row

    def mark_labeled(self, row_id: int) -> None:
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.labeled = True
                s.add(row)
                s.commit()

    def mark_quarantined(self, row_id: int) -> None:
        """Remember that we moved this email out of the inbox."""
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.quarantined = True
                s.add(row)
                s.commit()

    def mark_restored(self, row_id: int) -> None:
        """Remember that the person moved this email back to their inbox."""
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.restored, row.moved_out, row.handled = True, False, True
                s.add(row)
                s.commit()

    def stop_rechecks(self, row_id: int | None) -> None:
        self._set_rechecks(row_id, 1_000)

    def reset_rechecks(self, row_id: int | None) -> None:
        self._set_rechecks(row_id, 0)

    def _set_rechecks(self, row_id: int | None, count: int) -> None:
        with Session(self.engine) as s:
            row = s.get(ScannedEmail, row_id)
            if row:
                row.rechecks = count
                s.add(row)
                s.commit()

    def unlabeled(self, provider: str, limit: int = 100) -> list[ScannedEmail]:
        with Session(self.engine) as s:
            query = (
                select(ScannedEmail)
                .where(ScannedEmail.provider == provider)
                .where(ScannedEmail.labeled == False)  # noqa: E712 (SQL expression)
                # Emails that couldn't be checked get a label too
                .where(or_(ScannedEmail.level != None, ScannedEmail.error != None))  # noqa: E711
                .order_by(ScannedEmail.id)
                .limit(limit)
            )
            return list(s.exec(query))

    def due_for_recheck(
        self,
        provider: str,
        max_rechecks: int = 3,
        max_error_retries: int = 6,
        min_age: timedelta = timedelta(minutes=10),
        max_age: timedelta = timedelta(days=2),
        limit: int = 20,
    ) -> list[ScannedEmail]:
        """Partial verdicts, and emails that couldn't be checked, old enough to try again."""
        now = utcnow()
        partial = and_(
            ScannedEmail.partial == True,  # noqa: E712 (SQL expression)
            ScannedEmail.rechecks < max_rechecks,
            ScannedEmail.scanned_at <= now - min_age,
            ScannedEmail.scanned_at >= now - max_age,
        )
        # Wait twice as long after every try: 10 minutes, 20, 40 and so on, about 10 hours in all.
        # These never get too old, because the computer can be off for a week in between
        failed = [
            and_(
                ScannedEmail.level == None,  # noqa: E711
                ScannedEmail.error != None,  # noqa: E711
                ScannedEmail.rechecks == n,
                ScannedEmail.scanned_at <= now - min_age * 2**n,
            )
            for n in range(max_error_retries)
        ]
        with Session(self.engine) as s:
            query = (
                select(ScannedEmail)
                .where(ScannedEmail.provider == provider)
                .where(or_(partial, *failed))
                .order_by(ScannedEmail.id)
                .limit(limit)
            )
            return list(s.exec(query))

    def get_row(self, provider: str, provider_id: str) -> ScannedEmail | None:
        with Session(self.engine) as s:
            return s.exec(self._by_id(provider, provider_id)).first()

    # --- sender history ------------------------------------------------------------------
    def _remember_sender(self, row: ScannedEmail) -> None:
        """Note who sent this email. A second check updates the verdict but not the date."""
        new = _sighting(row)
        if new is None:
            return
        with Session(self.engine) as s:
            old = s.get(Sighting, (row.provider, row.provider_id))
            if old:
                old.domain, old.fine = new.domain, new.fine
            s.add(old or new)
            s.commit()

    def has_history(self, provider: str, min_emails: int, min_days: int) -> bool:
        """True when this mailbox was watched long enough to know who normally writes."""
        old = utcnow() - timedelta(days=min_days)
        dates = (
            select(Sighting.first_seen)
            .where(Sighting.provider == provider)
            .order_by(Sighting.first_seen)
        )
        with Session(self.engine) as s:
            first = s.exec(dates.limit(1)).first()
            enough = s.exec(dates.offset(min_emails - 1).limit(1)).first()
        return first is not None and enough is not None and _to_utc(first) <= old

    def knows_sender(self, provider: str, address: str, provider_id: str | None = None) -> bool:
        """True when this address or its company sent an earlier email that looked fine.

        Only emails from at least a day before this one count, because a scammer can send a
        harmless email first and the real one right after.
        """
        address = address.lower()
        same = Sighting.address == address
        if not is_webmail(address):
            same = or_(same, Sighting.domain == sender_domain(address))
        with Session(self.engine) as s:
            # when this email is checked again, compare with the day it first came in
            this = s.get(Sighting, (provider, provider_id or ""))
            arrived = _to_utc(this.first_seen) if this else utcnow()
            query = (
                select(Sighting.provider_id)
                .where(Sighting.provider == provider)
                .where(Sighting.fine == True)  # noqa: E712 (SQL expression)
                .where(Sighting.first_seen <= arrived - timedelta(days=1))
                .where(same)
                .limit(1)
            )
            return s.exec(query).first() is not None

    # --- sandbox jobs --------------------------------------------------------------------
    def enqueue_job(
        self,
        provider: str,
        provider_id: str,
        sha256: str,
        filename: str | None,
        size: int,
        status: JobStatus,
    ) -> SandboxJob:
        """Queue an attachment. Idempotent: an existing job for it is returned unchanged."""
        with Session(self.engine) as s:
            existing = s.exec(self._job_query(provider, provider_id, sha256)).first()
            if existing:
                return existing
            job = SandboxJob(
                provider=provider,
                provider_id=provider_id,
                sha256=sha256,
                filename=filename,
                size=size,
                status=status,
            )
            s.add(job)
            s.commit()
            s.refresh(job)
            return job

    def get_job(self, job_id: int) -> SandboxJob | None:
        with Session(self.engine) as s:
            return s.get(SandboxJob, job_id)

    def job_for(self, provider: str, provider_id: str, sha256: str) -> SandboxJob | None:
        with Session(self.engine) as s:
            return s.exec(self._job_query(provider, provider_id, sha256)).first()

    def finished_job_by_sha(self, sha256: str) -> SandboxJob | None:
        """A completed analysis of this exact file, from any email (results are reusable)."""
        with Session(self.engine) as s:
            query = (
                select(SandboxJob)
                .where(SandboxJob.sha256 == sha256, SandboxJob.status == JobStatus.DONE)
                .order_by(SandboxJob.id.desc())
            )
            return s.exec(query).first()

    def jobs(
        self,
        provider: str | None = None,
        statuses: tuple[JobStatus, ...] | None = None,
        limit: int = 100,
        only_unapplied: bool = False,
        mailbox: str | None = None,
    ) -> list[SandboxJob]:
        with Session(self.engine) as s:
            query = select(SandboxJob).order_by(SandboxJob.id).limit(limit)
            query = query.where(*_shown(SandboxJob.provider, mailbox))
            if provider:
                query = query.where(SandboxJob.provider == provider)
            if statuses:
                query = query.where(SandboxJob.status.in_(statuses))  # type: ignore[attr-defined]
            if only_unapplied:
                query = query.where(SandboxJob.applied == False)  # noqa: E712 (SQL expression)
            return list(s.exec(query))

    def update_job(self, job_id: int, **fields: Any) -> SandboxJob | None:
        with Session(self.engine) as s:
            job = s.get(SandboxJob, job_id)
            if job is None:
                return None
            for name, value in fields.items():
                setattr(job, name, value)
            s.add(job)
            s.commit()
            s.refresh(job)
            return job

    def decide_jobs(
        self, approve: bool, job_ids: list[int] | None = None, mailbox: str | None = None
    ) -> int:
        """Approve or reject jobs awaiting approval (all of them when `job_ids` is None)."""
        with Session(self.engine) as s:
            query = select(SandboxJob).where(SandboxJob.status == JobStatus.AWAITING_APPROVAL)
            query = query.where(*_shown(SandboxJob.provider, mailbox))
            if job_ids is not None:
                query = query.where(SandboxJob.id.in_(job_ids))  # type: ignore[union-attr]
            jobs = list(s.exec(query))
            for job in jobs:
                job.status = JobStatus.PENDING if approve else JobStatus.REJECTED
                s.add(job)
            s.commit()
            return len(jobs)

    @staticmethod
    def _job_query(provider: str, provider_id: str, sha256: str):
        return select(SandboxJob).where(
            SandboxJob.provider == provider,
            SandboxJob.provider_id == provider_id,
            SandboxJob.sha256 == sha256,
        )

    # --- reports -------------------------------------------------------------------------
    def get_report(self, provider: str, provider_id: str) -> Report | None:
        with Session(self.engine) as s:
            return s.exec(
                select(Report).where(Report.provider == provider, Report.provider_id == provider_id)
            ).first()

    def save_report(self, report: Report) -> Report:
        with Session(self.engine) as s:
            existing = s.exec(
                select(Report).where(
                    Report.provider == report.provider, Report.provider_id == report.provider_id
                )
            ).first()
            if existing:
                for name, value in report.model_dump(exclude={"id", "created_at"}).items():
                    setattr(existing, name, value)
                existing.updated_at = utcnow()
                report = existing
            s.add(report)
            s.commit()
            s.refresh(report)
            return report

    def reports(self, limit: int = 50) -> list[Report]:
        with Session(self.engine) as s:
            query = select(Report).order_by(Report.updated_at.desc()).limit(limit)  # type: ignore[attr-defined]
            return list(s.exec(query))

    # --- dashboard queries -------------------------------------------------------------
    def get_row_by_id(self, row_id: int) -> ScannedEmail | None:
        with Session(self.engine) as s:
            return s.get(ScannedEmail, row_id)

    def get_report_by_id(self, report_id: int) -> Report | None:
        with Session(self.engine) as s:
            return s.get(Report, report_id)

    def search(
        self,
        level: Level | None = None,
        query: str | None = None,
        offset: int = 0,
        limit: int | None = 50,
        mailbox: str | None = None,
        result: str | None = None,
        since: datetime | None = None,
        place: str | None = None,
    ) -> tuple[list[ScannedEmail], int]:
        """Newest first. Returns the rows of one page and how many match in total.

        `place` is "look" for emails the person still has to deal with, dangerous ones first,
        or "out" for emails that are out of the inbox.
        """
        conditions = _shown(ScannedEmail.provider, mailbox)
        order = [ScannedEmail.scanned_at.desc(), ScannedEmail.id.desc()]  # type: ignore[attr-defined]
        if place:
            conditions += self._in_place(place)
        if place == "look":
            # dangerous, then careful, then not checked
            rank = {"danger": 0, "careful": 1}
            order.insert(0, case(rank, value=ScannedEmail.result, else_=2))
        if level is not None:
            conditions.append(ScannedEmail.level == level)
        if result is not None:
            self._fill_results()
            conditions.append(self._has_result(result))
        if since is not None:
            conditions.append(ScannedEmail.scanned_at >= since)
        if query:
            like = f"%{query.strip()}%"
            conditions.append(
                or_(
                    ScannedEmail.subject.ilike(like),  # type: ignore[attr-defined]
                    ScannedEmail.from_addr.ilike(like),  # type: ignore[union-attr]
                    ScannedEmail.from_display.ilike(like),  # type: ignore[union-attr]
                )
            )
        with Session(self.engine) as s:
            total = s.exec(select(func.count()).select_from(ScannedEmail).where(*conditions)).one()
            rows = s.exec(
                select(ScannedEmail).where(*conditions).order_by(*order).offset(offset).limit(limit)
            ).all()
            return list(rows), int(total)

    def _in_place(self, place: str) -> list:
        """The conditions for one of the two special lists, see `search`."""
        if place == "out":
            return [
                ScannedEmail.quarantined == True,  # noqa: E712 (SQL expression)
                ScannedEmail.restored == False,  # noqa: E712 (SQL expression)
            ]
        self._fill_results()
        return [
            or_(*(self._has_result(r) for r in ("danger", "careful", "unchecked"))),
            ScannedEmail.handled == False,  # noqa: E712 (SQL expression)
            ScannedEmail.marked == None,  # noqa: E711 (SQL expression)
        ]

    def count_place(
        self, place: str, mailbox: str | None = None, since: datetime | None = None
    ) -> int:
        """How many emails are in one of the two special lists, see `search`."""
        conditions = [*_shown(ScannedEmail.provider, mailbox), *self._in_place(place)]
        if since is not None:
            conditions.append(ScannedEmail.scanned_at >= since)
        with Session(self.engine) as s:
            query = select(func.count()).select_from(ScannedEmail).where(*conditions)
            return int(s.exec(query).one())

    def count_results(self, since: datetime, mailbox: str | None = None) -> dict[str, int]:
        """How many emails since then are dangerous, careful, not checked and fine."""
        self._fill_results()
        with Session(self.engine) as s:
            query = (
                select(ScannedEmail.result, func.count())
                .where(ScannedEmail.scanned_at >= since, *_shown(ScannedEmail.provider, mailbox))
                .group_by(ScannedEmail.result)
            )
            counts = dict.fromkeys(RESULTS, 0)
            for result, number in s.exec(query):
                counts[result or "unchecked"] += number  # empty if it changed just now
            return counts

    @staticmethod
    def _has_result(result: str):
        """The condition for one result. An email without one yet counts as not checked."""
        same = ScannedEmail.result == result
        return or_(same, ScannedEmail.result.is_(None)) if result == "unchecked" else same  # type: ignore[union-attr]

    def _fill_results(self) -> None:
        """Work out the result of every email that is new or whose verdict changed."""
        # Read the findings as plain bytes, because one damaged row would stop the normal way
        read = text(
            "SELECT id, level, partial, marked, CAST(findings AS BLOB) AS findings "
            "FROM scanned_emails "
            "WHERE result IS NULL AND id > :last ORDER BY id LIMIT 5000"
        )
        # Another program can change the verdict while we work it out. Then nothing here
        # matches, the result stays empty and the next page view tries again
        write = text(
            "UPDATE scanned_emails SET result = :result WHERE id = :id AND level IS :level "
            "AND partial IS :partial AND CAST(findings AS BLOB) IS :findings "
            "AND marked IS :marked"
        )
        last = -1
        while True:
            with self.engine.connect() as conn:
                rows = [dict(row) for row in conn.execute(read, {"last": last}).mappings()]
            if not rows:
                return
            for row in rows:
                try:
                    # the database saves the name of the level, like "HIGH"
                    level = Level[row["level"]] if row["level"] is not None else None
                    findings = json.loads(row["findings"])
                    row["result"] = result_of(level, bool(row["partial"]), findings)
                    # the person's own answer wins over the score
                    if row["marked"]:
                        row["result"] = "danger" if row["marked"] == "phishing" else "fine"
                except (ValueError, LookupError, TypeError, AttributeError, RecursionError):
                    row["result"] = "unchecked"  # a damaged result must not look safe
            with self.engine.begin() as conn:
                conn.execute(write, rows)
            last = rows[-1]["id"]

    def jobs_for_message(self, provider: str, provider_id: str) -> list[SandboxJob]:
        with Session(self.engine) as s:
            query = (
                select(SandboxJob)
                .where(SandboxJob.provider == provider, SandboxJob.provider_id == provider_id)
                .order_by(SandboxJob.id)
            )
            return list(s.exec(query))

    def count_jobs(self, status: JobStatus, mailbox: str | None = None) -> int:
        with Session(self.engine) as s:
            query = select(func.count()).select_from(SandboxJob).where(SandboxJob.status == status)
            query = query.where(*_shown(SandboxJob.provider, mailbox))
            return int(s.exec(query).one())

    def recent(self, limit: int = 20, level: Level | None = None) -> list[ScannedEmail]:
        with Session(self.engine) as s:
            query = select(ScannedEmail).order_by(ScannedEmail.id.desc()).limit(limit)  # type: ignore[union-attr]
            if level is not None:
                query = query.where(ScannedEmail.level == level)
            return list(s.exec(query))

    def _by_id(self, provider: str, provider_id: str):
        return select(ScannedEmail).where(
            ScannedEmail.provider == provider, ScannedEmail.provider_id == provider_id
        )

    def _upsert(self, row: ScannedEmail) -> ScannedEmail:
        """Insert, or replace an earlier result for the same message (e.g. a rescan)."""
        with Session(self.engine) as s:
            existing = s.exec(self._by_id(row.provider, row.provider_id)).first()
            if existing:
                # a new check must not forget what the person did with it
                theirs = {"restored", "quarantined", "moved_out", "handled", "marked", "marked_at"}
                for field, value in row.model_dump(exclude={"id", *theirs}).items():
                    setattr(existing, field, value)
                row = existing
            s.add(row)
            s.commit()
            s.refresh(row)
            return row
