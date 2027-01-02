"""Code Created by: Eric Bertero

2026-12-31
* test_real_mail.py
* Tests the command that counts false alarms on real mail, with made-up emails and no internet.
"""

import hashlib
import io
import tarfile
import traceback
from pathlib import Path

import httpx
import pytest
from conftest import make_email

from phishanalyzer.models import Finding, Level, Severity, Verdict
from tests.benchmark import real_mail


def packed(*emails: tuple[str, bytes]) -> bytes:
    """The emails in one file, packed like the real download."""
    file = io.BytesIO()
    with tarfile.open(fileobj=file, mode="w:bz2") as archive:
        for name, content in emails:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
    return file.getvalue()


@pytest.fixture
def site(monkeypatch):
    """A pretend website with one file. Gives the list of addresses that were asked for."""
    data = packed(
        ("mail/2", b"Subject: two\n\nb"), ("mail/1", b"Subject: one\n\na"), ("mail/cmds", b"x")
    )
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(200, content=data)

    client = httpx.Client(transport=httpx.MockTransport(answer))
    monkeypatch.setattr(real_mail.httpx, "stream", client.stream)
    monkeypatch.setattr(real_mail, "FILES", {"mail": hashlib.sha256(data).hexdigest()})
    return asked


def test_the_emails_are_downloaded_once_and_the_order_stays_the_same(site, tmp_path):
    first = real_mail.real_mail(tmp_path / "new")
    # "cmds" isn't an email
    assert sorted(first) == [("mail/1", b"Subject: one\n\na"), ("mail/2", b"Subject: two\n\nb")]
    assert real_mail.real_mail(tmp_path / "new") == first
    assert site == [real_mail.ADDRESS.format("mail")]


def test_a_changed_download_is_never_used(site, tmp_path, monkeypatch):
    monkeypatch.setattr(real_mail, "FILES", {"mail": "0" * 64})
    with pytest.raises(ValueError, match="isn't the expected file"):
        real_mail.real_mail(tmp_path)
    assert not list(tmp_path.iterdir())


def test_a_download_that_is_too_big_stops(site, tmp_path, monkeypatch):
    monkeypatch.setattr(real_mail, "MAX_BYTES", 10)
    with pytest.raises(ValueError, match="too big"):
        real_mail.real_mail(tmp_path)
    assert not list(tmp_path.iterdir())


def test_a_changed_file_on_the_disk_is_noticed(site, tmp_path):
    real_mail.real_mail(tmp_path)
    (tmp_path / "mail.tar.bz2").write_bytes(b"something else")
    with pytest.raises(ValueError, match="isn't the expected file"):
        real_mail.real_mail(tmp_path)


def test_the_emails_are_scored_like_the_app_does():
    email = make_email(text="Lunch at noon?", subject="Lunch")
    raw = f"From: {email.from_addr}\nSubject: Lunch\n\nLunch at noon?\n".encode()
    (verdict,) = real_mail.score([("mail/1", raw)])
    assert verdict.level == Level.CLEAN
    # the sender counts as new
    assert "history.first_time_sender" in {f.signal for f in verdict.findings}


def test_a_problem_shows_the_file_name_and_nothing_from_the_email(monkeypatch, caplog):
    def broken(*_):
        raise RuntimeError("SECRETWORD")

    raw = b"From: a@example.com\nMessage-ID: <SECRETWORD@example.com>\n\nSECRETWORD"
    # a check that fails gets logged
    with monkeypatch.context() as patch:
        patch.setattr("phishanalyzer.analyzers.urls.UrlAnalyzer.analyze", broken)
        real_mail.score([("mail/1", raw)])
    assert "mail/1" in caplog.text and "<SECRETWORD" not in caplog.text
    # and an email that can't be read at all stops the command
    monkeypatch.setattr(real_mail, "parse_message", broken)
    with pytest.raises(ValueError, match="mail/1") as error:
        real_mail.score([("mail/1", raw)])
    assert "SECRETWORD" not in "".join(traceback.format_exception(error.value))


def test_the_emails_are_never_saved_inside_the_repo(site):
    with pytest.raises(ValueError, match="outside the repo"):
        real_mail.real_mail(Path(real_mail.__file__).parent / "mail")
    assert not site


def test_the_summary_counts_and_shows_nothing_from_the_emails(monkeypatch):
    monkeypatch.setattr(real_mail, "LEARNED", 1)
    secret = Finding(
        signal="x.word",
        points=45,
        severity=Severity.HIGH,
        message="SECRETWORD",
        evidence={"a": "SECRETWORD"},
    )
    bad = Verdict(score=45, level=Level.SUSPICIOUS, findings=[secret])
    good = Verdict(score=0, level=Level.CLEAN, findings=[], partial=True)
    text = real_mail.summary(["mail/1", "mail/2", "mail/3"], [bad, good, good])
    assert "FLAGGED mail/1 45 {'x.word': 45}" in text
    assert "all: 1 of 3 flagged (33.33%)" in text
    assert "not used for learning: 0 of 2 flagged (0.00%)" in text
    assert "not fully checked: 2" in text
    assert "SECRETWORD" not in text
