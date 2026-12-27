# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_paid_version.py
# * Tests that services whose free plan forbids commercial use stay off in the app we sell

import sys

import pytest
from conftest import make_email

from phishanalyzer.config import NON_COMMERCIAL, Secrets, Settings
from phishanalyzer.intel import Intel
from phishanalyzer.models import Finding, Level, Severity, Verdict
from phishanalyzer.storage import Store

KEYS = {
    "urlhaus_auth_key": "k",
    "virustotal_api_key": "k",
    "hybrid_analysis_api_key": "k",
    "abuseipdb_api_key": "k",
    "spamhaus_dqs_key": "k",
}
CLIENTS = ("urlhaus", "virustotal", "hybrid_analysis", "abuseipdb", "spamhaus")


@pytest.fixture
def settings():
    return Settings(secrets=Secrets(_env_file=None, anthropic_api_key="k", **KEYS))


@pytest.fixture
def installed(monkeypatch):
    # PyInstaller sets this in the Windows app
    monkeypatch.setattr(sys, "frozen", True, raising=False)


def test_every_service_works_with_its_key_when_run_from_the_code(settings):
    intel = Intel(settings)
    assert all(getattr(intel, name) for name in CLIENTS)


def test_no_key_turns_them_on_in_the_installed_app(settings, installed):
    intel = Intel(settings)
    assert not any(getattr(intel, name) for name in CLIENTS)
    shown = settings.configured_integrations()
    assert not any(shown[name] for name in ("urlhaus", "virustotal", "abuseipdb", "spamhaus_dqs"))


def test_installed_app_keeps_the_free_lists_and_the_ai_summary(settings, installed):
    assert Intel(settings).blocklists
    assert settings.secret("anthropic_api_key") == "k"


def test_installed_app_names_the_keys_it_ignores(settings, installed):
    assert set(settings.ignored_keys()) == set(NON_COMMERCIAL) == set(KEYS)


def test_nothing_is_ignored_when_run_from_the_code(settings):
    assert settings.ignored_keys() == []


@pytest.mark.parametrize(
    ("signal", "stays"),
    [
        ("attachments.vt_malicious", True),
        ("urls.urlhaus_online", True),
        ("reputation.ip_blocklisted", True),
        ("attachments.sandbox_malicious", True),
        # this check still runs, so a better result now is a real one
        ("urls.phishing_list", False),
    ],
)
def test_bad_news_from_a_service_that_is_off_now_is_not_forgotten(
    tmp_path, installed, signal, stays
):
    # someone ran the code with keys first, and then installed the app on the same data
    store = Store(tmp_path / "test.db")
    email = make_email()
    email.provider_id = "1"
    bad = Finding(signal=signal, points=80, severity=Severity.CRITICAL, message="x")
    store.save_result("upload", email, Verdict(score=80, level=Level.CRITICAL, findings=[bad]))
    clean = Verdict(score=0, level=Level.CLEAN, findings=[])
    row = store.save_result("upload", email, clean)
    assert (row.level == Level.CRITICAL) is stays
