# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_updates.py
# * Tests looking for a newer version of the app and telling the user about it.

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from phishanalyzer import updates
from phishanalyzer.config import Settings
from phishanalyzer.storage import Store
from phishanalyzer.updates import LATEST, UpdateCheck, ask_github
from phishanalyzer.web.app import Services, create_app


class RunNow:
    """Stands in for a thread, but does the work when it's started."""

    def __init__(self, target, daemon=None):
        self.start = target


@pytest.fixture(autouse=True)
def version(monkeypatch):
    monkeypatch.setattr(updates, "__version__", "0.9.0")
    monkeypatch.setattr(updates.threading, "Thread", RunNow)


@pytest.mark.parametrize(
    ("tag", "expected"),
    [
        ("v0.10.0", "0.10.0"),  # 10 is more than 9, even though it sorts before it as text
        ("v0.9.0", None),
        ("v0.8.9", None),
        ("nightly", None),
        ("v1.0.0<script>", None),
        (None, None),
        (7, None),
    ],
)
@respx.mock
def test_only_a_newer_version_counts(tag, expected):
    respx.get(LATEST).respond(200, json={"tag_name": tag})
    assert ask_github() == expected


@respx.mock
def test_strange_answers_are_not_a_problem():
    route = respx.get(LATEST)
    for answer in (
        httpx.Response(404),
        httpx.Response(500),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json=["v9.9.9"]),
    ):
        route.mock(return_value=answer)
        assert UpdateCheck().newest() is None
    route.mock(side_effect=httpx.ConnectError("offline"))
    assert UpdateCheck().newest() is None


@respx.mock
def test_asks_once_a_day(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(updates.time, "monotonic", lambda: now[0])
    route = respx.get(LATEST).respond(200, json={"tag_name": "v1.0.0"})
    check = UpdateCheck()
    check.newest()
    assert check.newest() == "1.0.0" and route.call_count == 1
    now[0] += updates.CHECK_EVERY_SECONDS + 1
    check.newest()
    assert route.call_count == 2


@respx.mock
def test_tries_again_soon_after_a_failure(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(updates.time, "monotonic", lambda: now[0])
    route = respx.get(LATEST)
    route.mock(side_effect=httpx.ConnectError("no Wi-Fi yet"))
    check = UpdateCheck()
    check.newest()
    route.mock(return_value=httpx.Response(200, json={"tag_name": "v1.0.0"}))
    assert check.newest() is None
    now[0] += updates.TRY_AGAIN_SECONDS
    check.newest()
    assert check.newest() == "1.0.0"


def home(settings: Settings) -> str:
    services = Services(settings, Store(":memory:"), [])
    with TestClient(create_app(services), base_url="http://127.0.0.1:8000") as client:
        return client.get("/").text


@respx.mock
def test_home_links_to_the_download_only_in_the_installed_app(monkeypatch):
    route = respx.get(LATEST).respond(200, json={"tag_name": "v1.0.0", "html_url": "http://bad"})
    assert "Version 1.0.0" not in home(Settings())
    assert not route.called  # from the source code, git does the updating
    monkeypatch.setattr("phishanalyzer.web.app.is_installed_app", lambda: True)
    page = home(Settings())
    assert "Version 1.0.0 is out" in page
    assert updates.DOWNLOAD_PAGE in page and "http://bad" not in page


@respx.mock
def test_looking_for_updates_can_be_turned_off(monkeypatch):
    route = respx.get(LATEST).respond(200, json={"tag_name": "v1.0.0"})
    monkeypatch.setattr("phishanalyzer.web.app.is_installed_app", lambda: True)
    assert "is out" not in home(Settings(check_updates=False))
    assert not route.called
