"""
Code Created by: Eric Bertero

2026-12-27
* test_credits.py
* Checks that every list we download is credited inside the app
"""

import pytest
from fastapi.testclient import TestClient

from phishanalyzer.analyzers import offline_analyzers
from phishanalyzer.intel.blocklists import SOURCES
from phishanalyzer.intel.credits import CREDITS
from phishanalyzer.intel.rdap import SERVERS
from phishanalyzer.reporting.reporter import Reporter
from phishanalyzer.storage import Store
from phishanalyzer.web.app import Services, create_app


@pytest.fixture
def client(settings, tmp_path):
    settings.paths.reports = tmp_path / "reports"
    store = Store(":memory:")
    reporter = Reporter(settings, store, None)
    services = Services(settings, store, offline_analyzers(), reporter, None)
    return TestClient(create_app(services), base_url="http://127.0.0.1:8000")


def test_every_list_has_a_credit():
    # a new list added without its credit fails here
    credited = {name for credit in CREDITS for name in credit.lists}
    assert credited == {source.name for source in [*SOURCES, SERVERS]} | {"new_domains"}


def test_every_credit_has_a_license_to_read():
    assert all(credit.license_text or credit.license_url for credit in CREDITS)


def test_page_shows_names_licenses_and_full_texts(client):
    page = client.get("/lists")
    assert page.status_code == 200
    for credit in CREDITS:
        # Jinja turns ' into &#39;
        assert credit.credit.replace("'", "&#39;") in page.text
        assert f'href="{credit.url}"' in page.text
    assert "Permission is hereby granted, free of charge" in page.text
    assert "Redistributions in binary form must reproduce" in page.text


def test_every_page_links_to_the_credits(client):
    assert 'href="/lists"' in client.get("/").text
