# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_domain_age.py
# * Tests looking up when a domain was registered and scoring very new ones

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from conftest import make_email, run, signals

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.domain_age import DomainAgeAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.intel import Intel
from phishanalyzer.intel.base import IntelUnavailable, MemoryCache
from phishanalyzer.intel.doctor import run_checks
from phishanalyzer.intel.rdap import RdapClient, parse_servers, registered_name

NOW = datetime(2026, 12, 27, tzinfo=UTC)
SERVERS = {"com": "https://rdap.example/com/", "test": "https://rdap.example/test/"}


class FakeServers:
    """The registry address list, already loaded."""

    async def entries(self, name):
        return SERVERS


def ask(domain, cache=None):
    """Look up one domain the way the app does."""

    async def go():
        async with httpx.AsyncClient() as http:
            return await RdapClient(http, cache or MemoryCache(), FakeServers()).created(domain)

    return asyncio.run(go())


def answer(date="2026-12-20T10:00:00Z"):
    return {
        "events": [
            {"eventAction": "last changed", "eventDate": "2026-12-26T00:00:00Z"},
            {"eventAction": "registration", "eventDate": date},
        ]
    }


# --- Asking the registry --------------------------------------------------------------------


def test_servers_keep_only_https_addresses():
    text = """{"services": [
        [["COM", "net"], ["http://a.example/", "https://a.example/v1"]],
        [["old"], ["http://b.example/"]]
    ]}"""
    assert parse_servers(text) == {"com": "https://a.example/v1/", "net": "https://a.example/v1/"}


def test_damaged_server_list_gives_nothing():
    assert parse_servers("<html>") == {}
    assert parse_servers('{"services": [[1, 2], "x", [["com"]]]}') == {}


@pytest.mark.parametrize(
    ("host", "name"),
    [
        ("login.shop.co.uk", "shop.co.uk"),
        # the company behind web.app registered it, not the person using a page on it
        ("scam.web.app", "web.app"),
        ("192.0.2.1", None),
        ("localhost", None),
    ],
)
def test_registered_name(host, name):
    assert registered_name(host) == name


@respx.mock
def test_registration_date_is_read_and_remembered():
    route = respx.get("https://rdap.example/com/domain/new.com").respond(200, json=answer())
    cache = MemoryCache()
    assert ask("new.com", cache) == datetime(2026, 12, 20, 10, tzinfo=UTC)
    assert ask("new.com", cache) == datetime(2026, 12, 20, 10, tzinfo=UTC)
    assert route.call_count == 1


@respx.mock
@pytest.mark.parametrize(
    "body", [{}, [], {"events": "x"}, {"events": [None, {"eventAction": "registration"}]}]
)
def test_answer_without_a_date_is_unknown(body):
    respx.get("https://rdap.example/com/domain/new.com").respond(200, json=body)
    assert ask("new.com") is None


@respx.mock
def test_unreadable_date_is_unknown():
    respx.get("https://rdap.example/com/domain/new.com").respond(200, json=answer("soon"))
    assert ask("new.com") is None


@respx.mock
def test_unknown_domain_has_no_date():
    respx.get("https://rdap.example/com/domain/new.com").respond(404)
    assert ask("new.com") is None


def test_ending_without_a_lookup_service_has_no_date():
    assert ask("site.nowhere") is None


@respx.mock
@pytest.mark.parametrize("status", [429, 503, 403])
def test_registry_that_does_not_answer_is_unavailable(status):
    respx.get("https://rdap.example/com/domain/new.com").respond(status)
    with pytest.raises(IntelUnavailable):
        ask("new.com")


@respx.mock
@pytest.mark.parametrize("date", ["0001-01-01T00:00:00+14:00", "2099-01-01T00:00:00Z"])
def test_impossible_date_is_unknown(date):
    respx.get("https://rdap.example/com/domain/new.com").respond(200, json=answer(date))
    assert ask("new.com") is None


@respx.mock
def test_endlessly_nested_answer_is_unavailable():
    respx.get("https://rdap.example/com/domain/new.com").respond(200, text="[" * 200_000)
    with pytest.raises(IntelUnavailable):
        ask("new.com")


@respx.mock
def test_domain_registered_again_counts_from_the_new_date():
    body = answer("2015-01-01T00:00:00Z")
    body["events"].append({"eventAction": "reregistration", "eventDate": "2026-12-25T00:00:00Z"})
    respx.get("https://rdap.example/com/domain/new.com").respond(200, json=body)
    assert ask("new.com") == datetime(2026, 12, 25, tzinfo=UTC)


@respx.mock
def test_domain_registered_after_a_first_look_is_noticed():
    # a scammer could mail first, register the domain, then mail again
    route = respx.get("https://rdap.example/com/domain/new.com")
    route.side_effect = [httpx.Response(404), httpx.Response(200, json=answer())]
    now = [1000.0]
    cache = MemoryCache(clock=lambda: now[0])
    assert ask("new.com", cache) is None
    now[0] += 15 * 60
    assert ask("new.com", cache) is not None


@respx.mock
def test_daily_limit_survives_a_restart(monkeypatch):
    monkeypatch.setattr("phishanalyzer.intel.rdap.PER_DAY", 2)
    route = respx.route().respond(200, json=answer())
    cache = MemoryCache()
    ask("a.com", cache)
    ask("b.com", cache)
    with pytest.raises(IntelUnavailable, match="limit"):
        ask("c.com", cache)
    assert route.call_count == 2


@respx.mock
def test_one_busy_registry_does_not_stop_the_others():
    respx.get("https://rdap.example/test/domain/a.test").respond(429)
    respx.get("https://other.example/com/domain/b.com").respond(200, json=answer())

    class TwoServers:
        async def entries(self, name):
            return {**SERVERS, "com": "https://other.example/com/"}

    async def go():
        async with httpx.AsyncClient() as http:
            client = RdapClient(http, MemoryCache(), TwoServers())
            with pytest.raises(IntelUnavailable):
                await client.created("a.test")
            return await client.created("b.com")

    assert asyncio.run(go()) is not None


@respx.mock
def test_huge_answer_is_refused():
    respx.get("https://rdap.example/com/domain/new.com").respond(200, text=" " * 2_000_000)
    with pytest.raises(IntelUnavailable, match="too large"):
        ask("new.com")


def test_registry_that_trickles_its_answer_is_given_up_on(monkeypatch):
    monkeypatch.setattr("phishanalyzer.intel.rdap.ANSWER_SECONDS", 0.05)

    async def drip(request):
        await asyncio.sleep(30)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(drip)) as http:
            with pytest.raises(IntelUnavailable):
                await RdapClient(http, MemoryCache(), FakeServers()).created("new.com")

    asyncio.run(asyncio.wait_for(go(), timeout=5))


@respx.mock
def test_known_date_is_kept_for_weeks():
    route = respx.get("https://rdap.example/com/domain/new.com").respond(200, json=answer())
    now = [1000.0]
    cache = MemoryCache(clock=lambda: now[0])
    ask("new.com", cache)
    now[0] += 25 * 86400
    ask("new.com", cache)
    assert route.call_count == 1


# --- Scoring --------------------------------------------------------------------------------


class FakeAges:
    """Domain name to age in days. None is unknown and an error is unavailable."""

    def __init__(self, **ages):
        self.ages = {name.replace("_", "."): age for name, age in ages.items()}
        self.asked = []
        self.known = set()

    def is_known(self, domain):
        return domain in self.known

    async def created(self, domain):
        self.asked.append(domain)
        age = self.ages.get(domain, 5000)
        if isinstance(age, Exception):
            raise age
        return None if age is None else NOW - timedelta(days=age)


def check(email, **ages):
    client = FakeAges(**ages)
    return run(DomainAgeAnalyzer(client, clock=lambda: NOW), email), client


def test_sender_registered_this_week_is_suspicious_alone(settings):
    (finding,), _ = check(make_email(from_="Shop <a@mail.new.test>"), new_test=3)
    assert finding.signal == "reputation.sender_domain_new"
    assert finding.points >= settings.thresholds.suspicious
    assert not finding.force_critical


@pytest.mark.parametrize(("days", "points"), [(7, 40), (8, 25), (30, 25)])
def test_points_change_at_the_right_day(days, points):
    (finding,), _ = check(make_email(from_="Shop <a@new.test>"), new_test=days)
    assert finding.points == points


def test_sender_registered_this_month_needs_another_sign(settings):
    # a real new business also has a new domain
    (finding,), _ = check(make_email(from_="Shop <a@new.test>"), new_test=20)
    assert 0 < finding.points < settings.thresholds.suspicious


def test_domain_older_than_a_month_is_fine():
    assert check(make_email(from_="Shop <a@new.test>"), new_test=31)[0] == []


def test_unknown_age_adds_nothing_and_is_not_partial():
    assert check(make_email(from_="Shop <a@new.test>"), new_test=None)[0] == []


def test_new_link_domain_is_flagged():
    found, _ = check(make_email(text="Pay at https://pay.new.test/x"), new_test=3)
    assert signals(found) == {"urls.domain_new"}


def test_sender_linking_to_its_own_new_site_counts_once():
    email = make_email(from_="Shop <a@new.test>", text="https://www.new.test/")
    found, client = check(email, new_test=3)
    assert signals(found) == {"reputation.sender_domain_new"}
    assert client.asked.count("new.test") == 1


def test_only_some_domains_are_asked_per_email_and_the_rest_make_it_partial():
    # otherwise a scam link could hide behind a pile of old ones
    text = " ".join(f"https://site{i}.test/" for i in range(50))
    found, client = check(make_email(text=text))
    assert len(client.asked) <= 12
    assert any(f.unavailable for f in found)


def test_next_try_reaches_the_domains_that_were_left_out():
    text = " ".join(f"https://site{i}.test/" for i in range(15)) + " https://new.test/"
    client = FakeAges(new_test=2)
    analyzer = DomainAgeAnalyzer(client, clock=lambda: NOW)
    assert "urls.domain_new" not in signals(run(analyzer, make_email(text=text)))
    client.known = set(client.asked)
    assert "urls.domain_new" in signals(run(analyzer, make_email(text=text)))


def test_failed_lookup_makes_the_verdict_partial():
    email = make_email(from_="Shop <a@new.test>", text="https://down.test/")
    found, _ = check(email, new_test=3, down_test=IntelUnavailable("down"))
    assert signals(found) == {"reputation.sender_domain_new"}
    assert [f.signal for f in found if f.unavailable] == ["domain_age.unavailable"]


# --- Settings -------------------------------------------------------------------------------


def test_lookup_is_off_until_the_user_turns_it_on():
    # it tells the registry which domains are in your mail
    def names(**intel):
        settings = Settings(intel=intel, secrets=Secrets(_env_file=None))
        return {a.name for a in build_analyzers(settings, Intel(settings))}

    assert "domain_age" not in names()
    assert "domain_age" in names(domain_age=True)


@respx.mock
def test_doctor_checks_the_lookup(tmp_path):
    respx.route().respond(503)
    settings = Settings(
        paths={"lists": tmp_path},
        intel={"blocklists": False, "domain_age": True},
        secrets=Secrets(_env_file=None),
    )

    async def go():
        intel = Intel(settings)
        try:
            return await run_checks(intel)
        finally:
            await intel.aclose()

    (result,) = asyncio.run(go())
    assert result.service == "domain_age" and not result.ok
