# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_new_domains.py
# * Tests the list of domains registered in the last week and the check that uses it

import asyncio
import gzip
from datetime import UTC, datetime

import httpx
import pytest
import respx
from conftest import make_email, run, signals

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.domain_age import DomainAgeAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.intel import Intel
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import PopularSites
from phishanalyzer.intel.new_domains import NewDomains, contains, tidy

HOUR = 3600
DAY = 24 * HOUR
FILES = r"https://smet\.cz/nrd/data/daily/(?P<day>[0-9-]+)\.txt\.gz"


class Clock:
    """Noon UTC on 27 December 2026, moved by hand."""

    def __init__(self):
        self.now = datetime(2026, 12, 27, 12, tzinfo=UTC).timestamp()

    def __call__(self):
        return self.now


def serve(days=None, status=200):
    """A fake server. Days that aren't given have one boring domain."""
    days = days or {}

    def reply(request, day):
        if isinstance(days.get(day), int):
            return httpx.Response(days[day])
        return httpx.Response(status, content=gzip.compress(days.get(day, "x.test").encode()))

    return respx.get(url__regex=FILES).mock(side_effect=reply)


def look_up(folder, names, clock=None):
    async def go():
        async with httpx.AsyncClient() as http:
            return await NewDomains(http, folder, clock or Clock(), min_closed=1).ages(names)

    return asyncio.run(go())


# --- Finding a name in a file ---------------------------------------------------------------


def test_every_name_is_found_and_nothing_else():
    names = [f"site{i}.test" for i in range(0, 400, 2)] + ["a.b", "zz.test"]
    text = tidy("\n".join(reversed(names)).encode())
    assert all(contains(text, n.encode()) for n in names)
    for missing in ("site1.test", "site.test", "ite2.test", "site2.tes", "0.0", "zzz.zz", ""):
        assert not contains(text, missing.encode())


def test_tidy_drops_what_is_not_a_domain():
    assert tidy(b"B.test\n\n<html> x.y\na.test\r\nb.test\nword\n") == b"a.test\nb.test"


# --- Downloading ----------------------------------------------------------------------------


@respx.mock
def test_age_is_counted_from_the_day_the_name_appeared(tmp_path):
    serve({"2026-12-27": "today.test", "2026-12-20": "week.test"})
    ages, error = look_up(tmp_path, ["today.test", "week.test", "old.test"])
    assert ages == {"today.test": 0, "week.test": 7}
    assert error is None


@respx.mock
def test_finished_days_are_downloaded_once_and_today_again_later(tmp_path):
    route = serve()
    clock = Clock()
    look_up(tmp_path, ["a.test"], clock)
    assert route.call_count == 8
    look_up(tmp_path, ["a.test"], clock)
    assert route.call_count == 8
    clock.now += 7 * HOUR
    look_up(tmp_path, ["a.test"], clock)
    assert route.call_count == 9


@respx.mock
def test_a_day_saved_before_it_ended_is_completed_the_next_day(tmp_path):
    clock = Clock()
    serve({"2026-12-27": "early.test"})
    look_up(tmp_path, ["a.test"], clock)
    respx.reset()
    serve({"2026-12-27": "early.test\nlate.test"})
    clock.now += DAY
    ages, _ = look_up(tmp_path, ["late.test"], clock)
    assert ages == {"late.test": 1}
    # the oldest day is not needed any more
    assert len(list(tmp_path.glob("new-domains/*"))) == 8


@respx.mock
def test_todays_file_missing_is_normal_but_an_older_one_is_an_error(tmp_path):
    serve({"2026-12-27": 404})
    assert look_up(tmp_path / "a", ["a.test"])[1] is None
    respx.reset()
    serve({"2026-12-24": 503, "2026-12-25": "new.test"})
    ages, error = look_up(tmp_path / "b", ["new.test"])
    # what did arrive still counts
    assert ages == {"new.test": 2}
    assert isinstance(error, IntelUnavailable)


@respx.mock
@pytest.mark.parametrize(("status", "calls"), [(503, 8), (429, 1)])
def test_server_that_fails_is_left_alone_for_a_while(tmp_path, status, calls):
    route = serve(status=status)

    async def go():
        async with httpx.AsyncClient() as http:
            client = NewDomains(http, tmp_path, Clock(), min_closed=1)
            for _ in range(5):
                _, error = await client.ages(["a.test"])
                assert error

    asyncio.run(go())
    assert route.call_count == calls


@respx.mock
@pytest.mark.parametrize("body", [b"not gzip", gzip.compress(b"<html>sorry</html>", mtime=0)])
def test_broken_file_is_an_error_and_is_not_saved(tmp_path, body):
    respx.get(url__regex=FILES).respond(200, content=body)
    assert look_up(tmp_path, ["a.test"])[1]
    assert not list(tmp_path.glob("new-domains/*"))


@respx.mock
def test_one_bad_day_does_not_stop_the_older_ones(tmp_path):
    serve({"2026-12-27": 503, "2026-12-26": 404, "2026-12-22": "new.test"})
    ages, error = look_up(tmp_path, ["new.test"])
    assert ages == {"new.test": 5}
    assert "2 days missing" in str(error)


@respx.mock
def test_unfinished_day_that_can_not_be_completed_is_an_error(tmp_path):
    clock = Clock()
    serve()
    look_up(tmp_path, ["a.test"], clock)
    respx.reset()
    respx.get(url__regex=FILES).mock(side_effect=httpx.ConnectError("down"))
    # a short outage is fine, after a day the end of yesterday and all of today are missing
    clock.now += 7 * HOUR
    assert look_up(tmp_path, ["a.test"], clock)[1] is None
    clock.now += 17 * HOUR
    assert "2 days missing" in str(look_up(tmp_path, ["a.test"], clock)[1])


@respx.mock
def test_emptied_file_is_downloaded_again(tmp_path):
    route = serve({"2026-12-24": "new.test"})
    look_up(tmp_path, ["a.test"])
    (tmp_path / "new-domains" / "2026-12-24.txt").write_bytes(b"")
    assert look_up(tmp_path, ["new.test"]) == ({"new.test": 3}, None)
    assert route.call_count == 9


@respx.mock
def test_todays_file_can_not_be_replaced_by_a_much_smaller_one(tmp_path):
    clock = Clock()
    serve({"2026-12-27": "\n".join(f"new{i}.test" for i in range(50))})
    look_up(tmp_path, ["a.test"], clock)
    respx.reset()
    serve({"2026-12-27": "only.test"})
    clock.now += 7 * HOUR
    assert look_up(tmp_path, ["new7.test"], clock)[0] == {"new7.test": 0}


@respx.mock
def test_leftover_temp_file_is_removed(tmp_path):
    serve()
    folder = tmp_path / "new-domains"
    folder.mkdir()
    (folder / "2026-12-01.txt.99.tmp").write_text("x")
    clock = Clock()
    # the file was made now, by the computer's real clock
    clock.now = max(clock.now, (folder / "2026-12-01.txt.99.tmp").stat().st_mtime) + 2 * HOUR
    look_up(tmp_path, ["a.test"], clock)
    assert not list(folder.glob("*.tmp"))


# --- Scoring --------------------------------------------------------------------------------


class FakeNew:
    def __init__(self, ages, error=None):
        self.answer = ages, error

    async def ages(self, names):
        return {n: a for n, a in self.answer[0].items() if n in names}, self.answer[1]


class FakePopular:
    async def entries(self, name):
        return PopularSites("https://www.big.test,1000\n")


def check(ages, email, error=None):
    return run(DomainAgeAnalyzer(new_domains=FakeNew(ages, error), lists=FakePopular()), email)


def test_new_link_and_new_sender_are_flagged_without_asking_a_registry(settings):
    email = make_email(from_="a@fresh.test", text="https://login.scam.test/x")
    found = check({"fresh.test": 1, "scam.test": 3}, email)
    assert signals(found) == {"reputation.sender_domain_new", "urls.domain_new"}
    assert all(f.points >= settings.thresholds.low for f in found)
    # the list can be wrong about the registration date, so the message doesn't claim it
    assert all("first showed up" in f.message for f in found)


def test_popular_site_that_shows_up_late_is_not_called_new():
    assert check({"big.test": 0}, make_email(text="https://big.test/")) == []


def test_missing_days_make_the_verdict_partial_but_keep_the_finding():
    email = make_email(text="https://scam.test/")
    found = check({"scam.test": 3}, email, IntelUnavailable("new_domains: 1 days missing"))
    assert "urls.domain_new" in signals(found)
    assert any(f.unavailable for f in found)


def test_on_by_default_and_off_with_the_other_lists():
    def names(**intel):
        settings = Settings(intel=intel, secrets=Secrets(_env_file=None))
        return {a.name for a in build_analyzers(settings, Intel(settings))}

    assert "domain_age" in names()
    assert "domain_age" not in names(new_domains=False)
    assert "domain_age" not in names(blocklists=False)
