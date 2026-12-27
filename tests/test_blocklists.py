# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_blocklists.py
# * Tests the downloaded threat lists and the checks that use them

import asyncio
import hashlib

import httpx
import pytest
import respx
from conftest import make_email, run, signals

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.blocklists import BlocklistAnalyzer, PsblAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.intel import Intel
from phishanalyzer.intel.base import IntelUnavailable, MemoryCache
from phishanalyzer.intel.blocklists import (
    SOURCES,
    Blocklists,
    ListSource,
    parse_domains,
    parse_hashes,
    parse_networks,
)
from phishanalyzer.intel.doctor import run_checks
from phishanalyzer.intel.psbl import PsblClient

URL = "https://lists.example/domains.txt"
HOUR = 3600


def source(**changes) -> ListSource:
    """A small fake list that refreshes every hour and expires after a day."""
    values = {
        "name": "test_list",
        "url": URL,
        "parse": parse_domains,
        "min_entries": 1,
        "refresh_seconds": HOUR,
        "max_age_seconds": 24 * HOUR,
    }
    return ListSource(**{**values, **changes})


class Clock:
    """A clock the test can move forward by hand."""

    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def load(folder, clock=None, src=None):
    """Load one list the way the app does and return its entries."""

    async def go():
        async with httpx.AsyncClient() as http:
            lists = Blocklists(http, folder, [src or source()], clock=clock or Clock())
            return await lists.entries("test_list")

    return asyncio.run(go())


# --- Reading each file format ---------------------------------------------------------------


def test_parse_domains_ignores_comments_blank_lines_and_case():
    assert parse_domains("# note\n\nBad.Example\n bad.test \n") == {"bad.example", "bad.test"}


def test_parse_hashes_ignores_anything_that_is_not_a_sha256():
    good = "ab" * 32
    assert parse_hashes(f"# note\n{good.upper()} Some.Name\nshort x\n{'z' * 64} y\n") == {good}


def test_parse_hashes_drops_the_empty_file():
    # an empty attachment is not malware even if a list has its hash by mistake
    assert parse_hashes(f"{hashlib.sha256(b'').hexdigest()} x\n") == set()


def test_parse_networks_skips_the_metadata_line():
    text = '{"cidr":"203.0.113.0/24","sblid":"SBL1","rir":"arin"}\n{"type":"metadata","size":1}\n'
    assert [str(n) for n in parse_networks(text)] == ["203.0.113.0/24"]


# --- Downloading and keeping a copy ---------------------------------------------------------


@respx.mock
def test_list_is_downloaded_once_and_reused_after_a_restart(tmp_path):
    route = respx.get(URL).respond(200, text="bad.example\n")
    clock = Clock()
    assert load(tmp_path, clock) == {"bad.example"}
    assert load(tmp_path, clock) == {"bad.example"}
    assert route.call_count == 1


@respx.mock
def test_unchanged_list_is_not_downloaded_again(tmp_path):
    route = respx.get(URL)
    route.side_effect = [
        httpx.Response(200, text="bad.example\n", headers={"ETag": '"v1"'}),
        httpx.Response(304),
    ]
    clock = Clock()
    load(tmp_path, clock)
    clock.now += 2 * HOUR
    assert load(tmp_path, clock) == {"bad.example"}
    assert route.calls.last.request.headers["If-None-Match"] == '"v1"'


@respx.mock
def test_old_copy_is_used_when_a_refresh_fails(tmp_path):
    respx.get(URL).side_effect = [httpx.Response(200, text="bad.example\n"), httpx.Response(503)]
    clock = Clock()
    load(tmp_path, clock)
    clock.now += 2 * HOUR
    assert load(tmp_path, clock) == {"bad.example"}


@respx.mock
def test_copy_older_than_the_limit_is_unavailable(tmp_path):
    respx.get(URL).side_effect = [httpx.Response(200, text="bad.example\n"), httpx.Response(503)]
    clock = Clock()
    load(tmp_path, clock)
    clock.now += 25 * HOUR
    with pytest.raises(IntelUnavailable):
        load(tmp_path, clock)


@respx.mock
def test_not_modified_reply_keeps_the_list_fresh(tmp_path):
    respx.get(URL).side_effect = [
        httpx.Response(200, text="bad.example\n"),
        httpx.Response(304),
        httpx.Response(503),
    ]
    clock = Clock()
    load(tmp_path, clock)
    clock.now += 20 * HOUR
    load(tmp_path, clock)
    clock.now += 20 * HOUR
    assert load(tmp_path, clock) == {"bad.example"}


@respx.mock
def test_suspiciously_short_list_does_not_replace_the_good_copy(tmp_path):
    # an error page served with status 200 must not wipe the list
    respx.get(URL).side_effect = [
        httpx.Response(200, text="a.example\nb.example\n"),
        httpx.Response(200, text="<html>Sorry</html>"),
    ]
    clock = Clock()
    src = source(min_entries=2)
    load(tmp_path, clock, src)
    clock.now += 2 * HOUR
    assert load(tmp_path, clock, src) == {"a.example", "b.example"}


@respx.mock
def test_too_large_download_is_refused(tmp_path):
    respx.get(URL).respond(200, text="bad.example\n" * 100)
    with pytest.raises(IntelUnavailable, match="too large"):
        load(tmp_path, src=source(max_bytes=100))


@respx.mock
def test_damaged_saved_copy_is_downloaded_again(tmp_path):
    respx.get(URL).respond(200, text="bad.example\n")
    clock = Clock()
    load(tmp_path, clock)
    for path in tmp_path.iterdir():
        path.write_bytes(b"\xff\x00")
    assert load(tmp_path, clock) == {"bad.example"}


@respx.mock
def test_failed_download_is_not_retried_for_every_email(tmp_path):
    route = respx.get(URL).respond(503)

    async def go():
        async with httpx.AsyncClient() as http:
            lists = Blocklists(http, tmp_path, [source()], clock=Clock())
            for _ in range(3):
                with pytest.raises(IntelUnavailable):
                    await lists.entries("test_list")

    asyncio.run(go())
    assert route.call_count == 1


@respx.mock
def test_emails_scanned_together_share_one_download(tmp_path):
    route = respx.get(URL).respond(200, text="bad.example\n")

    async def go():
        async with httpx.AsyncClient() as http:
            lists = Blocklists(http, tmp_path, [source()], clock=Clock())
            await asyncio.gather(*(lists.entries("test_list") for _ in range(5)))

    asyncio.run(go())
    assert route.call_count == 1


# --- Scoring the matches --------------------------------------------------------------------


class FakeLists:
    """Lists with fixed content. A list set to an error acts as unavailable."""

    def __init__(self, domains="", hashes="", networks="", broken=()):
        self.content = {
            "cert_pl": parse_domains(domains),
            "malware_hashes": parse_hashes(hashes),
            "spamhaus_drop": parse_networks(networks),
            "spamhaus_drop_v6": [],
        }
        self.broken = broken

    async def entries(self, name):
        if name in self.broken:
            raise IntelUnavailable(f"{name}: down")
        return self.content[name]


def check(email, **lists):
    return run(BlocklistAnalyzer(FakeLists(**lists)), email)


def test_link_on_a_subdomain_of_a_listed_domain_is_flagged():
    email = make_email(text="Pay at https://login.bad.test/x")
    assert signals(check(email, domains="bad.test")) == {"urls.phishing_list"}


def test_link_match_alone_scores_suspicious_but_never_forces_critical(settings):
    email = make_email(text="Pay at https://bad.test/x")
    (finding,) = check(email, domains="bad.test")
    assert settings.thresholds.suspicious <= finding.points < settings.thresholds.critical
    assert not finding.force_critical


def test_listed_subdomain_does_not_flag_the_parent_or_its_neighbours():
    email = make_email(text="https://shop.test/ https://ok.shop.test/ https://notbad.test/")
    assert check(email, domains="evil.shop.test\nbad.test") == []


def test_listed_top_level_suffix_never_matches():
    # one bad line in the list must not flag every site under co.uk or web.app
    email = make_email(text="https://good.co.uk/ https://good.web.app/")
    assert check(email, domains="co.uk\nweb.app\nuk") == []


def test_listed_sender_domain_is_flagged():
    email = make_email(from_="Bank <info@mail.bad.test>")
    assert signals(check(email, domains="bad.test")) == {"reputation.sender_phishing_list"}


def test_known_malware_attachment_is_flagged():
    data = b"pretend malware"
    email = make_email(attachments=[("a.bin", data)])
    found = check(email, hashes=f"{hashlib.sha256(data).hexdigest()} Test")
    assert signals(found) == {"attachments.malware_list"}
    assert found[0].evidence["files"][0]["filename"] == "a.bin"


def test_sender_ip_inside_a_criminal_network_is_flagged():
    # 52.10.20.30 is the sending server in make_email
    found = check(make_email(), networks='{"cidr":"52.10.20.0/24","sblid":"SBL1"}')
    assert signals(found) == {"reputation.ip_drop_listed"}


def test_broken_list_is_reported_and_the_others_still_run():
    email = make_email(text="https://bad.test/x", attachments=[("a.bin", b"x")])
    found = check(email, domains="bad.test", broken=("malware_hashes",))
    assert signals(found) == {"urls.phishing_list"}
    assert [f.signal for f in found if f.unavailable] == ["blocklists.unavailable"]


def test_broken_list_is_ignored_when_the_email_has_nothing_to_look_up():
    # no attachment, so a missing hash list does not make this verdict partial
    assert check(make_email(), broken=("malware_hashes",)) == []


# --- PSBL -----------------------------------------------------------------------------------


def psbl(answers):
    """A PSBL client whose DNS answers come from a dict."""
    asked = []

    async def resolve(name):
        asked.append(name)
        return answers.get(name, [])

    return PsblAnalyzer(PsblClient(MemoryCache(), resolve)), asked


def test_psbl_listing_adds_a_small_signal_only(settings):
    analyzer, _ = psbl({"30.20.10.52.psbl.surriel.com": ["127.0.0.2"]})
    (finding,) = run(analyzer, make_email())
    assert finding.signal == "reputation.ip_spamtrap"
    assert finding.points < settings.thresholds.low


def test_psbl_unlisted_ip_is_asked_once_and_not_flagged():
    analyzer, asked = psbl({})
    assert run(analyzer, make_email()) == []
    assert run(analyzer, make_email()) == []
    assert asked == ["30.20.10.52.psbl.surriel.com"]


def test_psbl_answer_outside_loopback_is_not_a_listing():
    # some internet providers answer every unknown name with their own web page
    analyzer, _ = psbl({"30.20.10.52.psbl.surriel.com": ["198.51.100.7"]})
    (finding,) = run(analyzer, make_email())
    assert finding.unavailable


# --- Settings -------------------------------------------------------------------------------


def names(**intel):
    settings = Settings(intel=intel, secrets=Secrets(_env_file=None))
    return {a.name for a in build_analyzers(settings, Intel(settings))}


def test_lists_are_on_by_default_and_can_be_turned_off():
    assert "blocklists" in names()
    assert "blocklists" not in names(blocklists=False)


def test_psbl_is_off_until_the_user_turns_it_on():
    assert "psbl" not in names()
    assert "psbl" in names(psbl=True)


def test_every_real_source_uses_https_and_states_its_terms():
    for src in SOURCES:
        assert src.url.startswith("https://")
        assert src.terms and src.credit


@respx.mock
def test_doctor_reports_each_list(tmp_path):
    respx.route().respond(503)
    settings = Settings(paths={"lists": tmp_path}, secrets=Secrets(_env_file=None))

    async def go():
        intel = Intel(settings)
        try:
            return await run_checks(intel)
        finally:
            await intel.aclose()

    results = asyncio.run(go())
    assert {r.service for r in results} == {src.name for src in SOURCES}
    assert not any(r.ok for r in results)
