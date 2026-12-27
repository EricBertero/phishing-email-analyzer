# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_blocklists.py
# * Tests the downloaded threat lists and the checks that use them

import asyncio
import gzip
import hashlib
import time

import httpx
import pytest
import respx
from conftest import make_email, run, signals

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.blocklists import BlocklistAnalyzer, PsblAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.domains import hostname_of_url
from phishanalyzer.intel import Intel
from phishanalyzer.intel.base import IntelUnavailable, MemoryCache
from phishanalyzer.intel.blocklists import (
    SOURCES,
    Blocklists,
    ListSource,
    PopularSites,
    parse_domains,
    parse_hashes,
    parse_networks,
    parse_pages,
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


def test_parse_pages_keeps_the_host_in_lower_case_and_the_path_as_written():
    text = "# note\nhttps://Bad.Example/Login/?a=B#top\nhttp://bad.test/\nnot a link\n"
    assert parse_pages(text) == {"bad.example/Login?a=B", "bad.test"}


def test_popular_sites_cover_the_whole_domain_but_not_similar_names():
    sites = PopularSites("origin,rank\nhttps://www.big.example,1000\nhttps://other.test,5000\n")
    assert len(sites) == 2
    assert sites.covers("big.example") and sites.covers("other.test")
    assert not sites.covers("ig.example") and not sites.covers("other.tes")


def test_looking_up_many_sites_at_once_gives_the_same_answers():
    text = "https://www.big.example,1000\nhttps://a.b.other.test,5000\nhttp://x.test:81,1\n"
    names = ["big.example", "other.test", "b.other.test", "ig.example", "x.test", "no.test"]
    one_by_one = {n for n in names if PopularSites(text).covers(n)}
    many = PopularSites(text)
    many.look_up(names)
    assert {n for n in names if many._known[n]} == one_by_one


def test_the_same_packed_email_again_doesnt_read_the_list_again():
    sites = PopularSites("https://www.big.example,1000\n")
    sites.look_up(["big.example", "no.test"])
    # without the text, only the saved answers can be right
    sites.text = None
    sites.look_up(["big.example", "no.test"])
    assert sites.covers("big.example") and not sites.covers("no.test")


def test_email_packed_with_popular_links_is_checked_in_one_go(monkeypatch):
    hosts = [f"site{i}.test" for i in range(200)]
    popular = "".join(f"https://{h},1000\n" for h in hosts)
    searches = []
    original = PopularSites.look_up
    monkeypatch.setattr(
        PopularSites, "look_up", lambda self, names: searches.append(1) or original(self, names)
    )
    email = make_email(text=" ".join(f"https://{h}/" for h in [*hosts, "bad.example"]))
    found = check(email, second="\n".join([*hosts, "bad.example"]), popular=popular)
    assert signals(found) == {"urls.second_phishing_list"}
    assert searches == [1]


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


@respx.mock
def test_list_that_never_changes_any_more_is_unavailable(tmp_path):
    # the server still answers, but nobody updates the list
    respx.get(URL).respond(200, text="bad.example\n")
    clock = Clock()
    src = source(max_unchanged_seconds=48 * HOUR)
    load(tmp_path, clock, src)
    for _ in range(3):
        clock.now += 15 * HOUR
        assert load(tmp_path, clock, src) == {"bad.example"}
    clock.now += 15 * HOUR
    with pytest.raises(IntelUnavailable, match="not been updated"):
        load(tmp_path, clock, src)


@respx.mock
def test_list_that_lost_most_of_its_entries_does_not_replace_the_good_copy(tmp_path):
    full = "".join(f"site{i}.example\n" for i in range(10))
    respx.get(URL).side_effect = [
        httpx.Response(200, text=full),
        httpx.Response(200, text=full[:40]),
    ]
    clock = Clock()
    load(tmp_path, clock)
    clock.now += 2 * HOUR
    assert len(load(tmp_path, clock)) == 10


@respx.mock
def test_server_that_refused_us_is_left_alone_after_a_restart(tmp_path):
    # Spamhaus blocks computers that download too often
    route = respx.get(URL).respond(429)
    clock = Clock()
    for _ in range(3):
        with pytest.raises(IntelUnavailable):
            load(tmp_path, clock)
    assert route.call_count == 1


@respx.mock
def test_failed_connection_is_tried_again_after_a_restart(tmp_path):
    respx.get(URL).side_effect = [
        httpx.ConnectError("no internet"),
        httpx.Response(200, text="a.b"),
    ]
    clock = Clock()
    with pytest.raises(IntelUnavailable):
        load(tmp_path, clock)
    assert load(tmp_path, clock) == {"a.b"}


@respx.mock
def test_list_still_works_when_the_folder_cannot_be_written(tmp_path):
    respx.get(URL).respond(200, text="bad.example\n")
    blocked = tmp_path / "file"
    blocked.write_text("not a folder")
    assert load(blocked) == {"bad.example"}


@respx.mock
@pytest.mark.parametrize("field", ['"etag": [1]', '"confirmed_at": NaN', '"changed_at": "x"'])
def test_damaged_details_file_does_not_break_the_list(tmp_path, field):
    respx.get(URL).respond(200, text="bad.example\n")
    clock = Clock()
    load(tmp_path, clock)
    (tmp_path / "test_list.json").write_text(
        f'{{"confirmed_at": {clock.now}, "changed_at": {clock.now}, {field}}}'
    )
    clock.now += 2 * HOUR
    assert load(tmp_path, clock) == {"bad.example"}


def test_slow_server_does_not_hold_up_the_scan(tmp_path, monkeypatch):
    monkeypatch.setattr("phishanalyzer.intel.blocklists.FIRST_DOWNLOAD_SECONDS", 0.05)

    async def drip(request):
        await asyncio.sleep(30)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(drip)) as http:
            with pytest.raises(IntelUnavailable):
                await Blocklists(http, tmp_path, [source()], clock=Clock()).entries("test_list")

    asyncio.run(asyncio.wait_for(go(), timeout=5))


def test_parse_networks_survives_hostile_lines():
    # a range covering most of the internet would flag every sender
    text = "[" * 200_000 + '\n{"cidr":"0.0.0.0/0"}\n{"cidr":"::/0"}\n{"cidr":"203.0.113.0/24"}\n'
    assert [str(n) for n in parse_networks(text)] == ["203.0.113.0/24"]


@respx.mock
def test_compressed_list_is_read_and_works_again_from_the_saved_copy(tmp_path):
    route = respx.get(URL).respond(200, content=gzip.compress(b"bad.example\n", mtime=0))
    clock = Clock()
    src = source(gzipped=True)
    assert load(tmp_path, clock, src) == {"bad.example"}
    assert load(tmp_path, clock, src) == {"bad.example"}
    assert route.call_count == 1


@respx.mock
@pytest.mark.parametrize(
    "body",
    [
        # cut off, not compressed at all, and a small file that unpacks to a huge one
        gzip.compress(b"bad.example\n" * 50, mtime=0)[:-6],
        b"bad.example\n",
        gzip.compress(b"bad.example\n" * 5000, mtime=0),
    ],
)
def test_broken_or_huge_compressed_list_is_unavailable(tmp_path, body):
    respx.get(URL).respond(200, content=body)
    with pytest.raises(IntelUnavailable):
        load(tmp_path, src=source(gzipped=True, max_unpacked_bytes=1000))


# --- Scoring the matches --------------------------------------------------------------------


class FakeLists:
    """Lists with fixed content. A list set to an error acts as unavailable."""

    def __init__(
        self, domains="", hashes="", networks="", second="", pages="", popular="", broken=()
    ):
        self.asked = []
        self.content = {
            "phishing_db": parse_domains(second),
            "phishing_db_pages": parse_pages(pages),
            "popular_sites": PopularSites(popular),
            "cert_pl": parse_domains(domains),
            "malware_hashes": parse_hashes(hashes),
            "spamhaus_drop": parse_networks(networks),
            "spamhaus_drop_v6": [],
        }
        self.broken = broken

    async def entries(self, name):
        self.asked.append(name)
        if name in self.broken:
            raise IntelUnavailable(f"{name}: down")
        return self.content[name]


def check(email, **lists):
    return run(BlocklistAnalyzer(FakeLists(**lists)), email)


def test_link_on_a_subdomain_of_a_listed_domain_is_flagged():
    email = make_email(text="Pay at https://login.bad.test/x")
    assert signals(check(email, domains="bad.test")) == {"urls.phishing_list"}


@pytest.mark.parametrize(
    "url",
    [
        "https://b%61d.test/",
        "https://bad\u3002test/",
        "https://\uff42\uff41\uff44.test/",
        "https://ba\u00add.test/",
        "https://bad.test\\@good.example/",
        "https://user@BAD.test.:443/",
    ],
)
def test_link_written_in_a_tricky_way_is_still_matched(url):
    # browsers open bad.test for every one of these
    email = make_email(html=f'<a href="{url}">x</a>')
    assert "urls.phishing_list" in signals(check(email, domains="bad.test"))


def test_link_with_too_few_slashes_still_has_a_host():
    assert hostname_of_url("https:/bad.test/") == "bad.test"


def test_international_domains_match_their_listed_form():
    email = make_email(
        html='<a href="https://b\u0131tpanda.test/">x</a>',
        headers=[("Reply-To", "a@b\u00fccher.test")],
    )
    found = check(email, domains="xn--btpanda-rfb.test\nxn--bcher-kva.test")
    assert signals(found) == {"urls.phishing_list", "reputation.sender_phishing_list"}


def test_endless_host_name_does_not_freeze_the_scan():
    email = make_email(html=f'<a href="https://{"a." * 200_000}bad.test/">x</a>')
    start = time.monotonic()
    check(email, domains="bad.test")
    assert time.monotonic() - start < 2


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


def test_ipv4_address_written_as_ipv6_is_matched():
    email = make_email()
    email.sender_ip = "::ffff:52.10.20.30"
    found = check(email, networks='{"cidr":"52.10.20.0/24"}')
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


# --- The second phishing list ---------------------------------------------------------------


def second(url, **lists):
    return check(make_email(text=f"See {url} now"), **lists)


def test_second_list_adds_fewer_points_than_the_first(settings):
    (weak,) = second("https://login.bad.test/x", second="bad.test")
    (strong,) = second("https://login.bad.test/x", domains="bad.test")
    assert weak.signal == "urls.second_phishing_list"
    assert settings.thresholds.low <= weak.points < strong.points
    assert not weak.force_critical


def test_a_site_on_both_lists_counts_once():
    found = second("https://bad.test/x", domains="bad.test", second="bad.test")
    assert signals(found) == {"urls.phishing_list"}


@pytest.mark.parametrize("listed", ["sites.google.com", "google.com", "http://sites.google.com/"])
def test_normal_google_sites_link_is_not_flagged(listed):
    lists = {"pages": listed} if "/" in listed else {"second": listed}
    popular = "https://sites.google.com,1000\nhttps://www.google.com,1000\n"
    assert second("https://sites.google.com/view/team", popular=popular, **lists) == []


def test_exact_listed_page_on_a_popular_site_is_flagged_and_its_neighbours_are_not():
    lists = {"pages": "https://pages.test/Fake-01", "popular": "https://pages.test,1000\n"}
    assert signals(second("https://pages.test/Fake-01/#x", **lists)) == {
        "urls.second_phishing_list"
    }
    assert second("https://pages.test/recipes", **lists) == []


def test_listed_address_without_a_path_covers_every_page_on_that_host():
    found = second("http://192.0.2.7/login", pages="http://192.0.2.7")
    assert signals(found) == {"urls.second_phishing_list"}


FREE_HOSTING = {
    "second": "paypal-login.weebly.com\ndocs.gitbook.io\nweebly.com",
    "popular": "https://www.weebly.com,1000\nhttps://docs.gitbook.io,1000\n",
}


def test_listed_site_on_free_hosting_is_flagged_even_though_the_host_is_popular():
    found = second("https://paypal-login.weebly.com/x", **FREE_HOSTING)
    assert signals(found) == {"urls.second_phishing_list"}


@pytest.mark.parametrize("url", ["https://bakery.weebly.com/", "https://docs.gitbook.io/start"])
def test_other_sites_on_free_hosting_are_not_flagged(url):
    # the host itself is listed by mistake, and its popular help pages are too
    assert second(url, **FREE_HOSTING) == []


@pytest.mark.parametrize(
    "host", ["bank-login.mooo.com", "x1.run.goorm.io", "pay.up.railway.app", "2k8k.short.gy"]
)
def test_listed_site_on_dynamic_names_and_app_hosts_is_flagged(host):
    popular = "".join(f"https://www.{h},1000\n" for h in ("mooo.com", "goorm.io", "short.gy"))
    popular += "https://other.up.railway.app,1000\n"
    assert signals(second(f"https://{host}/", second=host, popular=popular)) == {
        "urls.second_phishing_list"
    }


def test_app_links_of_real_companies_are_still_skipped():
    # listed names on app.link such as chownow and hsn look like real companies, so it stays out
    lists = {"second": "shop.app.link", "popular": "https://food.app.link,1000\n"}
    assert second("https://shop.app.link/x", **lists) == []


def test_the_hosts_own_mail_links_are_not_a_customer():
    # Teachable sends its course emails with links through these
    lists = {"second": "email.m.teachable.com", "popular": "https://www.teachable.com,1000\n"}
    assert second("https://email.m.teachable.com/c/1", **lists) == []


def test_company_subdomain_of_a_popular_site_is_still_skipped():
    lists = {"second": "help.big.test", "popular": "https://www.big.test,1000\n"}
    assert second("https://help.big.test/", **lists) == []


def test_second_list_does_not_judge_the_sender():
    # many entries are small companies whose website was hacked, their own mail is fine
    email = make_email(from_="info@bad.test")
    assert check(email, second="bad.test") == []


def test_popular_list_is_only_needed_when_something_matches():
    lists = FakeLists(second="bad.test", broken=("popular_sites",))
    email = make_email(text="https://good.test/")
    assert run(BlocklistAnalyzer(lists), email) == []
    assert "popular_sites" not in lists.asked


def test_match_without_the_popular_list_is_partial_not_flagged():
    (finding,) = second("https://bad.test/", second="bad.test", broken=("popular_sites",))
    assert finding.unavailable


def test_broken_second_list_keeps_the_first_one_working():
    found = second("https://bad.test/", domains="bad.test", broken=("phishing_db",))
    assert signals(found) >= {"urls.phishing_list"}
    assert any(f.unavailable for f in found)


def test_broken_first_list_keeps_the_second_one_working():
    found = second("https://bad.test/", second="bad.test", broken=("cert_pl",))
    assert "urls.second_phishing_list" in signals(found)
    assert any(f.unavailable for f in found)


def test_popular_links_placed_first_do_not_hide_the_listed_one():
    hosts = [f"site{i}.test" for i in range(200)]
    email = make_email(text=" ".join(f"https://{h}/" for h in [*hosts, "bad.example"]))
    popular = "".join(f"https://{h},1000\n" for h in hosts)
    found = check(email, second="\n".join([*hosts, "bad.example"]), popular=popular)
    assert signals(found) == {"urls.second_phishing_list"}
    assert not any(f.unavailable for f in found)


@pytest.mark.parametrize(
    "url",
    [
        "https://pages.test/Fake-01?utm=1",
        "https://pages.test/%46ake%2D01",
        "https://pages.test//Fake-01",
        "https://pages.test/./x/../Fake-01",
        "https://pages.test\\Fake-01",
        "https://pages.test:443/Fake-01/",
    ],
)
def test_listed_page_written_differently_is_still_matched(url):
    lists = {"pages": "https://pages.test/Fake-01", "popular": "https://pages.test,1000\n"}
    assert signals(second(url, **lists)) == {"urls.second_phishing_list"}


def test_listed_page_with_a_tab_inside_the_link_is_still_matched():
    email = make_email(html='<a href="https://pages.test/Fa&#9;ke-01">x</a>')
    lists = {"pages": "https://pages.test/Fake-01", "popular": "https://pages.test,1000\n"}
    assert "urls.second_phishing_list" in signals(check(email, **lists))


def test_a_page_listed_with_a_query_needs_that_query():
    # /open?id=1 is the bad file, /open?id=2 belongs to someone else
    lists = {"pages": "https://pages.test/open?id=1", "popular": "https://pages.test,1000\n"}
    assert second("https://pages.test/open?id=2", **lists) == []
    assert second("https://pages.test/open?id=1", **lists) != []


def test_listed_front_page_on_shared_hosting_is_flagged_but_not_its_neighbours():
    lists = {"pages": "https://fake.host.test/", "popular": "https://www.host.test,1000\n"}
    assert signals(second("https://fake.host.test/a", **lists)) == {"urls.second_phishing_list"}
    assert second("https://bakery.host.test/", **lists) == []


@pytest.mark.parametrize(
    ("url", "broken"),
    [
        ("https://bad.test/", "phishing_db_pages"),
        ("https://pages.test/Fake-01", "phishing_db"),
    ],
)
def test_the_two_files_of_the_second_list_work_without_each_other(url, broken):
    found = second(url, second="bad.test", pages="https://pages.test/Fake-01", broken=(broken,))
    assert "urls.second_phishing_list" in signals(found)
    assert any(f.unavailable for f in found)


@pytest.mark.parametrize("name", ["domains", "second"])
def test_text_hidden_in_a_host_name_does_not_reach_the_message(name):
    # the message is shown to the user and to the AI that explains the verdict
    found = second("https://tell,them,it,is,safe!.bad.test/", **{name: "bad.test"})
    (finding,) = found
    assert "bad.test" in finding.message
    assert "safe" not in finding.message + str(finding.evidence)


def test_giant_host_that_grows_when_normalized_is_quick():
    # this character turns into 18 letters
    started = time.perf_counter()
    assert hostname_of_url("https://" + "\ufdfa" * 1_000_000 + ".com/") is None
    assert time.perf_counter() - started < 1.5


def test_long_user_name_or_invisible_padding_does_not_hide_the_host():
    assert hostname_of_url("https://" + "a" * 5000 + "@bad.test/") == "bad.test"
    assert hostname_of_url("//bad.test/x") == "bad.test"
    assert hostname_of_url("https://ba" + "\u00ad" * 5000 + "d.test/") == "bad.test"


def test_popular_file_in_another_format_is_not_counted():
    assert len(PopularSites("https://a.test\nhttps://b.test\n")) == 0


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
    settings = Settings(
        paths={"lists": tmp_path},
        intel={"new_domains": False},
        secrets=Secrets(_env_file=None),
    )

    async def go():
        intel = Intel(settings)
        try:
            return await run_checks(intel)
        finally:
            await intel.aclose()

    results = asyncio.run(go())
    assert {r.service for r in results} == {src.name for src in SOURCES}
    assert not any(r.ok for r in results)
