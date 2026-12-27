"""
Code Created by: Eric Bertero

2026-12-27
* test_link_brands.py
* Checks that links imitating a known company are found, and that honest ones aren't
"""

import time

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.headers import HeaderAnalyzer
from phishanalyzer.analyzers.link_brands import LinkBrandAnalyzer, imitated
from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.intel.base import IntelUnavailable
from phishanalyzer.intel.blocklists import PopularSites


class Lists:
    """Only has the list of popular sites, or is broken when that's None."""

    def __init__(self, popular=""):
        self.popular = popular

    async def entries(self, name):
        if self.popular is None:
            raise IntelUnavailable("popular_sites: down")
        return PopularSites(self.popular)


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        # the company's whole address inside another one
        ("www.paypal.com.account.bad.example", "paypal"),
        ("paypal-com.example", "paypal"),
        ("usps.com-trackxur.example", "usps"),
        ("www.amazon.co.uk-prime.example", "amazon"),
        # its name plus the words scammers add
        ("netflix-verification.example", "netflix"),
        ("whatsapp-verify.example", "whatsapp"),
        ("office-login.example", "microsoft"),
        ("usps-redelivery.example", "usps"),
        ("dhl-tracking-2026.example", "dhl"),
        ("booking-confirm322.example", "booking.com"),
        ("docusign-share.pages.dev", "docusign"),
        ("spotify.account.bad.example", "spotify"),
        # one letter off
        ("rnicrosoft.example", "microsoft"),
        ("paypa1-login.example", "paypal"),
        ("0ffice-login.example", "microsoft"),
        ("mlcrosoft.example", "microsoft"),
        ("netfiix-payment.example", "netflix"),
        ("xn--pypal-4ve.example", "paypal"),
        ("appleid-verify.example", "apple"),
        ("apple-id-locked.example", "apple"),
        ("amazonprime-renewal.example", "amazon"),
        ("poste-italiane-verifica.example", "poste italiane"),
        ("ups-package-reschedule.example", "ups"),
        ("netfliix.azurewebsites.net", "netflix"),
        # the exact name with an unknown ending
        ("metamask.example", "metamask"),
    ],
)
def test_link_that_imitates_a_company(host, brand):
    found = imitated(host)
    assert (found and found[0]) == brand


@pytest.mark.parametrize(
    "host",
    [
        "www.paypal.com",
        "www.amazon.co.jp",
        "scholar.google.com.hk",
        "www.walmart.ca",
        # a normal word that is also a company
        "office-hours.example",
        "booking.hotel.example",
        "start-ups.example",
        "chase.example",
        "public-ledger.example",
        "e-office.example",
        "www-paypal-com.translate.goog",
        "www.costo.example",
        "goggle.example",
        "bookings.example",
        "pay.paypay.example",
        "paypal.me",
        "a..example",
        # a page about a company on somebody's own site
        "linkedin.example.org",
        "192.0.2.1",
        "example",
        "",
    ],
)
def test_honest_link_is_left_alone(host):
    assert imitated(host) is None


def link(url, lists=None, **kwargs):
    return run(LinkBrandAnalyzer(lists), make_email(text=f"Open {url} now", **kwargs))


def test_finding_names_the_site_and_the_company():
    (finding,) = link("https://paypal.com.bad.example/a", Lists())
    assert finding.signal == "urls.imitates_brand" and finding.points == 40
    assert finding.evidence["host"] == "paypal.com.bad.example"


def test_popular_site_is_not_a_fake():
    popular = "https://www.barclays-arena.example,1000\nhttps://www.weebly.com,1000\n"
    assert link("https://www.barclays-arena.example/", Lists(popular)) == []
    # Weebly is popular, but this page on it belongs to one customer
    fake = link("https://paypal-login.weebly.com/", Lists(popular))
    assert signals(fake) == {"urls.imitates_brand"}


def test_without_the_list_only_clear_fakes_count():
    # metamask.example could be a real site of the company, so only the list can tell
    assert link("https://metamask.example/") == []
    assert signals(link("https://metamask-login.example/")) == {"urls.imitates_brand"}
    found = link("https://metamask.example/", Lists(None))
    assert [f.unavailable for f in found] == [True]


def test_fake_sender_domain_is_not_counted_twice():
    sender = "help@paypal-login.example"
    assert link("https://paypal-login.example/", from_=sender) == []
    assert link("https://paypal.com.login.example/", from_="help@login.example") != []


def test_fake_page_on_the_senders_own_domain_counts():
    # the scammer sends from the site that has the fake page
    assert signals(link("https://paypal-login.bad.example/", from_="a@bad.example"))


def test_decoy_link_doesnt_switch_the_check_off():
    text = "https://a..example/ https://paypal.com.bad.example/"
    assert signals(run(LinkBrandAnalyzer(), make_email(text=text))) == {"urls.imitates_brand"}


@pytest.mark.parametrize(
    "host",
    [
        "paypal-integration.azurewebsites.net",
        "shopify-app.herokuapp.com",
        "spotify-playlist-maker.netlify.app",
        "whatsapp-business-api.github.io",
        "linkedin-tips.example",
        "dropbox-alternative.example",
        "quickbooks-help.accounting.example",
    ],
)
def test_app_or_guide_about_a_company_is_only_a_weak_sign(host):
    email = make_email(text=f"https://{host}/")
    found = [*run(LinkBrandAnalyzer(), email), *run(UrlAnalyzer(), email)]
    # 20 points would be a Low, 40 a warning
    assert sum(f.points for f in found) < 30


def test_link_inside_a_redirect_counts_too():
    url = "https://www.google.com/url?q=https%3A%2F%2Fpaypal-login.example%2F"
    assert signals(link(url)) == {"urls.imitates_brand"}


@pytest.mark.parametrize(
    ("name", "domain"),
    [("Walmart Canada", "walmart.ca"), ("Amazon", "amazon.co.jp"), ("eBay", "ebay.ie")],
)
def test_real_country_site_can_send_mail(name, domain):
    email = make_email(from_=f"{name} <news@mail.{domain}>")
    assert signals(run(HeaderAnalyzer(), email)) == set()


@pytest.mark.parametrize(
    "ending",
    [
        "#me@company.example",
        "#ME%40company.example",
        # me@company.example in base64
        "#bWVAY29tcGFueS5leGFtcGxl",
        "#/bWVAY29tcGFueS5leGFtcGxl",
        "#/login/bWVAY29tcGFueS5leGFtcGxl",
    ],
)
def test_link_that_already_knows_the_reader(ending):
    email = make_email(text=f"https://bad.example/a{ending}", to="Me <me@company.example>")
    assert "urls.knows_reader" in signals(run(UrlAnalyzer(), email))


@pytest.mark.parametrize(
    "url",
    [
        # newsletters do this all the time
        "https://news.example/unsubscribe?email=me@company.example",
        "https://news.example/a#section-2",
        # invitations and password resets, also from another company
        "https://app.tool.example/#/invite/me@company.example",
        "https://app.tool.example/#/reset?email=me@company.example",
        # the sender's own site
        "https://app.shop.example/#me@company.example",
    ],
)
def test_normal_link_with_an_address_is_fine(url):
    email = make_email(text=url, to="me@company.example", from_="hi@shop.example")
    assert "urls.knows_reader" not in signals(run(UrlAnalyzer(), email))


def test_free_blogs_of_every_country_and_risky_endings():
    found = run(UrlAnalyzer(), make_email(text="https://a.blogspot.hr/ https://b.blogspot.com.tr/"))
    assert found[0].evidence["hosts"] == ["a.blogspot.hr", "b.blogspot.com.tr"]
    found = run(UrlAnalyzer(), make_email(text="https://parcel.qpon/"))
    assert signals(found) == {"urls.suspicious_tld"}


def test_thousands_of_links_stay_fast():
    text = " ".join(f"https://a{i}.paypa.b{i}.example/#{'aGVsbG8' * 200}" for i in range(5000))
    email = make_email(text=text)
    start = time.perf_counter()
    run(LinkBrandAnalyzer(Lists()), email)
    run(UrlAnalyzer(), email)
    assert time.perf_counter() - start < 10
