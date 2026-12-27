"""
Code Created by: Eric Bertero

2026-12-27
* test_wrapped_links.py
* Checks that a link hidden inside another link is found, however it's packed
"""

import asyncio
import time

import pytest
from conftest import make_email

from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.domains import hostname_of_url
from phishanalyzer.parsing.wrappers import inner_links, unwrap

BAD = "https://login.bad.example/a?b=1"
PACKED = "https%3A%2F%2Flogin.bad.example%2Fa%3Fb%3D1"


@pytest.mark.parametrize(
    "link",
    [
        f"https://eur01.safelinks.protection.outlook.com/?url={PACKED}&data=05%7C02&reserved=0",
        f"https://nam12.safelinks.protection.outlook.com/ap/w-59584e83/?url={PACKED}&data=x",
        f"https://urldefense.proofpoint.com/v1/url?u={PACKED}&k=abc",
        "https://urldefense.proofpoint.com/v2/url?u=https-3A__login.bad.example_a-3Fb-3D1&d=x&c=y",
        # version 3 swaps some characters for a * and keeps them at the end, here "?" and "="
        "https://urldefense.com/v3/__https://login.bad.example/a*b*1__;Pz0!!abc!def$",
        f"https://secure-web.cisco.com/1abc/{PACKED}",
        f"https://linkprotect.cudasvc.com/url?a={PACKED}&c=E,1,x",
    ],
)
def test_link_rewritten_by_a_security_product_is_read_as_the_original(link):
    assert unwrap(link) == BAD
    email = make_email(html=f'<a href="{link.replace("&", "&amp;")}">Open</a>')
    assert [u.url for u in email.urls] == [BAD]


def test_proofpoint_runs_of_changed_characters():
    # **B means the next 3 characters were changed together
    link = "https://urldefense.com/v3/__https://bad.example/**Bx__;Pz89!!abc!def$"
    assert unwrap(link) == "https://bad.example/??=x"


@pytest.mark.parametrize(
    "link",
    [
        # only looks like the security product
        f"https://safelinks.protection.outlook.com.bad.example/?url={PACKED}",
        f"https://xsafelinks.protection.outlook.com/?url={PACKED}",
        # nothing usable inside
        "https://eur01.safelinks.protection.outlook.com/?data=1",
        "https://eur01.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)",
        "https://urldefense.com/v3/__nothing",
        "https://urldefense.com/v3/__https://bad.example/*__;%%%!!abc",
    ],
)
def test_other_links_stay_as_they_are(link):
    assert unwrap(link) == link


@pytest.mark.parametrize(
    "link",
    [
        f"https://www.google.com/url?q={PACKED}&sa=D",
        "https://www.google.com/amp/s/login.bad.example/a",
        "https://login-bad-example.translate.goog/a?_x_tr_sl=auto",
        f"https://shop.test/redirect?next={PACKED}",
        f"https://shop.test/redirect?next={PACKED.replace('%', '%25')}",
        "https://shop.test/go?to=//login.bad.example/a",
        "https://shop.test/go?to=https:%5C%5Clogin.bad.example",
        # "https://login.bad.example/a" in base64, the way Bing does it
        "https://www.bing.com/ck/a?!&&p=1&u=a1aHR0cHM6Ly9sb2dpbi5iYWQuZXhhbXBsZS9h&ntb=1",
        "https://shop.test/#aHR0cHM6Ly9sb2dpbi5iYWQuZXhhbXBsZS9h",
    ],
)
def test_link_inside_a_normal_link_is_found(link):
    assert "login.bad.example" in [hostname_of_url(u) for u in inner_links(link)]
    email = make_email(text=f"Open {link} now")
    assert [u.source for u in email.urls if hostname_of_url(u.url) == "login.bad.example"] == [
        "inside"
    ]
    # the outer link is still checked too
    assert email.urls[0].source == "text"


def test_decoys_dont_push_out_the_real_one():
    decoys = "&".join(f"x{i}=https://d{i}.test/" for i in range(15))
    link = f"https://www.google.com/url?{decoys}&q={PACKED}"
    assert "login.bad.example" in [hostname_of_url(u) for u in inner_links(link)]


def test_plain_link_has_nothing_inside():
    assert inner_links("https://shop.test/a/b?c=d#e") == []
    # the site's own page isn't a second place to check
    assert inner_links("https://shop.test/login?next=https%3A%2F%2Fshop.test%2Fhome") == []


def test_hidden_link_gets_the_same_checks_as_a_visible_one():
    email = make_email(text="https://www.google.com/url?q=http%3A%2F%2F192.0.2.7%2Flogin")
    found = asyncio.run(UrlAnalyzer().analyze(email))
    assert "urls.ip_address" in {f.signal for f in found}


def test_safe_links_dont_look_like_a_lie_about_the_address():
    # Microsoft changes the link but not its text
    link = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fshop.example%2F"
    email = make_email(html=f'<a href="{link}">www.shop.example</a>')
    found = asyncio.run(UrlAnalyzer().analyze(email))
    assert "urls.text_mismatch" not in {f.signal for f in found}


def test_giant_or_deeply_packed_links_stay_fast():
    deep = "https://bad.example/"
    for _ in range(12):
        deep = "https://a.test/?u=" + deep.replace("%", "%25").replace(":", "%3A")[:20000]
    many = " ".join(
        f"https://s{i}.test/?" + "&".join(f"u=https://b{i}-{j}.test/" for j in range(50))
        for i in range(500)
    )
    start = time.perf_counter()
    inner_links(deep)
    inner_links("https://a.test/?" + "https:/" * 50_000)
    inner_links("https://a.test/?" + "aHR0c" * 50_000)
    email = make_email(text=many)
    assert time.perf_counter() - start < 5
    # an email can't make the other checks look at thousands of extra links
    assert sum(u.source == "inside" for u in email.urls) <= 1_000
