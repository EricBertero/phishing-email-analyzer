import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.urls import UrlAnalyzer
from phishanalyzer.models import Url

urls = UrlAnalyzer()


def html_link(href: str, text: str) -> str:
    return f'<p><a href="{href}">{text}</a></p>'


def test_text_mismatch():
    email = make_email(html=html_link("https://evil.example/x", "https://www.paypal.com/signin"))
    assert "urls.text_mismatch" in signals(run(urls, email))


def test_matching_text_is_fine():
    email = make_email(html=html_link("https://www.paypal.com/x", "paypal.com"))
    assert "urls.text_mismatch" not in signals(run(urls, email))


def test_senders_own_click_tracker_is_fine():
    email = make_email(
        from_="Microsoft <news@microsoft.com>",
        html=html_link("https://t.customermail.microsoft.com/r/?id=1", "https://aka.ms/win"),
    )
    assert "urls.text_mismatch" not in signals(run(urls, email))


def test_plain_words_as_anchor_text_are_not_mismatches():
    email = make_email(html=html_link("https://evil.example/x", "Click here"))
    assert "urls.text_mismatch" not in signals(run(urls, email))


@pytest.mark.parametrize(
    ("href", "signal"),
    [
        ("http://185.12.4.9/login", "urls.ip_address"),
        ("https://bit.ly/3Q9pATZ", "urls.shortener"),
        ("https://storage.googleapis.com/bucket/page.html#x", "urls.abused_hosting"),
        ("https://my-login.web.app/", "urls.abused_hosting"),
        ("https://xn--pypal-4ve.com/", "urls.punycode"),
        ("https://www.paypal.com@evil.example/", "urls.userinfo"),
    ],
)
def test_host_checks(href, signal):
    assert signal in signals(run(urls, make_email(html=html_link(href, "open"))))


def test_normal_links_score_nothing():
    email = make_email(
        html=html_link("https://www.example.com/news", "Read more")
        + html_link("https://example.com/unsubscribe", "Unsubscribe")
    )
    assert signals(run(urls, email)) == set()


@pytest.mark.parametrize(
    ("link", "bad"),
    [
        ("https://paypa\u0131.com/", True),  # an i without its dot
        ("https://\u0251pple.com/", True),  # a phonetic a
        ("https://p\u00e1ypal.com/", True),
        ("https://caf\u00e9.example/", False),
        ("https://m\u00fcnchen.example/", False),
        ("https://paypa\u019a.com/", True),  # an l with a bar
        ("https://\u1d18aypal.com/", True),  # a small capital p
        ("https://az\u0259rbaycan.example/", False),  # a normal letter in Azerbaijan
        # an English word next to a Russian one, which is normal, and a mix inside one word
        ("https://it-\u043a\u043e\u043c\u043f\u0430\u043d\u0438\u044f.example/", False),
        ("https://my-p\u0430ypal.example/", True),
    ],
)
def test_letters_that_imitate_a_brand(link, bad):
    html = f'<a href="{link}">x</a>'
    assert ("urls.punycode" in signals(run(UrlAnalyzer(), make_email(html=html)))) is bad


def test_a_broken_address_does_not_stop_the_link_checks():
    email = make_email(html='<a href="http://192.0.2.1/">x</a>')
    email.urls.append(Url(url="https://evil.example\\[x", source="qr"))
    assert "urls.ip_address" in signals(run(UrlAnalyzer(), email))


@pytest.mark.parametrize("trick", ["paypal.com[", "paypal.com\u2100", "paypal.com]"])
def test_odd_characters_before_the_at_sign(trick):
    # the browser throws away everything before the @
    html = f'<a href="https://{trick}@192.0.2.1/">x</a>'
    hits = signals(run(UrlAnalyzer(), make_email(html=html)))
    assert {"urls.ip_address", "urls.userinfo"} <= hits


def test_every_copy_of_a_link_has_its_text_checked():
    html = '<a href="https://bad.example/"></a><a href="https://bad.example/">bad.example</a>'
    html += '<a href="https://bad.example/">www.paypal.com</a>'
    assert "urls.text_mismatch" in signals(run(UrlAnalyzer(), make_email(html=html)))
