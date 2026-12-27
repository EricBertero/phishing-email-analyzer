"""Code Created by: Eric Bertero

2026-12-27
* test_kinds.py
* Tests for the "likely spam or phishing" answer and for the check that finds junk adverts.
"""

import json

import pytest
from conftest import build_eml, make_email, run, signals
from typer.testing import CliRunner

from phishanalyzer.analyzers.adverts import AdvertAnalyzer
from phishanalyzer.cli import app
from phishanalyzer.models import Finding, Kind, Level, Severity, Verdict
from phishanalyzer.scoring import score_findings

adverts = AdvertAnalyzer()


def verdict(level: Level, **points: int) -> Verdict:
    # "fraud__small_fee=20" makes a finding called fraud.small_fee with 20 points
    findings = [
        Finding(signal=k.replace("__", ".", 1), points=v, severity=Severity.LOW, message="x")
        for k, v in points.items()
    ]
    return Verdict(score=sum(points.values()), level=level, findings=findings)


@pytest.mark.parametrize(
    ("result", "kind"),
    [
        (verdict(Level.HIGH, fraud__small_fee=20, auth__dmarc_fail=30), Kind.PHISHING),
        (verdict(Level.SUSPICIOUS, spam__advert=15, spam__filter_flagged=25), Kind.SPAM),
        # one clear trick wins over any number of adverts
        (verdict(Level.HIGH, spam__advert=60, content__credential_request=25), Kind.PHISHING),
        (verdict(Level.SUSPICIOUS, urls__shortener=10, urls__domain_new=30), Kind.UNSURE),
        (verdict(Level.LOW, spam__advert=15, history__first_time_sender=5), Kind.SPAM),
        # Low means "probably fine", so it never says phishing
        (verdict(Level.LOW, fraud__small_fee=20), None),
        (verdict(Level.CLEAN, spam__advert=15), None),
    ],
)
def test_kind(result, kind):
    assert result.kind == kind


def test_advert_words_do_not_hide_phishing(verdict_of):
    result = verdict_of(
        make_email(
            text="Your account will be suspended within 24 hours. Verify your password now to keep "
            "access. Free spins at our online casino. Lose weight. SEO services. Click here, "
            "unsubscribe. You have won a prize of $1,000,000! Claim your prize now."
        )
    )
    assert result.level.rank >= Level.SUSPICIOUS.rank
    assert result.kind == Kind.PHISHING


def test_an_advert_alone_never_warns_and_never_makes_it_worse(settings):
    advert = Finding(signal="spam.advert", points=20, severity=Severity.LOW, message="x")
    other = Finding(signal="content.urgency", points=30, severity=Severity.LOW, message="x")
    assert score_findings([advert, other], settings).level == Level.LOW
    other.points = 50
    assert score_findings([advert, other], settings).score == 50


def test_reasons_are_the_signals_behind_the_answer():
    result = verdict(Level.HIGH, urls__shortener=10, fraud__small_fee=20, auth__dmarc_fail=30)
    assert result.kind_reasons == ["auth.dmarc_fail", "fraud.small_fee"]


def test_a_check_that_could_not_run_proves_nothing():
    result = verdict(Level.SUSPICIOUS, spam__rspamd=30)
    result.findings[0].unavailable = True
    assert result.kind == Kind.UNSURE


@pytest.mark.parametrize(
    "text",
    [
        "Hi, I came across your website and it isn't ranking. We offer SEO services. "
        "Would you be interested in a free audit?",
        "Lose 20 pounds in a month, no diet needed. Order now, free shipping!",
        "Get your casino bonus today. Click here to play.",
        "Refinance today at the lowest rates. Bad credit is fine. Free quote.",
        "Bonjour, nous proposons un audit gratuit de votre referencement naturel.",
        "Hola, posicionamiento web en primera pagina de Google. Presupuesto sin compromiso.",
        "Guten Tag, Suchmaschinenoptimierung fuer Ihre Firma. Kostenlose Beratung.",
        "Buongiorno, posizionamento SEO sulla prima pagina di Google. Preventivo gratuito.",
    ],
)
def test_adverts_are_found(text):
    assert signals(run(adverts, make_email(text=text))) == {"spam.advert"}


@pytest.mark.parametrize(
    "text",
    [
        "Can we move our call to 3 pm? I'll bring the SEO report.",
        "You get this because you are on the project mailing list. Unsubscribe here for free.",
        "The bank said our mortgage rate changes in May. Talk tonight?",
        "This week at the shop: 20% off all paint. Unsubscribe at the bottom of this page.",
    ],
)
def test_normal_mail_is_not_an_advert(text):
    assert signals(run(adverts, make_email(text=text))) == set()


def test_an_old_email_being_quoted_is_not_an_advert():
    text = "Please block this sender.\n\n> We offer SEO services, order now, free quote."
    assert signals(run(adverts, make_email(text=text))) == set()


def test_prize_scam_with_advert_words_is_not_spam(verdict_of):
    text = (
        "You have won a prize of $1,000,000! Claim your prize now. Please make a wire transfer of "
        "the $500 fee. https://bit.ly/abc Buy now, limited time, 50% off, free shipping. SEO "
        "services, discount, wholesale."
    )
    headers = [("Reply-To", "claims@prize-office.example")]
    result = verdict_of(make_email(text=text, headers=headers, authenticated=False))
    assert result.kind != Kind.SPAM


def test_advert_from_a_badly_set_up_sender_is_not_phishing():
    result = verdict(Level.SUSPICIOUS, spam__advert=20, auth__dmarc_fail=30)
    assert result.kind == Kind.UNSURE


def test_scan_eml_says_what_it_is(tmp_path):
    file = tmp_path / "mail.eml"
    file.write_bytes(
        build_eml(text="Our bank details have changed, please pay the invoice to our new IBAN.")
    )
    result = CliRunner().invoke(app, ["scan-eml", str(file), "--offline"])
    assert "likely phishing" in result.output
    as_json = CliRunner().invoke(app, ["scan-eml", str(file), "--offline", "--json"])
    assert json.loads(as_json.stdout)[0]["kind"] == "phishing"
