"""Code Created by: Eric Bertero

2026-12-29
* test_asks.py
* Checks the two small signs that back up the word model: what an email asks for, and senders that
  never say who they are.
"""


import pytest
from conftest import make_email, run

from phishanalyzer.analyzers.asks import AskAnalyzer, asked_for
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.models import Finding, Level, Severity
from phishanalyzer.scoring import score_findings


def finding(signal: str, points: int) -> Finding:
    return Finding(signal=signal, points=points, severity=Severity.LOW, message="x")


def score(*findings: tuple[str, int]):
    settings = Settings(secrets=Secrets(_env_file=None))
    return score_findings([finding(*f) for f in findings], settings)


GUESS = ("wording.like_phishing", 25)
ASK = ("content.asks_something", 15)


# ------------------------------------------------------------------ what it asks for
@pytest.mark.parametrize(
    ("text", "what"),
    [
        ("Please transfer 240.00 before Friday.", "pay"),
        ("Compra quattro buoni regalo e mandami i codici.", "send"),
        ("Could you send me the login you use?", "send"),
        ("Virez 89 euros sur le compte de l'avis.", "pay"),
        ("Verifique que es el propietario.", "sign in"),
        ("Bitte melden Sie sich mit Ihren Firmendaten an.", "sign in"),
        ("Install the support tool today.", "open"),
        ("Keep this between us and reply by email only.", "keep"),
    ],
)
def test_requests_in_five_languages(text, what):
    assert asked_for(make_email(subject="Hello", text=text)).startswith(what)


@pytest.mark.parametrize(
    "text",
    [
        "The meeting moved to Tuesday at ten. See you there.",
        "Merci pour les photos, elles sont superbes.",
        # what somebody else wrote earlier isn't this sender's request
        "Sounds good, see you then.\n\n> Please transfer 240.00 before Friday.",
    ],
)
def test_nothing_asked(text):
    assert asked_for(make_email(subject="Hello", text=text)) is None


def test_the_request_is_not_saved():
    email = make_email(subject="Hello", text="Send me the code 4471 and the password Hunter2.")
    [found] = run(AskAnalyzer(), email)
    assert "4471" not in str(found) and "Hunter2" not in str(found)


# ------------------------------------------------------------------ how it counts
def test_a_request_alone_is_worth_nothing():
    # every bill asks for money
    verdict = score(ASK)
    assert (verdict.score, verdict.findings) == (0, [])
    assert score(ASK, ("content.urgency", 8)).score == 8


def test_a_request_backs_up_the_word_model():
    assert score(GUESS).level is Level.LOW
    assert score(GUESS, ASK).level is Level.SUSPICIOUS
    # an unknown sender with an unclear address has as many points, but proves nothing
    strangers = (("history.first_time_sender", 5), ("headers.unclear_sender", 10))
    assert score(GUESS, ASK, *strangers).level is Level.SUSPICIOUS
    # being half sure isn't enough
    assert score(("wording.like_phishing", 15), ASK).score == 30


def test_a_request_adds_nothing_to_a_better_sign():
    verdict = score(GUESS, ASK, ("fraud.mail_login", 20))
    assert verdict.score == 45
    assert "content.asks_something" not in [f.signal for f in verdict.findings]
