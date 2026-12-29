"""Code Created by: Eric Bertero

2026-12-27
* test_wording.py
* Tests for the word model that compares an email's wording with phishing and normal mail.
"""

import json
import time

import pytest
from conftest import make_email, run

from phishanalyzer.analyzers import wording
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.kinds import kind_of
from phishanalyzer.models import Kind, Level
from phishanalyzer.results import SERIOUS_POINTS, result_of
from phishanalyzer.scoring import score_findings

LENA = "Lena <lena@greenacre.example>"
SCAM = (
    "Your mailbox password expires today. Confirm your account now to keep your access: "
    "https://pages.other.example/a"
)
NORMAL = "Hi Tom, thanks for lunch yesterday. See you at the meeting on Thursday, Lena"


def found(text, **more):
    return run(wording.WordingAnalyzer(), make_email(text=text, from_=LENA, **more))


def test_phishing_words_get_points_and_normal_ones_do_not():
    assert [f.signal for f in found(SCAM)] == ["wording.like_phishing"]
    assert found(NORMAL) == []


def test_it_can_not_cause_a_warning_by_itself():
    settings = Settings(secrets=Secrets(_env_file=None))
    most = max(points for _, points in wording.STEPS)
    # 5 more points for a sender who never wrote before
    assert most + 5 < settings.thresholds.suspicious
    finding = found(SCAM)[0]
    stranger = finding.model_copy(update={"signal": "history.first_time_sender", "points": 5})
    # and the extra points for a stranger with a risky request don't come on top
    assert score_findings([finding, stranger], settings).score == finding.points + 5


def test_it_never_makes_an_email_high_or_critical():
    # a Critical email can be moved out of the inbox, and a guess must not decide that
    settings = Settings(secrets=Secrets(_env_file=None))
    finding = found(SCAM)[0]
    for others, score in [(20, 45), (40, 59), (59, 59), (70, 70), (90, 90)]:
        other = finding.model_copy(update={"signal": "fraud.bank_change", "points": others})
        assert score_findings([finding, other], settings).score == score


def test_a_long_harmless_text_does_not_hide_a_scam():
    # the scam has to fill a good part of one piece, like a real one does
    scam = f"{SCAM} {SCAM} Update your password and verify your account within 24 hours."
    long = " ".join([NORMAL] * 60)
    assert found(f"{long}\n\n{scam}")
    assert found(f"{scam}\n\n{long}")


def test_unknown_words_give_no_opinion():
    # a language the model never saw
    assert found("Prosze potwierdzic haslo skrzynki pocztowej jeszcze dzisiaj po poludniu") == []
    assert found("ok") == []
    assert found("") == []


def test_no_word_of_the_message_is_saved():
    # "winter" is a normal word and could also be somebody's password
    finding = found(f"{SCAM} Your new password is winter, code 482913")[0]
    assert set(finding.evidence) == {"sure"}
    assert "winter" not in json.dumps(finding.model_dump(mode="json"))


def test_junk_in_the_version_nobody_sees_does_not_hide_a_scam():
    junk = " ".join(f"zxq{chr(97 + n % 26)}{chr(97 + n // 26)}v" for n in range(100))
    assert found(junk, html=f"<p>{SCAM}</p>")


def test_the_home_page_does_not_warn_because_of_the_model_alone():
    finding = found(SCAM)[0].model_dump(mode="json")
    assert finding["points"] >= SERIOUS_POINTS
    assert result_of("low", False, [finding]) == "fine"
    assert result_of("low", False, [finding, finding | {"signal": "fraud.x"}]) == "careful"


def test_the_model_does_not_choose_the_label():
    # an advert stays spam, also when it's worded like phishing
    model = found(SCAM)[0]
    advert = model.model_copy(update={"signal": "spam.advert", "points": 15})
    assert kind_of([model, advert], Level.LOW) == Kind.SPAM


@pytest.mark.parametrize(
    "settings",
    [
        {"weights": {"wording.like_phishing": 90}},
        {"weights": {"history.first_time_sender": 15}},
        {"thresholds": {"low": 10, "suspicious": 25}},
    ],
)
def test_other_settings_do_not_let_it_warn_alone(settings):
    settings = Settings(secrets=Secrets(_env_file=None), **settings)
    model = found(SCAM)[0]
    stranger = model.model_copy(update={"signal": "history.first_time_sender", "points": 5})
    for findings in ([model], [model, stranger]):
        assert score_findings(findings, settings).level.rank < Level.SUSPICIOUS.rank


@pytest.mark.parametrize("text", ["password " * 100_000, "a1 " * 100_000, "\u0130" * 50_000])
def test_a_huge_message_is_fast(text):
    start = time.perf_counter()
    found(text)
    assert time.perf_counter() - start < 3


def test_the_model_has_only_words_and_plain_numbers():
    model = wording.load_model()
    assert set(model) == {"start", "words"}
    for word, numbers in model["words"].items():
        assert "@" not in word and "http" not in word
        assert not any(c.isdigit() and c != "0" for c in word)
        assert len(numbers) == 2 and all(isinstance(n, int | float) for n in numbers)
