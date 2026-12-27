"""Code Created by: Eric Bertero

2026-12-27
* test_pretexts.py
* Tests for the polite scams: a fake boss, a full mailbox, a code request, a made-up site.
"""

import time

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.fraud import FraudAnalyzer
from phishanalyzer.analyzers.lures import LureAnalyzer

lures = LureAnalyzer()
GMAIL = "Nathan Cole <nathan.cole.example@gmail.com>"
LINK = "https://portal.example/x"


def found(text: str, **kwargs) -> set[str]:
    kwargs.setdefault("from_", "Office <info@portal.example>")
    names = signals(run(lures, make_email(text=text, **kwargs)))
    return {name.removeprefix("fraud.") for name in names}


@pytest.mark.parametrize(
    "text",
    [
        "Hi, it's Sam, I lost my phone so this is my temporary email. Could you cover 860 for me "
        "today? I'll send you where to pay.",
        "Are you at your desk? I need a hand with something. Don't ring, I'm in with the auditors.",
        "Bonjour, j'ai une petite course a te confier, c'est pour les cadeaux clients. Je suis en "
        "rendez-vous, reponds-moi par mail uniquement.",
        "Ciao, serve un bonifico entro oggi. Non parlarne con nessuno. Quanto abbiamo sul conto?",
        "Sind Sie am Platz? Ich brauche heute noch eine Ueberweisung und bin in Terminen. Bitte "
        "nur per Mail antworten.",
    ],
)
def test_person_in_a_hurry(text):
    assert "person_in_a_hurry" in found(text.replace("Ueber", "Über"), from_=GMAIL)


@pytest.mark.parametrize(
    "text",
    [
        "Are you around on Saturday? I need a hand moving the sofa.",
        "I'm in meetings until 4, did the transfer arrive?",
        "I lost my phone, my new number is 555 0100.",
    ],
)
def test_a_friend_asking_something_normal(text):
    assert "person_in_a_hurry" not in found(text, from_=GMAIL)


@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("mailbox_problem", f"Your mailbox is almost full. Sign in to upgrade: {LINK}"),
        ("mailbox_problem", f"Votre boite est presque pleine, reconnectez-vous: {LINK}"),
        ("mailbox_problem", f"La sua casella PEC scade tra 3 giorni, rinnovi qui: {LINK}"),
        ("mailbox_problem", f"Su buzon esta lleno. Inicie sesion para ampliarlo: {LINK}"),
        ("mailbox_problem", f"Ihr Postfach ist fast voll. Bitte anmelden: {LINK}"),
        ("mail_password", f"Open the folder with your usual email password: {LINK}"),
        ("meeting_install", f"Join the meeting and install the latest client: {LINK}"),
        ("asks_code", "You'll get a 6 digit code on your phone. Just reply with it."),
        (
            "bank_callback",
            "We paused a payment to J. MORRIS. If this was not you, call our fraud line now on "
            "020 7946 0958 and have your security details ready.",
        ),
        (
            "odd_payment",
            "Your shipment is held for customs duty. Settle it by prepaid voucher today.",
        ),
        (
            "false_registry",
            "Your business directory listing is overdue. Pay the annual fee of $1,489.00 within 8 "
            "days.",
        ),
    ],
)
def test_polite_stories(signal, text):
    assert signal in found(text)


@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("asks_code", "Your verification code is 482913. Never share it, and don't send it to us."),
        ("odd_payment", "The duty on your sample is paid. We don't accept Western Union."),
        ("order_on_credit", "We'd like 200 cups again. Can we pay on net 30? I'll pick them up."),
        ("meeting_install", "Our app has a new version. Install it when you like."),
    ],
)
def test_normal_versions_stay_quiet(signal, text):
    assert signal not in found(text, from_=GMAIL)


def test_order_on_credit_that_gets_shipped():
    text = "Request for quote: 40 laptops on NET 30 terms, shipped to our forwarding warehouse."
    assert "order_on_credit" in found(text, from_=GMAIL)


def test_files_that_want_something():
    page = [("voicemail.shtml", b"<html></html>")]
    assert "open_web_page" in found("Open the attached player.", attachments=page)
    doc = [("cv.zip", b"PK\x03\x04")]
    names = found("My CV is zipped, password 2026. Please enable content.", attachments=doc)
    assert {"enable_content", "file_password"} <= names


def test_link_to_a_made_up_site():
    text = "Here are the figures: https://doc-drop.example/r/1"
    assert "odd_link_domain" in found(text, from_="Priya <priya@shah.example>")
    # the sender's own site is fine, whatever it's called
    assert "odd_link_domain" not in found(text, from_="Priya <priya@doc-drop.example>")
    # and so is a real company's
    fine = "Here are the figures: https://www.dropbox.com/r/1"
    assert "odd_link_domain" not in found(fine, from_="Priya <priya@shah.example>")


@pytest.mark.parametrize(
    "text",
    [
        "Could you swap my pay over to the new account for this month's payroll?",
        "Our bank has moved us to a new business account, please update the invoice records.",
        "Nuestra cuenta habitual esta en revision, haga la transferencia a la cuenta de la filial.",
    ],
)
def test_softly_worded_bank_change(text):
    assert "fraud.bank_change" in signals(run(FraudAnalyzer(), make_email(text=text)))


@pytest.mark.parametrize(
    "part",
    ["a ", "send ", "are you ", "net 30 ", "code it ", "mailbox full ", "1.", "$1,", "call "],
)
def test_hostile_text_stays_fast(part):
    start = time.perf_counter()
    found(part * (100_000 // len(part)), from_=GMAIL)
    assert time.perf_counter() - start < 5
