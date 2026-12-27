"""Code Created by: Eric Bertero

2026-12-27
* test_lures.py
* Checks the common scam stories: each one has to be found, and the normal email that looks
  most like it has to stay clean.
"""

import asyncio
import time

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.headers import HeaderAnalyzer
from phishanalyzer.analyzers.lures import LureAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.pipeline import analyze_email
from tests.benchmark.runner import qr_png

lures = LureAnalyzer()
COMPANY = "Laura Bennett <laura@example.com>"
WEBMAIL = "Laura Bennett <laura.example@gmail.com>"
LINK = " https://pay.example.net/x"


def found(text, from_=COMPANY, **kwargs) -> set[str]:
    # run only this check and give back the signals that scored
    return signals(run(lures, make_email(from_=from_, text=text, **kwargs)))


# one scam and one normal email for each story
STORIES = [
    (
        "small_fee",
        "Your parcel is on hold. Pay the 1.99 customs fee to release it:" + LINK,
        "Your parcel arrives today between 2 and 4. Track it:" + LINK,
    ),
    (
        "small_fee",
        "Votre colis est en attente. Réglez les frais de 1,95 €:" + LINK,
        "Votre colis a été livré aujourd'hui. Suivi:" + LINK,
    ),
    (
        "small_fee",
        "Ihr Paket wurde angehalten. Bitte bezahlen Sie die Zollgebühr:" + LINK,
        "Ihr Paket kommt morgen an. Sendung verfolgen:" + LINK,
    ),
    (
        "refund_lure",
        "You are owed a tax refund of 412.00. Claim your refund here:" + LINK,
        "We refunded your order today. It can take 5 days to show up." + LINK,
    ),
    (
        "loss_threat",
        "Your domain will be deleted within 24 hours. Renew it here:" + LINK,
        "If you wish to be removed from this list today, click here:" + LINK,
    ),
    (
        "file_behind_login",
        "You have a new voicemail. Sign in to listen:" + LINK,
        "Call us on 555 0100 or send a fax to 555 0101. Log in to see your orders:" + LINK,
    ),
    (
        "mail_login",
        "The drawings are in our project room. Log in with your usual email account:" + LINK,
        "We emailed the drawings to your work address. More about us:" + LINK,
    ),
    (
        "copyright_threat",
        "You are using my photos without a license. Download the proof:" + LINK,
        "Thanks for using our photos in the brochure! See the rest here:" + LINK,
    ),
    (
        "asks_card_details",
        "Please confirm your card number and PIN to cancel the payment.",
        "We will never ask you to confirm your card number or PIN.",
    ),
    (
        "asks_password",
        "To keep your mailbox, reply with your password.",
        "Never reply with your password, even if the message looks real.",
    ),
    (
        "fake_renewal",
        "Your order for $399.99 was charged. To cancel, call 1-888-555-0123.",
        "Your plan renews for $399.99. To cancel, go to Settings, or call 1-888-555-0123.",
    ),
    (
        "blackmail",
        "I turned on your camera and made a video of you on adult sites. Send 900 in bitcoin or "
        "all your contacts will see it.",
        "Our new camera records video in 4K. We now accept bitcoin at the shop.",
    ),
    (
        "advance_fee",
        "I am a widow and want to give you 4 million dollars. Reply with your full name and phone.",
        "The project will cost 4 million dollars. Contact my agent if you have questions.",
    ),
    (
        "job_scam",
        "Earn $300 per day working from home, no experience. Message us on WhatsApp.",
        "The job pays $300 per day on site. Send your CV by Friday.",
    ),
    (
        "easy_money",
        "Invest with us for guaranteed returns of 20% a month.",
        "Returns are never guaranteed and you may lose money.",
    ),
    (
        "overpayment",
        "I will send a cashier check. Please forward the difference to my mover.",
        "You can pay by bank draft or cashier check at the front desk.",
    ),
    (
        "gift_card_payment",
        "The fine must be paid with gift cards. Send the codes by reply.",
        "Our shop now sells gift cards. The perfect present!",
    ),
    (
        "staff_records",
        "I need the W-2 forms of all employees. Send them to me as a PDF today.",
        "Your payslip for December is ready in the staff portal.",
    ),
    (
        "false_registry",
        "Another company applied to register your name as a .cn domain.",
        "Thanks for registering your company for the trade fair.",
    ),
]


@pytest.mark.parametrize(("signal", "scam", "normal"), STORIES)
def test_each_story_is_found_but_its_normal_version_is_not(signal, scam, normal):
    assert f"fraud.{signal}" in found(scam)
    assert not found(normal)


def test_a_story_about_scams_is_not_a_scam():
    text = (
        'Criminals write things like "your parcel is on hold, pay the 1.99 customs fee". They push '
        "you to act fast and enter card details. Read more:" + LINK
    )
    assert not found(text)


def test_real_companies_and_governments_can_ask_for_fees_and_offer_refunds():
    text = "Your parcel is on hold. Pay the 1.99 customs fee to release it:" + LINK
    assert not found(text, from_="DHL <notice@dhl.com>")
    text = "You are owed a tax refund of 412.00. Claim your refund here:" + LINK
    assert not found(text, from_="Revenue <notice@tax.gov.uk>")
    # looking a bit like an official domain is not enough
    assert found(text, from_="Revenue <notice@tax-gov.example>")


def test_stories_that_need_a_link_are_quiet_without_one():
    assert not found("You are owed a tax refund of 412.00. Claim your refund at our office.")


def test_a_code_to_scan_for_a_payment():
    image = [("code.png", qr_png("https://pay.example.net/x"))]
    assert "fraud.qr_request" in found("Scan the code to pay the fine.", attachments=image)
    assert not found("Scan the code to see the menu.", attachments=image)


def test_a_story_in_the_quoted_part_counts_for_half():
    scam = "I need the W-2 forms of all employees. Send them to me as a PDF today."
    [finding] = run(lures, make_email(from_=COMPANY, text=f"Is this real?\n\n> {scam}"))
    assert finding.points == 20


def test_a_company_name_with_a_link_from_somewhere_else():
    assert "fraud.brand_link" in found("See your bill:" + LINK, from_="BBVA <a@example.net>")
    assert not found("See your bill:" + LINK, from_="BBVA <a@bbva.com>")
    assert not found("Your bill is ready in the app.", from_="BBVA <a@example.net>")


@pytest.mark.parametrize("name", ["Société Générale", "Booking.com", "Hydro-Québec"])
def test_names_with_accents_and_dots_are_known(name):
    hits = signals(run(HeaderAnalyzer(), make_email(from_=f"{name} <a@example.net>")))
    assert "headers.brand_impersonation" in hits


@pytest.mark.parametrize(
    "sender",
    ["a@fastmail.fm", "a@horton.com", "a@interact.com", "a@canada-tools.com", "a@stripes.com"],
)
def test_ordinary_domains_do_not_look_like_a_company(sender):
    assert "headers.lookalike_domain" not in signals(
        run(HeaderAnalyzer(), make_email(from_=sender))
    )


@pytest.mark.parametrize(
    "words",
    ["parcel fee on hold pay ", "refund of 1 ", "camera video bitcoin ", "cancel ", "call 1 ",
     "enter your ", "sign in with your ", "your domain will be deleted ", "all staff payslips ",
     "changed account ", "nos coordonnees changement ", "million usd ", "$1,", "$300 per day ",
     "scan pay ", "voicemail sign in "],
)  # fmt: skip
def test_repeated_words_do_not_freeze_the_scanner(words):
    text = words * (200_000 // len(words))
    email = make_email(text=text + LINK)
    start = time.monotonic()
    asyncio.run(analyze_email(email, Settings(secrets=Secrets(_env_file=None))))
    assert time.monotonic() - start < 5
