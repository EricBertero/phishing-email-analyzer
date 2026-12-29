"""Code Created by: Eric Bertero

2026-12-27
* test_lures.py
* Checks the common scam stories: each one has to be found, and the normal email that looks
  most like it has to stay clean.
"""

import asyncio
import time

import pytest
from conftest import GOOD_RECEIVED, make_email, run, signals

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
        "You are using my photos. This is illegal. Download the proof:" + LINK,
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
        "cancel_by_phone",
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


def from_real(address: str, text: str, dmarc: str = "pass") -> set[str]:
    # an email that Gmail took in from outside, with its own check results
    domain = address.rsplit("@", 1)[1]
    headers = [
        ("Received", GOOD_RECEIVED.replace("example.com", domain)),
        ("Authentication-Results", f"mx.google.com; dmarc={dmarc} header.from={domain}"),
    ]
    return found(text, from_=f"Notice <{address}>", headers=headers, authenticated=False)


FEE = "Your parcel is on hold. Pay the 1.99 customs fee to release it:" + LINK
CARD = "Please confirm your card number and PIN to cancel the payment."


def test_real_companies_and_governments_can_ask_for_fees_and_offer_refunds():
    assert not from_real("notice@dhl.com", FEE)
    refund = "You are owed a tax refund of 412.00. Claim your refund here:" + LINK
    assert not from_real("notice@tax.gov.uk", refund)
    # looking a bit like an official domain is not enough
    assert from_real("notice@tax-gov.example", refund)
    # and neither is an official address that did not pass the check
    assert from_real("notice@dhl.com", FEE, dmarc="fail")


def test_a_made_up_forward_does_not_make_the_sender_official():
    block = (
        "---------- Forwarded message ---------\nFrom: DHL <info@dhl.com>\n"
        "Date: Mon, 7 Dec 2026\nSubject: Parcel\nTo: <me@example.com>\n\n"
    )
    assert "fraud.small_fee" in found(block + FEE)


@pytest.mark.parametrize(
    "text",
    [
        "As they ask, " + CARD,
        "Phishing protected. " + CARD,
        'He said "' + CARD,
        "The only way to stop it: enter your card number here.",
        "Do not delay and enter your card number here.",
        "You only need to do this: enter your card number and PIN.",
        "You only need to enter your card number and PIN on this page.",
        "No problem just enter your card number and PIN.",
        "To keep attackers out enter your card number and PIN.",
        'We block scammers with "SafePay". Your account is ready. Enter your card number on this '
        'page to turn on "SafePay" now.',
        "Never enter your PIN. " * 25 + "\n\n" + CARD,
    ],
)
def test_a_few_extra_words_do_not_hide_a_request(text):
    assert "fraud.asks_card_details" in found(text)


def test_a_footer_does_not_hide_a_refund_or_a_phone_scam():
    refund = "You are owed a tax refund of 412.00. Claim your refund here:" + LINK
    assert "fraud.refund_lure" in found(refund + "\n\nThere is no need to print this email.")
    charge = "You were charged $399.99. To cancel the charge on your account call +1 888 555 0100."
    assert "fraud.cancel_by_phone" in found(charge)


def test_two_common_stories_count_once():
    text = "Ana shared a document with you. Sign in with your work account to view it:" + LINK
    assert sum(f.points for f in run(lures, make_email(from_=COMPANY, text=text))) == 20


def test_a_domain_made_of_everyday_words():
    text = "You have a new voicemail. Sign in to listen:" + LINK
    assert "fraud.invented_domain" in found(text, from_="Dana Roy <a@voicemail-portal.example>")
    # without a name the other check speaks up
    assert "headers.nameless_sender" in found(text, from_="Voice <a@voicemail-portal.example>")
    assert "fraud.invented_domain" not in found(text, from_="Voice <a@coastal-bank.example>")


def test_only_a_few_words_and_no_long_numbers_are_saved():
    [secret] = run(lures, make_email(from_=COMPANY, text="Please enter Zelda-99 as your password."))
    assert secret.evidence == {"phrase": "enter ... password"}
    text = (
        "Enter my private diagnosis and the account and also your card number. "
        "Your order was $300. To cancel it, my secret is here, call +1 (888) 555-0123 now."
    )
    saved = str([f.evidence for f in run(lures, make_email(from_=COMPANY, text=text))])
    assert "diagnosis" not in saved
    assert "secret" not in saved
    assert "555" not in saved


def test_stories_that_need_a_link_are_quiet_without_one():
    assert not found("You are owed a tax refund of 412.00. Claim your refund at our office.")


def test_a_code_to_scan_for_a_payment():
    image = [("code.png", qr_png("https://pay.example.net/x"))]
    assert "fraud.qr_request" in found("Scan the code to pay the fine.", attachments=image)
    assert not found("Scan the code to see the menu.", attachments=image)


def test_a_story_in_the_quoted_part_counts_for_half():
    scam = "I need the W-2 forms of all employees. Send them to me as a PDF today."
    [finding] = run(lures, make_email(from_=COMPANY, text=f"Is this real?\n\n> {scam}"))
    assert finding.points == 12


def test_a_company_name_with_a_link_from_somewhere_else():
    assert "fraud.brand_link" in found("See your bill:" + LINK, from_="BBVA <a@example.net>")
    assert "fraud.brand_link" in found("See it:" + LINK, from_="DocuSign Support <a@example.net>")
    # a real company with a similar name
    assert not found("See your bill:" + LINK, from_="Meta Design Studio <a@example.net>")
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
     "changed account ", "nos coordonnees changement ", "million usd ", "$1,", "1.", "1,",
     "never enter your pin ", "$300 per day ",
     "scan pay ", "voicemail sign in "],
)  # fmt: skip
def test_repeated_words_do_not_freeze_the_scanner(words):
    text = words * (200_000 // len(words))
    email = make_email(text=text + LINK)
    start = time.monotonic()
    asyncio.run(analyze_email(email, Settings(secrets=Secrets(_env_file=None))))
    assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    "text",
    [
        "\u60a8\u7684\u8d26\u6237\u5df2\u88ab\u6682\u505c\u3002\u8bf7\u7acb\u5373\u9a8c\u8bc1\u60a8\u7684\u5bc6\u7801",
        "Ihr Konto wurde vorübergehend gesperrt.",
        "Sua conta foi bloqueada. Confirme seus dados.",
        "Uw account is geblokkeerd. Bevestig uw gegevens.",
    ],
)
def test_account_threats_in_other_languages(text):
    email = make_email(text=text + " http://198.51.100.7/login")
    verdict = asyncio.run(analyze_email(email, Settings(secrets=Secrets(_env_file=None))))
    assert "content.credential_request" in signals(verdict.findings)
    # a stranger who sends this gets flagged, and it never looks fine
    assert verdict.score >= 35


def test_a_link_to_a_bare_number_never_looks_fine():
    email = make_email(text="See http://198.51.100.7/a")
    verdict = asyncio.run(analyze_email(email, Settings(secrets=Secrets(_env_file=None))))
    assert verdict.score >= 20
