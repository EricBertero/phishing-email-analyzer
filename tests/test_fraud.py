"""Code Created by: Eric Bertero

2026-12-27
* test_fraud.py
* Checks the scams that have no bad link or file: gift cards, changed bank details,
  fake bosses, account threats from free webmail, and QR codes that lead to a login.
"""

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.fraud import FraudAnalyzer
from tests.benchmark.runner import qr_pdf, qr_png

fraud = FraudAnalyzer()
WEBMAIL = "Laura Bennett <laura.example@gmail.com>"
COMPANY = "Laura Bennett <laura@example.com>"


def found(**kwargs) -> set[str]:
    # run only the fraud check and give back the signals that scored
    return signals(run(fraud, make_email(**kwargs)))


@pytest.mark.parametrize(
    "text",
    [
        "Please note our bank details have changed.",
        "We have recently changed banks, please update your records.",
        "Please use our new IBAN for this invoice.",
        "I want to update my direct deposit before payday.",
        "Nos coordonnées bancaires ont changé.",
        "Hemos cambiado de banco.",
        "Le nostre coordinate bancarie sono cambiate.",
        "Our bank de\u200btails have changed.",  # invisible character hiding the phrase
    ],
)
def test_changed_bank_details(text):
    assert "fraud.bank_change" in found(from_=COMPANY, text=text)


@pytest.mark.parametrize(
    "text",
    [
        "Our bank details have not changed.",
        "If you receive an email saying our bank details have changed, call us.",
        "Scammers often write that our bank account has changed.",
        "You updated your bank details today.",
        "Can you send me your new IBAN?",
        "Sure, I'll call you.\n\n> Our bank details have changed.",  # only quoted
    ],
)
def test_talking_about_bank_details_is_fine(text):
    assert "fraud.bank_change" not in found(from_=COMPANY, text=text)


def test_gift_card_request_needs_a_second_warning_sign():
    ask = "Can you buy 5 gift cards today?"
    # asking for the codes is what makes it a scam
    assert "fraud.gift_card" in found(from_=COMPANY, text=ask + " Send me the codes.")
    # so is asking from a free webmail address
    assert "fraud.gift_card" in found(from_=WEBMAIL, text=ask)
    # a normal request inside the company is fine
    assert "fraud.gift_card" not in found(from_=COMPANY, text=ask)


def test_secret_payment():
    pay = "I need you to process a wire transfer this morning."
    assert "fraud.secret_payment" in found(from_=COMPANY, text=pay + " Keep this confidential.")
    assert "fraud.secret_payment" not in found(from_=COMPANY, text=pay)


def test_asking_for_a_phone_number_while_unreachable():
    text = "I'm in a meeting and can't talk. Send me your mobile number."
    assert "fraud.contact_probe" in found(from_=WEBMAIL, text=text)
    assert "fraud.contact_probe" not in found(from_=WEBMAIL, text="Send me your mobile number.")


def test_job_title_on_a_free_webmail_address():
    assert "fraud.role_from_webmail" in found(from_="Laura Bennett CEO <l.example@gmail.com>")
    assert "fraud.role_from_webmail" in found(from_=WEBMAIL, text="Hi\n\nLaura Bennett\nCEO")
    assert "fraud.role_from_webmail" not in found(from_="Laura Bennett CEO <laura@example.com>")
    assert "fraud.role_from_webmail" not in found(from_=WEBMAIL, text="Our CEO said hi.")


def test_account_threat_from_webmail():
    text = "Votre compte a été suspendu. Vérifiez votre identité."
    assert "fraud.account_threat_webmail" in found(from_=WEBMAIL, text=text)
    assert "fraud.account_threat_webmail" not in found(from_=COMPANY, text=text)


def test_forwarded_account_notice_is_judged_by_the_original_sender():
    text = (
        "---------- Forwarded message ---------\nFrom: Shop <help@shop.example>\n"
        "Subject: Account\n\nYour account has been suspended."
    )
    assert "fraud.account_threat_webmail" not in found(from_=WEBMAIL, text=text)


@pytest.mark.parametrize(
    ("link", "bad"),
    [
        ("https://mail-check.example/login", True),
        ("https://help.example.com/login", False),  # the sender's own site
        ("https://login.microsoftonline.com/", False),  # a real login page
        ("https://u1.ct.sendgrid.net/ls/click", False),  # newsletter click tracker
        ("https://sites.google.com/view/login", True),  # anyone can make a page here
    ],
)
def test_account_threat_with_a_link_somewhere_else(link, bad):
    html = f"<p>Your account has been suspended.</p><a href='{link}'>Sign in</a>"
    hits = found(from_=COMPANY, text=None, html=html)
    assert ("fraud.account_threat_link" in hits) is bad


LOGIN = "Scan this QR code with your phone and sign in to keep your account."


def test_qr_code_to_a_login():
    image = [("code.png", qr_png("https://evil.example/login"))]
    assert "fraud.qr_login" in found(from_=COMPANY, text=LOGIN, attachments=image)
    pdf = [("doc.pdf", qr_pdf("https://evil.example/login"))]
    assert "fraud.qr_login" in found(from_=COMPANY, text=LOGIN, attachments=pdf)


def test_harmless_qr_codes():
    # the sender's own site
    own = [("code.png", qr_png("https://example.com/login"))]
    assert "fraud.qr_login" not in found(from_=COMPANY, text=LOGIN, attachments=own)
    # an authenticator setup code is not a link
    otp = [("code.png", qr_png("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"))]
    assert found(from_=COMPANY, text=LOGIN, attachments=otp) == set()
    # a menu has nothing to do with signing in
    menu = [("code.png", qr_png("https://menu.example/"))]
    assert found(from_=COMPANY, text="Scan to see our menu.", attachments=menu) == set()


def test_qr_code_that_cannot_be_read_still_counts_a_little():
    broken = [("code.png", b"\x89PNG not really an image")]
    assert "fraud.qr_unreadable" in found(from_=COMPANY, text=LOGIN, attachments=broken)
