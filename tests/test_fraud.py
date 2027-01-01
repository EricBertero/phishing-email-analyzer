"""Code Created by: Eric Bertero

2026-12-27
* test_fraud.py
* Checks the scams that have no bad link or file: gift cards, changed bank details,
  fake bosses, account threats from free webmail, and QR codes that lead to a login.
"""

import asyncio
import io
import time

import pytest
from conftest import make_email, run, signals
from reportlab.pdfgen.canvas import Canvas

from phishanalyzer.analyzers.fraud import FraudAnalyzer, _hosts, short_phrase
from phishanalyzer.analyzers.lures import LureAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.models import Url
from phishanalyzer.pipeline import analyze_email
from tests.benchmark.runner import qr_pdf, qr_png

fraud = FraudAnalyzer()
lures = LureAnalyzer()
WEBMAIL = "Laura Bennett <laura.example@gmail.com>"
COMPANY = "Laura Bennett <laura@example.com>"


def found(**kwargs) -> set[str]:
    # run only the two scam checks and give back the signals that scored
    email = make_email(**kwargs)
    return signals(run(fraud, email) + run(lures, email))


@pytest.mark.parametrize(
    "text",
    [
        "Please note our bank details have changed.",
        "We have recently changed banks, please update your records.",
        "Please use our new IBAN for this invoice.",
        "I want to update my direct deposit before payday.",
        "Nos coordonnées bancaires ont changé, merci de régler sur ce compte.",
        "Before the next invoice, note that our account at the old bank can't receive funds.",
        "Hemos cambiado de banco. Envíe los próximos pagos aquí.",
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
    assert "fraud.boss_opener" in found(from_=WEBMAIL, text=text)
    assert "fraud.boss_opener" not in found(from_=WEBMAIL, text="Send me your mobile number.")


def test_job_title_on_a_free_webmail_address():
    assert "fraud.role_from_webmail" in found(from_="Laura Bennett CEO <l.example@gmail.com>")
    assert "fraud.role_from_webmail" in found(from_=WEBMAIL, text="Hi\n\nLaura Bennett\nCEO")
    assert "fraud.role_from_webmail" not in found(from_="Laura Bennett CEO <laura@example.com>")
    assert "fraud.role_from_webmail" not in found(from_=WEBMAIL, text="Our CEO said hi.")


def test_account_threat_from_webmail():
    text = "Votre compte a été suspendu. Vérifiez votre identité."
    assert "fraud.account_threat_webmail" in found(from_=WEBMAIL, text=text)
    assert "fraud.account_threat_webmail" not in found(from_=COMPANY, text=text)


def test_forwarded_account_notice_counts_for_less():
    text = (
        "---------- Forwarded message ---------\nFrom: Shop <help@shop.example>\n"
        "Subject: Account\n\nYour account has been suspended."
    )
    # the forwarded block can be fake, so it doesn't clear the sender completely
    findings = run(fraud, make_email(from_=WEBMAIL, text=text))
    assert [f.points for f in findings if f.signal == "fraud.account_threat_webmail"] == [10]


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
    # the sender's own site is only a small warning sign
    own = [("code.png", qr_png("https://example.com/login"))]
    assert found(from_=COMPANY, text=LOGIN, attachments=own) == {"fraud.qr_login_own_site"}
    # an authenticator setup code is not a link
    otp = [("code.png", qr_png("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"))]
    assert found(from_=COMPANY, text=LOGIN, attachments=otp) == set()
    # a menu has nothing to do with signing in
    menu = [("code.png", qr_png("https://menu.example/"))]
    assert found(from_=COMPANY, text="Scan to see our menu.", attachments=menu) == set()


def test_qr_code_that_cannot_be_read_still_counts_a_little():
    broken = [("code.png", b"\x89PNG not really an image")]
    assert "fraud.qr_unreadable" in found(from_=COMPANY, text=LOGIN, attachments=broken)


SCAM = "I need you to buy gift cards for a client and send me the codes."


def points(**kwargs) -> int:
    return sum(f.points for f in run(fraud, make_email(from_=COMPANY, **kwargs)))


def test_quoted_scam_counts_for_half():
    assert points(text=SCAM) == 40
    # a reply to a scam should not be flagged, but > marks must not hide one completely
    assert points(text=f"That wasn't me, delete it.\n\n> {SCAM}") == 20


@pytest.mark.parametrize(
    "kwargs",
    [
        {"text": SCAM[:-1] + ", this is not a scam."},
        {"text": SCAM.replace("gift", "g\u0456ft")},  # Cyrillic letter
        {"text": SCAM.replace("gift cards", "gift-cards")},
        {"text": None, "html": f"<p>{SCAM.replace('gift', 'gi<b></b>ft')}</p>"},
    ],
)
def test_common_tricks_do_not_hide_a_scam(kwargs):
    assert points(**kwargs) == 40


HIDDEN = "<span style='display: none'>x</span>"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"text": SCAM.replace("gift cards", "gift\u2011cards")},  # special hyphen
        {"text": f"When you have a moment, {SCAM}"},
        {"text": None, "html": f"<p>{SCAM.replace('cards', 'ca' + HIDDEN + 'rds')}</p>"},
        {"text": "Gift card balance\n\n" + "Nice weather today. " * 60 + "\n\n" + SCAM},
        {"text": "\n".join("> " + line for line in ("Hi", SCAM, "Bye"))},  # all of it quoted
    ],
)
def test_more_tricks_do_not_hide_a_scam(kwargs):
    assert points(**kwargs) == 40


def test_many_harmless_phrases_do_not_hide_the_real_one():
    text = "Is this your new iban? " * 60 + "Our bank details have changed."
    assert points(text=text) == 40


def test_code_drawn_as_lines_in_a_pdf_with_a_harmless_code_next_to_it():
    # a PDF with only lines has no picture to read, so it has to count as unread
    buffer = io.BytesIO()
    canvas = Canvas(buffer)
    canvas.rect(10, 10, 50, 50, fill=1)
    canvas.save()
    files = [("a.png", qr_png("https://example.com/")), ("b.pdf", buffer.getvalue())]
    assert "fraud.qr_unreadable" in found(from_=COMPANY, text=LOGIN, attachments=files)


@pytest.mark.parametrize("html", ["<br>", "<p>a</p>", "<div>"])
def test_html_full_of_tags_does_not_freeze_the_scanner(html):
    start = time.monotonic()
    run(fraud, make_email(text=None, html=html * (100_000 // len(html))))
    assert time.monotonic() - start < 10


def test_a_harmless_qr_code_does_not_hide_an_unreadable_one():
    files = [("a.png", qr_png("https://example.com/")), ("b.png", b"\x89PNG broken")]
    assert "fraud.qr_unreadable" in found(from_=COMPANY, text=LOGIN, attachments=files)


@pytest.mark.parametrize(
    "text",
    [
        'Our director says "Our bank details have changed. Please pay the invoice there.',
        "As they ask, our bank details have changed so pay the invoice there.",
        "No fake invoices, our bank details have changed so pay the invoice there.",
        "Unsere Bankverbindung hat sich geändert. Bitte überweisen Sie die Rechnung dorthin, die "
        "neue IBAN steht unten.",
    ],
)
def test_a_few_extra_words_do_not_hide_a_bank_change(text):
    assert "fraud.bank_change" in found(from_=COMPANY, text=text)


def test_blackmail():
    text = "I recorded you through your webcam. Send $900 in bitcoin."
    assert "fraud.blackmail" in found(from_=COMPANY, text=text)
    assert found(from_=COMPANY, text="Bitcoin fell 4% today.") == set()


def test_fake_renewal_bill():
    text = "Your antivirus subscription was renewed for $399. Call +1 555 010 0100 to cancel."
    # a free address is worse, but these bills also come from domains the scammer owns
    points = [
        sum(f.points for f in run(lures, make_email(from_=sender, text=text)))
        for sender in (WEBMAIL, COMPANY)
    ]
    assert points == [40, 20]


def test_own_domain_account_threat_adds_up():
    html = (
        "<p>Your account has been suspended. Verify your identity or your account will be "
        "closed.</p><a href='https://secure-login.example/a'>Go</a>"
    )
    hits = found(from_="Support <a@secure-login.example>", text=None, html=html)
    assert {"fraud.account_ultimatum", "fraud.bait_domain"} <= hits


def test_only_the_site_name_of_a_link_is_saved():
    image = [("code.png", qr_png("https://evil.example/login?token=SECRET"))]
    findings = run(fraud, make_email(from_=COMPANY, text=LOGIN, attachments=image))
    assert "SECRET" not in str(findings)


@pytest.mark.parametrize(
    "words",
    ["if you ", "our new iban ", "buy ", "scan ", "> ", "send me ", "please wire ", "my bank ",
     "bitcoin i recorded you ", "gift card ", "call 1 ", "\n", "a", "payment 1,", "-1 ("],
)  # fmt: skip
def test_repeated_words_do_not_freeze_the_scanner(words):
    text = words * (200_000 // len(words))
    start = time.monotonic()
    asyncio.run(analyze_email(make_email(text=text), Settings(secrets=Secrets(_env_file=None))))
    # it takes well under a second, the rest is room for a slow test computer
    assert time.monotonic() - start < 5


def evidence(signal: str, **kwargs) -> dict:
    """What gets saved for one scam sign."""
    email = make_email(**kwargs)
    return next(f.evidence for f in run(fraud, email) + run(lures, email) if f.signal == signal)


DECOYS = "".join(f'<a href="https://a{n}.example/news">More</a>' for n in range(30))


@pytest.mark.parametrize(
    "link",
    [
        '<a href="https://zz-real.example/login">here</a>',
        '<a href="https://zz-real.example/x7">Sign in</a>',
        '<a href="https://verify-zz-real.example/x7">here</a>',
        '<a href="https://zz-real.pages.dev/x7">-</a>',
        '<a href="https://zz-real.example/x7">Continue</a>',
        '<a href="https://zz-real.example/x7">Jetzt anmelden</a>',
        '<a href="https://zz-real.example/x7">Inloggen</a>',
        '<a href="https://zz-real.example/x7"><img src="b.png"></a>',
    ],
)
def test_the_sign_in_site_is_saved_between_many_other_links(link):
    html = f"<p>Your account has been suspended. Verify your identity.</p>{DECOYS}{link}{DECOYS}"
    saved = evidence("fraud.account_threat_link", from_=COMPANY, html=html)
    assert "zz-real" in saved["hosts"][0] and len(saved["hosts"]) == 20


@pytest.mark.parametrize(
    ("text", "amount"),
    [
        ("Please process a wire transfer of 48,500 EUR this morning.", "48,500 EUR"),
        ("Please make a wire transfer of $24,500 today.", "$24,500"),
        ("Please send a payment to our new partner for USD 1,250,000.00.", "USD 1,250,000.00"),
        ("Please arrange the transfer of 12 345,67 euros today.", "12 345,67 euros"),
        ("Please approve the payment of $4.5 million today.", "$4.5 million"),
        ("Please approve the payment of \u20ac124500 today.", "\u20ac124500"),
        ("Please make a wire transfer of CA$4,500 today.", "CA$4,500"),
        ("Please make a wire transfer to the new account: \u20ac48,500 today.", "\u20ac48,500"),
        ("Please make a wire transfer of CHF 12'500.50 today.", "CHF 12'500.50"),
        ("Please make a wire transfer of \u20ac2,5 Mio today.", "\u20ac2,5 Mio"),
        ("Please make a wire transfer of approx. 48.500,00 \u20ac today.", "48.500,00 \u20ac"),
    ],
)  # fmt: skip
def test_the_whole_amount_is_saved(text, amount):
    saved = evidence("fraud.secret_payment", from_=COMPANY, text=text + " Keep this confidential.")
    assert saved["phrase"].endswith(amount)


@pytest.mark.parametrize(
    "number",
    [
        "4111 1111 1111 1111",
        "EUR 4111111111111111",
        "account 12345678 $",
        "account 12345678 $500",
        "60-16-13 31926819",
        "123 456 789 012",
        "123-456-789",
        "555-1234567$",
        "123456 789012345 $",
        "078051120 $",
        "account 123 456 789",
        "account 123456",
        "A/C 123456",
        "account 12 345 678 $500",
        "account $1234567",
        "account no. $ 123 456",
        "$ 123 456 789",
        "(555) 123456$",
        "4111 - 1111 - 1111 - 111111 $",
    ],
)
def test_account_and_card_numbers_are_never_saved(number):
    text = f"Please process a wire transfer to {number} EUR today. Keep this confidential."
    phrase = evidence("fraud.secret_payment", from_=COMPANY, text=text)["phrase"]
    digits = "".join(c for c in phrase if c.isdigit())
    assert digits in ("", "500")


def test_an_amount_in_front_of_the_request_is_saved():
    text = "For EUR 48,500 please arrange a bank transfer. Keep this confidential."
    assert "EUR 48,500" in evidence("fraud.secret_payment", from_=COMPANY, text=text)["phrase"]


def test_a_long_phrase_keeps_its_spaces():
    text = "a transfer to our new partner in the other office of 5,000 EUR"
    assert short_phrase(text) == "a transfer ... office of 5,000 EUR"


def test_thousands_of_links_with_long_words_stay_fast():
    words = "sign verify your account update " * 14
    links = [Url(url=f"https://a{n}.example/x", display_text=f"{n} {words}") for n in range(8000)]
    start = time.perf_counter()
    assert len(_hosts(links)) == 20
    assert time.perf_counter() - start < 3


def test_an_amount_in_another_sentence_is_not_the_one_asked_for():
    text = "Please process a wire transfer today. We made $5,000 last week. Keep this confidential."
    assert "5,000" not in evidence("fraud.secret_payment", from_=COMPANY, text=text)["phrase"]


def test_the_amount_of_a_parcel_fee_is_complete():
    text = "Your parcel is on hold. Pay the customs fee of $2.95: https://track.example/x"
    refund = "You are due a tax refund of $1,482.35. Claim it: https://track.example/x"
    assert evidence("fraud.small_fee", from_=COMPANY, text=text)["amount"] == "$2.95"
    assert evidence("fraud.refund_lure", from_=COMPANY, text=refund)["phrase"].endswith("$1,482.35")
