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


# ------------------------------------------------------------------ what the reviewers found
@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("secret_payment", "Please make a wire transfer of $24,500 today. Do not call the office."),
        ("bank_change", "Voici notre nouveau RIB 30004 00012 pour le paiement de la facture."),
        ("bank_change", "Because of recent scams we ask you to pay the invoice to our new IBAN."),
        ("bank_change", "Bitte hinterlegen Sie unsere neue Bankverbindung in der Buchhaltung."),
    ],
)
def test_words_that_must_not_hide_a_payment_scam(signal, text):
    assert f"fraud.{signal}" in signals(run(FraudAnalyzer(), make_email(text=text)))


@pytest.mark.parametrize(
    "text",
    [
        "Bonjour, le virement est a faire sur le compte de la societe, comme d'habitude.",
        "Hola, adjunto la factura. Puede ingresar el importe en la cuenta de la empresa.",
        "Il pagamento va fatto sul conto della societa, come sempre.",
        "No need to check the stock. The payment of EUR 450 to the mill went out yesterday.",
        "I paid the invoice, the bank transfer of 320 GBP is done. No need to call them.",
        "Could you pick up two gift vouchers for the raffle? Keep the receipt and expense it back.",
        "Here is the proof of our new gift cards. Can you check the front and back?",
        "Nous avons cree un nouveau compte 6251 dans votre plan comptable pour les factures.",
    ],
)
def test_everyday_money_talk_is_fine(text):
    assert signals(run(FraudAnalyzer(), make_email(text=text))) == set()


def test_passing_on_change_is_not_a_cheque_scam():
    text = "The customer's cheque was £5 more than the bill. Can you pass the difference £5 to the "
    assert "overpayment" not in found(text + "driver for him?")


@pytest.mark.parametrize(
    "text",
    [
        "Are you around? Can you transfer 20 for last night's dinner? I'll send my account details",
        "How much is left to pay, what's the balance on my account? I'll make a transfer today. "
        "Are you in the office?",
    ],
)
def test_a_friend_who_wants_money_back_gets_no_warning(verdict_of, text):
    assert verdict_of(make_email(text=text, from_=GMAIL)).score < 40


def test_a_harmless_sentence_does_not_hide_the_code_request():
    text = "Do not send me the code by post. Your security code arrives by text. Send me the code."
    assert "asks_code" in found(text)


def test_passwords_and_codes_are_not_saved():
    zipped = [("a.zip", b"PK\x03\x04")]
    for text, secret in [
        ("Password: Winter2025", "Winter2025"),
        ("The password is 48213", "48213"),
        ("Your security code came by text. Send me 493022 the code", "493022"),
        (f"Sign in with hunter2secret your email password: {LINK}", "hunter2secret"),
    ]:
        email = make_email(text=text, from_=GMAIL, attachments=zipped)
        assert secret not in str([f.model_dump() for f in run(lures, email)])


def test_a_password_that_expires_in_other_languages():
    for text in (
        "Su contrasena caduca hoy. Inicie sesion aqui",
        "La sua password scade oggi, acceda qui",
        "Ihr Passwort lauft heute ab, bitte anmelden",
    ):
        assert "mailbox_problem" in found(f"{text}: {LINK}")


# ------------------------------------------------------------------ where the links go
@pytest.mark.parametrize(
    ("signal", "link"),
    [
        ("foreign_sign_in", "https://pages.other.example/greenacre/login"),
        ("foreign_sign_in", "https://pages.other.example/connexion?u=1"),
        ("foreign_sign_in", "https://pages.other.example/%6Cogin"),
        ("foreign_sign_in", "https://pages.other.example/" + "a" * 900 + "/login"),
        ("foreign_sign_in", "https://www.google.com/url?q=https://other.example/login"),
        ("hacked_site", "https://other.example/wp%2Dcontent/x/index.php"),
        ("odd_link_domain", "https://harborcu-verify.example/cancel"),
        ("hacked_site", "https://greenacre.example/wp-content/uploads/po/view.php?id=33"),
        ("sender_name_in_link", "https://greenacre.pages.example/login"),
    ],
)
def test_links_that_do_not_fit_the_sender(signal, link):
    # the words say nothing, only the address gives it away
    assert signal in found(f"Here it is: {link}", from_="Lena <lena@greenacre.example>")


@pytest.mark.parametrize(
    "link",
    [
        "https://greenacre.example/login",
        "https://portal.greenacre.example/verify",
        "https://greenacre.example/wp-content/uploads/2026/menu.pdf",
        "https://greenacre.example/wp-content/uploads/2026/12/autumn-menu/",
        "https://greenacre.example/wp-admin/comment.php?action=approve&c=5",
        "https://greenacre.booking.example/table",
        "https://news.example/story/how-to-login-safely",
        "https://www.dropbox.com/login",
    ],
)
def test_links_that_are_fine(link):
    assert found(f"Here it is: {link}", from_="Lena <lena@greenacre.example>") == set()


@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("card_failed", f"We could not charge the card on file. Update your card: {LINK}"),
        ("card_failed", f"Su pago fue rechazado, actualice los datos aqui: {LINK}"),
        ("security_alert", f"A payee was added today. If it's not you, cancel it now: {LINK}"),
        ("mail_password", f"Amplie el espacio accediendo con su contrasena actual: {LINK}"),
        ("odd_payment", "Serve una caparra oggi con ricarica sulla carta prepagata."),
        ("refund_lure", f"An overpayment of 1,284 was found. To receive it, confirm here: {LINK}"),
    ],
)
def test_more_stories(signal, text):
    assert signal in found(text)


@pytest.mark.parametrize(
    "text",
    [
        "We moved our business account to a new bank. New details are on the attached letter, "
        "please use them for the invoice.",
        "Questa volta il pagamento va fatto con bonifico sul conto dello studio.",
        "Our finance team has moved our receivables to a different bank, see the invoice.",
    ],
)
def test_more_soft_bank_changes(text):
    assert "fraud.bank_change" in signals(run(FraudAnalyzer(), make_email(text=text)))


def test_asking_for_the_company_balance():
    text = "Pourrais-tu me communiquer le solde actuel du compte ? Je suis en deplacement."
    assert "person_in_a_hurry" in found(text, from_=GMAIL)


def test_many_harmless_links_do_not_hide_the_bad_one():
    own = "\n".join(f"https://greenacre.example/{n}" for n in range(300))
    text = f"{own}\nhttps://pages.other.example/login"
    assert "foreign_sign_in" in found(text, from_="Lena <lena@greenacre.example>")


def test_a_typed_forward_does_not_hide_a_sign_in_page():
    text = (
        "https://other.example/login\n\n---------- Forwarded message ---------\n"
        "From: Sam <sam@other.example>\nSubject: hi\n\nok"
    )
    assert "foreign_sign_in" in found(text, from_="Lena <lena@greenacre.example>")


@pytest.mark.parametrize(
    ("signal", "text"),
    [
        # a harmless word in front must not hide the request that follows
        (
            "fraud.gift_card",
            "I need a favour, this is why you should buy the gift cards for me today, scratch "
            "them and send me the codes.",
        ),
        ("fraud.bank_change", "Here is why you should send the payment to our new account."),
        (
            "fraud.bank_change",
            "May I ask you this time to pay the invoice to our new bank account, please.",
        ),
        (
            "fraud.odd_payment",
            "Do not use a recharge, pay by Western Union not carta today, the customs fee is "
            "overdue.",
        ),
    ],
)
def test_words_in_front_do_not_hide_a_scam(signal, text):
    email = make_email(text=text, from_=GMAIL)
    assert signal in signals(run(FraudAnalyzer(), email) + run(lures, email))


@pytest.mark.parametrize(
    "text",
    [
        "Hello, from 1 January please send all payments through our new online portal.",
        "We now take card payments through our new till.",
        "Weekend baker wanted, 90 a day, paid daily if you prefer. No experience needed. Apply "
        "at https://greenacre.example/jobs or message us on our chat app.",
        "Hallo, bitte diskret behandeln: Die Zahlung fuer das Geschenk bitte bis Freitag "
        "veranlassen. Es ist eine Ueberraschung fuer Petra.",
        "Bonjour, la caution du badge est de 5 euros. La recharge de la carte cantine est "
        "possible des aujourd'hui.",
        "Hi, your payslip is ready. https://www.payrollco.example/login",
        "The payment for invoice 204 failed. You can update your payment details at "
        "https://app.greenacre.example/billing so your service carries on.",
    ],
)
def test_normal_company_mail_is_not_flagged(text):
    email = make_email(text=text, from_="Lena <lena@greenacre.example>")
    findings = run(FraudAnalyzer(), email) + run(lures, email)
    assert sum(f.points for f in findings) < 40


def test_new_device_codes_are_not_saved():
    text = f"New device code 482913 was registered. If it's not you, cancel it now: {LINK}"
    findings = run(lures, make_email(text=text))
    assert "fraud.security_alert" in signals(findings)
    assert "482913" not in str([f.model_dump() for f in findings])
