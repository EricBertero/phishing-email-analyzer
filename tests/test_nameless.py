"""Code Created by: Eric Bertero

2026-12-29
* test_nameless.py
* Checks senders that never say who they are, like "Parcel Service" at parcel-redelivery.com.
"""

import time

import pytest
from conftest import make_email, run

from phishanalyzer.analyzers.headers import HeaderAnalyzer
from phishanalyzer.analyzers.lures import LureAnalyzer


def nameless(sender: str) -> list[int]:
    email = make_email(from_=sender, subject="Hello", text="Your parcel is waiting.")
    found = run(LureAnalyzer(), email)
    return [f.points for f in found if f.signal == "headers.nameless_sender"]


@pytest.mark.parametrize(
    "sender",
    [
        "Parcel Service <tracking@parcel-redelivery.example>",
        "Paketdienst <service@paket-zustellung-neu.example>",
        "Ordnungsamt <bescheid@bussgeld-sofortzahlung.example>",
        "Suivi Colis <info@livraison-reprise.example>",
        "alerts@cloud-quota.example",
    ],
)
def test_senders_that_never_say_who_they_are(sender):
    assert nameless(sender) == [15]


@pytest.mark.parametrize(
    "sender",
    [
        "Northgate Supplies <accounts@northgate-supplies.example>",
        # the address doesn't say it, but the name does
        "Priya Raman <priya@online-payroll.example>",
        "Accounts <accounts@wagner-bau.example>",
        "Booking <info@booking.example>",
        "Billing <billing.office@gmail.com>",
    ],
)
def test_senders_with_a_name(sender):
    assert nameless(sender) == []


def test_a_nameless_tax_office_keeps_its_other_points():
    text = "Please confirm your password at https://tax-refund.example/x to continue."
    email = make_email(from_="Tax Office <a@tax-refund.example>", subject="Hello", text=text)
    found = {f.signal for f in run(LureAnalyzer(), email)}
    assert {"headers.nameless_sender", "fraud.claims_institution"} <= found


def test_a_huge_sender_name_is_quick():
    start = time.monotonic()
    email = make_email(from_='"' + "a" * 100_000 + '" <a@parcel-refund.example>')
    run(LureAnalyzer(), email)
    run(HeaderAnalyzer(), email)
    assert time.monotonic() - start < 3


def test_paying_with_the_details_on_a_bill_shares_nothing():
    text = "Please pay by Friday using the bank details on the invoice."
    email = make_email(from_="Priya Raman <a@example.net>", text=text)
    assert "fraud.asks_card_details" not in {f.signal for f in run(LureAnalyzer(), email)}
    email = make_email(from_="Priya Raman <a@example.net>", text="Enter your bank details on")
    assert "fraud.asks_card_details" in {f.signal for f in run(LureAnalyzer(), email)}


@pytest.mark.parametrize("filler", ["\u200b", "\u3164", "\u00a0", "x "])
def test_a_company_name_cannot_hide_in_a_huge_name(filler):
    email = make_email(from_=f'"{filler * 600}PayPal" <a@harbour.example>')
    assert "PayPal" in email.from_display
    assert len(email.from_display) <= 501


@pytest.mark.parametrize(
    "text",
    [
        "To receive your refund, make any changes to the bank details here:",
        "Fill in the form with the bank details below and send it back:",
        "We need access to the card details here:",
        "Enter your bank details on the invoice page.",
        "Your refund is held. Make changes to the bank details on the invoice page:",
        "Fill in the form with the bank details on the invoice and your card:",
        "Get your refund using the bank details on the invoice page:",
    ],
)
def test_requests_for_bank_details_still_count(text):
    email = make_email(from_="Priya Raman <a@example.net>", text=text)
    assert "fraud.asks_card_details" in {f.signal for f in run(LureAnalyzer(), email)}
