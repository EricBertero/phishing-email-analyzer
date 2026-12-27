"""Code Created by: Eric Bertero

2026-12-27
* test_people.py
* Checks that the names of people in the company can't be used from somebody else's address.
"""

import asyncio

import pytest
from conftest import GOOD_RECEIVED, build_eml, make_email, run, signals
from pydantic import ValidationError
from typer.testing import CliRunner

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.people import PeopleAnalyzer
from phishanalyzer.cli import app
from phishanalyzer.config import Person, Secrets, Settings
from phishanalyzer.models import Level
from phishanalyzer.pipeline import analyze_email

HANNAH = Person(name="Hannah Cole", emails=["hannah@example.com", "hannah.cole.example@gmail.com"])
SMITH = Person(name="José Ruiz Díaz", emails=["jose@example.com"])
people = PeopleAnalyzer([HANNAH, SMITH])


def found(sender: str, **kwargs) -> set[str]:
    return signals(run(people, make_email(from_=sender, **kwargs)))


def sent_by(domain: str, sender: str) -> set[str]:
    # an email that Gmail took in from outside and that passed the check
    headers = [
        ("Received", GOOD_RECEIVED.replace("example.com", domain)),
        ("Authentication-Results", f"mx.google.com; dmarc=pass header.from={domain}"),
    ]
    return found(sender, headers=headers, authenticated=False)


@pytest.mark.parametrize(
    "sender",
    [
        "Hannah Cole <office.boss@gmail.com>",
        "HANNAH COLE <a@example.net>",
        '"Cole, Hannah" <a@example.net>',
        '"Hannah M. Cole" <a@example.net>',
        '"Hannah Cole (Director)" <a@example.net>',
        '"Hannah Cole hannah@example.com" <a@example.net>',
        "Hann\u0430h Cole <a@example.net>",  # one Russian letter
        "Jose Ruiz Diaz <a@example.net>",
        "hannah.cole@example.net",
        "hannahcole.office@example.net",
    ],
)
def test_the_name_from_another_address_is_found(sender):
    assert found(sender) == {"people.name_used"}


@pytest.mark.parametrize(
    "sender",
    [
        "Hannah Cole <hannah@example.com>",
        "Hannah Cole <HANNAH.COLE.EXAMPLE@gmail.com>",
        "Hannah Coleman <a@example.net>",
        "Hannah Reed <a@example.net>",
        "Cole Haan <a@example.net>",
        "Nicole Channah <a@example.net>",
        "News <a@example.net>",
        "José Ruiz <a@example.net>",
    ],
)
def test_the_real_person_and_other_names_are_fine(sender):
    assert found(sender) == set()


def test_a_known_service_may_send_in_their_name():
    assert not sent_by("docusign.net", "Hannah Cole via DocuSign <dse@docusign.net>")
    # an unknown one could be anybody
    assert sent_by("example.net", "Hannah Cole via DocuSign <dse@example.net>")
    # and a service always says who it is
    assert sent_by("docusign.net", "Hannah Cole <dse@docusign.net>")


def test_a_forwarded_scam_is_found_too():
    text = (
        "Is this you?\n\n---------- Forwarded message ---------\n"
        "From: Hannah Cole <office.boss@gmail.com>\nDate: Mon, 7 Dec 2026\nSubject: Hi\n"
        "To: <me@example.com>\n\nAre you at your desk?"
    )
    assert found("Hannah Cole <hannah@example.com>", text=text) == {"people.name_used"}


def uses(name: str, sender: str) -> bool:
    check = PeopleAnalyzer([Person(name=name, emails=["w@example.com"])])
    return bool(signals(run(check, make_email(from_=sender))))


@pytest.mark.parametrize(
    ("name", "sender"),
    [
        ("Hannah Cole", "CEO <hannah.cole@example.net>"),
        ("Hannah Cole", "cole.hannah22@example.net"),
        ("Hannah Cole", "HannahCole <a@example.net>"),
        ("Hannah Cole", "H a n n a h C o l e <a@example.net>"),
        ("Hannah Cole", "Hannah C0le <a@example.net>"),
        ("Dr. John Smith", "John Smith <a@example.net>"),
        ("J\u00fcrgen Gro\u00df", "Juergen Gross <a@example.net>"),
        ("J\u00fcrgen Gro\u00df", "Jurgen Gross <a@example.net>"),
        ("S\u00f8ren \u0141ukasz", "Soren Lukasz <a@example.net>"),
        ("Mary-Jane O'Brien", "Maryjane OBrien <a@example.net>"),
        ("\u738b\u4f1f", "\u738b \u4f1f <a@example.net>"),
        ("\u041e\u043b\u0435\u0433 \u041f\u043e\u043f\u043e\u0432",
         "\u041e\u043b\u0435\u0433 \u041f\u043e\u043f\u043e\u0432 <a@example.net>"),
    ],
)  # fmt: skip
def test_other_ways_to_write_a_name_are_found(name, sender):
    assert uses(name, sender)


@pytest.mark.parametrize(
    ("name", "sender"),
    [
        ("\u738b \u4f1f", "Bob Reed <bob@example.org>"),
        ("\u674e Wang", "Bob Wang <bob@example.org>"),
        ("\u041e\u043b\u0435\u0433 \u041f\u043e\u043f\u043e\u0432",
         "\u041e\u043b\u0435\u0433 \u0421\u043c\u0438\u0440\u043d\u043e\u0432 <a@example.net>"),
        ("Ann Lee", "joann.leeds@example.net"),
        ("Ann Lee", "joannlee@example.net"),
        ("Wei Li", "wei.liang@example.net"),
    ],
)  # fmt: skip
def test_people_with_other_names_are_left_alone(name, sender):
    assert not uses(name, sender)


def test_a_mistake_in_the_list_gives_a_short_message(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("people:\n  - name: Hannah\n    emails: [a@example.com]\n")
    mail = tmp_path / "a.eml"
    mail.write_bytes(build_eml())
    result = CliRunner().invoke(app, ["scan-eml", str(mail), "--offline", "-c", str(config)])
    assert result.exit_code == 2
    assert "first and last name" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "person",
    [
        {"name": "Hannah", "emails": ["a@example.com"]},
        {"name": "!! ??", "emails": ["a@example.com"]},
        {"name": "Hannah Cole", "emails": []},
        {"name": "Hannah Cole", "emails": ["not an address"]},
    ],
)
def test_the_list_must_make_sense(person):
    # one first name would match far too many people
    with pytest.raises(ValidationError):
        Person(**person)


def test_it_is_flagged_only_when_the_list_is_filled_in():
    email = make_email(from_="Hannah Cole <office.boss@gmail.com>", text="Are you free today?")
    off = Settings(secrets=Secrets(_env_file=None))
    on = off.model_copy(update={"people": [HANNAH]})
    assert asyncio.run(analyze_email(email, off)).level.rank < Level.SUSPICIOUS.rank
    assert asyncio.run(analyze_email(email, on)).level.rank >= Level.SUSPICIOUS.rank
    assert "people" in {a.name for a in build_analyzers(on, None)}
