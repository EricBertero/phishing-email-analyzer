"""Code Created by: Eric Bertero

[2026-12-29]
* test_settings_people.py
* Checks the parts of the Settings page for company names and how long results are kept.
"""

import asyncio  # runs the async parts
import json  # reads the saved choices file

import pytest
from test_dashboard import csrf_of, env  # noqa: F401
from typer.testing import CliRunner

from phishanalyzer.analyzers import offline_analyzers
from phishanalyzer.cleanup import delete_everything, saved_places
from phishanalyzer.cli import app
from phishanalyzer.config import Settings, choices_file
from phishanalyzer.models import Email
from phishanalyzer.web.setup import load_choices, save_choices, was_set_up


@pytest.fixture(autouse=True)
def data_folder(settings, tmp_path):
    """Keep the saved choices inside the test's own folder."""
    settings.paths.db = tmp_path / "data" / "app.db"


def post(env, path: str, **form):  # noqa: F811
    """Send one of the Settings forms."""
    form.setdefault("csrf", csrf_of(env))
    return env.client.post(path, data=form, follow_redirects=False)


def add(env, name="Hannah Cole", emails="hannah@example.com"):  # noqa: F811
    return post(env, "/settings/people", name=name, emails=emails)


def impersonation(settings) -> list[str]:
    """Run the checks on a stranger using Hannah's name."""
    mail = Email(from_display="Hannah Cole", from_addr="ceo.desk@example.net", subject="Hi")
    checker = next(a for a in offline_analyzers(settings) if a.name == "people")
    return [f.signal for f in asyncio.run(checker.analyze(mail))]


def test_added_person_is_checked_right_away(env):  # noqa: F811
    checkers = offline_analyzers(env.settings)  # built before the name was added
    assert add(env).headers["location"].endswith("notice=saved")
    mail = Email(from_display="Hannah Cole", from_addr="ceo.desk@example.net")
    people = next(a for a in checkers if a.name == "people")
    assert asyncio.run(people.analyze(mail))
    assert "Hannah Cole" in env.client.get("/settings").text


def test_adding_the_same_name_adds_the_address(env):  # noqa: F811
    add(env)
    add(env, "hannah cole", "h.cole@example.org, hannah@example.com")
    assert len(env.settings.people) == 1
    assert env.settings.people[0].emails == ["hannah@example.com", "h.cole@example.org"]


def test_remove_a_person(env):  # noqa: F811
    add(env)
    post(env, "/settings/people/remove", name="Hannah Cole")
    assert env.settings.people == []
    assert impersonation(env.settings) == []


@pytest.mark.parametrize(
    "name, emails",
    [("Hannah", "hannah@example.com"), ("Hannah Cole", "not an address"), ("Hannah Cole", "")],
)
def test_bad_input_is_refused(env, name, emails):  # noqa: F811
    assert "notice=bad-person" in add(env, name, emails).headers["location"]
    assert env.settings.people == []


def test_bad_form_changes_nothing(env):  # noqa: F811
    assert (
        "bad-csrf"
        in post(env, "/settings/people", name="A B", emails="a@b.c", csrf="x").headers["location"]
    )
    assert "bad-csrf" in post(env, "/settings/keep", days="30", csrf="x").headers["location"]
    reply = post(env, "/settings/keep", days="30")  # shorter, but the box isn't ticked
    assert "confirm-delete" in reply.headers["location"]
    assert post(env, "/settings/keep", days="7").status_code == 400
    assert env.settings.people == [] and env.settings.keep_days == 90


def test_choices_come_back_after_a_restart(env):  # noqa: F811
    add(env)
    post(env, "/settings/keep", days="365")
    post(env, "/settings", dangerous="move")  # saving something else must keep them
    again = Settings()
    again.paths = env.settings.paths
    load_choices(again)
    assert again.keep_days == 365
    assert [p.name for p in again.people] == ["Hannah Cole"]
    assert again.quarantine_critical is True


def test_saving_a_name_does_not_count_as_setting_up(env):  # noqa: F811
    add(env)
    assert not was_set_up(env.settings)


def test_a_damaged_choices_file_is_ignored(env):  # noqa: F811
    path = choices_file(env.settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"keep_days": True, "people": [{"name": "x"}, 5]}))
    load_choices(env.settings)
    assert env.settings.keep_days == 90 and env.settings.people == []


def test_delete_everything_removes_the_names(env):  # noqa: F811
    add(env)
    save_choices(env.settings)
    assert choices_file(env.settings).resolve() in saved_places(env.settings)
    delete_everything(env.settings)
    assert not choices_file(env.settings).exists()


def test_pasted_addresses_are_cleaned_up(env):  # noqa: F811
    add(env, emails="Hannah<mailto:Hannah@Example.com>, h.cole@example.org.")
    assert env.settings.people[0].emails == ["hannah@example.com", "h.cole@example.org"]


@pytest.mark.parametrize("name", ["Dr Smith", "Hannah M.", "Sig Me"])
def test_names_that_would_flag_strangers_are_refused(env, name):  # noqa: F811
    assert "bad-person" in add(env, name).headers["location"]


def test_shorter_keeping_time_works_when_confirmed(env):  # noqa: F811
    post(env, "/settings/keep", days="30", delete_older="true")
    assert env.settings.keep_days == 30


def test_a_broken_file_deletes_nothing(env):  # noqa: F811
    path = choices_file(env.settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{half a fi")
    load_choices(env.settings)
    assert env.settings.keep_days == 0


def test_scan_eml_uses_the_saved_names(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # the command uses the data folder next to where it runs
    (tmp_path / "data").mkdir()
    saved = {"people": [{"name": "Hannah Cole", "emails": ["hannah@example.com"]}]}
    (tmp_path / "data" / "choices.json").write_text(json.dumps(saved))
    mail = tmp_path / "m.eml"
    mail.write_text("From: Hannah Cole <ceo.desk@example.net>\nSubject: Hi\n\nHello\n")
    out = CliRunner().invoke(app, ["scan-eml", str(mail), "--offline", "--json"]).stdout
    assert "people.name_used" in out


def test_a_missing_at_sign_is_not_saved(env):  # noqa: F811
    reply = add(env, emails="hannah@example.com, h.cole.example.org")
    assert "bad-person" in reply.headers["location"]
    assert env.settings.people == []


def test_saving_over_a_broken_file_still_deletes_nothing(env):  # noqa: F811
    path = choices_file(env.settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{half a fi")
    load_choices(env.settings)
    add(env)
    again = Settings()
    again.paths = env.settings.paths
    load_choices(again)
    assert again.keep_days == 0
