# Code Created by: Eric Bertero
#
# [2026-12-27]
# * test_desktop.py
# * Tests starting the app as a normal program, without a command line.

import logging
import os
import socket
import sys

import portalocker
import pytest

from phishanalyzer import desktop, notify
from phishanalyzer.cli import SIGN_IN_AGAIN
from phishanalyzer.config import Secrets, load_settings
from phishanalyzer.providers import AuthRequired


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A made-up user folder. Also puts everything back that starting the app changes."""
    folder = tmp_path / "home"
    monkeypatch.setenv("PHISH_HOME", str(folder))
    monkeypatch.setenv("PHISH_DASHBOARD_PORT", "")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(desktop, "start_tray", lambda url, folder: None)
    return folder


@pytest.fixture
def opened(monkeypatch):
    pages = []
    monkeypatch.setattr(desktop.webbrowser, "open", pages.append)
    monkeypatch.setattr(desktop, "is_up", lambda url: True)
    return pages


class RunNow:
    """Stands in for a thread, but does the work when it's started."""

    def __init__(self, target, args=(), daemon=None):
        self.start = lambda: target(*args)


def test_every_windows_user_has_their_own_folder(monkeypatch, tmp_path):
    monkeypatch.delenv("PHISH_HOME", raising=False)
    monkeypatch.setattr(desktop.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert desktop.data_folder() == tmp_path / desktop.APP_NAME


def test_start_runs_in_the_data_folder_on_a_free_port(home, monkeypatch):
    seen = {}

    def run_cli(arguments):
        settings = load_settings(secrets=Secrets(_env_file=None))
        seen.update(arguments=arguments, folder=os.getcwd(), port=settings.dashboard.port)
        seen["address"] = (home / "address.txt").read_text()
        return 0

    monkeypatch.setattr(desktop, "run_cli", run_cli)
    with socket.socket() as other:
        # Another program already uses the first port
        try:
            other.bind(("127.0.0.1", desktop.PORTS[0]))
            other.listen()
        except OSError:
            pass  # really used on this computer, which is just as good
        assert desktop.main(["--background"]) == 0
    assert seen["arguments"] == ["run"] and seen["folder"] == str(home)
    assert seen["port"] != desktop.PORTS[0]
    assert seen["address"] == f"http://127.0.0.1:{seen['port']}/"
    assert not (home / "address.txt").exists()


def test_second_start_shows_the_running_app(home, opened, monkeypatch):
    monkeypatch.setattr(desktop, "run_cli", lambda arguments: pytest.fail("started twice"))
    home.mkdir()
    (home / "address.txt").write_text("http://127.0.0.1:8003/")
    with portalocker.Lock(home / "app.lock", "a"):
        assert desktop.main([]) == 0
        assert opened == ["http://127.0.0.1:8003/"]
        assert desktop.main(["--background"]) == 0  # started with Windows, so no browser
    assert len(opened) == 1


def test_second_start_says_why_nothing_opens(home, monkeypatch):
    shown = []
    monkeypatch.setattr(desktop, "show_error", shown.append)
    home.mkdir()
    with portalocker.Lock(home / "app.lock", "a"):
        assert desktop.main([]) == 0
    assert "internet" in shown[0]


@pytest.mark.parametrize("crash", [True, False])
def test_problems_are_shown_and_written_down(home, monkeypatch, crash):
    def run_cli(arguments):
        if crash:
            raise ValueError("bad config.yaml")
        return 1

    shown = []
    monkeypatch.setattr(desktop, "run_cli", run_cli)
    monkeypatch.setattr(desktop, "show_error", shown.append)
    monkeypatch.setattr(sys, "stdout", None)  # like a Windows program without a console
    monkeypatch.setattr(sys, "stderr", None)
    assert desktop.main(["--background"]) == 1
    assert len(shown) == 1 and (home / "app.log").exists()


def test_unusable_data_folder_is_shown(tmp_path, monkeypatch):
    shown = []
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("PHISH_HOME", str(tmp_path / "file" / "app"))
    monkeypatch.setattr(desktop, "show_error", shown.append)
    assert desktop.main(["--background"]) == 1
    assert "could not start" in shown[0]


def test_example_data_runs_next_to_the_real_app(home, monkeypatch):
    started = []
    monkeypatch.setattr(desktop, "run_cli", lambda arguments: started.append(arguments) or 0)
    home.mkdir()
    with portalocker.Lock(home / "app.lock", "a"):
        assert desktop.main(["--demo", "--background"]) == 0
    assert started[0][:2] == ["serve", "--demo"]
    assert int(started[0][-1]) in desktop.DEMO_PORTS


def test_private_links_stay_out_of_the_log(home, monkeypatch):
    monkeypatch.setattr(desktop, "run_cli", lambda arguments: 0)
    assert desktop.main(["--background"]) == 0
    assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)


def test_full_log_file_is_replaced(tmp_path, monkeypatch):
    monkeypatch.setattr(desktop, "MAX_LOG_BYTES", 10)
    with desktop.LogFile(tmp_path) as file:
        file.write("a long old log")
        file.write("new")
    assert (tmp_path / "app.log").read_text() == "new"
    assert (tmp_path / "app.old.log").read_text() == "a long old log"


def test_browser_is_not_opened_if_the_dashboard_never_starts(monkeypatch):
    monkeypatch.setattr(desktop.webbrowser, "open", lambda url: pytest.fail("opened"))
    assert desktop.open_when_ready("http://127.0.0.1:9/", seconds=0.1) is False


def test_all_parts_are_there(tmp_path):
    folder = os.getcwd()
    assert desktop.main(["--check"]) == 0
    assert os.getcwd() == folder


def test_expired_sign_in_is_announced_and_can_be_renewed(home, opened, monkeypatch):
    """Google and Microsoft end a sign-in now and then. The app must not just stop."""
    runs, shown = [], []

    def run_cli(arguments):
        runs.append(arguments)
        if len(runs) == 1:
            return SIGN_IN_AGAIN
        notify.not_checking()  # what the second start does without a sign-in
        return 0

    monkeypatch.setattr(desktop, "RESTART_SECONDS", 0)
    monkeypatch.setattr(desktop, "run_cli", run_cli)
    monkeypatch.setattr(desktop, "show_error", shown.append)
    monkeypatch.setattr(notify, "listener", None)
    # run the message right away instead of next to the app
    monkeypatch.setattr(desktop.threading, "Thread", RunNow)
    assert desktop.main(["--background"]) == 0
    assert len(runs) == 2 and "aren't being checked" in shown[0]
    assert opened[0].endswith("/setup")


@pytest.mark.parametrize(
    ("choices", "told"), [(None, 0), ('{"started": true}', 1), ('{"started": false}', 1)]
)
def test_start_without_a_sign_in_tells_who_expects_checks(home, monkeypatch, choices, told):
    def connect(settings, **kwargs):
        raise AuthRequired("signed out")

    calls = []
    (home / "data").mkdir(parents=True)
    if choices:
        (home / "data" / "choices.json").write_text(choices)
    monkeypatch.chdir(home)
    monkeypatch.setattr(notify, "listener", lambda: calls.append(1))
    monkeypatch.setattr("phishanalyzer.cli.connect", connect)
    monkeypatch.setattr("phishanalyzer.cli._serve", lambda settings, port, demo: None)
    assert desktop.run_cli(["run"]) == 0
    assert len(calls) == told


def test_no_endless_restarts(home, monkeypatch):
    codes, shown = [SIGN_IN_AGAIN, 0], []
    monkeypatch.setattr(desktop, "run_cli", lambda arguments: codes.pop(0))
    monkeypatch.setattr(desktop, "show_error", shown.append)
    assert desktop.main(["--background"]) == SIGN_IN_AGAIN
    assert codes == [0] and len(shown) == 1


def test_run_says_when_the_sign_in_ended(home, monkeypatch):
    class Mailbox:
        name = "gmail"

        def __getattr__(self, name):
            def answer(*args):
                if name == "mailbox":
                    return "gmail:me@example.com"
                raise AuthRequired("signed out")

            return answer

    home.mkdir()
    monkeypatch.chdir(home)
    monkeypatch.setattr("phishanalyzer.cli.connect", lambda settings, **kwargs: Mailbox())
    assert desktop.run_cli(["run", "--no-dashboard"]) == SIGN_IN_AGAIN
