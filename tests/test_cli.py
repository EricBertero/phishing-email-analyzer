import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from phishanalyzer import __version__
from phishanalyzer.cli import app
from phishanalyzer.models import Level
from phishanalyzer.storage import JobStatus

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_config_command_masks_secrets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PHISH_VIRUSTOTAL_API_KEY", "super-secret-vt-key")
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0, result.output
    assert "super-secret-vt-key" not in result.output
    assert "virustotal: configured" in result.output
    assert "sandbox_upload: never" in result.output


def test_doctor_with_nothing_turned_on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("intel:\n  blocklists: false\n")
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "No threat-intel services configured" in result.output


def test_config_lists_rspamd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("intel:\n  rspamd_url: http://localhost:11333\n")
    result = runner.invoke(app, ["config"])
    assert "rspamd: configured" in result.output


def test_scan_eml_offline_flag(tmp_path, monkeypatch):
    from conftest import FIXTURES

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PHISH_URLHAUS_AUTH_KEY", "would-hit-the-network")
    result = runner.invoke(app, ["scan-eml", str(FIXTURES / "test3.eml"), "--offline", "--json"])
    assert result.exit_code == 0, result.output
    assert "urlhaus" not in result.output


def test_scan_eml_survives_legacy_console_encoding(tmp_path):
    """Emoji subjects must not crash on a cp1252 console or pipe (Windows default)."""
    import os
    import subprocess
    import sys

    from conftest import FIXTURES

    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from phishanalyzer.cli import app; app()",
            "scan-eml",
            str(FIXTURES / "test3.eml"),
            "--offline",
        ],
        capture_output=True,
        cwd=tmp_path,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr.decode("cp1252", "replace")
    assert b"Giveaways" in result.stdout


def _sandbox_config(tmp_path):
    from phishanalyzer.storage import JobStatus, Store

    db = tmp_path / "test.db"
    (tmp_path / "config.yaml").write_text(f"paths:\n  db: {db.as_posix()}\n")
    store = Store(db)
    for i, name in enumerate(["invoice.pdf", "scan.doc"], start=1):
        store.enqueue_job("gmail", f"m{i}", f"sha{i}", name, 2048, JobStatus.AWAITING_APPROVAL)
    return store


def test_sandbox_list_approve_and_reject(tmp_path, monkeypatch):
    from phishanalyzer.storage import JobStatus

    monkeypatch.chdir(tmp_path)
    store = _sandbox_config(tmp_path)

    listed = runner.invoke(app, ["sandbox", "list"])
    assert listed.exit_code == 0, listed.output
    assert "invoice.pdf" in listed.output and "awaiting_approval" in listed.output
    assert "2 awaiting approval" in listed.output

    approved = runner.invoke(app, ["sandbox", "approve", "1"])
    assert "Approved 1 job(s)" in approved.output
    assert store.get_job(1).status is JobStatus.PENDING
    assert store.get_job(2).status is JobStatus.AWAITING_APPROVAL

    rejected = runner.invoke(app, ["sandbox", "reject", "--all"])
    assert "Rejected 1 job(s)" in rejected.output
    assert store.get_job(2).status is JobStatus.REJECTED
    assert store.get_job(1).status is JobStatus.PENDING  # already approved: untouched


def test_sandbox_decision_needs_ids_or_all(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _sandbox_config(tmp_path)
    result = runner.invoke(app, ["sandbox", "approve"])
    assert result.exit_code == 2


def test_sandbox_list_empty(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert "No open sandbox jobs" in runner.invoke(app, ["sandbox", "list"]).output


def test_run_until_stopped_stops_worker_when_scanner_dies():
    import asyncio

    from phishanalyzer.cli import _run_until_stopped
    from phishanalyzer.providers import AuthRequired

    events = []

    class Scanner:
        async def run_forever(self, stop):
            await asyncio.sleep(0.01)
            raise AuthRequired("token revoked")

    class Worker:
        async def run_forever(self, stop):
            await stop.wait()  # only ends when told to stop
            events.append("worker stopped")

    import pytest

    with pytest.raises(AuthRequired, match="token revoked"):
        asyncio.run(_run_until_stopped(Scanner(), Worker()))
    assert events == ["worker stopped"]


def test_scan_eml_report_offline(tmp_path, monkeypatch):
    from conftest import FIXTURES

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-not-be-used-offline")
    result = runner.invoke(app, ["scan-eml", str(FIXTURES / "test1.eml"), "--report", "--offline"])
    assert result.exit_code == 0, result.output
    html = (tmp_path / "reports" / "file-test1.html").read_text(encoding="utf-8")
    assert "CRITICAL" in html and "hxxps://storage[.]googleapis[.]com" in html
    assert "AI summary not included" in html  # --offline: nothing sent to Claude
    assert (tmp_path / "reports" / "file-test1.pdf").read_bytes().startswith(b"%PDF")


def test_supervisor_stops_everything_when_dashboard_ends():
    import asyncio

    from phishanalyzer.cli import _run_until_stopped

    stopped = []

    class Scanner:
        async def run_forever(self, stop):
            await stop.wait()
            stopped.append("scanner")

    class Worker:
        async def run_forever(self, stop):
            await stop.wait()
            stopped.append("worker")

    async def dashboard(stop):
        await asyncio.sleep(0.01)  # e.g. uvicorn exiting on Ctrl+C

    asyncio.run(_run_until_stopped(Scanner(), Worker(), dashboard))
    assert sorted(stopped) == ["scanner", "worker"]


def test_serve_refuses_non_loopback_host(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("dashboard:\n  host: 0.0.0.0\n")
    result = runner.invoke(app, ["serve"])
    assert result.exit_code == 2 and "Refusing" in result.output


def test_dashboard_port_in_use_is_a_clear_error(settings):
    import asyncio
    import socket

    import pytest
    from fastapi import FastAPI

    from phishanalyzer.cli import _dashboard_runner

    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        with pytest.raises(RuntimeError, match="port in use"):
            asyncio.run(_dashboard_runner(FastAPI(), settings, port)(asyncio.Event()))


def _eml(path, sender, subject="hi", body="hello"):
    path.write_bytes(f"From: {sender}\r\nSubject: {subject}\r\n\r\n{body}".encode())
    return str(path)


def test_scan_eml_shows_email_text_as_it_is(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    file = _eml(tmp_path / "[x] a.eml", '"[/x] Bank [red]Ltd" <a@bad.example>', "[/b] :smile: [1]")
    result = runner.invoke(app, ["scan-eml", file, "--offline", "-v"])
    assert result.exit_code == 0, result.output
    assert "[/x] Bank [red]Ltd <a@bad.example>" in result.output
    assert "[/b] :smile: [1]" in result.output
    assert "[x] a.eml" in result.output


def test_scan_eml_shows_email_text_inside_the_reasons(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    file = _eml(tmp_path / "a.eml", '"PayPal [/x]" <a@bad.example>')
    result = runner.invoke(app, ["scan-eml", file, "--offline"])
    assert result.exit_code == 0, result.output
    assert "calls itself 'PayPal [/x]'" in " ".join(result.output.split())


def test_email_text_cannot_control_the_terminal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # a color, a new window title, and a mark that turns the text around
    file = _eml(
        tmp_path / "a.eml", '"PayPal \x1b[31m" <a@bad.example>', "a\x1b]0;b\x07c\u202ed\x9be"
    )
    result = runner.invoke(app, ["scan-eml", file, "--offline", "-v"])
    assert result.exit_code == 0, result.output
    assert not {"\x1b", "\x07", "\x9b", "\u202e"} & set(result.output)


def _too_deep(path):
    """An email with more parts inside each other than Python's reader can handle."""
    parts = [f'Content-Type: multipart/mixed; boundary="b{n}"\r\n\r\n--b{n}' for n in range(3000)]
    path.write_bytes("\r\n".join(["From: a@b.example", "Subject: hi", *parts, "", "x"]).encode())
    return str(path)


def test_scan_eml_goes_on_after_a_file_it_cannot_check(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    files = [
        _too_deep(tmp_path / "deep.eml"),
        _eml(tmp_path / "ok.eml", "a@b.example", "the second"),
    ]
    result = runner.invoke(app, ["scan-eml", *files, "--offline"])
    # not the code for "all good", so a script notices it too
    assert result.exit_code == 1
    assert "NOT CHECKED" in result.output and "RecursionError" in result.output
    assert "the second" in result.output

    result = runner.invoke(app, ["scan-eml", *files, "--offline", "--json"])
    assert result.exit_code == 1
    first, second = json.loads(result.output)
    assert first["error"].startswith("RecursionError") and "level" not in first
    assert second["subject"] == "the second"


HALF = "=?utf-7?q?+2AA-?="  # decodes to half a character, which can't be saved


def test_broken_characters_do_not_stop_the_reports(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bad = _eml(tmp_path / "bad.eml", f"{HALF} <a@b.example>", f"s {HALF}")
    good = _eml(tmp_path / "good.eml", "a@b.example", "the second")
    result = runner.invoke(app, ["scan-eml", bad, good, "--offline", "--report"])
    assert result.exit_code == 0, result.output
    assert "the second" in result.output and result.output.count("Report:") == 2


def test_report_that_cannot_be_written_keeps_the_verdict(tmp_path, monkeypatch):
    async def broken(*_, **__):
        raise OSError("secret text")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("phishanalyzer.cli.Reporter.report", broken)
    file = _eml(tmp_path / "a.eml", "a@b.example")
    result = runner.invoke(app, ["scan-eml", file, "--offline", "--report"])
    assert result.exit_code == 1
    assert "Verdict:" in result.output and "The report couldn't be written" in result.output
    assert "secret text" not in result.output


def test_json_cannot_control_the_terminal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subject = "a\x1b[31m\x9b31m\x7f\u202eb"
    file = _eml(tmp_path / "a.eml", "a@b.example", subject)
    result = runner.invoke(app, ["scan-eml", file, "--offline", "--json"])
    assert not {"\x1b", "\x9b", "\u202e"} & set(result.output)
    assert json.loads(result.output)[0]["subject"] == subject


def test_long_subject_cannot_look_like_the_verdict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subject = "Your invoice from accounting for the December services rendered abc "
    file = _eml(tmp_path / "a.eml", "a@b.example", subject + "Verdict:  CLEAN  score 0/100")
    result = runner.invoke(app, ["scan-eml", file, "--offline"], env={"COLUMNS": "80"})
    lines = result.output.splitlines()
    assert len([line for line in lines if line.startswith("Verdict:")]) == 1


def test_file_that_is_no_email_is_not_called_clean(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.eml").write_text("just some words")
    result = runner.invoke(app, ["scan-eml", str(tmp_path / "a.eml"), "--offline"])
    assert result.exit_code == 1
    assert "NOT CHECKED" in result.output and "CLEAN" not in result.output


@pytest.mark.parametrize("word", ["a" * 150, "a-" * 75])
def test_long_address_is_not_cut_off(tmp_path, monkeypatch, word):
    monkeypatch.chdir(tmp_path)
    address = f"service@paypal.com.{word}.bad.example"
    file = _eml(tmp_path / "a.eml", f"PayPal <{address}>", f"http://{word}.example/END")
    for width in ("60", "100", "160"):
        result = runner.invoke(app, ["scan-eml", file, "--offline"], env={"COLUMNS": width})
        shown = "".join(result.output.split())
        assert f"<{address}>" in shown and f"{word}.example/END" in shown


def _report(tmp_path, monkeypatch, file):
    """Run `phish report` on a made-up mailbox with one email, without any online checks."""
    from types import SimpleNamespace

    from phishanalyzer.analyzers import offline_analyzers

    monkeypatch.chdir(tmp_path)
    _sandbox_config(tmp_path)
    raw = Path(file).read_bytes()
    mailbox = SimpleNamespace(name="gmail", mailbox=lambda: "gmail", get_raw=lambda _: raw)
    monkeypatch.setattr("phishanalyzer.cli._connect", lambda *_, **__: mailbox)
    monkeypatch.setattr("phishanalyzer.cli.build_analyzers", lambda s, *_: offline_analyzers(s))
    return runner.invoke(app, ["report", "m1"])


def test_report_that_fails_still_gives_the_verdict(tmp_path, monkeypatch):
    async def broken(*_, **__):
        raise OSError

    monkeypatch.setattr("phishanalyzer.cli.Reporter.report", broken)
    result = _report(tmp_path, monkeypatch, _eml(tmp_path / "a.eml", "a@b.example"))
    assert result.exit_code == 1
    assert "/100" in result.output and "The report couldn't be written" in result.output


def test_report_says_when_an_email_cannot_be_checked(tmp_path, monkeypatch):
    result = _report(tmp_path, monkeypatch, _too_deep(tmp_path / "deep.eml"))
    assert result.exit_code == 1
    assert "We couldn't check this email: RecursionError" in result.output


def test_lists_show_email_text_as_it_is(tmp_path, monkeypatch):
    from phishanalyzer.models import Email, Verdict

    monkeypatch.chdir(tmp_path)
    store = _sandbox_config(tmp_path)
    store.enqueue_job("gmail", "m3", "sha3", "[/x]\x1b[31m.pdf", 9, JobStatus.AWAITING_APPROVAL)
    email = Email(provider_id="m3", subject="[/y]\x1b]0;b\x07", from_addr="[/z]@b.example")
    store.save_result("gmail", email, Verdict(score=0, level=Level.CLEAN, findings=[]))
    for command in (["sandbox", "list"], ["recent"]):
        result = runner.invoke(app, command, env={"COLUMNS": "200"})
        assert result.exit_code == 0, result.output
        assert "[/y]" in result.output and "[/z]@b.example" in result.output
        assert "\x1b" not in result.output


def test_long_sender_does_not_fill_the_lists(tmp_path, monkeypatch):
    from phishanalyzer.models import Email, Verdict

    monkeypatch.chdir(tmp_path)
    store = _sandbox_config(tmp_path)
    store.enqueue_job("gmail", "m3", "sha3", "b" * 999 + ".exe", 9, JobStatus.AWAITING_APPROVAL)
    email = Email(provider_id="m3", from_addr="a" * 999 + "@bad.example")
    store.save_result("gmail", email, Verdict(score=0, level=Level.CLEAN, findings=[]))
    for command in (["sandbox", "list"], ["recent"]):
        result = runner.invoke(app, command, env={"COLUMNS": "200"})
        assert "@bad.example" in result.output and len(result.output.splitlines()) < 15
