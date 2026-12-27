# Code Created by: Eric Bertero
#
# 2026-12-27
# * test_antivirus.py
# * Tests asking the computer's own antivirus about attachments

import sys

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.antivirus import AntivirusAnalyzer
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.intel import Intel
from phishanalyzer.intel.antivirus import TEST_FILE, Answer, WindowsAntivirus
from phishanalyzer.intel.base import IntelUnavailable


class FakeAmsi:
    """Stands in for Windows' amsi.dll and answers with fixed numbers."""

    def __init__(self, result=0, error=0, start_error=0):
        self.result, self.error, self.start_error = result, error, start_error
        self.scanned = []
        self.closed = 0

    def AmsiInitialize(self, name, context):
        context._obj.value = 1
        return self.start_error

    def AmsiScanBuffer(self, context, data, size, name, session, result):
        self.scanned.append((data[:size], name))
        result._obj.value = self.result
        return self.error

    def AmsiUninitialize(self, context):
        self.closed += 1


@pytest.mark.parametrize(
    ("number", "answer"),
    [
        (0, Answer.CLEAN),
        (1, Answer.CLEAN),
        (16384, Answer.BLOCKED),
        (20479, Answer.BLOCKED),
        (32768, Answer.MALWARE),
        (40000, Answer.MALWARE),
    ],
)
def test_windows_numbers_are_understood(number, answer):
    assert WindowsAntivirus(FakeAmsi(result=number)).scan(b"x", "a.bin") is answer


def test_file_is_handed_over_whole_and_the_connection_is_closed():
    amsi = FakeAmsi()
    WindowsAntivirus(amsi).scan(b"a\x00b", "a.bin")
    assert amsi.scanned == [(b"a\x00b", "a.bin")]
    assert amsi.closed == 1


@pytest.mark.parametrize("problem", [{"error": -2147024875}, {"start_error": -2147024891}])
def test_antivirus_that_is_off_is_unavailable(problem):
    # never read "could not scan" as "clean"
    with pytest.raises(IntelUnavailable):
        WindowsAntivirus(FakeAmsi(**problem)).scan(b"x", "a.bin")


class FakeAntivirus:
    service = "antivirus"

    def __init__(self, answers):
        self.answers = answers
        self.asked = []

    def scan(self, data, name):
        self.asked.append(name)
        answer = self.answers.get(name, Answer.CLEAN)
        if isinstance(answer, Exception):
            raise answer
        return answer


def check(files, **answers):
    antivirus = FakeAntivirus({k.replace("_", "."): v for k, v in answers.items()})
    found = run(AntivirusAnalyzer(antivirus), make_email(attachments=files))
    return found, antivirus


def test_malware_makes_the_email_critical():
    found, _ = check([("a.bin", b"1"), ("b.bin", b"2")], b_bin=Answer.MALWARE)
    assert signals(found) == {"attachments.antivirus_malware"}
    assert found[0].force_critical
    assert "b.bin" in found[0].message


def test_file_blocked_by_company_rules_adds_points_only():
    (finding,), _ = check([("a.bin", b"1")], a_bin=Answer.BLOCKED)
    assert finding.signal == "attachments.antivirus_blocked"
    assert finding.points > 0 and not finding.force_critical


def test_clean_files_add_nothing():
    assert check([("a.bin", b"1")])[0] == []


def test_one_failed_scan_is_partial_and_the_other_still_counts():
    found, _ = check(
        [("a.bin", b"1"), ("b.bin", b"2")],
        a_bin=IntelUnavailable("off"),
        b_bin=Answer.MALWARE,
    )
    assert "attachments.antivirus_malware" in signals(found)
    assert any(f.unavailable for f in found)


def test_same_file_twice_and_empty_files_are_not_scanned_again():
    _, antivirus = check([("a.bin", b"1"), ("b.bin", b"1"), ("c.bin", b"")])
    assert antivirus.asked == ["a.bin"]


def test_it_runs_only_on_windows_and_can_be_turned_off(monkeypatch):
    def names(**intel):
        settings = Settings(intel=intel, secrets=Secrets(_env_file=None))
        return {a.name for a in build_analyzers(settings, Intel(settings))}

    monkeypatch.setattr("phishanalyzer.intel.antivirus.sys.platform", "linux")
    assert "antivirus" not in names()
    monkeypatch.setattr("phishanalyzer.intel.antivirus.sys.platform", "win32")
    assert "antivirus" in names()
    assert "antivirus" not in names(antivirus=False)


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_real_windows_antivirus_flags_the_test_file():
    # EICAR is a harmless file that every antivirus agrees to flag
    antivirus = WindowsAntivirus()
    assert antivirus.scan(TEST_FILE, "eicar.com") is Answer.MALWARE
    assert antivirus.scan(b"just some text", "note.txt") is Answer.CLEAN
