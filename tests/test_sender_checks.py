"""Code Created by: Eric Bertero

[2026-12-27]
* test_sender_checks.py
* Checks the SPF, DKIM and DMARC rows: passed, failed, missing and not trusted.
"""

import asyncio

import pytest
from conftest import build_eml

from phishanalyzer.analyzers.auth import AuthAnalyzer
from phishanalyzer.parsing import parse_message
from phishanalyzer.web.sender_checks import sender_checks


def rows(*signals):
    # the rows for a list of findings, keyed by the check's name
    findings = [{"signal": f"auth.{s}", "evidence": {}} for s in signals]
    return {c.name: c for c in sender_checks(findings)}


def test_pass_fail_and_missing_are_told_apart():
    r = rows("spf_pass", "dkim_fail", "dmarc_none")
    assert [r["SPF"].answer, r["DKIM"].answer, r["DMARC"].answer] == [
        "Passed",
        "Failed",
        "No result",
    ]
    assert r["DMARC"].color == "none" and "not a failure" in r["DMARC"].meaning


def test_no_record_is_not_called_a_failure():
    r = rows("no_results")
    assert {c.answer for c in r.values()} == {"Not recorded"}


def test_a_pass_the_sender_could_have_typed_is_not_shown_as_passed():
    r = rows("untrusted_results", "spf_fail")
    assert r["SPF"].answer == "Failed"
    assert r["DKIM"].answer == r["DMARC"].answer == "Can't confirm"


def test_nothing_is_shown_when_the_checks_never_ran():
    assert sender_checks([{"signal": "urls.shortener"}]) == []


@pytest.mark.parametrize(
    "result", ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"]
)
def test_every_spf_result_has_its_own_words(result):
    header = f"mx.example.com; spf={result}"
    email = parse_message(build_eml(headers=[("Authentication-Results", header)]), provider_id="1")
    found = [f.model_dump(mode="json") for f in asyncio.run(AuthAnalyzer().analyze(email))]
    # a pass nobody can vouch for is shown as unconfirmed, the rest as themselves
    spf = next(c for c in sender_checks(found) if c.name == "SPF")
    assert spf.answer != "Not recorded"


def test_full_results_say_missing_untrusted_and_policy():
    evidence = {
        "trusted": False,
        "spf": {"result": "pass", "domain": "shop.example"},
        "dkim": [],
        "dmarc": {"result": "fail", "policy": "reject"},
        "from_domain": "bank.example",
    }
    r = {c.name: c for c in sender_checks([{"signal": "auth.checks", "evidence": evidence}])}
    assert r["SPF"].answer == "Can't confirm" and r["DKIM"].answer == "Not recorded"
    assert r["DMARC"].answer == "Failed" and "refused" not in r["DMARC"].detail


def test_the_senders_own_signature_is_the_one_shown():
    evidence = {
        "trusted": True,
        "dkim": [
            {"result": "pass", "domain": "mailer.example"},
            {"result": "pass", "domain": "shop.example"},
        ],
        "from_domain": "shop.example",
    }
    r = {c.name: c for c in sender_checks([{"signal": "auth.checks", "evidence": evidence}])}
    assert r["DKIM"].answer == "Passed" and "shop.example" in r["DKIM"].detail


def test_old_rows_with_odd_or_untrusted_results():
    assert rows("spf_hardfail")["SPF"].answer == "Not passed"
    assert rows("untrusted_results", "dkim_unaligned")["DKIM"].answer == "Can't confirm"
