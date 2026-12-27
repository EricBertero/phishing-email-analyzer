"""Code Created by: Eric Bertero

2026-12-27
* test_benchmark.py
* Fails when a change makes detection worse: an attack that used to be caught gets missed,
  or a normal email gets flagged.
"""

import pytest

from phishanalyzer.models import Kind
from tests.benchmark.runner import load_cases, load_known, run_benchmark, summary


# once without knowing who usually writes, and once where every sender is a stranger
@pytest.mark.parametrize("strangers", [False, True])
def test_detection_did_not_get_worse(capsys, strangers):
    results = run_benchmark(strangers)
    # print the rates in the CI log, also when the test passes
    with capsys.disabled():
        print("\nEvery sender is new:" if strangers else "\nSenders not compared:")
        print(summary(results))
    # list the mistakes made this time
    missed = {r.case["id"] for r in results if not r.correct and r.case["label"] == "phishing"}
    alarms = {r.case["id"] for r in results if not r.correct and r.case["label"] == "normal"}
    known = load_known()["strangers" if strangers else "normal"]
    # the lists must match exactly, so a fixed mistake has to be taken off the list too
    assert missed == set(known["missed_attacks"])
    assert alarms == set(known["false_alarms"])


def test_adverts_are_not_called_phishing():
    adverts = run_benchmark(strangers=True, label="spam")
    # nobody has to act on spam, so calling it an attack would scare people for nothing
    assert [r.case["id"] for r in adverts if r.verdict.kind == Kind.PHISHING] == []
    # nearly two out of three adverts that nobody had read before are recognised
    fresh = [r for r in adverts if r.case["set"] == "fresh"]
    assert sum(r.verdict.kind == Kind.SPAM for r in fresh) >= len(fresh) * 0.6


def test_every_email_has_its_own_id():
    ids = [case["id"] for case in load_cases()]
    assert len(ids) == len(set(ids))
