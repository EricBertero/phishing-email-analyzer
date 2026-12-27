"""Code Created by: Eric Bertero

2026-12-27
* test_benchmark.py
* Fails when a change makes detection worse: an attack that used to be caught gets missed,
  or a normal email gets flagged.
"""

from tests.benchmark.runner import load_known, run_benchmark, summary


def test_detection_did_not_get_worse(capsys):
    results = run_benchmark()
    # print the rates in the CI log, also when the test passes
    with capsys.disabled():
        print("\n" + summary(results))
    # list the mistakes made this time
    missed = {r.case["id"] for r in results if not r.correct and r.case["label"] == "phishing"}
    alarms = {r.case["id"] for r in results if not r.correct and r.case["label"] == "normal"}
    known = load_known()
    # the lists must match exactly, so a fixed mistake has to be taken off the list too
    assert missed == set(known["missed_attacks"])
    assert alarms == set(known["false_alarms"])


def test_every_email_has_its_own_id():
    ids = [r.case["id"] for r in run_benchmark()]
    assert len(ids) == len(set(ids))
