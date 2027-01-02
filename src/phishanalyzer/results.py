"""Code Created by: Eric Bertero

[2026-12-27]
* results.py
* Sorts a checked email into dangerous, careful, not checked or fine.
"""

from __future__ import annotations

from typing import Any

from phishanalyzer.models import Level

# From here one finding alone is enough to warn about, even when the total score is low
SERIOUS_POINTS = 20

# The word model only guesses, so it needs a second sign before anyone is warned
GUESSES = ("wording.like_phishing",)

RESULTS = ("danger", "careful", "unchecked", "fine")


def counted(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only the findings that speak against the email."""
    return [
        f
        for f in findings
        if f.get("force_critical") or (f.get("points", 0) > 0 and not f.get("unavailable"))
    ]


def result_of(level: Level | str | None, partial: bool, findings: list[dict[str, Any]]) -> str:
    """The group an email belongs to on the dashboard.

    The answer is saved with every email. If these rules change, give the trigger in
    storage/db.py a new name and empty every saved answer when it is made, so they are all
    worked out again.
    """
    if level is None:
        return "unchecked"  # the check failed, so nothing is known about it
    level = Level(level)
    if level.rank >= Level.HIGH.rank:
        return "danger"
    # A low score is only "fine" when no single finding is serious. A program hidden in a zip
    # scores low when everything else about the email looks normal
    serious = any(
        f.get("force_critical")
        or (f.get("points", 0) >= SERIOUS_POINTS and f.get("signal") not in GUESSES)
        for f in counted(findings)
    )
    if level.rank > Level.LOW.rank or serious:
        return "careful"
    # A check that didn't run must never make an email look safe
    return "unchecked" if partial else "fine"
