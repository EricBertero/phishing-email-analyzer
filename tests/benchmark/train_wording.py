"""Code Created by: Eric Bertero

2026-12-27
* train_wording.py
* Learns the word model from the made-up emails in emails.yaml and saves it as a plain list of
  words and numbers.

Only the "tune" emails are used, never the "fresh" ones. Made-up emails alone made the model
suspicious of normal mail it had never seen, so it can also learn from a folder of real normal
mail: the public SpamAssassin collection, which stays outside the repo. Words that are only in the
real mail are left out, so nothing from it ends up in the model, only the numbers change.

Run it from the repo root after changing the tune emails, with the "ham" folders unpacked:
python -m tests.benchmark.train_wording /path/to/mail
"""

from __future__ import annotations

import json
import math
import random
import sys
from collections import Counter
from itertools import chain
from pathlib import Path

from phishanalyzer.analyzers.wording import features, words_of
from phishanalyzer.parsing import parse_message
from tests.benchmark.runner import build, load_cases

MODEL = Path("src/phishanalyzer/data/wording.json")
# a word has to be in this many emails to count
MIN_EMAILS = 3
# how many times to go over all emails, how big the steps are, and how hard to keep numbers small
ROUNDS = 60
STEP = 0.5
SHRINK = 0.005

# how many real emails to learn from, the others are left for testing
REAL_EMAILS = 1000

Example = tuple[dict[str, float], bool]


def examples(cases: list[dict]) -> list[Example]:
    """The words of each email, and true when it's phishing."""
    found = []
    for case in cases:
        for piece in chain(*words_of(parse_message(build(case)))):
            found.append((features(piece), case["label"] == "phishing"))
    return found


def real_mail(folder: Path) -> list[Path]:
    """All the real emails in a mixed order that is always the same."""
    files = sorted(f for f in folder.rglob("*") if f.is_file() and f.name != "cmds")
    random.Random(1).shuffle(files)
    return files


def normal_examples(files: list[Path]) -> list[Example]:
    """The start of each real email. They only teach the model what's normal."""
    pieces = [p for f in files for v in words_of(parse_message(f.read_bytes())) for p in v[:2]]
    return [(features(piece), False) for piece in pieces]


def train(data: list[Example], extra: list[Example] | None = None) -> dict:
    """Logistic regression: move each word's number a bit whenever the guess is wrong."""
    seen = Counter(word for found, _ in data for word in found)
    # only the words of our own emails count, also when learning from real mail
    ours = {word for word, n in seen.items() if n >= MIN_EMAILS}
    data = data + [({w: n for w, n in f.items() if w in ours}, label) for f, label in extra or []]
    seen = Counter(word for found, _ in data for word in found)
    # a rare word says more about an email than one that is everywhere
    rare = {w: 1 + math.log((1 + len(data)) / (1 + n)) for w, n in seen.items() if w in ours}
    weights = dict.fromkeys(rare, 0.0)
    steps = dict.fromkeys(rare, 1e-6)
    start, bad = 0.0, sum(label for _, label in data)
    # there are more normal emails than phishing ones, so each phishing one counts more
    worth = {True: len(data) / (2 * bad), False: len(data) / (2 * (len(data) - bad))}
    rows = []
    for found, label in data:
        row = {w: n * rare[w] for w, n in found.items() if w in rare}
        length = math.sqrt(sum(v * v for v in row.values())) or 1
        rows.append(([(w, v / length) for w, v in row.items()], label))
    # the same order every time, so the same emails always give the same model
    order = random.Random(0)
    for _ in range(ROUNDS):
        order.shuffle(rows)
        for row, label in rows:
            total = start + sum(weights[w] * v for w, v in row)
            wrong = (1 / (1 + math.exp(-total)) - label) * worth[label]
            start -= 0.02 * wrong
            for w, v in row:
                slope = wrong * v + SHRINK * weights[w]
                # words that moved a lot already take smaller steps
                steps[w] += slope * slope
                weights[w] -= STEP * slope / math.sqrt(steps[w])
    words = {w: [round(rare[w], 2), round(weights[w], 2)] for w in sorted(rare)}
    # the ones near zero change nothing
    return {"start": round(start, 3), "words": {w: n for w, n in words.items() if n[1]}}


def main(folder: Path) -> None:
    extra = normal_examples(real_mail(folder)[:REAL_EMAILS])
    if len(extra) < REAL_EMAILS:
        sys.exit(f"Found too few emails in {folder}")
    model = train(examples([c for c in load_cases() if c["set"] == "tune"]), extra)
    # one word per line, so a change is easy to read
    lines = ",\n".join(f"{json.dumps(w)}: {json.dumps(n)}" for w, n in model["words"].items())
    text = f'{{"start": {model["start"]}, "words": {{\n{lines}\n}}}}\n'
    MODEL.write_text(text, encoding="utf-8")
    print(len(model["words"]), "words,", len(text) // 1000, "KB")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
