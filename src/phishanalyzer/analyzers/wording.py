"""Code Created by: Eric Bertero

2026-12-27
* wording.py
* Compares the words of an email with a small word model learned from made-up example emails.

The other checks look for exact phrases, so a scammer who words it differently gets past them.
This one knows how often each word shows up in phishing and in normal mail, and adds that up.
It runs on this computer, needs no network and only adds a few points. The model is a plain list
of words and numbers in data/wording.json. tests/benchmark/train_wording.py builds it.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from importlib import resources
from itertools import pairwise

from phishanalyzer.analyzers.foreign_links import foreign_links
from phishanalyzer.analyzers.fraud import split_quotes
from phishanalyzer.domains import is_webmail
from phishanalyzer.models import Email, Finding, Severity
from phishanalyzer.parsing.text import message_text, normalise

# how many words to look at, and how many of those make one piece
MAX_WORDS = 2000
PIECE = 150
# Too few words say nothing about an email
MIN_WORDS = 4
# A long newsletter has many pieces, and one of them can look odd by chance. So the pieces between
# the first and the last have to be this much surer.
MIDDLE = 0.2
# If we know fewer of the words than this, it's a subject or language the model never saw
FAMILIAR = 0.6
# (at least this sure, points). Being a new sender adds nothing extra on top of this check, so
# it can never cause a warning without a second sign.
STEPS = ((0.7, 25), (0.5, 15))

_LINK = re.compile(r"https?://\S+|\bwww\.\S+", re.I)
_WORD = re.compile(r"\w+")


def words_of(email: Email) -> list[list[str]]:
    """The words of an email in pieces, each with a few facts about the email added."""
    # what the sender wrote, without the older messages below it
    text, _ = split_quotes(message_text(email))
    # links are judged by other checks, and digits only count as "some number"
    text = re.sub(r"\d", "0", _LINK.sub(" link ", normalise(text))).lower()
    words = _WORD.findall(text)
    if len(words) > MAX_WORDS:
        # look at the end too, or a scam could hide behind a long start
        words = words[: MAX_WORDS // 2] + words[-MAX_WORDS // 2 :]
    facts = [
        name
        for name, true in (
            ("_foreign_link", bool(foreign_links(email))),
            ("_link", bool(email.urls)),
            ("_webmail", is_webmail(email.from_addr)),
            ("_attachment", bool(email.attachments)),
        )
        if true
    ]
    # A long harmless text must not water down the scam in it, so every piece is judged alone.
    # The pieces overlap by half, so nothing falls between two of them.
    starts = list(range(0, max(len(words) - PIECE, 0), PIECE // 2))
    # the last piece always ends with the last word
    starts.append(max(len(words) - PIECE, 0))
    return [words[i : i + PIECE] + facts for i in starts]


def features(words: list[str]) -> dict[str, float]:
    """Count the words and the pairs of words. A word used often counts a bit more."""
    pairs = [f"{a} {b}" for a, b in pairwise(words) if a[0] != "_" != b[0]]
    return {word: 1 + math.log(n) for word, n in Counter(words + pairs).items()}


def sureness(found: dict[str, float], model: dict) -> tuple[float, list[str]]:
    """How much it looks like phishing from 0 to 1, and the words that say so."""
    weights = model["words"]
    known = {word: count for word, count in found.items() if word in weights}
    length = math.sqrt(sum((n * weights[w][0]) ** 2 for w, n in known.items())) or 1
    # each word has how rare it is and how much it speaks for phishing
    parts = {w: n * weights[w][0] / length * weights[w][1] for w, n in known.items()}
    total = model["start"] + sum(parts.values())
    top = sorted((w for w in parts if parts[w] > 0 and w[0] != "_"), key=lambda w: -parts[w])
    return 1 / (1 + math.exp(-max(min(total, 30), -30))), top


def familiar(found: dict[str, float], model: dict) -> bool:
    """True when the model knows enough of the words to have an opinion."""
    single = [word for word in found if " " not in word]
    return sum(word in model["words"] for word in single) >= FAMILIAR * len(single)


@lru_cache
def load_model() -> dict:
    file = resources.files("phishanalyzer") / "data" / "wording.json"
    return json.loads(file.read_text(encoding="utf-8"))


class WordingAnalyzer:
    name = "wording"

    async def analyze(self, email: Email) -> list[Finding]:
        model = load_model()
        pieces = [p for p in words_of(email) if sum(w[0] != "_" for w in p) >= MIN_WORDS]
        results = []
        for number, found in enumerate(map(features, pieces)):
            if familiar(found, model):
                sure, words = sureness(found, model)
                results.append((sure - MIDDLE if 0 < number < len(pieces) - 1 else sure, words))
        if not results:
            return []
        sure, words = max(results, key=lambda result: result[0])
        points = next((points for least, points in STEPS if sure >= least), 0)
        if not points:
            return []
        return [
            Finding(
                signal="wording.like_phishing",
                points=points,
                severity=Severity.MEDIUM,
                message="The way it's written is closer to phishing than to normal mail. This is "
                "an estimate from a word model, so look at the other signs too.",
                # every word here is from our own list, so no password or code can be in it
                evidence={"words": words[:5], "sure": round(sure, 2)},
            )
        ]
