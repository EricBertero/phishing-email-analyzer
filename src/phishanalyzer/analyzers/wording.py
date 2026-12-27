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


def words_of(email: Email) -> list[list[list[str]]]:
    """The words of each version of an email in pieces, with a few facts about it added."""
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
    bodies = [email.text_body, email.html_body]
    # An email can have a plain and an HTML version, and most readers only see one of them. So
    # they're judged apart, or junk in the version nobody sees could hide the scam in the other.
    versions = [
        email.model_copy(update={"text_body": bodies[0], "html_body": None}),
        email.model_copy(update={"text_body": None, "html_body": bodies[1]}),
    ]
    used = [version for version, body in zip(versions, bodies, strict=True) if body]
    return [_pieces(version, facts) for version in used or [email]]


def _pieces(email: Email, facts: list[str]) -> list[list[str]]:
    # what the sender wrote, without the older messages below it
    text, _ = split_quotes(message_text(email))
    # links are judged by other checks, and digits only count as "some number"
    text = re.sub(r"\d", "0", _LINK.sub(" link ", normalise(text))).lower()
    words = _WORD.findall(text)
    if len(words) > MAX_WORDS:
        # nobody reads this far, so the start and the end have to do
        words = words[: MAX_WORDS // 2] + words[-MAX_WORDS // 2 :]
    # Every piece is judged alone, so a harmless text around a scam doesn't water it down much.
    # The pieces overlap by half, so nothing falls between two of them.
    starts = list(range(0, max(len(words) - PIECE, 0), PIECE // 2))
    # the last piece always ends with the last word
    starts.append(max(len(words) - PIECE, 0))
    return [words[i : i + PIECE] + facts for i in starts]


def features(words: list[str]) -> dict[str, float]:
    """Count the words and the pairs of words. A word used often counts a bit more."""
    pairs = [f"{a} {b}" for a, b in pairwise(words) if a[0] != "_" != b[0]]
    return {word: 1 + math.log(n) for word, n in Counter(words + pairs).items()}


def sureness(found: dict[str, float], model: dict) -> float:
    """How much it looks like phishing, from 0 to 1."""
    weights = model["words"]
    known = {word: count for word, count in found.items() if word in weights}
    length = math.sqrt(sum((n * weights[w][0]) ** 2 for w, n in known.items())) or 1
    # each word has how rare it is and how much it speaks for phishing
    total = model["start"] + sum(
        n * weights[w][0] / length * weights[w][1] for w, n in known.items()
    )
    return 1 / (1 + math.exp(-max(min(total, 30), -30)))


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
        sure = max((_sure(pieces, model) for pieces in words_of(email)), default=0.0)
        points = next((points for least, points in STEPS if sure >= least), 0)
        if not points:
            return []
        return [
            Finding(
                signal="wording.like_phishing",
                points=points,
                severity=Severity.MEDIUM,
                message="It's worded more like phishing than normal mail, but that's only a guess.",
                # the words themselves are never saved, one of them could be a password
                evidence={"sure": round(sure, 2)},
            )
        ]


def _sure(pieces: list[list[str]], model: dict) -> float:
    """The highest answer of all the pieces that the model can judge."""
    best = 0.0
    for number, piece in enumerate(pieces):
        found = features(piece)
        if sum(word[0] != "_" for word in piece) < MIN_WORDS or not familiar(found, model):
            continue
        middle = 0 < number < len(pieces) - 1
        best = max(best, sureness(found, model) - (MIDDLE if middle else 0))
    return best
