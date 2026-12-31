"""Code Created by: Eric Bertero

2026-12-31
* real_mail.py
* Downloads real normal emails and counts how many of them get flagged by mistake.

The emails are the public "ham" collection of the SpamAssassin project, from 2002 and 2003. They
were written by real people, so they stay in a folder outside the repo and are never printed.
They're so old that they have no SPF, DKIM or DMARC results, so those checks aren't measured.

Run it from the repo root with: python -m tests.benchmark.real_mail [folder]
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import random
import sys
import tarfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import httpx

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.models import Email, Verdict
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from tests.benchmark.runner import FLAG_LEVEL, busy_mailbox

# {} is one of the names below
ADDRESS = "https://spamassassin.apache.org/old/publiccorpus/20030228_{}.tar.bz2"
# the fingerprint of each file, so a changed download is never used
FILES = {
    "easy_ham": "2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438",
    "easy_ham_2": "b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38",
    "hard_ham": "ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9",
}
# far more than the biggest file, so a wrong answer can't fill the disk
MAX_BYTES = 20_000_000
# where the downloads are kept
FOLDER = Path.home() / ".cache" / "phishanalyzer-benchmark"
# and where they must never be
REPO = Path(__file__).resolve().parents[2]
# the word model learns from this many of them, see train_wording.py
LEARNED = 1000


def download(folder: Path) -> None:
    """Get the files that aren't in the folder yet, and stop when one isn't the expected file."""
    if folder.resolve().is_relative_to(REPO):
        raise ValueError("choose a folder outside the repo, these are real people's emails")
    folder.mkdir(parents=True, exist_ok=True)
    for name, fingerprint in FILES.items():
        file = folder / f"{name}.tar.bz2"
        if not file.exists():
            data = b""
            with httpx.stream("GET", ADDRESS.format(name), timeout=60) as answer:
                answer.raise_for_status()
                for part in answer.iter_bytes():
                    data += part
                    if len(data) > MAX_BYTES:
                        raise ValueError(f"{name} is too big")
            _check(name, data, fingerprint)
            file.write_bytes(data)
        # also check a file from an earlier run
        _check(name, file.read_bytes(), fingerprint)


def _check(name: str, data: bytes, fingerprint: str) -> None:
    if hashlib.sha256(data).hexdigest() != fingerprint:
        raise ValueError(f"{name}.tar.bz2 isn't the expected file, delete it and try again")


def _unpack(file: Path) -> Iterator[tuple[str, bytes]]:
    """The name and content of each email. They're only read into memory, nothing is unpacked."""
    with tarfile.open(fileobj=io.BytesIO(file.read_bytes()), mode="r:bz2") as archive:
        for item in archive:
            # "cmds" is a list of commands and not an email
            if item.isfile() and not item.name.endswith("/cmds"):
                yield item.name, archive.extractfile(item).read()


def real_mail(folder: Path) -> list[tuple[str, bytes]]:
    """All the real emails in a mixed order that is always the same."""
    download(folder)
    emails = sorted(email for name in FILES for email in _unpack(folder / f"{name}.tar.bz2"))
    random.Random(1).shuffle(emails)
    return emails


def _parse(name: str, data: bytes) -> Email:
    try:
        email = parse_message(data)
    except Exception as exc:  # the error itself could show a piece of the email
        raise ValueError(f"could not read {name}: {type(exc).__name__}") from None
    # a check that fails writes this into the log
    email.message_id = name
    return email


def score(emails: list[tuple[str, bytes]]) -> list[Verdict]:
    """Score a few emails offline, like the app does in a mailbox where every sender is new."""
    settings = Settings(secrets=Secrets(_env_file=None))
    analyzers = build_analyzers(settings, None, busy_mailbox(), "gmail")
    return [
        asyncio.run(analyze_email(_parse(name, data), settings, analyzers)) for name, data in emails
    ]


def summary(names: list[str], verdicts: list[Verdict]) -> str:
    """Only names, numbers and the names of checks, never something from an email."""
    lines, reasons = [], Counter()
    flagged = [v.level.rank >= FLAG_LEVEL.rank for v in verdicts]
    for name, verdict, bad in zip(names, verdicts, flagged, strict=True):
        if bad:
            hits = {f.signal: f.points for f in verdict.findings if f.points}
            reasons.update(hits.keys())
            lines.append(f"FLAGGED {name} {verdict.score} {hits}")
    for title, part in (("all", flagged), ("not used for learning", flagged[LEARNED:])):
        share = sum(part) / max(len(part), 1)
        lines.append(f"{title}: {sum(part)} of {len(part)} flagged ({share:.2%})")
    partial = sum(v.partial for v in verdicts)
    lines.append(f"not fully checked: {partial}")
    lines += [f"  {count:3} {signal}" for signal, count in reasons.most_common()]
    return "\n".join(lines)


def main(folder: Path) -> None:
    emails = real_mail(folder)
    print(f"Scoring {len(emails)} real normal emails, this takes about a minute")
    groups = [emails[at : at + 100] for at in range(0, len(emails), 100)]
    # use all the processors
    with ProcessPoolExecutor() as pool:
        verdicts = [verdict for group in pool.map(score, groups) for verdict in group]
    print(summary([name for name, _ in emails], verdicts))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else FOLDER)
