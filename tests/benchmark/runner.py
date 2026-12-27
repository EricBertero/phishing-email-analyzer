"""Code Created by: Eric Bertero

2026-12-27
* runner.py
* Scores the labelled emails in emails.yaml offline and works out how many attacks get
  caught and how many normal emails get flagged by mistake.

Run it by hand from the repo root with: python -m tests.benchmark.runner
"""

from __future__ import annotations

import asyncio
import io
import json
import zipfile
from dataclasses import dataclass
from datetime import timedelta
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path

import yaml
import zxingcpp
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas
from sqlalchemy import update
from sqlmodel import Session

from phishanalyzer.analyzers import build_analyzers
from phishanalyzer.analyzers.history import MIN_EMAILS
from phishanalyzer.config import Secrets, Settings
from phishanalyzer.models import Email, Kind, Level, Verdict
from phishanalyzer.parsing import parse_message
from phishanalyzer.pipeline import analyze_email
from phishanalyzer.storage import Store
from phishanalyzer.storage.db import Sighting, utcnow

# this folder holds the emails and the list of known mistakes
HERE = Path(__file__).parent
# an email counts as flagged when it gets this level or a worse one
FLAG_LEVEL = Level.SUSPICIOUS


@dataclass
class Result:
    # the labelled email from the yaml file
    case: dict
    # what the analyzer said about it
    verdict: Verdict

    @property
    def flagged(self) -> bool:
        # true when the user would see a warning
        return self.verdict.level.rank >= FLAG_LEVEL.rank

    @property
    def correct(self) -> bool:
        # nobody has to flag an advert, but calling it phishing is wrong
        if self.case["label"] == "spam":
            return self.verdict.kind != Kind.PHISHING
        # attacks should be flagged, normal emails should not
        return self.flagged == (self.case["label"] == "phishing")


def qr_png(text: str) -> bytes:
    # make the QR code, scale it up so it looks like one in a real email
    image = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode).to_image(scale=6)
    # save it as a PNG in memory and give back the bytes
    from PIL import Image

    buffer = io.BytesIO()
    Image.fromarray(image).save(buffer, "PNG")
    return buffer.getvalue()


def qr_pdf(text: str) -> bytes:
    # draw the QR code image on a one page PDF
    buffer = io.BytesIO()
    canvas = Canvas(buffer)
    canvas.drawImage(ImageReader(io.BytesIO(qr_png(text))), 100, 500, 200, 200)
    canvas.save()
    return buffer.getvalue()


def plain_pdf() -> bytes:
    # a normal PDF with one line of text
    file = io.BytesIO()
    canvas = Canvas(file)
    canvas.drawString(72, 720, "Document")
    canvas.save()
    return file.getvalue()


def empty_zip() -> bytes:
    # Word and Excel files are zip files inside
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
    return file.getvalue()


def build(case: dict) -> bytes:
    """Turn one yaml entry into a real email message."""
    msg = EmailMessage()
    # the domain after the @ is what SPF, DKIM and DMARC are checked against
    domain = parseaddr(case["from"])[1].rsplit("@", 1)[1]
    # the line Gmail adds when it takes in an email from outside
    msg["Received"] = (
        f"from mail.{domain} (mail.{domain}. [52.10.20.30]) by mx.google.com with ESMTPS id abc; "
        "Mon, 07 Dec 2026 01:00:00 -0800 (PST)"
    )
    # most attacks today come from real accounts, so the default is that every check passes
    if case.get("auth", True):
        msg["Authentication-Results"] = (
            f"mx.google.com; dkim=pass header.i=@{domain}; "
            f"spf=pass smtp.mailfrom=bounce@{domain}; dmarc=pass header.from={domain}"
        )
    else:
        # a fake sender fails the checks, and Gmail writes that down too
        msg["Authentication-Results"] = (
            f"mx.google.com; dkim=none; spf=fail smtp.mailfrom=bounce@{domain}; "
            f"dmarc=fail (p=NONE) header.from={domain}"
        )
    # fill in the normal headers
    msg["From"] = case["from"]
    msg["To"] = "accounts@example.com"
    msg["Subject"] = case["subject"]
    msg["Date"] = "Mon, 07 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = f"<{case['id']}@{domain}>"
    if case.get("reply_to"):
        msg["Reply-To"] = case["reply_to"]
    # add the body, as plain text or HTML
    if "html" in case:
        msg.set_content(case["html"], subtype="html")
    else:
        msg.set_content(case["text"])
    # add the QR code as an image or inside a PDF
    if "qr" in case:
        msg.add_attachment(qr_png(case["qr"]), maintype="image", subtype="png", filename="code.png")
    if "qr_pdf" in case:
        msg.add_attachment(
            qr_pdf(case["qr_pdf"]), maintype="application", subtype="pdf", filename="document.pdf"
        )
    # any other attachment only needs a name and bytes that fit it
    if "attach" in case:
        ending = case["attach"].lower().rsplit(".", 1)[-1]
        content = {"pdf": plain_pdf(), "docx": empty_zip(), "xlsx": empty_zip()}
        content |= {
            "zip": empty_zip(),
            "xlsm": empty_zip(),
            "docm": empty_zip(),
            "jpg": b"\xff\xd8\xff\xe0" + b"\0" * 40,
        }
        main, sub = {"html": ("text", "html"), "htm": ("text", "html")}.get(
            ending, ("application", "octet-stream")
        )
        msg.add_attachment(
            content.get(ending, b"<html></html>"),
            maintype=main,
            subtype=sub,
            filename=case["attach"],
        )
    return msg.as_bytes()


def load_cases() -> list[dict]:
    # read the labelled emails
    return yaml.safe_load((HERE / "emails.yaml").read_text(encoding="utf-8"))


def load_known() -> dict[str, dict[str, list[str]]]:
    # read the mistakes we already know about
    return json.loads((HERE / "known_mistakes.json").read_text(encoding="utf-8"))


def busy_mailbox() -> Store:
    # a mailbox with enough old emails that a new sender stands out
    store = Store(":memory:")
    for number in range(MIN_EMAILS):
        old = Email(provider_id=str(number), from_addr=f"someone@old{number}.example")
        store.save_result("gmail", old, Verdict(score=0, level=Level.CLEAN, findings=[]))
    # pretend they all came in a month ago
    with Session(store.engine) as session:
        session.exec(update(Sighting).values(first_seen=utcnow() - timedelta(days=30)))
        session.commit()
    return store


def run_benchmark(strangers: bool = False, label: str | None = None) -> list[Result]:
    """Score every email. With `strangers`, each sender is new to the mailbox.

    With `label`, only the emails with that label are scored.
    """
    # default settings and no API keys, so nothing leaves the computer
    settings = Settings(secrets=Secrets(_env_file=None))
    store = busy_mailbox() if strangers else None
    analyzers = build_analyzers(settings, None, store, "gmail")
    # build, parse and score every email the same way the real app does
    return [
        Result(case, asyncio.run(analyze_email(parse_message(build(case)), settings, analyzers)))
        for case in load_cases()
        if label in (None, case["label"])
    ]


def _share(count: int, total: int) -> str:
    return f"{count}/{total} ({count / max(total, 1):.0%})"


def summary(results: list[Result]) -> str:
    """Catch rate and false alarm rate for each part of the emails."""
    lines = []
    for name in ("tune", "fresh"):
        # split this part into attacks and normal emails
        part = [r for r in results if r.case["set"] == name]
        if not part:
            continue
        attacks = [r for r in part if r.case["label"] == "phishing"]
        normal = [r for r in part if r.case["label"] == "normal"]
        # count what got flagged in each group
        caught = sum(r.flagged for r in attacks)
        alarms = sum(r.flagged for r in normal)
        line = (
            f"{name:8} caught {_share(caught, len(attacks))}, "
            f"false alarms {_share(alarms, len(normal))}"
        )
        # adverts don't have to be flagged, but they must not be called phishing
        spam = [r for r in part if r.case["label"] == "spam"]
        if spam:
            kinds = [r.verdict.kind for r in spam]
            line += (
                f", adverts called spam {_share(kinds.count(Kind.SPAM), len(spam))}"
                f" and phishing {_share(kinds.count(Kind.PHISHING), len(spam))}"
            )
        lines.append(line)
    return "\n".join(lines)


def report(strangers: bool) -> None:
    # print each mistake and then the totals
    results = run_benchmark(strangers)
    print("\nEvery sender is new:" if strangers else "Senders not compared:")
    for r in results:
        if not r.correct:
            hits = {f.signal: f.points for f in r.verdict.findings if f.points}
            print(f"WRONG {r.case['set']:8} {r.case['label']:9} {r.case['id']}", end=" ")
            print(r.verdict.score, hits)
    print(summary(results))


if __name__ == "__main__":
    report(strangers=False)
    report(strangers=True)
