# Code Created by: Eric Bertero
#
# 2026-12-27
# * antivirus.py
# * Flags attachments that the computer's own antivirus calls malware

from __future__ import annotations

import asyncio

from phishanalyzer.analyzers.intel import gather_lookups, unavailable
from phishanalyzer.intel.antivirus import Answer, WindowsAntivirus
from phishanalyzer.models import Attachment, Email, Finding, Severity


class AntivirusAnalyzer:
    name = "antivirus"

    def __init__(self, antivirus: WindowsAntivirus):
        self.antivirus = antivirus

    async def _scan(self, file: Attachment) -> Answer:
        # a scan can take a while, so it runs next to the main loop
        return await asyncio.to_thread(
            self.antivirus.scan, file.data, file.filename or "attachment"
        )

    async def analyze(self, email: Email) -> list[Finding]:
        # the same file twice only needs one scan
        files: dict[str, Attachment] = {}
        for file in email.attachments:
            if file.data:
                files.setdefault(file.sha256, file)
        answers, errors = await gather_lookups([(f, self._scan(f)) for f in files.values()])

        findings = []
        for answer, signal, points, message in (
            (
                Answer.MALWARE,
                "attachments.antivirus_malware",
                60,
                "This computer's antivirus says '{}' is malware.",
            ),
            (
                Answer.BLOCKED,
                "attachments.antivirus_blocked",
                40,
                "This computer's security rules block '{}'.",
            ),
        ):
            hits = [f for f, a in answers if a is answer]
            if not hits:
                continue
            malware = answer is Answer.MALWARE
            findings.append(
                Finding(
                    signal=signal,
                    points=points,
                    severity=Severity.CRITICAL if malware else Severity.HIGH,
                    force_critical=malware,
                    message=message.format(hits[0].filename or hits[0].sha256[:12]),
                    evidence={
                        "files": [{"filename": f.filename, "sha256": f.sha256} for f in hits[:5]]
                    },
                )
            )
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings
