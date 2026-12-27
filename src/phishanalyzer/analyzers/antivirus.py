# Code Created by: Eric Bertero
#
# 2026-12-27
# * antivirus.py
# * Flags attachments that the computer's own antivirus calls malware

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Iterable

from phishanalyzer.analyzers.intel import unavailable
from phishanalyzer.intel.antivirus import Answer, WindowsAntivirus
from phishanalyzer.intel.base import IntelCache, IntelUnavailable
from phishanalyzer.models import Attachment, Email, Finding, Severity

# files checked per email, and the most time they may take together
MAX_FILES = 100
SCAN_SECONDS = 60
# emails that can be checked at the same time (the mailbox and the dashboard)
MAX_WORKERS = 2
# how long to remember a file that is malware
MALWARE_SECONDS = 7 * 24 * 3600

# signal, points, severity, forces Critical, message
MEANING = {
    Answer.MALWARE: (
        "attachments.antivirus_malware",
        60,
        Severity.CRITICAL,
        True,
        "This computer's antivirus says '{}' is malware.",
    ),
    Answer.BLOCKED: (
        "attachments.antivirus_blocked",
        40,
        Severity.HIGH,
        False,
        "This computer's security rules block '{}'.",
    ),
}


class AntivirusAnalyzer:
    name = "antivirus"

    def __init__(self, antivirus: WindowsAntivirus, cache: IntelCache):
        self.antivirus = antivirus
        self.cache = cache
        self._workers: list[threading.Thread] = []

    @staticmethod
    def _key(sha256: str) -> str:
        return f"antivirus:malware:{sha256}"

    async def _scan(
        self, files: Iterable[Attachment], results: dict[str, Answer | IntelUnavailable]
    ) -> None:
        """Scan the files one after another on a separate thread, filling in `results`."""
        self._workers = [w for w in self._workers if w.is_alive()]
        if len(self._workers) >= MAX_WORKERS:
            raise IntelUnavailable("antivirus: still busy with earlier files")
        loop = asyncio.get_running_loop()
        done = asyncio.Event()
        stop = threading.Event()

        def work() -> None:
            for file in files:
                if stop.is_set():
                    return
                try:
                    answer = self.antivirus.scan(file.data, file.filename or "attachment")
                    results[file.sha256] = answer
                except IntelUnavailable as exc:
                    results[file.sha256] = exc
                except Exception as exc:
                    # one odd file must not hide what was found in the others
                    results[file.sha256] = IntelUnavailable(f"antivirus: {type(exc).__name__}")
            # the main loop may be gone already if the app is closing
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(done.set)

        # A stuck scan can't be stopped. As a daemon it at least doesn't keep the app open.
        worker = threading.Thread(target=work, name="antivirus", daemon=True)
        self._workers.append(worker)
        worker.start()
        try:
            async with asyncio.timeout(SCAN_SECONDS):
                await done.wait()
        except TimeoutError as exc:
            raise IntelUnavailable("antivirus: took too long") from exc
        finally:
            # skip the files that are left
            stop.set()

    async def analyze(self, email: Email) -> list[Finding]:
        # the same file twice only needs one scan
        files: dict[str, Attachment] = {}
        for file in email.attachments:
            if file.data:
                files.setdefault(file.sha256, file)

        # Files we know are malware need no new scan. This also keeps the verdict if the
        # antivirus is turned off before the email is checked again.
        known = {sha for sha in files if self.cache.get(self._key(sha))}
        answers: dict[str, Answer | IntelUnavailable] = dict.fromkeys(known, Answer.MALWARE)
        waiting = [f for sha, f in files.items() if sha not in known]
        errors: list[IntelUnavailable] = []
        if len(waiting) > MAX_FILES:
            errors.append(IntelUnavailable("antivirus: too many files to check them all"))
        if waiting:
            results: dict[str, Answer | IntelUnavailable] = {}
            try:
                await self._scan(waiting[:MAX_FILES], results)
            except IntelUnavailable as exc:
                errors.append(exc)
            # copy it, a slow scan could still be writing
            answers |= results.copy()

        findings = []
        for answer, (signal, points, severity, critical, message) in MEANING.items():
            hits = [files[sha] for sha, a in answers.items() if a is answer]
            if not hits:
                continue
            if answer is Answer.MALWARE:
                for file in hits:
                    self.cache.set(self._key(file.sha256), True, MALWARE_SECONDS)
            name = hits[0].filename or hits[0].sha256[:12]
            findings.append(
                Finding(
                    signal=signal,
                    points=points,
                    severity=severity,
                    force_critical=critical,
                    message=message.format(name),
                    evidence={
                        "filename": name,
                        "files": [{"filename": f.filename, "sha256": f.sha256} for f in hits[:5]],
                    },
                )
            )
        errors += [a for a in answers.values() if isinstance(a, IntelUnavailable)]
        if errors:
            findings.append(unavailable(self.name, errors))
        return findings
