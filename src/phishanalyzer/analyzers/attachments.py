"""Static attachment checks: real file type, risky extensions, macros, archives.

Archives are inspected via their directory only. PDFs, Office files and disk images are read by
parsing/inside.py. Nothing is ever executed, saved or sent anywhere.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import PurePosixPath

from phishanalyzer.domains import domain_of_address, registrable_domain, same_org
from phishanalyzer.models import Attachment, Email, FileContents, Finding, Severity
from phishanalyzer.parsing.filetype import PROGRAMS, risky_ending, sniff

# Executable or script formats that run code when opened on Windows/macOS.
DANGEROUS_EXTENSIONS = {
    "exe", "scr", "pif", "com", "bat", "cmd", "cpl", "msi", "msp", "msc", "dll", "ocx", "sys",
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "wsc", "ws", "hta", "ps1", "psm1", "jar", "reg",
    "chm", "hlp", "lnk", "scf", "url", "inf", "sct", "shb", "shs", "xll", "appx", "msix",
    "appref-ms", "iso", "img", "vhd", "vhdx", "dmg", "app", "pkg", "one", "application",
}  # fmt: skip
HTML_EXTENSIONS = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
MACRO_EXTENSIONS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "sldm"}
DECOY_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip"}
OTHER_ARCHIVES = {"rar", "7z", "gz", "tgz", "bz2", "xz", "cab", "arj", "ace", "lzh", "tar"}

# Kinds each extension may legitimately contain.
_EXPECTED_KINDS = {
    "pdf": {"pdf"},
    "doc": {"ole"}, "xls": {"ole"}, "ppt": {"ole"}, "msg": {"ole"},
    "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "zip": {"zip"},
    "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"},
    "txt": {None}, "csv": {None},
}  # fmt: skip

_MAX_ZIP_ENTRIES = 1000
# honest files can have these too, so they count only once for each email
ONCE = {"attachments.pdf_script", "attachments.loads_from_outside", "attachments.locked"}


def _extensions(filename: str) -> list[str]:
    """`Invoice.PDF.exe` -> ["pdf", "exe"] (lowercased, trailing dots/spaces removed)."""
    name = filename.strip().rstrip(". ").lower()
    return [s.lstrip(".") for s in PurePosixPath(name).suffixes if 1 < len(s) <= 12]


def _is_own(host: str, sender: str | None) -> bool:
    """True for the sender's own site or their own part of SharePoint."""
    if not sender:
        return False
    company = (registrable_domain(sender) or sender).split(".")[0]
    return same_org(host, sender) or host == f"{company}.sharepoint.com"


def _risky_names(names: list[str]) -> list[str]:
    """The names of programs and of Office files with macros."""
    endings = {name: _extensions(PurePosixPath(name.replace("\\", "/")).name) for name in names}
    return [n for n, x in endings.items() if x and x[-1] in DANGEROUS_EXTENSIONS | MACRO_EXTENSIONS]


def _has_vba(att: Attachment, kind: str | None) -> bool:
    if kind == "ole":
        return b"_VBA_PROJECT" in att.data or "_VBA_PROJECT".encode("utf-16-le") in att.data
    if kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(att.data)) as zf:
                return any(n.lower().endswith("vbaproject.bin") for n in zf.namelist())
        except (zipfile.BadZipFile, ValueError, OSError):
            return False
    return False


class AttachmentAnalyzer:
    name = "attachments"

    async def analyze(self, email: Email) -> list[Finding]:
        sender = domain_of_address(email.from_addr)
        everything = [f for att in email.attachments for f in self._check(att, sender)]
        # Three invoices from the same program aren't three times as bad. The worst one stays, so a
        # weak sign in one file can't hide a strong one in the next.
        worst: dict[str, Finding] = {}
        for finding in everything:
            if finding.points > worst.setdefault(finding.signal, finding).points:
                worst[finding.signal] = finding
        findings = [f for f in everything if f.signal not in ONCE or f is worst[f.signal]]
        if email.parts_unclear:
            findings.append(
                Finding(
                    signal="attachments.unclear_parts",
                    points=0,
                    severity=Severity.INFO,
                    message="This email is put together in an odd way. Another mail program can "
                    "show something in it that we didn't see.",
                    unavailable=True,
                )
            )
        return findings

    def _check(self, att: Attachment, sender: str | None) -> list[Finding]:
        # When a file has more than one name, count the worst, because that can be the one shown
        given = att.filename or ""
        if not _risky_names([given]):
            pages = [n for n in att.other_names if set(_extensions(n)[-1:]) & HTML_EXTENSIONS]
            given = next(iter(_risky_names(att.other_names) + pages), given)
        name = given or "(unnamed)"
        exts = _extensions(given)
        # without an ending in the name, the declared type decides how a computer opens it
        # A number isn't an ending, like in "Invoice no.4471".
        final = (
            exts[-1] if exts and not exts[-1].isdigit() else risky_ending(att.content_type) or ""
        )
        kind = sniff(att.data)
        evidence = {"filename": name, "sha256": att.sha256, "detected_type": kind}
        findings: list[Finding] = []

        def add(signal: str, points: int, severity: Severity, message: str, **extra) -> None:
            findings.append(
                Finding(
                    signal=signal,
                    points=points,
                    severity=severity,
                    message=message,
                    evidence={**evidence, **extra},
                )
            )

        if final in DANGEROUS_EXTENSIONS or kind in PROGRAMS:
            add(
                "attachments.dangerous_type",
                40,
                Severity.HIGH,
                f"Attachment '{name}' is an executable or script file.",
            )
        if len(exts) >= 2 and exts[-2] in DECOY_EXTENSIONS and final not in DECOY_EXTENSIONS:
            add(
                "attachments.double_extension",
                25,
                Severity.HIGH,
                f"Attachment '{name}' disguises its real type with a double extension.",
            )
        expected = _EXPECTED_KINDS.get(final)
        if expected is not None and kind not in expected and att.size > 0:
            add(
                "attachments.type_mismatch",
                25,
                Severity.HIGH,
                f"Attachment '{name}' claims to be .{final} but its content is "
                f"{kind or 'something else'}.",
            )
        inside = att.contents or FileContents()
        if final in MACRO_EXTENSIONS or inside.macros or _has_vba(att, kind):
            add(
                "attachments.macro",
                30,
                Severity.HIGH,
                f"Attachment '{name}' contains Office macros, a common malware dropper.",
            )
        if inside.macros_attack:
            add(
                "attachments.macro_attack",
                30,
                Severity.HIGH,
                f"The macros in '{name}' start by themselves and run or download something.",
            )
        if inside.outside:
            # Companies keep their templates on their own site. But a scammer picks their own site
            # too, so that only makes it a weaker sign.
            own = all(_is_own(host, sender) for host in inside.outside)
            add(
                "attachments.loads_from_outside",
                10 if own else 25,
                Severity.LOW if own else Severity.HIGH,
                f"'{name}' loads a part of itself from another place when it's opened. That's a "
                "way to bring in macros later.",
            )
        if inside.starts_program:
            add(
                "attachments.pdf_starts_program",
                40,
                Severity.HIGH,
                f"The PDF '{name}' tries to start a program.",
            )
        if inside.script:
            add(
                "attachments.pdf_script",
                15,
                Severity.MEDIUM,
                f"The PDF '{name}' has a script in it. Normal documents rarely need one.",
            )
        programs = _risky_names(inside.files)
        if programs:
            add(
                "attachments.hidden_program",
                # a disk image already got points for its type
                20 if kind == "iso" else 35,
                Severity.HIGH,
                f"There's a program inside '{name}' ({', '.join(programs[:3])}).",
                entries=programs[:10],
            )
        if inside.locked:
            add(
                "attachments.locked",
                5,
                Severity.LOW,
                f"'{name}' needs a password to open, so we couldn't look inside.",
            )
        # a disk image is already flagged for its type
        if inside.unread and kind != "iso":
            findings.append(
                Finding(
                    signal="attachments.unread",
                    points=0,
                    severity=Severity.INFO,
                    message=f"'{name}' is damaged, very big or slow to read, so we couldn't check "
                    "all of it.",
                    evidence=evidence,
                    # the result must not say "fine" when a part wasn't checked
                    unavailable=True,
                )
            )
        if final in HTML_EXTENSIONS:
            add(
                "attachments.html",
                20,
                Severity.HIGH,
                f"Attachment '{name}' is an HTML/SVG page; these are used to show fake "
                "login pages offline or to smuggle malware past filters.",
            )
        if kind == "zip" and final not in {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm"}:
            findings += self._zip(att, name, evidence)
        elif final in OTHER_ARCHIVES or kind in ("rar", "7z"):
            add(
                "attachments.archive_uninspectable",
                10,
                Severity.LOW,
                f"Attachment '{name}' is an archive format that could not be inspected.",
            )
        return findings

    def _zip(self, att: Attachment, name: str, evidence: dict) -> list[Finding]:
        try:
            with zipfile.ZipFile(io.BytesIO(att.data)) as zf:
                entries = zf.infolist()[:_MAX_ZIP_ENTRIES]
        except (zipfile.BadZipFile, ValueError, OSError):
            return []
        findings = []
        if any(e.flag_bits & 0x1 for e in entries):
            findings.append(
                Finding(
                    signal="attachments.encrypted_archive",
                    points=20,
                    severity=Severity.MEDIUM,
                    message=f"Attachment '{name}' is a password-protected archive, which "
                    "hides its contents from security scanners.",
                    evidence=evidence,
                )
            )
        risky = _risky_names([e.filename for e in entries])
        if risky:
            findings.append(
                Finding(
                    signal="attachments.archive_dangerous",
                    points=35,
                    severity=Severity.HIGH,
                    message=f"Archive '{name}' contains executable or macro files "
                    f"({', '.join(risky[:3])}).",
                    evidence={**evidence, "entries": risky[:10]},
                )
            )
        return findings
