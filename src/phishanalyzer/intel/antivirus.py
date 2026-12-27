# Code Created by: Eric Bertero
#
# 2026-12-27
# * antivirus.py
# * Asks the antivirus installed on this Windows computer to check a file, using the
# * scan service built into Windows (AMSI). The file stays in memory.

from __future__ import annotations

import ctypes
import sys
from enum import StrEnum
from typing import Any

from phishanalyzer.intel.base import IntelUnavailable

# The EICAR test file: harmless, but every antivirus flags it. It's cut in pieces here so an
# antivirus doesn't flag this source file.
TEST_FILE = b"".join(
    [rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$", b"EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"]
)


class Answer(StrEnum):
    CLEAN = "clean"
    # a rule set by the company's administrator, not a virus
    BLOCKED = "blocked"
    MALWARE = "malware"


def supported() -> bool:
    return sys.platform == "win32"


class WindowsAntivirus:
    service = "antivirus"

    def __init__(self, dll: Any = None):
        # tests pass a fake, the app loads the real one on the first scan
        self._dll = dll

    def _load(self) -> Any:
        if self._dll is None:
            try:
                # only look in the Windows system folder, so nobody can swap in their own file
                dll = ctypes.WinDLL("amsi.dll", winmode=0x800)
            except (OSError, AttributeError) as exc:
                raise IntelUnavailable("antivirus: Windows has no scan service") from exc
            pointer = ctypes.c_void_p
            # tell Python the exact types, or 64-bit addresses get cut in half
            dll.AmsiInitialize.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(pointer)]
            dll.AmsiScanBuffer.argtypes = [
                pointer,
                ctypes.c_char_p,
                ctypes.c_ulong,
                ctypes.c_wchar_p,
                pointer,
                ctypes.POINTER(ctypes.c_int),
            ]
            dll.AmsiUninitialize.argtypes = [pointer]
            dll.AmsiUninitialize.restype = None
            self._dll = dll
        return self._dll

    def scan(self, data: bytes, name: str) -> Answer:
        """What the antivirus says about this file. Raises if it could not check."""
        dll = self._load()
        context = ctypes.c_void_p()
        # every Windows answer other than 0 is an error
        if code := dll.AmsiInitialize("PhishingEmailAnalyzer", ctypes.byref(context)):
            raise IntelUnavailable(f"antivirus: could not start ({code & 0xFFFFFFFF:#010x})")
        try:
            result = ctypes.c_int()
            code = dll.AmsiScanBuffer(context, data, len(data), name, None, ctypes.byref(result))
        finally:
            dll.AmsiUninitialize(context)
        if code:
            # happens when the antivirus is turned off
            raise IntelUnavailable(f"antivirus: could not scan ({code & 0xFFFFFFFF:#010x})")
        # the number ranges come from Microsoft's AMSI_RESULT page
        if result.value >= 32768:
            return Answer.MALWARE
        if 16384 <= result.value <= 20479:
            return Answer.BLOCKED
        return Answer.CLEAN
