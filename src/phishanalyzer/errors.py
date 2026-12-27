# Code Created by: Eric Bertero
#
# [2026-12-27]
# * errors.py
# * Describes a crash without repeating any text from the email that caused it.

from __future__ import annotations

import traceback
from pathlib import Path


def describe_error(exc: BaseException) -> str:
    """The kind of error and where it happened, like "ValueError in parser.py line 40".

    The error's own message is left out, because Python puts pieces of the email in it.
    """
    frames = traceback.extract_tb(exc.__traceback__)
    # Point at our own code when we can, that's more useful than a line inside a library
    ours = [f for f in frames if "phishanalyzer" in Path(f.filename).parts] or frames
    where = f" in {Path(ours[-1].filename).name} line {ours[-1].lineno}" if ours else ""
    return f"{type(exc).__name__}{where}"
