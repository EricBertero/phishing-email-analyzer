# Code Created by: Eric Bertero
#
# [2026-12-27]
# * notify.py
# * Lets the installed app hear that emails aren't being checked, so it can tell the user.

from __future__ import annotations

from collections.abc import Callable


def _nobody() -> None:
    """Used from the command line, where the message is already on the screen."""


# The installed app puts its own function here. Always call it through not_checking().
listener: Callable[[], None] = _nobody


def not_checking() -> None:
    """A mailbox was set up, but the user has to sign in or finish the setup first."""
    listener()
