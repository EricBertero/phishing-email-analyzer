# Code Created by: Eric Bertero
#
# [2026-12-27]
# * desktop.py
# * Starts the app like a normal program: no command line, its own data folder, a tray icon.

from __future__ import annotations

import _thread
import argparse
import contextlib
import io
import logging
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

import portalocker

from phishanalyzer import notify

APP_NAME = "Phishing Email Analyzer"
# Start a new log file when the old one gets bigger than this
MAX_LOG_BYTES = 2_000_000
# Ports to try, in case another program already uses the first one
PORTS = range(8000, 8020)
# The example data has its own, because it needs some seconds before it takes its port, and the
# real app could pick the same one meanwhile
DEMO_PORTS = range(8020, 8040)
# How long to wait for the dashboard before giving up on opening it. It's this long because the
# dashboard starts after the mailbox answers, and the internet can be slow right after startup.
START_SECONDS = 600
# Don't start again by itself if the last run was shorter than this
RESTART_SECONDS = 30

log = logging.getLogger("phishanalyzer")


def data_folder() -> Path:
    """Where settings, results and sign-ins are kept. Every Windows user has their own."""
    if custom := os.environ.get("PHISH_HOME"):
        return Path(custom)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / APP_NAME


class LogFile(io.TextIOBase):
    """Takes everything the app prints. A full file is kept once, as app.old.log."""

    def __init__(self, folder: Path):
        self.path = folder / "app.log"
        self._lock = threading.Lock()  # the scanner and the dashboard can write together
        self._open()

    def _open(self) -> None:
        self._file = self.path.open("a", encoding="utf-8", errors="replace", buffering=1)

    def write(self, words: str) -> int:
        with self._lock:
            if self._file.tell() > MAX_LOG_BYTES:
                self._file.close()
                # If it's open in another program, just keep writing to the same file
                with contextlib.suppress(OSError):
                    self.path.replace(self.path.with_name("app.old.log"))
                self._open()
            return self._file.write(words)

    def flush(self) -> None:
        with self._lock:
            if not self._file.closed:
                self._file.flush()

    def close(self) -> None:
        with self._lock:
            self._file.close()
        super().close()


def free_port(ports: range = PORTS, host: str = "127.0.0.1") -> int:
    """The first port nobody else is using."""
    for port in ports:
        with socket.socket() as test:
            # Windows lets two programs share a port unless we ask for it to be ours alone
            if sys.platform == "win32":
                test.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                # Linux keeps a port busy for a minute after the app closes. Take it anyway, so
                # the address stays the same.
                test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with contextlib.suppress(OSError):
                test.bind((host, port))
                return port
    raise RuntimeError(f"Ports {ports[0]} to {ports[-1]} are all used by other programs.")


def is_up(url: str) -> bool:
    try:
        # Never through a proxy, because this is our own computer
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=2) as answer:
            return answer.status == 200
    except OSError:
        return False


def open_when_ready(url: str, seconds: float = START_SECONDS) -> bool:
    """Wait until the dashboard answers, then show it in the browser."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if is_up(url):
            webbrowser.open(url)
            return True
        time.sleep(0.3)
    log.error("The dashboard did not start in time")
    return False


def show_error(message: str) -> None:
    """Tell the user in a window, because there is no command line to print to."""
    log.error(message)
    if sys.platform == "win32":
        import ctypes

        # 0x10 is the red error icon
        ctypes.windll.user32.MessageBoxW(None, message, APP_NAME, 0x10)


def icon_image(size: int = 64) -> Any:
    """The app's icon: a teal shield with an exclamation mark, like the one in the dashboard."""
    from PIL import Image, ImageDraw

    # Draw it 4 times too big and shrink it, so the edges look smooth
    big = size * 4
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def at(*points: tuple[float, float]) -> list[tuple[float, float]]:
        return [(x * big / 24, y * big / 24) for x, y in points]

    shield = at((12, 1), (21, 4.5), (21, 11), (19.5, 16), (16.5, 20), (12, 23))
    left = [(big - x, y) for x, y in reversed(shield)]
    draw.polygon(shield + left, fill="#14746f")
    draw.rounded_rectangle(at((10.8, 6), (13.2, 14)), radius=big / 20, fill="white")
    draw.ellipse(at((10.6, 16), (13.4, 18.8)), fill="white")
    return image.resize((size, size), Image.Resampling.LANCZOS)


def quit_app() -> None:
    """Stop the way Ctrl+C does, so the scanner finishes what it's saving."""
    _thread.interrupt_main()

    def force() -> None:
        time.sleep(10)
        os._exit(0)  # still running, e.g. it was waiting for the internet

    threading.Thread(target=force, daemon=True).start()


def start_tray(url: str, folder: Path) -> None:
    """Show the icon next to the clock, with a menu to open or quit the app."""
    if sys.platform != "win32":
        return
    import pystray

    def leave(icon: Any) -> None:
        icon.stop()
        quit_app()

    menu = pystray.Menu(
        pystray.MenuItem("Open", lambda: webbrowser.open(url), default=True),
        pystray.MenuItem("Open data folder", lambda: os.startfile(folder)),
        pystray.MenuItem("Quit", leave),
    )
    icon = pystray.Icon("phishanalyzer", icon_image(), APP_NAME, menu)
    threading.Thread(target=icon.run, daemon=True).start()


def run_cli(arguments: list[str]) -> int:
    """Run a `phish` command inside this program."""
    from phishanalyzer.cli import app

    try:
        result = app(arguments, standalone_mode=False)
    except KeyboardInterrupt:
        return 0
    return result if isinstance(result, int) else 0


def ask_to_sign_in(url: str) -> None:
    """Say that checking has stopped. Nobody would notice otherwise, and scams would get in."""
    show_error(
        "New emails aren't being checked, because your mailbox isn't connected. "
        "Press OK to connect it."
    )
    open_when_ready(url)


def run_until_done(command: list[str]) -> int:
    """Run the app, and start it again when the user has to sign in again."""
    from phishanalyzer.cli import SIGN_IN_AGAIN

    while True:
        start = time.monotonic()
        code = run_cli(command)
        # Stop if it only ran for a moment, or this could go on forever
        if code != SIGN_IN_AGAIN or time.monotonic() - start < RESTART_SECONDS:
            return code
        # The new start notices that nobody is signed in, and shows the page to do it


def self_check() -> None:
    """Use every part once, so a file missing from the installed app is noticed.

    The build runs this. It makes up an email and never goes online.
    """
    import asyncio

    import zxingcpp
    from googleapiclient.discovery import build_from_document
    from googleapiclient.discovery_cache import get_static_doc
    from PIL import Image

    from phishanalyzer.config import Settings
    from phishanalyzer.models import Level
    from phishanalyzer.parsing import parse_message
    from phishanalyzer.pipeline import analyze_email
    from phishanalyzer.providers import outlook  # noqa: F401 (only checks that it loads)
    from phishanalyzer.reporting.reporter import Reporter
    from phishanalyzer.web.app import Services, create_app

    # A made-up email with a QR code, so the picture reader gets used too
    code = zxingcpp.create_barcode("http://192.0.2.1/login", zxingcpp.BarcodeFormat.QRCode)
    picture = io.BytesIO()
    Image.fromarray(code.to_image(scale=5)).save(picture, "PNG")
    from email.message import EmailMessage

    message = EmailMessage()
    message["From"] = "PayPal Security <alert@paypal-login.example>"
    message["Subject"] = "Your account is suspended"
    message.set_content("Scan the code to verify your password within 24 hours.")
    message.add_attachment(picture.getvalue(), maintype="image", subtype="png", filename="c.png")

    settings = Settings()
    email = parse_message(message.as_bytes(), provider_id="check")
    verdict = asyncio.run(analyze_email(email, settings))
    if not email.qr_codes or verdict.partial or verdict.level.rank < Level.SUSPICIOUS.rank:
        raise RuntimeError(f"The checks did not work: {verdict}")
    report = asyncio.run(Reporter(settings, None, None).report("file", email, verdict))
    if not report.pdf_path:
        raise RuntimeError("The PDF report was not written")
    from phishanalyzer.storage import Store

    store = Store(settings.paths.db)
    create_app(Services(settings, store, []))
    store.engine.dispose()  # Windows can't delete the folder while the database is open
    if not build_from_document(get_static_doc("gmail", "v1"), developerKey="none"):
        raise RuntimeError("The Gmail description is missing")


def _start(options: argparse.Namespace, folder: Path) -> int:
    address = folder / "address.txt"
    # Windows drops this lock by itself if the app crashes
    lock = portalocker.Lock(folder / "app.lock", "a", timeout=0, fail_when_locked=True)
    try:
        lock.acquire()
    except portalocker.LockException:
        # It's already running, so just show it
        if not options.background and not (
            address.exists()
            and open_when_ready(address.read_text(encoding="utf-8").strip(), seconds=10)
        ):
            show_error(
                f"{APP_NAME} is running, but can't reach your mailbox yet. "
                "Check your internet connection. It keeps trying by itself."
            )
        return 0
    old_output = sys.stdout, sys.stderr
    try:
        if sys.stdout is None or sys.stderr is None:
            # A Windows program without a console has nowhere to print, so write to the log file
            sys.stdout = sys.stderr = LogFile(folder)
        # These write down full web addresses, and a link from an email can be private
        for name in ("httpx", "httpcore"):
            logging.getLogger(name).setLevel(logging.WARNING)
        port = free_port(DEMO_PORTS if options.demo else PORTS)
        url = f"http://127.0.0.1:{port}/"
        address.write_text(url, encoding="utf-8")
        os.environ["PHISH_DASHBOARD_PORT"] = str(port)  # read by load_settings
        start_tray(url, folder)
        if not options.background:
            threading.Thread(target=open_when_ready, args=(url,), daemon=True).start()
        command = ["serve", "--demo", "--port", str(port)] if options.demo else ["run"]
        # In its own thread, because the message waits for the user to press OK
        notify.listener = lambda: threading.Thread(
            target=ask_to_sign_in, args=(url + "setup",), daemon=True
        ).start()
        code = run_until_done(command)
        if code:
            show_error(f"{APP_NAME} stopped. The reason is at the end of {folder / 'app.log'}")
        return code
    except Exception:
        log.exception("The app stopped")
        raise
    finally:
        sys.stdout, sys.stderr = old_output
        address.unlink(missing_ok=True)
        lock.release()


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=APP_NAME)
    parser.add_argument("--background", action="store_true", help="don't open the browser")
    parser.add_argument("--demo", action="store_true", help="show made-up example emails")
    parser.add_argument("--check", action="store_true", help="test that the app is complete")
    options = parser.parse_args(arguments)

    if options.check:
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            self_check()
        return 0

    try:
        # The example data gets its own folder, so it can run next to the real app
        folder = data_folder() / "demo" if options.demo else data_folder()
        folder.mkdir(parents=True, exist_ok=True)
        # Settings use short names like "data/phishanalyzer.db", so work inside this folder
        os.chdir(folder)
        return _start(options, folder)
    except Exception as exc:
        show_error(f"{APP_NAME} could not start: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
