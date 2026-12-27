# Code Created by: Eric Bertero
#
# [2026-12-27]
# *[shoot.py]
# *[Takes screenshots of the demo dashboard so we can check how pages look]

import os  # lets us check if a file is on this computer
import socket  # used to find a port that nobody is using
import subprocess  # used to start the dashboard as its own program
import sys  # gives us the pages typed after the script name
import tempfile  # makes a new temporary folder for the pictures
import time  # lets us wait a bit between tries
import urllib.request  # used to ask the server if it is ready

from playwright.sync_api import sync_playwright  # controls the browser

# Use the pages the user typed, or just the home page if they typed none
pages = sys.argv[1:] or ["/"]

# Ask the computer for a free port so we don't hit a server that is already running
with socket.socket() as sock:  # open a socket that closes by itself
    sock.bind(("127.0.0.1", 0))  # port 0 means "give me any free port"
    port = sock.getsockname()[1]  # read which port we got

base = f"http://127.0.0.1:{port}"  # the start of every page address
out = tempfile.mkdtemp(prefix="shots-")  # folder where the pictures go

# Start the dashboard with fake example data and hide its printed text
server = subprocess.Popen(
    # run the same code as the `phish` command, with this Python
    [
        sys.executable,  # the Python that is running this script
        "-c",  # run the line of code that comes next
        "from phishanalyzer.cli import app; app()",  # start the phish command
        "serve",  # only the web dashboard
        "--demo",  # fill it with fake example data
        "--port",  # which port to use
        str(port),  # the free port we found
    ],
    stdout=subprocess.DEVNULL,  # throw away normal messages
    stderr=subprocess.DEVNULL,  # throw away error messages
)

try:  # so the server still gets stopped if something breaks
    for _ in range(120):  # try for about 60 seconds
        try:  # the request fails while the server is still starting
            urllib.request.urlopen(f"{base}/healthz", timeout=1)  # ask if it is up
            break  # it answered, so stop waiting
        except OSError:  # not ready yet
            time.sleep(0.5)  # wait half a second and try again
    else:  # this runs only if it never answered
        sys.exit("The dashboard did not start. Try `phish serve --demo` to see why.")

    with sync_playwright() as p:  # start playwright and close it after
        cloud = "/opt/pw-browsers/chromium"  # where the browser is in cloud sessions
        path = cloud if os.path.exists(cloud) else None  # None means use the normal one
        browser = p.chromium.launch(executable_path=path)  # open the hidden browser

        for width in (1100, 390):  # a laptop window and a phone window
            for theme in ("light", "dark"):  # both color themes
                # make a tab with this size and theme
                tab = browser.new_page(viewport={"width": width, "height": 900}, color_scheme=theme)
                for number, page in enumerate(pages):  # go through each page
                    reply = tab.goto(base + page)  # open the page
                    if not reply.ok:  # a missing page should not look like a good shot
                        print(f"{page} returned {reply.status}")  # say what went wrong
                    name = f"{number}-{width}-{theme}.png"  # picture name
                    file = os.path.join(out, name)  # full path for the picture
                    tab.screenshot(path=file, full_page=True)  # save the whole page
                    print(f"{page} -> {file}")  # tell the user where it went
                tab.close()  # done with this tab

        browser.close()  # close the browser
finally:  # always runs, even after an error
    server.terminate()  # stop the dashboard
    server.wait(timeout=10)  # wait until it is really gone
