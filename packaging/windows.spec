# Code Created by: Eric Bertero
#
# [2026-12-27]
# * windows.spec
# * Tells PyInstaller how to pack the app and Python into one folder. The installer copies it.
# * Run from the project folder: pyinstaller packaging/windows.spec

import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
NAME = "Phishing Email Analyzer"

sys.path.insert(0, str(ROOT / "src"))
from phishanalyzer.desktop import icon_image  # noqa: E402

# Draw the program's icon in the sizes Windows asks for
icon = Path(workpath) / "app.ico"
icon.parent.mkdir(parents=True, exist_ok=True)
icon_image(256).save(icon, sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])

# The licence of these libraries (LGPL) lets users swap in their own version, so their files are
# copied next to the program instead of packed inside it. The first one draws the tray icon.
SEPARATE = ["pystray", "svglib"] if sys.platform == "win32" else ["svglib"]
separate = [file for name in SEPARATE for file in collect_data_files(name, include_py_files=True)]

analysis = Analysis(
    [str(ROOT / "src" / "phishanalyzer" / "desktop.py")],
    pathex=[str(ROOT / "src")],
    # Pages, fonts, brand names, and the lists other libraries bring along
    datas=[
        *collect_data_files("phishanalyzer"),
        *collect_data_files("tldextract"),
        *collect_data_files("xhtml2pdf"),
        *collect_data_files("reportlab"),
        # The licence texts of every library we ship
        *copy_metadata("phishanalyzer", recursive=True),
        *separate,
    ],
    # Parts that are only imported while running, so PyInstaller can't see them
    hiddenimports=[
        *collect_submodules("phishanalyzer"),
        *collect_submodules("uvicorn"),
        *collect_submodules("reportlab.graphics.barcode"),
    ],
    excludes=["tkinter", "pytest", "matplotlib", "numpy"],
)

# Google's library describes hundreds of services (over 100 MB). We only use Gmail.
analysis.datas = [
    item
    for item in analysis.datas
    if "discovery_cache" not in item[0] or Path(item[0]).name == "gmail.v1.json"
]

analysis.pure = [item for item in analysis.pure if item[0].split(".")[0] not in SEPARATE]

program = EXE(
    PYZ(analysis.pure),
    analysis.scripts,
    exclude_binaries=True,
    name=NAME,
    icon=str(icon),
    console=False,  # no black window
    upx=False,  # antivirus programs often distrust compressed programs
)
COLLECT(program, analysis.binaries, analysis.datas, upx=False, name=NAME)
