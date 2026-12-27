"""Code Created by: Eric Bertero

[2026-12-27]
* test_requirements.py
* Checks that requirements.txt was made again after a change in pyproject.toml.
"""

import re
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).parent.parent


def test_every_library_has_a_fixed_version_that_fits():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    fixed = dict(re.findall(r"^([a-z0-9-]+)==([^ ;]+)", lines, re.M))
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    extras = project["optional-dependencies"]
    for line in [*project["dependencies"], *extras["dev"], *extras["windows"]]:
        need = Requirement(line)
        name = canonicalize_name(need.name)
        assert name in fixed, f"{name} is missing, run packaging/lock.sh"
        assert need.specifier.contains(fixed[name]), f"{name} is outdated, run packaging/lock.sh"
