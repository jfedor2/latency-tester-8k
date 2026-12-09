# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Which version of this repository this program was packaged from."""

import os
import re

# Written when the program is built into a wheel (see the GitHub workflow),
# in the same form as the gateware's version: the tag, or else the short
# commit hash. Run from a checkout there's no such file, and no asking git
# either.
try:
    from ._build_version import VERSION as APP_VERSION
except ImportError:
    APP_VERSION = "?"
    # When the wheel is being built, this file is loaded on its own, not as
    # part of the package, and the import above doesn't work.
    try:
        with open(os.path.join(os.path.dirname(__file__), "_build_version.py")) as f:
            APP_VERSION = re.fullmatch(r"VERSION = '([^']*)'\s*", f.read()).group(1)
    except (OSError, NameError, AttributeError):
        pass


def build_id(host_mode, gateware_version, app_version=APP_VERSION):
    """Like the RP2040 tester's board/variant/version. The program's version
    is only there when it isn't the gateware's."""
    parts = ["cynthion", "internal" if host_mode else "external", gateware_version]
    if app_version != gateware_version:
        parts.append(app_version)
    return "/".join(parts)


def package_version(app_version):
    """The version number for the wheel, which has to be of a certain form.
    A release tag like r2026-10-12 is 2026.10.12, and r2026-10-12-test is
    2026.10.12+test ("-test" isn't allowed). Anything else, like a commit
    hash, goes after "0+"."""
    def local(text):
        return re.sub(r"[^A-Za-z0-9]+", ".", text).strip(".").lower()

    match = re.fullmatch(r"r(\d{4})-(\d{2})-(\d{2})(?:-(.+))?", app_version)
    if match:
        year, month, day, suffix = match.groups()
        version = f"{year}.{int(month)}.{int(day)}"
        return f"{version}+{local(suffix)}" if suffix and local(suffix) else version
    return f"0+{local(app_version) or 'unknown'}"


# For pyproject.toml.
PACKAGE_VERSION = package_version(APP_VERSION)
