# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

"""Which version of this repository a bitstream was built from."""

import subprocess
from pathlib import Path


def git_describe():
    """The exact tag name, or else the short commit hash, plus "-dirty" if
    there are uncommitted changes. As in the RP2040 latency tester."""
    def run(*args):
        try:
            return subprocess.run(["git", "describe", *args], cwd=Path(__file__).resolve().parent,
                                  capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return ""
    # Not on a tag: plain hash rather than the "tag-N-gHASH" form.
    return run("--exact-match", "--dirty") or run("--always", "--dirty", "--exclude=*") or "unknown"
