#!/usr/bin/env python3
# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Runs the latency tester from a checkout. Installed with pip, the same
thing is the `latte` command."""

import sys

from latency_tester.cli import main

if __name__ == "__main__":
    sys.exit(main())
