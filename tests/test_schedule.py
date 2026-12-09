# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Checks where build_schedule() puts the presses.

Run from the latency-tester directory: python -m unittest tests.test_schedule
"""

import argparse
import random
import unittest
from collections import Counter

from latency_tester.device import Action
from latency_tester.version import build_id, package_version
from latency_tester.cli import build_schedule, calibration_schedule


def schedule_args(**kwargs):
    defaults = dict(seed=1, samples=2048, hold_ms=16, interval_ms=29, extra_ms=59)
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def presses(commands):
    return [(slot, offset) for slot, offset, action in commands if action == Action.PRESS]


class ScheduleTest(unittest.TestCase):

    def check(self, slots_per_ms, spread_slots, interval, extras, **kwargs):
        """interval and extras (how many different extra gaps) in spread
        periods."""
        commands = build_schedule(schedule_args(**kwargs), slots_per_ms, spread_slots)
        slot_cycles = 60000 // slots_per_ms
        # In time order, alternating press and release, releases before the
        # next press.
        times = [slot * slot_cycles + offset for slot, offset, action in commands]
        self.assertEqual(times, sorted(times))
        self.assertEqual([a for _, _, a in commands], [Action.PRESS, Action.RELEASE] * 2048)
        for slot, offset, action in commands:
            self.assertTrue(0 <= offset < slot_cycles)
        # Every one of 2048 evenly spaced positions in the spread period,
        # once.
        positions = sorted((slot % spread_slots) * slot_cycles + offset for slot, offset in presses(commands))
        self.assertEqual(positions, [k * spread_slots * slot_cycles // 2048 for k in range(2048)])
        # And not in order.
        self.assertNotEqual(positions, [(slot % spread_slots) * slot_cycles + offset
                                        for slot, offset in presses(commands)])
        # Gaps between consecutive presses' spread periods, less the
        # minimum: each value once per block.
        periods = [slot // spread_slots for slot, _ in presses(commands)]
        gaps = [b - a - interval for a, b in zip(periods, periods[1:])]
        for start in range(0, len(gaps) - extras + 1, extras):
            self.assertEqual(sorted(gaps[start:start + extras]), list(range(extras)))
        return commands

    def test_full_speed(self):
        # 1000 Hz: over the 1 ms frame; 29 ms apart plus 0-59.
        self.check(1, 1, 29, 60)

    def test_full_speed_slow_polling(self):
        # 125 Hz: over 8 ms; 32 ms apart plus 0-56.
        self.check(1, 8, 4, 8)

    def test_high_speed(self):
        # 8000 Hz: over the 125 us microframe; 29 ms apart plus 0-59 in
        # steps of 125 us.
        self.check(8, 1, 232, 473)

    def test_high_speed_slower_polling(self):
        # 2000 Hz: over 500 us.
        self.check(8, 4, 58, 119)

    def test_high_speed_frame(self):
        # Over the whole frame: an eighth of the presses in each microframe.
        commands = self.check(8, 8, 29, 60)
        self.assertEqual(Counter(slot % 8 for slot, _ in presses(commands)), {u: 256 for u in range(8)})

    def test_long_hold(self):
        # The interval grows to fit the hold.
        self.check(8, 1, 401, 1, hold_ms=50, extra_ms=0)

    def test_calibration(self):
        commands = calibration_schedule(schedule_args(), 8, random.Random(1))
        times = [slot * 7500 + offset for slot, offset, action in commands]
        self.assertEqual(times, sorted(set(times)))
        self.assertEqual([a for _, _, a in commands], [Action.PRESS, Action.RELEASE] * 16)
        # Not evenly spaced.
        press_slots = [slot for slot, _, action in commands if action == Action.PRESS]
        self.assertGreater(len({b - a for a, b in zip(press_slots, press_slots[1:])}), 8)


class BuildIdTest(unittest.TestCase):

    def test_build_id(self):
        # The program's version is only there when it isn't the gateware's.
        self.assertEqual(build_id(True, "r3", "r3"), "cynthion/internal/r3")
        self.assertEqual(build_id(False, "1a2b3c4", "1a2b3c4"), "cynthion/external/1a2b3c4")
        self.assertEqual(build_id(False, "1a2b3c4", "5d6e7f8-dirty"), "cynthion/external/1a2b3c4/5d6e7f8-dirty")
        # Run from source.
        self.assertEqual(build_id(True, "r3", "?"), "cynthion/internal/r3/?")

    def test_package_version(self):
        # Release tags are dates.
        self.assertEqual(package_version("r2026-10-12"), "2026.10.12")
        self.assertEqual(package_version("r2026-01-05"), "2026.1.5")
        self.assertEqual(package_version("r2026-10-12-test"), "2026.10.12+test")
        self.assertEqual(package_version("r2026-10-12-test-dirty"), "2026.10.12+test.dirty")
        # Anything else.
        self.assertEqual(package_version("da1c2e3"), "0+da1c2e3")
        self.assertEqual(package_version("da1c2e3-dirty"), "0+da1c2e3.dirty")
        self.assertEqual(package_version("?"), "0+unknown")



if __name__ == "__main__":
    unittest.main()
