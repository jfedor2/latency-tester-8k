# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Runs the analysis on a synthetic capture of a device with known latency.

Run from the latency-tester directory: python -m unittest tests.test_analysis
"""

import random
import unittest

from latency_tester import analysis
from latency_tester.capture import CaptureParser, Event, Packet
from tests.test_enumeration import data, token

FRAME = 60000  # cycles
POLL_AT = 12000  # IN token this long after each SOF
PHY_DELAY_NS = 700.0


def encode(items):
    """items: sorted [(time, kind, payload)], kind 'packet' / 'event' / 'gpio'.
    Encodes them the way the gateware does, including the time delta chain."""
    out = bytearray()
    prev = 0
    restart = 0
    first = True

    def delta(t):
        return t - prev - 1 + restart

    for t, kind, payload in items:
        if not first:
            while delta(t) > 0xFFFF:
                # Wraparound event, at the cycle the counter hits 0xFFFF.
                wrap_t = prev + 1 - restart + 0xFFFF
                out += bytes([0xFF, Event.NONE, 0xFF, 0xFF])
                prev, restart = wrap_t, 0
        if kind == "start":
            out += bytes([0xFF, Event.CAPTURE_START_FULL, 0, 0])
            prev, restart, first = t, 0, False
        elif kind == "packet":
            d = delta(t)
            out += len(payload).to_bytes(2, "big") + d.to_bytes(2, "big") + payload
            if len(payload) & 1:
                out += b"\0"
            prev, restart = t, 0
        elif kind == "gpio":
            code, lateness = payload
            # Written `lateness` cycles after the edge.
            emit = t + lateness
            d = emit - prev - 1 + restart
            out += bytes([0xFF, code]) + d.to_bytes(2, "big")
            out += bytes([0xFF, Event.LATENESS]) + lateness.to_bytes(2, "big")
            prev, restart = emit, 1
    return bytes(out)


def build_capture(latency_cycles, rounds=64, seed=1, poll_every=1, poll_phase=0, skip_polls=()):
    """poll_every, poll_phase: the device is only polled in frames where
    frame % poll_every == poll_phase. skip_polls: frames where the host
    skipped a poll that was due."""
    rng = random.Random(seed)
    items = [(0, "start", None)]
    frames = 100 + rounds * 40 + 60
    press_times = []
    t = 100 * FRAME + 1234
    for i in range(rounds):
        press_times.append((t + rng.randrange(FRAME), t + 16 * FRAME + rng.randrange(FRAME)))
        t += 40 * FRAME

    def pressed_at(time):
        # What the device reports: the pin state `latency_cycles` ago.
        for p, r in press_times:
            if p + latency_cycles <= time < r + latency_cycles:
                return True
        return False

    counter = 0
    for f in range(frames):
        sof = 1000 + f * FRAME
        fn = f & 0x7FF
        items.append((sof, "packet", token(0xA5, fn & 0x7F, fn >> 7)))
        if f % poll_every != poll_phase or f in skip_polls:
            continue
        items.append((sof + POLL_AT, "packet", token(0x69, 1, 1)))
        data_t = sof + POLL_AT + 60
        counter = (counter + 1) & 0xFF
        payload = bytes([0x01, 0x00, 0x08 if pressed_at(data_t) else 0x00, 0x80, 0x7F, counter,
                         rng.randrange(256), 0x00])
        items.append((data_t, "packet", data(0xC3, payload)))
        items.append((data_t + 300, "packet", bytes([0xD2])))

    for i, (p, r) in enumerate(press_times):
        # Commanded, then observed on the pin (open drain: pressed = low)
        # three cycles later. The press one gets written late, as if mid-packet.
        items.append((p, "gpio", (Event.OUTPUT | 1, 150)))
        items.append((p + 3, "gpio", (Event.INPUT0 | 0, 147)))
        items.append((r, "gpio", (Event.OUTPUT | 0, 3)))
        items.append((r + 30, "gpio", (Event.INPUT0 | 1, 3)))

    # Sorted by when they're written.
    items.sort(key=lambda x: x[0] + (x[2][1] if x[1] == "gpio" else 0))
    return encode(items), press_times


class AnalysisTest(unittest.TestCase):

    def test_known_latency(self):
        latency = 2345 * 60  # 2.345 ms, in cycles
        data, press_times = build_capture(latency)
        records = CaptureParser().feed(data)
        result = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)

        self.assertEqual(len(result.rounds), len(press_times))
        self.assertEqual(result.failures, [])
        self.assertEqual(list(result.masks.values()), [(bytes([0, 0, 0x08, 0, 0, 0, 0, 0]),
                                                        bytes(8))])

        ns = 1e9 / 60e6
        for (p, r), s in zip(press_times, result.samples):
            index, sof_to_toggle, next_sof_to_end, toggle_to_start, sof_to_in, dur, sof_gap = s
            toggle = p + 3 - analysis.INPUT_SYNC_CYCLES
            # The first poll at least `latency` after the press.
            f = (toggle + latency - 1000 - POLL_AT - 60 + FRAME - 1) // FRAME
            data_t = 1000 + f * FRAME + POLL_AT + 60
            self.assertAlmostEqual(toggle_to_start, (data_t - toggle) * ns - PHY_DELAY_NS, delta=1)
            self.assertAlmostEqual(sof_to_toggle, ((toggle - 1000) % FRAME) * ns + PHY_DELAY_NS, delta=1)
            self.assertAlmostEqual(sof_to_in, POLL_AT * ns, delta=1)
            self.assertAlmostEqual(sof_gap, FRAME * ns, delta=1)
            # SYNC + 11 bytes, plus however much bit stuffing the noise bytes need.
            bits = dur * 12e6 / 1e9
            self.assertTrue(8 + 88 - 0.1 <= bits <= 8 + 88 + 4 + 0.1, bits)
            self.assertGreater(toggle_to_start, latency * ns - PHY_DELAY_NS - 1)

        # Command to observed pin change.
        self.assertAlmostEqual(result.output_to_input_ns[0], 1 * ns, delta=0.1)
        self.assertAlmostEqual(result.release_output_to_input_ns[0], 28 * ns, delta=0.1)
        print()
        print(analysis.summarize(result))

    def test_calibration_rounds(self):
        raw, _ = build_capture(2345 * 60, rounds=40)
        records = CaptureParser().feed(raw)
        everything = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)
        result = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS, calibration_rounds=8)
        # The first 8 presses aren't in the result; the rest are the same,
        # numbered from 0.
        self.assertEqual(len(result.rounds), 32)
        self.assertEqual(result.samples, [[s[0] - 8] + s[1:] for s in everything.samples[8:]])
        self.assertEqual(result.button_endpoint, (1, 1))
        # With nothing but calibration presses, the button is still found.
        result = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS, calibration_rounds=40)
        self.assertEqual(result.rounds, [])
        self.assertEqual(result.button_endpoint, (1, 1))

    def test_slow_polling(self):
        # Polled every 4th frame (250 Hz), in frames 2, 6, 10, ...
        latency = 2345 * 60
        every, phase = 4, 2
        # A skipped poll, away from the presses, mustn't move the grid.
        data, press_times = build_capture(latency, poll_every=every, poll_phase=phase, skip_polls={50})
        result = analysis.analyze(CaptureParser().feed(data), pressed_level=0, phy_delay_ns=PHY_DELAY_NS)

        self.assertEqual(result.poll_period_slots, 4)
        self.assertEqual(result.period_ns, 4_000_000)
        self.assertGreater(result.poll_regularity, 0.99)
        self.assertEqual(result.failures, [])

        ns = 1e9 / 60e6
        period = every * FRAME
        for (p, r), s in zip(press_times, result.samples):
            index, sof_to_toggle, next_sof_to_end, toggle_to_start, sof_to_in, dur, sof_gap = s
            toggle = p + 3 - analysis.INPUT_SYNC_CYCLES
            # Relative to the SOF of the last polled frame before the toggle.
            grid_origin = 1000 + phase * FRAME
            position = (toggle - grid_origin) % period
            self.assertAlmostEqual(sof_to_toggle, position * ns + PHY_DELAY_NS, delta=1)
            self.assertAlmostEqual(sof_gap, period * ns, delta=1)
            # The poll is still this long after its own frame's SOF.
            self.assertAlmostEqual(sof_to_in, POLL_AT * ns, delta=1)
            # The first poll at least `latency` after the press.
            first = (toggle + latency - grid_origin - POLL_AT - 60 + period - 1) // period
            data_t = grid_origin + first * period + POLL_AT + 60
            self.assertAlmostEqual(toggle_to_start, (data_t - toggle) * ns - PHY_DELAY_NS, delta=1)
            # Consistent: the response ends where the next period's start
            # plus this says it does.
            self.assertAlmostEqual(sof_to_toggle + toggle_to_start + dur, sof_gap + next_sof_to_end, delta=2)

        summary = analysis.summarize(result)
        self.assertIn("polled every 4000 us (250 Hz)", summary)
        self.assertIn("under 1000 Hz", summary)

    def test_capture_errors_fail_the_run(self):
        capture, _ = build_capture(1000 * 60, rounds=8)
        records = CaptureParser().feed(capture)
        result = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)
        self.assertEqual(result.packet_errors, 0)
        self.assertEqual(result.capture_failure, "")

        # One report with a bit flipped in its CRC, as a bad cable does.
        damaged = list(records)
        index = next(i for i, r in enumerate(damaged) if isinstance(r, Packet) and r.data[0] == 0xC3)
        bad = bytearray(damaged[index].data)
        bad[-1] ^= 0x06
        damaged[index] = Packet(damaged[index].time, bytes(bad))
        result = analysis.analyze(damaged, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)
        self.assertEqual(result.packet_errors, 1)
        self.assertIn("1 of", result.capture_failure)
        self.assertIn("FAILED", analysis.summarize(result))

    def test_garbled_sofs(self):
        # Long enough that one garbled SOF is under the tolerated share.
        capture, _ = build_capture(1000 * 60, rounds=40)
        records = CaptureParser().feed(capture)
        sofs = [i for i, r in enumerate(records) if isinstance(r, Packet) and r.data[0] == 0xA5]

        def garble(indexes):
            # As captured at high speed: the second byte repeated.
            damaged = list(records)
            for i in indexes:
                d = damaged[i].data
                damaged[i] = Packet(damaged[i].time, d[:2] + d[1:2] * 2)
            return analysis.analyze(damaged, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)

        clean = analysis.analyze(records, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)

        # The odd one is tolerated, mentioned, and changes no sample.
        result = garble(sofs[200:201])
        self.assertEqual((result.sof_errors, result.packet_errors), (1, 0))
        self.assertEqual(result.capture_failure, "")
        self.assertIn("1 of", analysis.summarize(result))
        self.assertEqual(result.samples, clean.samples)

        # Many aren't.
        result = garble(sofs[::50])
        self.assertIn("SOFs were captured garbled", result.capture_failure)

    def test_repeated_commands(self):
        # A SCHEDULE retried after a transfer error can run twice.
        latency = 1000 * 60
        data, press_times = build_capture(latency, rounds=8)
        records = CaptureParser().feed(data)
        doubled = []
        for r in records:
            doubled.append(r)
            if hasattr(r, "code") and r.code & 0xFC == Event.OUTPUT:
                doubled.append(type(r)(r.time + 1, r.code, r.lateness))
        result = analysis.analyze(doubled, pressed_level=0, phy_delay_ns=PHY_DELAY_NS)
        self.assertEqual(len(result.rounds), 8)
        self.assertEqual(result.failures, [])

    def test_packet_between_gpio_and_lateness(self):
        # What the gateware does when a packet starts right after a GPIO event.
        data = bytes([0xFF, Event.CAPTURE_START_FULL, 0, 0,
                      0xFF, Event.OUTPUT | 1, 0x00, 99,          # at 100
                      0x00, 0x03, 0x00, 0x01, 0xA5, 0x01, 0x00, 0x00,  # SOF at 101
                      0xFF, Event.LATENESS, 0x00, 0x03,
                      0xFF, Event.INPUT0, 0x00, 0x09])            # at 111
        records = CaptureParser().feed(data)
        gpio = [r for r in records if hasattr(r, "lateness")]
        self.assertEqual([(g.code, g.time, g.lateness) for g in gpio],
                         [(Event.OUTPUT | 1, 97, 3)])
        self.assertEqual(records[1].time, 101)

    def test_stream_split_anywhere(self):
        data, _ = build_capture(1000, rounds=4)
        whole = CaptureParser().feed(data)
        parser = CaptureParser()
        pieces = []
        rng = random.Random(5)
        pos = 0
        while pos < len(data):
            n = rng.randrange(1, 700)
            pieces += parser.feed(data[pos:pos + n])
            pos += n
        self.assertEqual(whole, pieces)


if __name__ == "__main__":
    unittest.main()
