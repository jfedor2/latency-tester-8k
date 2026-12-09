# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

"""Simulates the GPIO scheduler and the analyzer together, with fake UTMI
traffic, and decodes the result with the host-side parser.

Run from the latency-tester directory: python -m unittest tests.test_sim
"""

import unittest

from amaranth import Elaboratable, Module, Signal, Mux
from amaranth.sim import Simulator

from gateware.analyzer import USBAnalyzer
from gateware.scheduler import GPIOScheduler, GPIOEvent, Action
from latency_tester.capture import parse_all, Packet, Gpio, Event, sof_frame, crc5_ok

FRAME_CYCLES = 3000
BYTE_CYCLES = 4
SYNC_CYCLES = 8
SOP_TO_RX_ACTIVE = 37


class FakeUTMI:
    def __init__(self):
        self.rx_active = Signal()
        self.rx_valid = Signal()
        self.rx_data = Signal(8)
        self.rx_error = Signal()


class FakePin:
    def __init__(self, name):
        self.i = Signal(name=name + "_i")
        self.o = Signal(name=name + "_o")
        self.oe = Signal(name=name + "_oe")


class Harness(Elaboratable):
    def __init__(self, high_speed=False):
        self.utmi = FakeUTMI()
        self.pin_out = FakePin("out")
        self.pin_aux = FakePin("aux")
        self.high_speed = high_speed
        self.scheduler = GPIOScheduler(self.utmi, self.pin_out, self.pin_aux, frame_cycles=FRAME_CYCLES)
        self.analyzer = USBAnalyzer(self.utmi, 1, 1, 0, 0, lateness_code=GPIOEvent.LATENESS)

    def elaborate(self, platform):
        m = Module()
        m.submodules.scheduler = s = self.scheduler
        m.submodules.analyzer = a = self.analyzer
        m.d.comb += [
            a.gpio_valid.eq(s.gpio_valid),
            a.gpio_code.eq(s.gpio_code),
            a.gpio_lateness.eq(s.gpio_lateness),
            s.gpio_ack.eq(a.gpio_ack),
            s.flush.eq(a.stopped | a.overrun),
            a.stream.ready.eq(1),
            # External pull-up; open drain by default.
            self.pin_out.i.eq(Mux(self.pin_out.oe, self.pin_out.o, 1)),
            s.high_speed.eq(self.high_speed),
        ]
        return m


def sof_packet(frame):
    for crc in range(32):
        data = bytes([0xA5, frame & 0xFF, ((frame >> 8) & 0x7) | (crc << 3)])
        if crc5_ok(Packet(0, data)):
            return list(data)


def cmd_word(frame, action, offset, uframe=0):
    return (frame & 0x7FF) | (uframe << 11) | (action << 14) | (offset << 16)


class SchedulerTest(unittest.TestCase):

    def run_sim(self, commands, sofs, slot_cycles=FRAME_CYCLES, filler=True, high_speed=False):
        """sofs: one entry per (micro)frame slot, the SOF packet's bytes or
        None for a lost SOF. Slots are slot_cycles apart."""
        h = Harness(high_speed)
        sim = Simulator(h)
        sim.add_clock(1 / 60e6, domain="usb")
        sim.add_clock(1 / 120e6, domain="sync")

        words = []

        async def send_packet(ctx, data):
            """Returns how many cycles it took."""
            # The wire: K a while before the PHY notices, an EOP at the end.
            ctx.set(h.scheduler.line_dp, 0)
            ctx.set(h.scheduler.line_dm, 1)
            await ctx.tick("usb").repeat(SOP_TO_RX_ACTIVE)
            ctx.set(h.utmi.rx_active, 1)
            await ctx.tick("usb").repeat(SYNC_CYCLES)
            for b in data:
                ctx.set(h.utmi.rx_data, b)
                ctx.set(h.utmi.rx_valid, 1)
                await ctx.tick("usb")
                ctx.set(h.utmi.rx_valid, 0)
                await ctx.tick("usb").repeat(BYTE_CYCLES - 1)
            ctx.set(h.scheduler.line_dm, 0)
            await ctx.tick("usb").repeat(10)
            ctx.set(h.scheduler.line_dp, 1)
            ctx.set(h.utmi.rx_active, 0)
            await ctx.tick("usb").repeat(3)
            return SOP_TO_RX_ACTIVE + SYNC_CYCLES + len(data) * BYTE_CYCLES + 13

        async def bus(ctx):
            ctx.set(h.scheduler.line_dp, 1)
            ctx.set(h.analyzer.capture_enable, 1)
            await ctx.tick("usb").repeat(10)
            for w in commands:
                ctx.set(h.scheduler.cmd_data, w)
                ctx.set(h.scheduler.cmd_valid, 1)
                await ctx.tick("usb")
            ctx.set(h.scheduler.cmd_valid, 0)
            await ctx.tick("usb").repeat(50)
            for sof in sofs:
                used = 0
                if sof is not None:
                    used += await send_packet(ctx, sof)
                if filler:
                    # IN, DATA, ACK.
                    await ctx.tick("usb").repeat(400)
                    used += 400 + await send_packet(ctx, [0x69, 0x81, 0x00])
                    await ctx.tick("usb").repeat(10)
                    used += 10 + await send_packet(ctx, [0xC3] + list(range(40)) + [0x12, 0x34])
                    await ctx.tick("usb").repeat(10)
                    used += 10 + await send_packet(ctx, [0xD2])
                await ctx.tick("usb").repeat(slot_cycles - used)
            await ctx.tick("usb").repeat(200)
            status = ctx.get(h.scheduler.status)
            self.sop_delay = (status >> 32) & 0xFFFF
            ctx.set(h.analyzer.capture_enable, 0)
            await ctx.tick("usb").repeat(200)

        async def collect(ctx):
            async for clk_edge, rst, valid, payload in ctx.tick("sync").sample(
                    h.analyzer.stream.valid, h.analyzer.stream.payload):
                if valid:
                    words.append(payload)

        sim.add_testbench(bus)
        sim.add_process(collect)
        sim.run_until(1e-6 / 60 * (len(sofs) * slot_cycles + 2000))

        data = b"".join(w.to_bytes(2, "big") for w in words)
        return parse_all(data)

    def test_schedule(self):
        commands = [
            # Long before the capture: executes immediately, late.
            cmd_word(50, Action.PRESS, 0),
            cmd_word(102, Action.RELEASE, 1000),
            cmd_word(103, Action.PRESS, 1500),
            # Frame 104's SOF is corrupted (below). This one was armed before
            # it, from frame 103's SOF.
            cmd_word(104, Action.RELEASE, 2000),
            # Evaluated after the corrupted SOF. Also lands inside the DATA
            # packet (starts ~430 cycles after the SOF).
            cmd_word(105, Action.PRESS, 500),
            cmd_word(105, Action.TOGGLE, 2500),
            # Before the SOF packet is even decoded: timed from the previous
            # SOF plus a frame.
            cmd_word(107, Action.TOGGLE, 5),
        ]
        sof_packets = [sof_packet(f) for f in range(100, 112)]
        # A bit error that makes frame 102 look like 103, a plausible next
        # frame; only the CRC catches it. The command for frame 102 is then
        # timed from frame 101's SOF.
        sof_packets[2][1] ^= 0x01
        # One the CRC doesn't catch, but that doesn't follow on from the
        # frame before. Would make everything queued look like the past.
        sof_packets[4] = sof_packet(104 + 1024)
        records = self.run_sim(commands, sof_packets)

        # By position, since some frame numbers are corrupted on purpose.
        sof_times = [r.time for r in records if isinstance(r, Packet) and sof_frame(r) is not None]
        sofs = {100 + i: t for i, t in enumerate(sof_times)}
        outputs = [r for r in records if isinstance(r, Gpio) and r.kind == Event.OUTPUT]
        inputs = [r for r in records if isinstance(r, Gpio) and r.kind == Event.INPUT0]

        self.assertEqual(len(sofs), 12)
        self.assertEqual(len(outputs), 7)

        # Waits for a SOF to know it's in the past.
        self.assertTrue(outputs[0].late)
        self.assertEqual(outputs[0].level, 1)

        expected = [(102, 1000, 0), (103, 1500, 1), (104, 2000, 0), (105, 500, 1), (105, 2500, 0)]
        for out, (frame, offset, level) in zip(outputs[1:6], expected):
            self.assertFalse(out.late, (frame, offset))
            self.assertEqual(out.level, level)
            self.assertEqual(out.time - sofs[frame], offset, (frame, offset))

        self.assertFalse(outputs[6].late)
        self.assertEqual(outputs[6].time - sofs[106], FRAME_CYCLES + 5)

        # The one inside a packet had to wait.
        self.assertGreater(outputs[4].lateness, 0)

        # The pin, observed: driven low when pressed (open drain).
        self.assertEqual(len(inputs), 7)
        for out, inp in zip(outputs, inputs):
            self.assertEqual(inp.level, 1 - out.level)
            # Output register, then a two-stage synchronizer.
            self.assertEqual(inp.time - out.time, 3)

        # One register stage for the line inside the scheduler.
        self.assertEqual(self.sop_delay, SOP_TO_RX_ACTIVE - 1)


class HighSpeedTest(unittest.TestCase):

    def test_lost_sofs(self):
        uframe = 7500
        slots = [(f, u) for f in range(200, 203) for u in range(8)]
        # Lost: one mid-frame, the first one of a frame, and three in a row.
        lost = {(201, 2), (202, 0), (202, 4), (202, 5), (202, 6)}
        sofs = [None if slot in lost else sof_packet(slot[0]) for slot in slots]
        commands = [
            cmd_word(201, Action.PRESS, 1000, uframe=1),
            cmd_word(201, Action.RELEASE, 2000, uframe=5),   # after the lost one
            cmd_word(202, Action.PRESS, 300, uframe=0),      # in the lost one
            cmd_word(202, Action.RELEASE, 400, uframe=3),
            cmd_word(202, Action.PRESS, 700, uframe=6),      # at the end of the burst
        ]
        records = SchedulerTest.run_sim(self, commands, sofs, slot_cycles=uframe, filler=False, high_speed=True)

        sof_times = [r.time for r in records if isinstance(r, Packet) and sof_frame(r) is not None]
        self.assertEqual(len(sof_times), len(slots) - len(lost))
        # Where each slot started, including the lost ones.
        first = sof_times[0]
        slot_start = {slot: first + i * uframe for i, slot in enumerate(slots)}

        outputs = [r for r in records if isinstance(r, Gpio) and r.kind == Event.OUTPUT]
        self.assertEqual(len(outputs), 5)
        expected = [((201, 1), 1000), ((201, 5), 2000), ((202, 0), 300), ((202, 3), 400), ((202, 6), 700)]
        for out, (slot, offset) in zip(outputs, expected):
            # Even the ones whose SOFs were lost: they're timed from the last
            # one received, which is exact here since the simulated period is.
            self.assertFalse(out.late, slot)
            self.assertEqual(out.time - slot_start[slot], offset, slot)


if __name__ == "__main__":
    unittest.main()
