# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

"""Simulates the host mode data path: packets we send and packets we receive,
merged by PacketView, into the analyzer and the GPIO scheduler.

Run from the latency-tester directory: python -m unittest tests.test_host_view
"""

import unittest

from amaranth import Elaboratable, Module, Signal, Mux, C
from amaranth.sim import Simulator

from gateware.analyzer import USBAnalyzer
from gateware.host_top import PacketView
from gateware.scheduler import GPIOScheduler, GPIOEvent, Action
from latency_tester.capture import parse_all, Packet, Gpio, Event, sof_frame
from tests.test_sim import FakePin, sof_packet, cmd_word

FRAME_CYCLES = 3000
# How long the PHY takes to accept each byte we send.
TX_BYTE_CYCLES = 3
# From starting to send until the line leaves idle.
TX_TO_SOP = 11
# From a received packet reaching the wire until the PHY reports it.
RX_SOP_TO_ACTIVE = 40


class FakeHostUTMI:
    def __init__(self):
        self.rx_active = Signal()
        self.rx_valid = Signal()
        self.rx_data = Signal(8)
        self.rx_error = Signal()
        self.tx_valid = Signal()
        self.tx_ready = Signal()
        self.tx_data = Signal(8)
        self.op_mode = Signal(2)


class Harness(Elaboratable):
    def __init__(self):
        self.utmi = FakeHostUTMI()
        self.view = PacketView()
        self.pin_out = FakePin("out")
        self.pin_aux = FakePin("aux")
        self.scheduler = GPIOScheduler(self.view, self.pin_out, self.pin_aux, frame_cycles=FRAME_CYCLES)
        self.analyzer = USBAnalyzer(self.view, C(1), C(1), C(0), C(0, 8), lateness_code=GPIOEvent.LATENESS)

    def elaborate(self, platform):
        m = Module()
        self.view.elaborate_into(m, self.utmi)
        m.submodules.scheduler = s = self.scheduler
        m.submodules.analyzer = a = self.analyzer
        m.d.comb += [
            a.gpio_valid.eq(s.gpio_valid),
            a.gpio_code.eq(s.gpio_code),
            a.gpio_lateness.eq(s.gpio_lateness),
            s.gpio_ack.eq(a.gpio_ack),
            s.flush.eq(a.stopped | a.overrun),
            s.packet_is_tx.eq(self.view.is_tx),
            a.stream.ready.eq(1),
            self.pin_out.i.eq(Mux(self.pin_out.oe, self.pin_out.o, 1)),
        ]
        return m


class HostViewTest(unittest.TestCase):

    def test_both_directions(self):
        h = Harness()
        sim = Simulator(h)
        sim.add_clock(1 / 60e6, domain="usb")
        sim.add_clock(1 / 120e6, domain="sync")
        words = []
        data_packet = [0xC3, 0x01, 0x02, 0x03, 0x12, 0x34]

        async def send(ctx, data):
            """As hurra's token generator does it: tx_valid held, bytes
            advanced on tx_ready. Also drives the wire (line leaves idle
            TX_TO_SOP cycles in, SE0 EOP after)."""
            ctx.set(h.utmi.tx_valid, 1)
            cycles = 0
            for i, b in enumerate(data):
                ctx.set(h.utmi.tx_data, b)
                for k in range(TX_BYTE_CYCLES):
                    if cycles == TX_TO_SOP:
                        ctx.set(h.scheduler.line_dp, 0)
                        ctx.set(h.scheduler.line_dm, 1)
                    last = k == TX_BYTE_CYCLES - 1
                    ctx.set(h.utmi.tx_ready, last)
                    await ctx.tick("usb")
                    cycles += 1
                ctx.set(h.utmi.tx_ready, 0)
            ctx.set(h.utmi.tx_valid, 0)
            if cycles < TX_TO_SOP:
                # A short packet: handed over before it reaches the wire.
                await ctx.tick("usb").repeat(TX_TO_SOP - cycles)
                ctx.set(h.scheduler.line_dp, 0)
                ctx.set(h.scheduler.line_dm, 1)
            await ctx.tick("usb").repeat(20)
            # EOP, then idle.
            ctx.set(h.scheduler.line_dp, 0)
            ctx.set(h.scheduler.line_dm, 0)
            await ctx.tick("usb").repeat(10)
            ctx.set(h.scheduler.line_dp, 1)
            await ctx.tick("usb").repeat(5)
            return cycles + max(0, TX_TO_SOP - cycles) + 35

        async def receive(ctx, data):
            # On the wire a while before the PHY reports it.
            ctx.set(h.scheduler.line_dp, 0)
            ctx.set(h.scheduler.line_dm, 1)
            await ctx.tick("usb").repeat(RX_SOP_TO_ACTIVE)
            ctx.set(h.utmi.rx_active, 1)
            await ctx.tick("usb").repeat(8)
            for b in data:
                ctx.set(h.utmi.rx_data, b)
                ctx.set(h.utmi.rx_valid, 1)
                await ctx.tick("usb")
                ctx.set(h.utmi.rx_valid, 0)
                await ctx.tick("usb").repeat(3)
            ctx.set(h.scheduler.line_dm, 0)
            await ctx.tick("usb").repeat(10)
            ctx.set(h.scheduler.line_dp, 1)
            ctx.set(h.utmi.rx_active, 0)
            await ctx.tick("usb").repeat(3)
            return RX_SOP_TO_ACTIVE + 8 + 4 * len(data) + 13

        async def bench(ctx):
            ctx.set(h.scheduler.line_dp, 1)
            ctx.set(h.scheduler.config, 0b0100)
            ctx.set(h.analyzer.capture_enable, 1)
            await ctx.tick("usb").repeat(10)
            for w in [cmd_word(12, Action.PRESS, 700), cmd_word(13, Action.RELEASE, 5)]:
                ctx.set(h.scheduler.cmd_data, w)
                ctx.set(h.scheduler.cmd_valid, 1)
                await ctx.tick("usb")
            ctx.set(h.scheduler.cmd_valid, 0)
            await ctx.tick("usb").repeat(20)
            # The chirp during reset goes through tx too, but isn't a packet.
            ctx.set(h.utmi.op_mode, 2)
            ctx.set(h.utmi.tx_valid, 1)
            ctx.set(h.utmi.tx_ready, 1)
            ctx.set(h.utmi.tx_data, 0)
            await ctx.tick("usb").repeat(30)
            ctx.set(h.utmi.tx_valid, 0)
            ctx.set(h.utmi.tx_ready, 0)
            ctx.set(h.utmi.op_mode, 0)
            await ctx.tick("usb").repeat(20)
            for f in range(10, 15):
                used = await send(ctx, sof_packet(f))
                await ctx.tick("usb").repeat(300)
                used += 300 + await send(ctx, [0x69, 0x81, 0x00])
                used += await receive(ctx, data_packet)
                await ctx.tick("usb").repeat(FRAME_CYCLES - used)
            status = ctx.get(h.scheduler.status)
            self.tx_sop_delay = (status >> 64) & 0xFFFF
            self.rx_sop_delay = (status >> 32) & 0xFFFF
            ctx.set(h.analyzer.capture_enable, 0)
            await ctx.tick("usb").repeat(200)

        async def collect(ctx):
            async for clk_edge, rst, valid, payload in ctx.tick("sync").sample(
                    h.analyzer.stream.valid, h.analyzer.stream.payload):
                if valid:
                    words.append(payload)

        sim.add_testbench(bench)
        sim.add_process(collect)
        sim.run_until(1e-6 / 60 * (5 * FRAME_CYCLES + 1000))

        records = parse_all(b"".join(w.to_bytes(2, "big") for w in words))
        packets = [r for r in records if isinstance(r, Packet)]
        # No chirp; SOF, IN, DATA per frame, bytes intact.
        self.assertEqual([p.data for p in packets],
                         [bytes(x) for f in range(10, 15) for x in (sof_packet(f), [0x69, 0x81, 0x00], data_packet)])

        sofs = {sof_frame(p): p.time for p in packets if sof_frame(p) is not None}
        for f in range(10, 14):
            self.assertEqual(sofs[f + 1] - sofs[f], FRAME_CYCLES)

        # The scheduler went by our SOFs: to the cycle, even the one timed
        # from the previous SOF because its offset is shorter than the SOF.
        outputs = [r for r in records if isinstance(r, Gpio) and r.kind == Event.OUTPUT]
        self.assertEqual([(o.level, o.late) for o in outputs], [(1, False), (0, False)])
        self.assertEqual(outputs[0].time - sofs[12], 700)
        self.assertEqual(outputs[1].time - sofs[13], 5)

        # Both delays measured, each from the right kind of packet. (One
        # register stage for the line inside the scheduler.)
        self.assertEqual(self.tx_sop_delay, TX_TO_SOP + 1)
        self.assertEqual(self.rx_sop_delay, RX_SOP_TO_ACTIVE - 1)


if __name__ == "__main__":
    unittest.main()
