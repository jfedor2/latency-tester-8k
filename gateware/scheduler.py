#
# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

""" SOF-synchronized GPIO scheduling and GPIO edge capture.

Everything here runs in the "usb" domain (60 MHz), the same clock the
analyzer timestamps packets with. One cycle is 16.67 ns.

Commands are queued by the host and executed in order. Each one names a
(frame, microframe) and an offset in cycles from the start of that SOF packet
(the cycle rx_active went high, which is also the packet's capture timestamp).
A command whose SOF has already passed is executed immediately and its output
event is marked late.
"""

from enum import IntEnum

from amaranth import Signal, Module, Elaboratable, Cat, Mux, C, DomainRenamer, ResetInserter
from amaranth.lib.fifo import SyncFIFOBuffered


class GPIOEvent(IntEnum):
    # | new level
    INPUT0   = 0x80
    INPUT1   = 0x82
    # | new pressed state | late << 1
    OUTPUT   = 0x84
    # Follows every GPIO event; see analyzer.py.
    LATENESS = 0x8F


class Action(IntEnum):
    RELEASE = 0
    PRESS   = 1
    TOGGLE  = 2
    NOP     = 3


class OutputMode(IntEnum):
    OPEN_DRAIN_ACTIVE_LOW   = 0  # pressed: driven low, released: high-Z
    PUSH_PULL_ACTIVE_LOW    = 1
    PUSH_PULL_ACTIVE_HIGH   = 2
    OPEN_SOURCE_ACTIVE_HIGH = 3  # pressed: driven high, released: high-Z


PID_SOF = 0xA5

# High speed microframe, in cycles.
UFRAME_CYCLES = 7500

# How many (micro)frames ahead a command can be armed provisionally.
MAX_SLOTS_AHEAD = 8


def crc5_ok(bits):
    """Whether a token's 11 data bits plus 5 CRC bits (as sent, LSB first)
    leave the CRC5 residual."""
    crc = [C(1, 1)] * 5
    for i in range(16):
        feedback = crc[4] ^ bits[i]
        # x^5 + x^2 + 1
        crc = [feedback, crc[0], crc[1] ^ feedback, crc[2], crc[3]]
    return Cat(*crc) == 0b01100


class GPIOScheduler(Elaboratable):
    """
    Attributes
    ----------
    cmd_valid, cmd_data[32], cmd_ready:
        Command queue input. cmd_data is:
            [10:0]  frame number
            [13:11] microframe (0 at full speed)
            [15:14] Action
            [31:16] offset from the start of the SOF, in cycles
    clear: strobe; empties the queue, cancels an armed command and clears
        the overflow flag.
    set_pin, set_pin_value: strobe; sets the pressed state right away.
    config[8]: [1:0] OutputMode, [2] capture INPUT0 edges, [3] capture INPUT1 edges.

    gpio_valid, gpio_code, gpio_lateness, gpio_ack: to the analyzer.
    flush: drops pending GPIO events (while the analyzer isn't capturing).

    line_dp, line_dm: the raw D+/D- lines (FS/LS levels only).
    high_speed: the bus is high speed (125 us microframes).

    status[80]: for GET_STATUS.
    """

    def __init__(self, utmi, pin_out, pin_aux, cmd_depth=64, event_depth=16, frame_cycles=60000):
        self.utmi    = utmi
        self.frame_cycles = frame_cycles
        self.high_speed = Signal()
        self.line_dp = Signal()
        self.line_dm = Signal()
        # The packet on `utmi` is one we're sending (host mode).
        self.packet_is_tx = Signal()
        self.pin_out = pin_out
        self.pin_aux = pin_aux
        self.cmd_depth = cmd_depth
        self.event_depth = event_depth

        self.cmd_valid     = Signal()
        self.cmd_data      = Signal(32)
        self.cmd_ready     = Signal()
        self.clear         = Signal()
        self.set_pin       = Signal()
        self.set_pin_value = Signal()
        self.config        = Signal(8, init=0b0100)

        self.gpio_valid    = Signal()
        self.gpio_code     = Signal(8)
        self.gpio_lateness = Signal(16)
        self.gpio_ack      = Signal()
        self.flush         = Signal()

        self.status        = Signal(80)
        # Bytes 6-7 of the status, for the host mode top's host state.
        self.host_status   = Signal(16)

    def elaborate(self, platform):
        m = Module()

        utmi = self.utmi

        now = Signal(32)
        m.d.usb += now.eq(now + 1)

        #
        # SOF decoding.
        #
        rx_active_prev = Signal()
        m.d.usb += rx_active_prev.eq(utmi.rx_active)
        packet_starting = utmi.rx_active & ~rx_active_prev
        packet_ending   = ~utmi.rx_active & rx_active_prev

        packet_start = Signal(32)
        byte_count   = Signal(range(5))
        pid          = Signal(8)
        byte1        = Signal(8)
        byte2        = Signal(8)

        with m.If(packet_starting):
            m.d.usb += packet_start.eq(now)

        byte_index = Mux(packet_starting, 0, byte_count)
        with m.If(utmi.rx_active & utmi.rx_valid):
            with m.Switch(byte_index):
                with m.Case(0):
                    m.d.usb += pid.eq(utmi.rx_data)
                with m.Case(1):
                    m.d.usb += byte1.eq(utmi.rx_data)
                with m.Case(2):
                    m.d.usb += byte2.eq(utmi.rx_data)
            m.d.usb += byte_count.eq(Mux(byte_index == 4, 4, byte_index + 1))
        with m.Elif(packet_starting):
            m.d.usb += byte_count.eq(0)

        #
        # Measures how long after the start of a packet on the wire the PHY
        # raises RxActive, so the host can correct packet timestamps.
        # A packet starts with the first transition away from idle after an
        # EOP (SE0). Only meaningful at full and low speed.
        #
        dp = Signal()
        dm = Signal()
        m.d.usb += [dp.eq(self.line_dp), dm.eq(self.line_dm)]
        line_se0      = ~dp & ~dm
        line_diff     = dp & ~dm  # J at full speed, K at low speed
        after_eop     = Signal()  # an EOP was seen, idle state not yet
        idle_known    = Signal()
        idle_state    = Signal()
        in_packet     = Signal(init=1)
        sop_time      = Signal(32)
        sop_delay     = Signal(16, init=0xFFFF)

        with m.If(line_se0):
            m.d.usb += [after_eop.eq(1), idle_known.eq(0), in_packet.eq(1)]
        with m.Elif(after_eop):
            m.d.usb += [after_eop.eq(0), idle_known.eq(1), idle_state.eq(line_diff), in_packet.eq(0)]
        with m.Elif(idle_known & ~in_packet & (line_diff != idle_state)):
            m.d.usb += [in_packet.eq(1), sop_time.eq(now)]

        sop_to_rx_active = Signal(32)
        m.d.comb += sop_to_rx_active.eq(now - sop_time)
        with m.If(packet_starting & ~self.packet_is_tx & idle_known & in_packet & (sop_to_rx_active < 1000)):
            m.d.usb += sop_delay.eq(sop_to_rx_active)

        # The other direction, in host mode: from when a packet we send starts
        # (its timestamp) until it appears on the wire.
        tx_start_time = Signal(32)
        tx_pending    = Signal()
        tx_sop_delay  = Signal(16, init=0xFFFF)
        tx_to_sop     = Signal(32)
        m.d.comb += tx_to_sop.eq(now - tx_start_time)
        with m.If(packet_starting & self.packet_is_tx):
            m.d.usb += [tx_start_time.eq(now), tx_pending.eq(1)]
        with m.Elif(tx_pending & (tx_to_sop >= 1000)):
            m.d.usb += tx_pending.eq(0)
        with m.Elif(tx_pending & idle_known & ~in_packet & (line_diff != idle_state)):
            m.d.usb += [tx_pending.eq(0), tx_sop_delay.eq(tx_to_sop)]

        have_sof       = Signal()
        sof_frame      = Signal(11)
        sof_uframe     = Signal(3)
        sof_start      = Signal(32)

        # A receive error anywhere in the packet makes it untrustworthy.
        packet_error = Signal()
        with m.If(packet_starting):
            m.d.usb += packet_error.eq(utmi.rx_error)
        with m.Elif(utmi.rx_active & utmi.rx_error):
            m.d.usb += packet_error.eq(1)

        # Corrupted frame numbers do get captured at high speed, and one would
        # make queued commands look like they're in the past.
        sof_ok = packet_ending & (byte_count == 3) & (pid == PID_SOF) & ~packet_error & \
            crc5_ok(Cat(byte1, byte2))

        # CRC5 still lets about 1 in 32 corruptions through, so a frame number
        # also has to follow on from the last one, unless implausible ones
        # keep coming (the host really did jump).
        frame = Cat(byte1, byte2[0:3])
        frame_step = Signal(11)
        m.d.comb += frame_step.eq(frame - sof_frame)
        implausible_sofs = Signal(range(3))

        # The microframe number isn't in the packet. Count microframes by the
        # time since the last SOF, so a lost SOF doesn't throw the count off.
        # At full speed the frame number changes every time, so it's always 0.
        since_last_sof = Signal(32)
        m.d.comb += since_last_sof.eq(packet_start - sof_start)
        uframes_elapsed = Signal(3)
        m.d.comb += uframes_elapsed.eq(7)
        for n in range(6, 0, -1):
            with m.If(since_last_sof < (2 * n + 1) * UFRAME_CYCLES // 2):
                m.d.comb += uframes_elapsed.eq(n)
        expected = Signal(14)
        m.d.comb += expected.eq(Cat(sof_uframe, sof_frame) + uframes_elapsed)

        with m.If(sof_ok):
            with m.If(~have_sof | (frame_step <= 2) | (implausible_sofs == 2)):
                m.d.usb += [
                    have_sof   .eq(1),
                    sof_frame  .eq(frame),
                    sof_uframe .eq(Mux(have_sof & (expected[3:14] == frame), expected[0:3], 0)),
                    sof_start  .eq(packet_start),
                    implausible_sofs .eq(0),
                ]
            with m.Else():
                m.d.usb += implausible_sofs.eq(implausible_sofs + 1)

        #
        # Command queue.
        #
        m.submodules.cmd_fifo = cmd_fifo = DomainRenamer("usb")(
            ResetInserter(self.clear)(SyncFIFOBuffered(width=32, depth=self.cmd_depth)))
        m.d.comb += [
            cmd_fifo.w_en    .eq(self.cmd_valid),
            cmd_fifo.w_data  .eq(self.cmd_data),
            self.cmd_ready   .eq(cmd_fifo.w_rdy),
        ]

        cmd        = cmd_fifo.r_data
        cmd_frame  = cmd[0:11]
        cmd_uframe = cmd[11:14]
        cmd_action = cmd[14:16]
        cmd_offset = cmd[16:32]

        armed      = Signal()
        fire_at    = Signal(32)
        arm_late   = Signal()
        action     = Signal(2)
        pressed    = Signal()

        # A command for one of the next few (micro)frames is armed
        # provisionally, timed from the last SOF plus that many periods. When
        # its own SOF comes, it's re-timed from it. So lost SOFs (even a few in
        # a row) only cost the period's jitter, and offsets shorter than it
        # takes to decode a SOF still work.
        provisional  = Signal()
        armed_slot   = Signal(14)
        armed_offset = Signal(16)

        frame_diff = Signal(11)
        m.d.comb += frame_diff.eq(cmd_frame - sof_frame)
        is_current = (frame_diff == 0) & (cmd_uframe == sof_uframe)
        # Up to half the frame number range back counts as the past.
        is_past    = frame_diff[10] | ((frame_diff == 0) & (cmd_uframe < sof_uframe))

        sof_slot = Cat(sof_uframe, sof_frame)
        cmd_slot = Cat(cmd_uframe, cmd_frame)
        # How many (micro)frames ahead the command is.
        slots_ahead = Signal(14)
        m.d.comb += slots_ahead.eq(Mux(self.high_speed, cmd_slot - sof_slot,
                                       Mux(cmd_uframe == 0, frame_diff, 0x3FFF)))
        is_near = (slots_ahead >= 1) & (slots_ahead <= MAX_SLOTS_AHEAD)
        # slots_ahead periods, from a table for each speed.
        extrapolation = Signal(32)
        for n in range(1, MAX_SLOTS_AHEAD + 1):
            with m.If(slots_ahead == n):
                m.d.comb += extrapolation.eq(Mux(self.high_speed, n * UFRAME_CYCLES, n * self.frame_cycles))

        with m.If(~armed & cmd_fifo.r_rdy & have_sof & (is_current | is_past | is_near)):
            m.d.comb += cmd_fifo.r_en.eq(1)
            m.d.usb += [
                armed        .eq(1),
                fire_at      .eq(Mux(is_past, now,
                                     sof_start + cmd_offset + Mux(is_near, extrapolation, 0))),
                arm_late     .eq(is_past),
                action       .eq(cmd_action),
                provisional  .eq(is_near),
                armed_slot   .eq(cmd_slot),
                armed_offset .eq(cmd_offset),
            ]

        # Output events.
        out_event       = Signal()
        out_event_code  = Signal(8)

        fire_delta = Signal(32)
        m.d.comb += fire_delta.eq(now - fire_at)
        with m.If(armed & ~fire_delta[31]):
            new_pressed = Signal()
            with m.Switch(action):
                with m.Case(Action.RELEASE):
                    m.d.comb += new_pressed.eq(0)
                with m.Case(Action.PRESS):
                    m.d.comb += new_pressed.eq(1)
                with m.Case(Action.TOGGLE):
                    m.d.comb += new_pressed.eq(~pressed)
                with m.Case(Action.NOP):
                    m.d.comb += new_pressed.eq(pressed)
            late = arm_late | (fire_delta != 0)
            m.d.usb += [
                armed       .eq(0),
                provisional .eq(0),
                pressed     .eq(new_pressed),
            ]
            m.d.comb += [
                out_event      .eq(1),
                out_event_code .eq(GPIOEvent.OUTPUT | new_pressed | (late << 1)),
            ]
        with m.Elif(self.set_pin):
            m.d.usb += pressed.eq(self.set_pin_value)
            m.d.comb += [
                out_event      .eq(1),
                out_event_code .eq(GPIOEvent.OUTPUT | self.set_pin_value),
            ]

        with m.Elif(armed & provisional & have_sof & (sof_slot == armed_slot)):
            # Its SOF came.
            m.d.usb += [
                fire_at     .eq(sof_start + armed_offset),
                provisional .eq(0),
            ]

        with m.If(self.clear):
            m.d.usb += [armed.eq(0), provisional.eq(0)]

        #
        # Output pin.
        #
        mode = self.config[0:2]
        with m.Switch(mode):
            with m.Case(OutputMode.OPEN_DRAIN_ACTIVE_LOW):
                m.d.comb += [self.pin_out.oe.eq(pressed), self.pin_out.o.eq(0)]
            with m.Case(OutputMode.PUSH_PULL_ACTIVE_LOW):
                m.d.comb += [self.pin_out.oe.eq(1), self.pin_out.o.eq(~pressed)]
            with m.Case(OutputMode.PUSH_PULL_ACTIVE_HIGH):
                m.d.comb += [self.pin_out.oe.eq(1), self.pin_out.o.eq(pressed)]
            with m.Case(OutputMode.OPEN_SOURCE_ACTIVE_HIGH):
                m.d.comb += [self.pin_out.oe.eq(pressed), self.pin_out.o.eq(1)]
        m.d.comb += self.pin_aux.oe.eq(0)

        #
        # Input edges, observed on the pins themselves.
        #
        def synchronize(pin_i, name):
            stage1 = Signal(name=f"{name}_sync1")
            stage2 = Signal(name=f"{name}_sync2")
            prev   = Signal(name=f"{name}_prev")
            m.d.usb += [stage1.eq(pin_i), stage2.eq(stage1), prev.eq(stage2)]
            return stage2, prev

        in0, in0_prev = synchronize(self.pin_out.i, "in0")
        in1, in1_prev = synchronize(self.pin_aux.i, "in1")

        # Ignores the synchronizers filling up after reset.
        settled = Signal(2)
        with m.If(settled != 3):
            m.d.usb += settled.eq(settled + 1)
        ready = settled == 3

        # Sources, highest priority first: (strobe, code). Each gets a
        # one-deep holding slot in front of the shared event FIFO.
        sources = [
            (out_event, out_event_code),
            (ready & self.config[2] & (in0 != in0_prev), GPIOEvent.INPUT0 | in0),
            (ready & self.config[3] & (in1 != in1_prev), GPIOEvent.INPUT1 | in1),
        ]

        m.submodules.event_fifo = event_fifo = DomainRenamer("usb")(
            SyncFIFOBuffered(width=40, depth=self.event_depth))

        overflow = Signal()

        slots = []
        for i, (strobe, code) in enumerate(sources):
            slots.append((Signal(name=f"slot{i}_valid"), Signal(40, name=f"slot{i}_data")))

        # One slot drains into the FIFO per cycle.
        taken = C(0)
        takes = []
        for i, (slot_valid, slot_data) in enumerate(slots):
            take = Signal(name=f"slot{i}_take")
            m.d.comb += take.eq(slot_valid & ~taken & event_fifo.w_rdy)
            with m.If(take):
                m.d.comb += [
                    event_fifo.w_en   .eq(1),
                    event_fifo.w_data .eq(slot_data),
                ]
                m.d.usb += slot_valid.eq(0)
            taken = taken | slot_valid
            takes.append(take)

        # A new edge takes over its slot (assigned after the drain above, so
        # it wins). If the old contents weren't draining, they're lost.
        for i, ((strobe, code), (slot_valid, slot_data), take) in enumerate(zip(sources, slots, takes)):
            code8 = Signal(8, name=f"slot{i}_code")
            m.d.comb += code8.eq(code)
            with m.If(strobe):
                m.d.usb += [
                    slot_valid .eq(1),
                    slot_data  .eq(Cat(code8, now)),
                ]
                with m.If(slot_valid & ~take):
                    m.d.usb += overflow.eq(1)

        with m.If(self.clear):
            m.d.usb += overflow.eq(0)

        # To the analyzer.
        edge_time = event_fifo.r_data[8:40]
        lateness = Signal(32)
        m.d.comb += [
            lateness            .eq(now - edge_time),
            self.gpio_valid     .eq(event_fifo.r_rdy & ~self.flush),
            self.gpio_code      .eq(event_fifo.r_data[0:8]),
            self.gpio_lateness  .eq(Mux(lateness[16:] != 0, 0xFFFF, lateness[0:16])),
            event_fifo.r_en     .eq(self.gpio_ack | self.flush),
        ]

        queue_level = Signal(8)
        m.d.comb += [
            queue_level .eq(cmd_fifo.level),
            self.status .eq(Cat(
                queue_level,
                armed, pressed, overflow, have_sof, in0, in1, C(0, 2),
                sof_frame, sof_uframe, C(0, 2),
                sop_delay, self.host_status, tx_sop_delay,
            )),
        ]

        return m
