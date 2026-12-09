#!/usr/bin/env python3
#
# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

""" Latency tester gateware with Cynthion as the USB host.

The device under test goes on TARGET-A, with nothing on TARGET-C. Cynthion
powers it (from the CONTROL port's VBUS), resets and enumerates it, and polls
its interrupt IN endpoints, all with the USB host from hurra-fpga
(https://github.com/VoltCyclone/hurra-fpga, MIT licensed). The PC only talks
to Cynthion over the CONTROL port, exactly as with the passthrough gateware:
the same requests, the same capture stream, the same GPIO scheduling.

The capture has both directions: packets from the device as received, and
packets we send (SOF, tokens, handshakes, data) timestamped when we start
sending them.

The hurra-fpga source is the deps/hurra-fpga submodule here: a fork with the
host's enable as an input and the pollers' poll_offset added. $HURRA_SRC
points the build at another copy's src directory instead.
"""

import os
import sys
from pathlib import Path

from amaranth import Signal, Module, Mux, Cat, C

from luna import top_level_cli
from luna.gateware.architecture.car import LunaECP5DomainGenerator
from luna.gateware.interface.ulpi import UTMITranslator

from cynthion.gateware.analyzer.speeds import USBAnalyzerSpeed

from .analyzer import USBAnalyzer
from .scheduler import GPIOEvent
from .top import LatencyTesterApplet

sys.path.insert(0, os.environ.get("HURRA_SRC", str(Path(__file__).resolve().parents[1] / "deps" / "hurra-fpga" / "src")))
try:
    from hurra_cynthion.host import BoundedMouseHost  # noqa: E402
except ImportError as e:
    raise ImportError(f"{e}; the hurra-fpga submodule isn't checked out? "
                      "Run: git submodule update --init") from e


# How long HOST_CONTROL holds the host disabled: enough for the enumerator to
# see it and power TARGET-A off.
RESTART_CYCLES = 1000


class HostStatus:
    """Bits of GPIOScheduler.host_status (GET_STATUS bytes 6-7)."""
    HOST_MODE   = 1 << 0  # always set by this gateware
    CONNECTED   = 1 << 1
    ENUMERATING = 1 << 2
    ENUMERATED  = 1 << 3
    HIGH_SPEED  = 1 << 4
    POLL_FAILED = 1 << 5
    FORCE_FULL_SPEED = 1 << 6
    # Bits 8-11: hurra's HostError.
    ERROR_SHIFT = 8


class PacketView:
    """Both directions of the target PHY as one UTMI-like receive interface,
    for the analyzer and the GPIO scheduler. A packet we send looks like a
    received one that starts when we start sending it.

    The data is delayed a cycle behind rx_active, so that even a first byte
    accepted on the very first cycle of a transmission comes after the packet
    has started, as it always does for received packets.
    """

    def __init__(self):
        self.rx_active = Signal()
        self.rx_valid = Signal()
        self.rx_data = Signal(8)
        self.rx_error = Signal()
        # The current packet is one we're sending.
        self.is_tx = Signal()

    def elaborate_into(self, m, utmi):
        # Only real packets: the chirp during bus reset also goes through
        # tx, with op_mode 2.
        transmitting = utmi.tx_valid & (utmi.op_mode == 0)
        active = transmitting | utmi.rx_active
        valid = Mux(transmitting, utmi.tx_ready, utmi.rx_valid & utmi.rx_active)
        data = Mux(transmitting, utmi.tx_data, utmi.rx_data)

        active_d = Signal()
        valid_d = Signal()
        data_d = Signal(8)
        error_d = Signal()
        m.d.usb += [
            active_d.eq(active),
            valid_d.eq(valid),
            data_d.eq(data),
            error_d.eq(~transmitting & utmi.rx_error),
        ]
        # Decided when the packet starts, and valid from that same cycle.
        is_tx_held = Signal()
        starting = active & ~active_d
        with m.If(starting):
            m.d.usb += is_tx_held.eq(transmitting)
        m.d.comb += [
            self.is_tx.eq(Mux(starting, transmitting, is_tx_held)),
        ]
        m.d.comb += [
            self.rx_active.eq(active | active_d),
            self.rx_valid.eq(valid_d),
            self.rx_data.eq(data_d),
            self.rx_error.eq(error_d),
        ]


class LatencyTesterHostApplet(LatencyTesterApplet):

    def elaborate(self, platform):
        m = Module()

        assert platform.version >= (1, 0), "host mode needs Cynthion r1.0 or later (TARGET-A power control)"

        m.submodules.clocking = LunaECP5DomainGenerator()

        state, control_endpoint, stream_ep = self.add_pc_interface(m, platform)

        ulpi = platform.request("target_phy")
        m.submodules.utmi = utmi = UTMITranslator(ulpi=ulpi)
        m.submodules.host = host = BoundedMouseHost(utmi=utmi)

        # TARGET-A power comes from the CONTROL port, switched by the host;
        # nothing from or to TARGET-C or AUX. The input enables are active
        # low on the board, so o=1 turns them on. (As in hurra-fpga.)
        m.d.comb += [
            platform.request("control_vbus_in_en").o.eq(1),
            platform.request("aux_vbus_in_en").o.eq(0),
            platform.request("control_vbus_en").o.eq(host.aux_vbus_en),
            platform.request("aux_vbus_en").o.eq(0),
            platform.request("target_c_vbus_en").o.eq(0),
            platform.request("target_a_discharge").o.eq(host.target_discharge),
            # Reports are taken from the capture, not from hurra's report
            # stream.
            host.report_ready.eq(1),
        ]

        packets = PacketView()
        packets.elaborate_into(m, utmi)

        # HOST_CONTROL: every write power-cycles the device (by holding the
        # host disabled for a moment) and enumerates it again.
        host_control_value = Signal(16)
        host_control_write = Signal()
        force_full_speed = Signal()
        restart_counter = Signal(range(RESTART_CYCLES + 1))
        with m.If(host_control_write):
            m.d.usb += [
                host.poll_only_endpoint.eq(0),
                force_full_speed.eq(host_control_value[0]),
                restart_counter.eq(RESTART_CYCLES),
            ]
        with m.Elif(restart_counter != 0):
            m.d.usb += restart_counter.eq(restart_counter - 1)
        m.d.comb += [
            host.enable.eq(restart_counter == 0),
            host.force_full_speed.eq(force_full_speed),
        ]

        # POLL_OFFSET: how long after the SOF polls go out.
        poll_offset_value = Signal(16)
        poll_offset_write = Signal()
        with m.If(poll_offset_write):
            m.d.usb += host.poll_offset.eq(poll_offset_value)

        # POLL_ENDPOINT: the only endpoint to poll, or 0 for all.
        poll_endpoint_value = Signal(16)
        poll_endpoint_write = Signal()
        with m.If(poll_endpoint_write):
            m.d.usb += host.poll_only_endpoint.eq(poll_endpoint_value[:4])

        scheduler, usb_dp, usb_dm = self.add_gpio(m, platform, packets, control_endpoint,
                                                  host_control=(host_control_value, host_control_write),
                                                  poll_offset=(poll_offset_value, poll_offset_write),
                                                  poll_endpoint=(poll_endpoint_value, poll_endpoint_write))
        m.d.comb += [
            scheduler.high_speed.eq(host.high_speed),
            scheduler.packet_is_tx.eq(packets.is_tx),
            scheduler.host_status.eq(
                HostStatus.HOST_MODE
                | Mux(host.connected, HostStatus.CONNECTED, 0)
                | Mux(host.enumerating, HostStatus.ENUMERATING, 0)
                | Mux(host.enumerated, HostStatus.ENUMERATED, 0)
                | Mux(host.high_speed, HostStatus.HIGH_SPEED, 0)
                | Mux(host.polling_failed, HostStatus.POLL_FAILED, 0)
                | Mux(force_full_speed, HostStatus.FORCE_FULL_SPEED, 0)
                | (host.error_code << HostStatus.ERROR_SHIFT)),
        ]

        speed = Mux(host.high_speed, USBAnalyzerSpeed.HIGH, USBAnalyzerSpeed.FULL)
        analyzer = USBAnalyzer(
            packets, C(1), speed, C(0), C(0, 8),
            lateness_code=GPIOEvent.LATENESS)
        self.add_capture(m, analyzer, scheduler, state, stream_ep)

        m.d.comb += [
            platform.request("led", 0).o  .eq(host.connected),
            platform.request("led", 1).o  .eq(host.enumerating),
            platform.request("led", 2).o  .eq(host.enumerated),
            platform.request("led", 3).o  .eq(analyzer.capturing),
            platform.request("led", 4).o  .eq(scheduler.status[9]),   # pressed
            platform.request("led", 5).o  .eq(scheduler.status[12]),  # INPUT0 level
        ]

        return m


if __name__ == "__main__":
    top_level_cli(LatencyTesterHostApplet)
