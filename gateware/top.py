#!/usr/bin/env python3
#
# Based on cynthion/gateware/analyzer/top.py from the Cynthion project.
#
# Copyright (c) 2020-2023 Great Scott Gadgets <info@greatscottgadgets.com>
# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

""" Cynthion USB analyzer gateware plus a SOF-synchronized GPIO output and
GPIO edge capture, for measuring input latency.

The analyzer part is compatible with the stock one: same bulk endpoint, same
interface vendor requests, same capture format (plus GPIO events). On top of
that there are device-recipient vendor requests, see LatencyVendorRequests.

Pins (USER PMOD A, the "A" port on the side of Cynthion):
    pin 1: the button output; its own input buffer is sampled as INPUT0.
    pin 2: an auxiliary input, INPUT1.
"""

from enum import IntEnum

from amaranth import Signal, Elaboratable, Module, ResetInserter, Mux, Array, Cat
from amaranth.build import Resource, Pins, Attrs
from usb_protocol.emitters import DeviceDescriptorCollection
from usb_protocol.types import USBRequestType, USBRequestRecipient

from luna import top_level_cli
from luna.usb2 import USBDevice, USBStreamInEndpoint
from luna.gateware.usb.request.control import ControlRequestHandler
from luna.gateware.usb.stream import USBInStreamInterface
from luna.gateware.stream.generator import StreamSerializer
from luna.gateware.architecture.car import LunaECP5DomainGenerator
from luna.gateware.architecture.flash_sn import ECP5FlashUIDStringDescriptor
from luna.gateware.interface.ulpi import UTMITranslator
from luna.gateware.usb.request.windows import MicrosoftOS10DescriptorCollection, MicrosoftOS10RequestHandler

from apollo_fpga.gateware.advertiser import ApolloAdvertiser, ApolloAdvertiserRequestHandler

from usb_protocol.emitters.descriptors.standard import get_string_descriptor
from usb_protocol.types.descriptors.microsoft10 import RegistryTypes

import cynthion
from cynthion.gateware.analyzer.top import (
    USBAnalyzerRegister, USBAnalyzerVendorRequestHandler, USBAnalyzerState,
    BULK_ENDPOINT_NUMBER, BULK_ENDPOINT_ADDRESS, MAX_BULK_PACKET_SIZE,
    USB_VENDOR_ID, USB_PRODUCT_ID,
)
from cynthion.gateware.analyzer.fifo import Stream16to8, StreamFIFO, AsyncFIFOReadReset, HyperRAMPacketFIFO
from cynthion.gateware.analyzer.speed_detection import USBAnalyzerSpeedDetector
from cynthion.gateware.analyzer.event_detection import (
    USBHighSpeedEventDetector, USBFullSpeedEventDetector, USBLowSpeedEventDetector)
from cynthion.gateware.analyzer.speeds import USBAnalyzerSpeed

from .analyzer import USBAnalyzer
from .scheduler import GPIOScheduler, GPIOEvent
from .version import git_describe


PRODUCT_STRING = "USB Latency Tester"

# The interface string starts with this, followed by the version of this
# repository the gateware was built from.
BUILD_PREFIX = "build "

# Reported by GET_VERSION.
PROTOCOL_VERSION = 3


class LatencyVendorRequests(IntEnum):
    # wValue: frame[10:0] | microframe[13:11] | action[15:14]
    # wIndex: offset from the start of the SOF, in 60 MHz cycles.
    # Stalls if the queue is full.
    SCHEDULE   = 0x10
    # Empties the queue, cancels an armed command, clears the overflow flag.
    CLEAR      = 0x11
    # wValue: see GPIOScheduler.config.
    CONFIGURE  = 0x12
    # wValue: 1 = pressed, 0 = released. Takes effect right away.
    SET_PIN    = 0x13
    # Returns 10 bytes, see GPIOScheduler.status and latency_tester/device.py.
    GET_STATUS = 0x14
    # Returns 1 byte.
    GET_VERSION = 0x15
    # Host mode only (stalls otherwise). wValue: bit 0 = force full speed.
    # Power-cycles the device and enumerates it again with the new setting.
    HOST_CONTROL = 0x16
    # Host mode only (stalls otherwise). wValue: don't send the IN token of a
    # poll until this many 60 MHz cycles after the SOF. 0 = as early as
    # possible.
    POLL_OFFSET = 0x17
    # Host mode only (stalls otherwise). wValue: poll only the interrupt IN
    # endpoint with this number; 0 = all of them, as after HOST_CONTROL.
    POLL_ENDPOINT = 0x18


class LatencyVendorRequestHandler(ControlRequestHandler):
    """ Device-recipient vendor requests, so they don't collide with the
    analyzer's interface-recipient ones. """

    def __init__(self, scheduler, host_control=None, poll_offset=None, poll_endpoint=None):
        """host_control, poll_offset, poll_endpoint: for the requests of those names, each a
        (value, write strobe) pair of signals; without them the requests
        aren't claimed."""
        self.scheduler = scheduler
        self.host_control = host_control
        self.poll_offset = poll_offset
        self.poll_endpoint = poll_endpoint
        super().__init__()

    def elaborate(self, platform):
        m = Module()
        interface = self.interface
        setup = interface.setup
        scheduler = self.scheduler

        m.submodules.transmitter = transmitter = \
            StreamSerializer(data_length=10, domain="usb", stream_type=USBInStreamInterface, max_length_width=4)

        config_value = Signal(8)
        config_write = Signal()
        with m.If(config_write):
            m.d.usb += scheduler.config.eq(config_value)

        with m.If(
                (setup.type == USBRequestType.VENDOR) &
                (setup.recipient == USBRequestRecipient.DEVICE)):

            m.d.comb += interface.claim.eq(
                (setup.request == LatencyVendorRequests.SCHEDULE) |
                (setup.request == LatencyVendorRequests.CLEAR) |
                (setup.request == LatencyVendorRequests.CONFIGURE) |
                (setup.request == LatencyVendorRequests.SET_PIN) |
                (setup.request == LatencyVendorRequests.GET_STATUS) |
                (setup.request == LatencyVendorRequests.GET_VERSION) |
                ((setup.request == LatencyVendorRequests.HOST_CONTROL) & (self.host_control is not None)) |
                ((setup.request == LatencyVendorRequests.POLL_OFFSET) & (self.poll_offset is not None)) |
                ((setup.request == LatencyVendorRequests.POLL_ENDPOINT) & (self.poll_endpoint is not None)))

            with m.FSM(domain="usb"):

                with m.State('IDLE'):
                    with m.If(setup.received):
                        with m.Switch(setup.request):
                            with m.Case(LatencyVendorRequests.SCHEDULE):
                                m.next = 'SCHEDULE'
                            with m.Case(LatencyVendorRequests.CLEAR):
                                m.next = 'CLEAR'
                            with m.Case(LatencyVendorRequests.CONFIGURE):
                                m.next = 'CONFIGURE'
                            with m.Case(LatencyVendorRequests.SET_PIN):
                                m.next = 'SET_PIN'
                            with m.Case(LatencyVendorRequests.GET_STATUS):
                                m.next = 'GET_STATUS'
                            with m.Case(LatencyVendorRequests.GET_VERSION):
                                m.next = 'GET_VERSION'
                            if self.host_control is not None:
                                with m.Case(LatencyVendorRequests.HOST_CONTROL):
                                    m.next = 'HOST_CONTROL'
                            if self.poll_offset is not None:
                                with m.Case(LatencyVendorRequests.POLL_OFFSET):
                                    m.next = 'POLL_OFFSET'
                            if self.poll_endpoint is not None:
                                with m.Case(LatencyVendorRequests.POLL_ENDPOINT):
                                    m.next = 'POLL_ENDPOINT'

                with m.State('SCHEDULE'):
                    push = Signal()
                    unused = Signal(16)
                    self.handle_register_write_request(m, unused, push,
                        stall_condition=~scheduler.cmd_ready)
                    m.d.comb += [
                        scheduler.cmd_valid .eq(push),
                        scheduler.cmd_data  .eq(Cat(setup.value, setup.index)),
                    ]

                with m.State('CLEAR'):
                    unused = Signal(16)
                    self.handle_register_write_request(m, unused, scheduler.clear)

                with m.State('CONFIGURE'):
                    self.handle_register_write_request(m, config_value, config_write)

                with m.State('SET_PIN'):
                    value = Signal(16)
                    self.handle_register_write_request(m, value, scheduler.set_pin)
                    m.d.comb += scheduler.set_pin_value.eq(value[0])

                with m.State('GET_STATUS'):
                    self.handle_simple_data_request(m, transmitter, scheduler.status, length=10)

                with m.State('GET_VERSION'):
                    self.handle_simple_data_request(m, transmitter, PROTOCOL_VERSION, length=1)

                if self.host_control is not None:
                    with m.State('HOST_CONTROL'):
                        self.handle_register_write_request(m, *self.host_control)

                if self.poll_offset is not None:
                    with m.State('POLL_OFFSET'):
                        self.handle_register_write_request(m, *self.poll_offset)

                if self.poll_endpoint is not None:
                    with m.State('POLL_ENDPOINT'):
                        self.handle_register_write_request(m, *self.poll_endpoint)

        return m


class LatencyTesterApplet(Elaboratable):

    def create_descriptors(self, platform, sharing):
        major, minor = platform.version
        descriptors = DeviceDescriptorCollection()

        with descriptors.DeviceDescriptor() as d:
            d.idVendor           = USB_VENDOR_ID
            d.idProduct          = USB_PRODUCT_ID
            d.iManufacturer      = "Cynthion Project"
            d.iProduct           = PRODUCT_STRING
            d.iSerialNumber      = ECP5FlashUIDStringDescriptor
            d.bcdDevice          = major + (minor * 0.01)
            d.bNumConfigurations = 1

        with descriptors.ConfigurationDescriptor() as c:
            with c.InterfaceDescriptor() as i:
                i.bInterfaceNumber = 0
                i.bInterfaceClass = 0xFF
                i.bInterfaceSubclass = cynthion.shared.usb.bInterfaceSubClass.analyzer
                i.bInterfaceProtocol = cynthion.shared.usb.bInterfaceProtocol.analyzer
                # Which gateware this is, for labeling results.
                i.iInterface = BUILD_PREFIX + git_describe()

                with i.EndpointDescriptor() as e:
                    e.bEndpointAddress = BULK_ENDPOINT_ADDRESS
                    e.wMaxPacketSize   = MAX_BULK_PACKET_SIZE

            if sharing is not None:
                with c.InterfaceDescriptor() as i:
                    i.bInterfaceNumber = 1
                    i.bInterfaceClass = 0xFF
                    i.bInterfaceSubclass = cynthion.shared.usb.bInterfaceSubClass.apollo
                    i.bInterfaceProtocol = ApolloAdvertiserRequestHandler.PROTOCOL_VERSION

        return descriptors


    def add_pc_interface(self, m, platform):
        """The CONTROL port: the USB device the PC talks to, with the stock
        analyzer's interface and requests. Returns (state register, control
        endpoint, stream endpoint)."""
        m.submodules.state = state = USBAnalyzerRegister()

        # The stock analyzer's AUX test device isn't included, but the
        # register is, so SET_TEST_CONFIG still works.
        m.submodules.test_config = test_config = USBAnalyzerRegister(reset=0x01)

        phy_name = "control_phy"
        sharing = platform.port_sharing(phy_name)

        uplink_ulpi = platform.request(phy_name)
        m.submodules.usb = usb = USBDevice(bus=uplink_ulpi)

        descriptors = self.create_descriptors(platform, sharing)

        descriptors.add_descriptor(get_string_descriptor("MSFT100\xee"), index=0xee)
        msft_descriptors = MicrosoftOS10DescriptorCollection()
        with msft_descriptors.ExtendedCompatIDDescriptor() as c:
            with c.Function() as f:
                f.bFirstInterfaceNumber = 0
                f.compatibleID          = 'WINUSB'
            if sharing is not None:
                with c.Function() as f:
                    f.bFirstInterfaceNumber = 1
                    f.compatibleID          = 'WINUSB'
        with msft_descriptors.ExtendedPropertiesDescriptor() as d:
            with d.Property() as p:
                p.dwPropertyDataType = RegistryTypes.REG_SZ
                p.PropertyName       = "DeviceInterfaceGUID"
                p.PropertyData       = "{88bae032-5a81-49f0-bc3d-a4ff138216d6}"

        control_endpoint = usb.add_standard_control_endpoint(descriptors)

        msft_handler = MicrosoftOS10RequestHandler(msft_descriptors, request_code=0xee)
        control_endpoint.add_request_handler(msft_handler)

        vendor_request_handler = USBAnalyzerVendorRequestHandler(state, test_config)
        control_endpoint.add_request_handler(vendor_request_handler)

        if sharing == "advertising":
            adv = m.submodules.adv = ApolloAdvertiser()
            control_endpoint.add_request_handler(adv.default_request_handler(1))

        stream_ep = USBStreamInEndpoint(
            endpoint_number=BULK_ENDPOINT_NUMBER,
            max_packet_size=MAX_BULK_PACKET_SIZE
        )
        usb.add_endpoint(stream_ep)
        m.d.comb += usb.connect.eq(1)

        return state, control_endpoint, stream_ep

    def add_gpio(self, m, platform, packets, control_endpoint, host_control=None, poll_offset=None,
                 poll_endpoint=None):
        """The GPIO scheduler, timed from the SOFs in `packets` (a UTMI-like
        receive interface)."""
        # GPIO: PMOD A pins 1 and 2. Separate resources, because the
        # user_pmod resource has a single output enable for all pins.
        platform.add_resources([
            Resource("latency_button", 0, Pins("1", conn=("pmod", 0), dir="io"),
                Attrs(IO_TYPE="LVCMOS33", PULLMODE="NONE")),
            Resource("latency_aux", 0, Pins("2", conn=("pmod", 0), dir="io"),
                Attrs(IO_TYPE="LVCMOS33", PULLMODE="DOWN")),
        ])
        m.submodules.scheduler = scheduler = GPIOScheduler(
            packets,
            pin_out=platform.request("latency_button", 0),
            pin_aux=platform.request("latency_aux", 0))
        control_endpoint.add_request_handler(LatencyVendorRequestHandler(
            scheduler, host_control, poll_offset, poll_endpoint))

        usb_dp = Signal()
        usb_dm = Signal()
        m.d.usb += [
            usb_dp.eq(platform.request("target_usb_dp_chirp").i),
            usb_dm.eq(platform.request("target_usb_dm_chirp").i),
        ]
        m.d.comb += [
            scheduler.line_dp.eq(usb_dp),
            scheduler.line_dm.eq(usb_dm),
        ]
        return scheduler, usb_dp, usb_dm

    def add_capture(self, m, analyzer, scheduler, state, stream_ep):
        """Connects the analyzer to the GPIO events and streams its capture
        to the PC."""
        m.submodules.analyzer = analyzer

        m.d.comb += [
            analyzer.gpio_valid     .eq(scheduler.gpio_valid),
            analyzer.gpio_code      .eq(scheduler.gpio_code),
            analyzer.gpio_lateness  .eq(scheduler.gpio_lateness),
            scheduler.gpio_ack      .eq(analyzer.gpio_ack),
            scheduler.flush         .eq(analyzer.stopped | analyzer.overrun),
        ]

        reset_on_start = ResetInserter(analyzer.starting)
        m.submodules.psram_fifo = psram_fifo = reset_on_start(
            HyperRAMPacketFIFO(out_fifo_depth=128))

        m.submodules.s16to8 = s16to8 = reset_on_start(Stream16to8())

        m.submodules.clk_conv = clk_conv = StreamFIFO(
            AsyncFIFOReadReset(width=8, depth=4, r_domain="usb", w_domain="sync"))

        m.d.comb += [
            analyzer.capture_enable     .eq(state.current[USBAnalyzerState.ENABLE]),
            stream_ep.flush             .eq(analyzer.idle & ~analyzer.capture_enable),
            stream_ep.discard           .eq(analyzer.starting),

            psram_fifo.input            .stream_eq(analyzer.stream),
            s16to8.input                .stream_eq(psram_fifo.output),
            clk_conv.input              .stream_eq(s16to8.output),
            clk_conv.fifo.ext_rst       .eq(analyzer.starting),
            stream_ep.stream            .stream_eq(clk_conv.output),
        ]

    def elaborate(self, platform):
        m = Module()

        assert platform.version >= (0, 6), "only Cynthion r0.6 and later are supported"

        m.submodules.clocking = LunaECP5DomainGenerator()

        state, control_endpoint, stream_ep = self.add_pc_interface(m, platform)
        speed_selection = state.current[USBAnalyzerState.SPEED]

        ulpi = platform.request("target_phy")
        m.submodules.utmi = utmi = UTMITranslator(ulpi=ulpi)

        scheduler, usb_dp, usb_dm = self.add_gpio(m, platform, utmi, control_endpoint)

        m.submodules.hs_event = hs_event_detector = USBHighSpeedEventDetector()
        m.submodules.fs_event = fs_event_detector = USBFullSpeedEventDetector()
        m.submodules.ls_event = ls_event_detector = USBLowSpeedEventDetector()
        m.d.comb += [
            hs_event_detector.reset.eq(state.write),
            fs_event_detector.reset.eq(state.write),
            ls_event_detector.reset.eq(state.write),
            fs_event_detector.line_state.eq(utmi.line_state),
            ls_event_detector.line_state.eq(utmi.line_state),
            hs_event_detector.vbus_connected.eq(utmi.session_valid),
            fs_event_detector.vbus_connected.eq(utmi.session_valid),
            ls_event_detector.vbus_connected.eq(utmi.session_valid),
        ]

        power_control_enable = state.current[USBAnalyzerState.POWER_CONTROL_ENABLE]
        m.d.comb += [
            platform.request("target_c_vbus_en").o.eq(
                Mux(power_control_enable,
                    state.current[USBAnalyzerState.VBUS_FROM_TARGET_C], True)),
            platform.request("control_vbus_en").o.eq(
                Mux(power_control_enable,
                    state.current[USBAnalyzerState.VBUS_FROM_CONTROL_HOST], False)),
            platform.request("aux_vbus_en").o.eq(
                Mux(power_control_enable,
                    state.current[USBAnalyzerState.VBUS_FROM_AUX], False)),
            platform.request("target_a_discharge").o.eq(
                Mux(power_control_enable,
                    state.current[USBAnalyzerState.VBUS_TARGET_A_DISCHARGE], False)),
        ]

        m.submodules.speed = speed_detector = USBAnalyzerSpeedDetector()
        phy_speed = Mux(
            speed_selection == USBAnalyzerSpeed.AUTO,
            speed_detector.phy_speed,
            speed_selection)
        detected_speed = Mux(
            speed_selection == USBAnalyzerSpeed.AUTO,
            speed_detector.detected_speed,
            speed_selection)

        m.d.comb += [
            speed_detector.reset.eq(state.write),
            speed_detector.line_state.eq(utmi.line_state),
            speed_detector.usb_dp.eq(usb_dp),
            speed_detector.usb_dm.eq(usb_dm),
            speed_detector.vbus_connected.eq(utmi.session_valid),
            scheduler.high_speed.eq(detected_speed == USBAnalyzerSpeed.HIGH),
        ]

        event_strobes = Array([
            hs_event_detector.event_strobe,
            fs_event_detector.event_strobe,
            ls_event_detector.event_strobe,
            speed_detector.event_strobe,
        ])
        event_codes = Array([
            hs_event_detector.event_code,
            fs_event_detector.event_code,
            ls_event_detector.event_code,
            speed_detector.event_code,
        ])
        event_strobe = event_strobes[speed_selection]
        event_code = event_codes[speed_selection]

        m.d.comb += [
            utmi.op_mode     .eq(0b01),
            utmi.xcvr_select .eq(phy_speed),
        ]

        analyzer = USBAnalyzer(
            utmi, utmi.session_valid, detected_speed, event_strobe, event_code,
            lateness_code=GPIOEvent.LATENESS)
        self.add_capture(m, analyzer, scheduler, state, stream_ep)

        m.d.comb += [
            platform.request("led", 0).o  .eq(analyzer.capturing),
            platform.request("led", 1).o  .eq(stream_ep.stream.valid),
            platform.request("led", 2).o  .eq(analyzer.overrun),
            platform.request("led", 3).o  .eq(utmi.session_valid),
            platform.request("led", 4).o  .eq(scheduler.status[9]),   # pressed
            platform.request("led", 5).o  .eq(scheduler.status[12]),  # INPUT0 level
        ]

        return m


if __name__ == "__main__":
    top_level_cli(LatencyTesterApplet)
