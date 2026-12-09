# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Talks to Cynthion running the latency tester gateware."""

import collections
from dataclasses import dataclass
from enum import IntEnum

import usb1

VID = 0x1D50
PID = 0x615B
PRODUCT = "USB Latency Tester"
PROTOCOL_VERSION = 3
# What the gateware's interface string starts with, before its version.
BUILD_PREFIX = "build "

BULK_ENDPOINT = 0x81

# Analyzer requests (vendor, interface 0), as in the stock gateware.
REQ_GET_STATE = 0
REQ_SET_STATE = 1

# Bits of the analyzer's state register, besides the speed in bits 1-2.
STATE_ENABLE = 1 << 0
STATE_VBUS_FROM_TARGET_C = 1 << 3
STATE_DISCHARGE = 1 << 6
STATE_POWER_CONTROL = 1 << 7

# Latency tester requests (vendor, device), see gateware/top.py.
REQ_SCHEDULE = 0x10
REQ_CLEAR = 0x11
REQ_CONFIGURE = 0x12
REQ_SET_PIN = 0x13
REQ_GET_STATUS = 0x14
REQ_GET_VERSION = 0x15
REQ_HOST_CONTROL = 0x16
REQ_POLL_OFFSET = 0x17
REQ_POLL_ENDPOINT = 0x18


CONTROL_ATTEMPTS = 5
# Short, so a stuck transfer gets retried before queued commands run out.
CONTROL_TIMEOUT_MS = 200
RETRY_ERRORS = (usb1.USBErrorIO, usb1.USBErrorTimeout)

# Capture stream reads. No timeout: a timed-out transfer's partial data could
# be lost, and on Linux cancelling one of several queued bulk transfers can
# lose data too. The gateware only sends full packets while capturing, so a
# transfer completes when it's full, and the stream is only as current as one
# transfer's worth of data: so one packet each. At full speed with little
# traffic (22 bytes a frame) that's still about 23 ms behind.
READ_TRANSFER_SIZE = 512
READ_TRANSFERS = 256


class Speed(IntEnum):
    HIGH = 0
    FULL = 1
    LOW = 2
    AUTO = 3


class Action(IntEnum):
    RELEASE = 0
    PRESS = 1
    TOGGLE = 2
    NOP = 3


class OutputMode(IntEnum):
    OPEN_DRAIN_ACTIVE_LOW = 0
    PUSH_PULL_ACTIVE_LOW = 1
    PUSH_PULL_ACTIVE_HIGH = 2
    OPEN_SOURCE_ACTIVE_HIGH = 3


def pressed_level(mode):
    """The pin level that means pressed."""
    return 0 if mode in (OutputMode.OPEN_DRAIN_ACTIVE_LOW, OutputMode.PUSH_PULL_ACTIVE_LOW) else 1


@dataclass
class Status:
    queue_level: int
    armed: bool
    pressed: bool
    overflow: bool
    have_sof: bool
    input0: int
    input1: int
    frame: int
    microframe: int
    # Cycles from a packet's start on the wire to RxActive, minus the input
    # path's register stages. None if not measured.
    sop_delay: int | None
    # Host mode gateware only (host_mode is False otherwise).
    host_mode: bool
    connected: bool
    enumerating: bool
    enumerated: bool
    high_speed: bool
    poll_failed: bool
    force_full_speed: bool
    host_error: int
    # Cycles from starting to send a packet until it's on the wire, plus the
    # input path's register stages. None if not measured.
    tx_sop_delay: int | None


# hurra-fpga's HostError.
HOST_ERRORS = {
    0: "none",
    1: "unsupported speed",
    2: "unsupported device (needs a HID or vendor-specific interface with an interrupt IN endpoint)",
    3: "malformed descriptor",
    4: "oversized descriptor",
    5: "control transfer failure",
    6: "polling failure",
    7: "disconnected",
}


class DeviceNotFound(Exception):
    pass


class LatencyTester:

    def __init__(self):
        self.context = usb1.USBContext()
        self.handle = None
        for device in self.context.getDeviceIterator(skip_on_error=True):
            if device.getVendorID() != VID or device.getProductID() != PID:
                continue
            try:
                handle = device.open()
            except usb1.USBError:
                continue
            try:
                product = handle.getProduct()
            except usb1.USBError:
                product = None
            if product == PRODUCT:
                self.handle = handle
                break
            handle.close()
        if self.handle is None:
            raise DeviceNotFound(
                "no Cynthion running the latency tester gateware found "
                f"(looking for {VID:04x}:{PID:04x} \"{PRODUCT}\")")
        try:
            self.handle.setAutoDetachKernelDriver(True)
        except usb1.USBError:
            pass
        self.handle.claimInterface(0)
        self.serial = self.handle.getSerialNumber()
        self.gateware_build = self._gateware_build()
        self.control_retries = 0

        # Capture stream state. Transfer callbacks run in whichever thread is
        # handling libusb events, which includes synchronous control
        # transfers, so received data goes through a deque.
        self._transfers = []
        self._received = collections.deque()
        self._streaming = False
        self._stream_error = None

        version = self._in(REQ_GET_VERSION, 1)[0]
        if version != PROTOCOL_VERSION:
            raise DeviceNotFound(f"gateware protocol version {version}, expected {PROTOCOL_VERSION}")

    def _gateware_build(self):
        """The version of the repository the gateware was built from, which
        it has in its interface string, or "unknown"."""
        try:
            for configuration in self.handle.getDevice().iterConfigurations():
                for interface in configuration.iterInterfaces():
                    for setting in interface.iterSettings():
                        if setting.getNumber() == 0 and setting.getDescriptor():
                            text = self.handle.getASCIIStringDescriptor(setting.getDescriptor()) or ""
                            if text.startswith(BUILD_PREFIX):
                                return text[len(BUILD_PREFIX):]
        except usb1.USBError:
            pass
        return "unknown"

    def close(self):
        self.stop_streaming()
        self.handle.releaseInterface(0)
        self.handle.close()
        self.context.close()

    def _control(self, request_type, request, value, index, data_or_length):
        # Retries transfer errors, which do happen now and then (for example
        # behind hubs). A retried request may have gone through the first
        # time; the requests used during a test are safe to repeat.
        for attempt in range(CONTROL_ATTEMPTS):
            try:
                if request_type & 0x80:
                    return self.handle.controlRead(request_type, request, value, index, data_or_length, CONTROL_TIMEOUT_MS)
                return self.handle.controlWrite(request_type, request, value, index, data_or_length or b"", CONTROL_TIMEOUT_MS)
            except RETRY_ERRORS:
                if attempt == CONTROL_ATTEMPTS - 1:
                    raise
                self.control_retries += 1

    def _out(self, request, value=0, index=0):
        self._control(0x40, request, value, index, None)

    def _in(self, request, length):
        return bytes(self._control(0xC0, request, 0, 0, length))

    # Analyzer.

    def start_capture(self, speed):
        """Starts capturing, and streaming the capture to read()."""
        self._control(0x41, REQ_SET_STATE, 0, 0, None)
        self.start_streaming()
        self._control(0x41, REQ_SET_STATE, 1 | (speed << 1), 0, None)

    def start_capture_watching_attach(self):
        """External host gateware: starts capturing with TARGET-A's power off
        and the speed detected automatically when a device attaches. Follow
        with set_target_power(True)."""
        self._control(0x41, REQ_SET_STATE, 0, 0, None)
        self.start_streaming()
        self.set_target_power(False)

    def set_target_power(self, on):
        """External host gateware, while capturing as started by
        start_capture_watching_attach(): switches TARGET-A's power (normally
        just passed through from TARGET-C). Off also discharges it. The next
        start_capture() or stop_capture() goes back to passing it through."""
        state = STATE_ENABLE | (Speed.AUTO << 1) | STATE_POWER_CONTROL
        state |= STATE_VBUS_FROM_TARGET_C if on else STATE_DISCHARGE
        self._control(0x41, REQ_SET_STATE, state, 0, None)

    def stop_capture(self):
        """Stops capturing. The rest of the capture can still be read()."""
        self._control(0x41, REQ_SET_STATE, 0, 0, None)

    def start_streaming(self):
        if self._streaming:
            return
        self._received.clear()
        self._stream_error = None
        self._streaming = True
        self._transfers = []
        for _ in range(READ_TRANSFERS):
            transfer = self.handle.getTransfer()
            transfer.setBulk(BULK_ENDPOINT, READ_TRANSFER_SIZE, callback=self._on_transfer, timeout=0)
            transfer.submit()
            self._transfers.append(transfer)

    def stop_streaming(self):
        if not self._transfers:
            return
        self._streaming = False
        for transfer in self._transfers:
            try:
                transfer.cancel()
            except usb1.USBError:
                pass
        while any(t.isSubmitted() for t in self._transfers):
            self.context.handleEventsTimeout(0.1)
        self._transfers = []

    def _on_transfer(self, transfer):
        status = transfer.getStatus()
        if status in (usb1.TRANSFER_COMPLETED, usb1.TRANSFER_CANCELLED, usb1.TRANSFER_TIMED_OUT):
            length = transfer.getActualLength()
            if length:
                self._received.append(bytes(transfer.getBuffer()[:length]))
        else:
            self._stream_error = usb1.USBError(f"capture stream transfer failed, status {status}")
            self._streaming = False
        if self._streaming and status != usb1.TRANSFER_CANCELLED:
            transfer.submit()

    def read(self, timeout=0.1):
        """Returns captured bytes, possibly none."""
        if not self._received and not self._stream_error:
            self.context.handleEventsTimeout(timeout)
        if self._stream_error:
            raise self._stream_error
        chunks = []
        while self._received:
            chunks.append(self._received.popleft())
        return b"".join(chunks)

    # GPIO.

    def schedule(self, frame, offset_cycles, action, microframe=0):
        """Returns False if the queue is full."""
        if not 0 <= offset_cycles <= 0xFFFF:
            raise ValueError(f"offset {offset_cycles} out of range")
        value = (frame & 0x7FF) | ((microframe & 0x7) << 11) | (int(action) << 14)
        try:
            self._out(REQ_SCHEDULE, value, offset_cycles)
        except usb1.USBErrorPipe:  # stalled
            return False
        return True

    def clear(self):
        self._out(REQ_CLEAR)

    def configure(self, mode=OutputMode.OPEN_DRAIN_ACTIVE_LOW, sense_input0=True, sense_input1=False):
        self._out(REQ_CONFIGURE, int(mode) | (int(sense_input0) << 2) | (int(sense_input1) << 3))

    def set_pin(self, pressed):
        self._out(REQ_SET_PIN, int(bool(pressed)))

    def set_poll_offset(self, cycles):
        """Host mode only. Polls' IN tokens go out this many cycles after the
        SOF, or as early as possible if that's later."""
        if not 0 <= cycles <= 0xFFFF:
            raise ValueError(f"poll offset {cycles} out of range")
        self._out(REQ_POLL_OFFSET, cycles)

    def set_poll_endpoint(self, endpoint):
        """Host mode only. Polls only the interrupt IN endpoint with this
        number, or all of them if 0."""
        if not 0 <= endpoint <= 15:
            raise ValueError(f"endpoint {endpoint} out of range")
        self._out(REQ_POLL_ENDPOINT, endpoint)

    def set_host_control(self, force_full_speed):
        """Host mode only. Power-cycles the device and enumerates it again."""
        self._out(REQ_HOST_CONTROL, int(bool(force_full_speed)))

    def status(self):
        d = self._in(REQ_GET_STATUS, 10)
        frame_bits = d[2] | (d[3] << 8)
        sop_delay = d[4] | (d[5] << 8)
        host = d[6] | (d[7] << 8)
        tx_sop_delay = d[8] | (d[9] << 8)
        return Status(
            queue_level=d[0],
            armed=bool(d[1] & 1),
            pressed=bool(d[1] & 2),
            overflow=bool(d[1] & 4),
            have_sof=bool(d[1] & 8),
            input0=(d[1] >> 4) & 1,
            input1=(d[1] >> 5) & 1,
            frame=frame_bits & 0x7FF,
            microframe=(frame_bits >> 11) & 0x7,
            sop_delay=None if sop_delay == 0xFFFF else sop_delay,
            host_mode=bool(host & 1),
            connected=bool(host & 2),
            enumerating=bool(host & 4),
            enumerated=bool(host & 8),
            high_speed=bool(host & 16),
            poll_failed=bool(host & 32),
            force_full_speed=bool(host & 64),
            host_error=(host >> 8) & 0xF,
            tx_sop_delay=None if tx_sop_delay == 0xFFFF else tx_sop_delay,
        )
