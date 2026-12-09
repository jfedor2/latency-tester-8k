# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Parser for the Cynthion analyzer capture stream, with the latency tester's
GPIO events.

Stream format (big-endian 16-bit words):
    packet: length, time delta, then `length` bytes (PID first), padded to even
    event:  0xFF, code, time delta

Time deltas are in 60 MHz cycles since the previous record. After a packet,
a capture start or a wraparound event the counter restarts from 0 on the
next cycle; after any other event, from 1. The GPIO lateness record isn't
part of this chain: its field is how long before the preceding GPIO event
the edge actually happened. Packets and other events can come between a GPIO
event and its lateness record, but another GPIO event can't.

GPIO records are returned when their lateness record arrives, so they can come
after packets that started later than them.
"""

from dataclasses import dataclass
from enum import IntEnum

CLOCK_HZ = 60_000_000


def cycles_to_ns(cycles):
    return cycles * 1_000_000_000 // CLOCK_HZ


class Event(IntEnum):
    NONE = 0
    CAPTURE_STOP_NORMAL = 1
    CAPTURE_STOP_FULL = 2
    CAPTURE_STOP_ERROR = 3
    CAPTURE_START_HIGH = 4
    CAPTURE_START_FULL = 5
    CAPTURE_START_LOW = 6
    CAPTURE_START_AUTO = 7

    # See gateware/scheduler.py.
    INPUT0 = 0x80
    INPUT1 = 0x82
    OUTPUT = 0x84
    LATENESS = 0x8F


# Events after which the time counter restarts from 0 rather than 1.
_RESTART_FROM_ZERO = {Event.NONE, Event.CAPTURE_START_HIGH, Event.CAPTURE_START_FULL,
                      Event.CAPTURE_START_LOW, Event.CAPTURE_START_AUTO}


class Pid(IntEnum):
    OUT = 0xE1
    IN = 0x69
    SOF = 0xA5
    SETUP = 0x2D
    DATA0 = 0xC3
    DATA1 = 0x4B
    DATA2 = 0x87
    MDATA = 0x0F
    ACK = 0xD2
    NAK = 0x5A
    STALL = 0x1E
    NYET = 0x96


DATA_PIDS = {Pid.DATA0, Pid.DATA1, Pid.DATA2, Pid.MDATA}


@dataclass(slots=True)
class Packet:
    time: int  # cycles; when the PHY raised RxActive
    data: bytes  # PID, payload, CRC

    @property
    def pid(self):
        return self.data[0] if self.data else None


@dataclass(slots=True)
class Gpio:
    time: int  # cycles; when the edge happened (already corrected for lateness)
    code: int
    lateness: int

    @property
    def kind(self):
        return self.code & 0xFE if self.code < Event.OUTPUT else 0x84

    @property
    def level(self):
        return self.code & 1

    @property
    def late(self):
        # Only meaningful for OUTPUT.
        return bool(self.code & 2)


@dataclass(slots=True)
class OtherEvent:
    time: int
    code: int


class CaptureParser:
    """Incremental parser. feed() bytes, get records back."""

    def __init__(self):
        self.buffer = bytearray()
        self.time = 0
        self.restart_from = 0
        self.started = False
        # The last GPIO event, until its lateness record arrives.
        self.pending_gpio = None

    def feed(self, data):
        self.buffer += data
        out = []
        buf = self.buffer
        pos = 0
        n = len(buf)
        while n - pos >= 4:
            if buf[pos] == 0xFF:
                code = buf[pos + 1]
                field = (buf[pos + 2] << 8) | buf[pos + 3]
                pos += 4
                if code == Event.LATENESS:
                    if self.pending_gpio is not None:
                        self.pending_gpio.lateness = field
                        self.pending_gpio.time -= field
                        out.append(self.pending_gpio)
                        self.pending_gpio = None
                    continue
                if not self.started or code in (Event.CAPTURE_START_HIGH, Event.CAPTURE_START_FULL,
                                                Event.CAPTURE_START_LOW, Event.CAPTURE_START_AUTO):
                    self.started = True
                    self.time = 0
                else:
                    self.time += field + 1 - self.restart_from
                self.restart_from = 0 if code in _RESTART_FROM_ZERO else 1
                if code & 0x80:
                    if self.pending_gpio is not None:
                        # Lateness record missing; shouldn't happen.
                        out.append(self.pending_gpio)
                    self.pending_gpio = Gpio(self.time, code, 0)
                elif code != Event.NONE:
                    out.append(OtherEvent(self.time, code))
            else:
                length = (buf[pos] << 8) | buf[pos + 1]
                padded = length + (length & 1)
                if n - pos < 4 + padded:
                    break
                field = (buf[pos + 2] << 8) | buf[pos + 3]
                self.time += field + 1 - self.restart_from
                self.restart_from = 0
                out.append(Packet(self.time, bytes(buf[pos + 4:pos + 4 + length])))
                pos += 4 + padded
        del buf[:pos]
        return out


def parse_all(data):
    return CaptureParser().feed(data)


def sof_frame(packet, check_crc=False):
    """Frame number of a SOF packet, or None. With check_crc, also None if
    the frame number is corrupted."""
    d = packet.data
    if len(d) != 3 or d[0] != Pid.SOF or (check_crc and not crc5_ok(packet)):
        return None
    return d[1] | ((d[2] & 0x7) << 8)


def crc5_ok(packet):
    """Whether a token packet's CRC5 checks out."""
    d = packet.data
    if len(d) != 3:
        return False
    bits = d[1] | (d[2] << 8)
    crc = 0x1F
    for i in range(16):
        if ((crc >> 4) ^ (bits >> i)) & 1:
            crc = ((crc << 1) ^ 0x05) & 0x1F
        else:
            crc = (crc << 1) & 0x1F
    return crc == 0x0C


def token_address(packet):
    """(address, endpoint) of a token packet."""
    d = packet.data
    return d[1] & 0x7F, (d[1] >> 7) | ((d[2] & 0x7) << 1)


def wire_bits(data, sync_bits):
    """Bits a packet takes on the wire from the start of SYNC to the start of
    EOP, including bit stuffing. SYNC ends in a 1, which counts towards the
    first stuffed bit."""
    ones = 1
    stuffed = 0
    for byte in data:
        for i in range(8):
            if (byte >> i) & 1:
                ones += 1
                if ones == 6:
                    stuffed += 1
                    ones = 0
            else:
                ones = 0
    return sync_bits + 8 * len(data) + stuffed


def _crc16_table():
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC16_TABLE = _crc16_table()


def crc16_ok(data):
    """Whether a data packet's CRC16 checks out. data: PID, payload, CRC."""
    crc = 0xFFFF
    for byte in data[1:]:
        crc = (crc >> 8) ^ _CRC16_TABLE[(crc ^ byte) & 0xFF]
    return crc == 0xB001


# Token packets: PID, 11 bits, CRC5.
TOKEN_PIDS = {Pid.OUT, Pid.IN, Pid.SOF, Pid.SETUP, 0xB4}  # 0xB4: PING

_packet_ok_cache = {}


def packet_ok(data):
    """Whether a captured packet passes every check its format allows: the
    PID's check nibble, CRC5 for tokens, CRC16 for data. Handshakes only have
    the PID. A failure means it was captured wrong, since the capture also
    has what the host did with it."""
    ok = _packet_ok_cache.get(data)
    if ok is None:
        pid = data[0]
        if (pid & 0xF) != (~pid >> 4) & 0xF:
            ok = False
        elif pid in TOKEN_PIDS:
            ok = len(data) == 3 and crc5_ok(Packet(0, data))
        elif pid in DATA_PIDS:
            ok = len(data) >= 3 and crc16_ok(data)
        else:
            ok = True
        if len(_packet_ok_cache) < 100000:
            _packet_ok_cache[data] = ok
    return ok


def count_packet_errors(records):
    """(packets, SOFs, bad SOFs, other bad packets) in a capture, bad meaning
    they fail packet_ok(). SOFs are counted apart because a garbled one does
    no harm: nothing is read out of it, and its time can be interpolated."""
    packets = sofs = bad_sofs = bad_others = 0
    for r in records:
        if isinstance(r, Packet) and r.data:
            packets += 1
            is_sof = r.data[0] == Pid.SOF
            sofs += is_sof
            if not packet_ok(r.data):
                if is_sof:
                    bad_sofs += 1
                else:
                    bad_others += 1
    return packets, sofs, bad_sofs, bad_others
