# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Reads a device's identity out of a capture of its enumeration.

With Cynthion as the host, the capture has both directions of the control
transfers it enumerates the device with, so the descriptors the device
returned are all in there.
"""

from dataclasses import dataclass

from .capture import DATA_PIDS, Packet, Pid, packet_ok, token_address

GET_DESCRIPTOR = 6
DESCRIPTOR_DEVICE = 1
DESCRIPTOR_STRING = 3


@dataclass
class ControlTransfer:
    address: int
    setup: bytes  # the 8 setup bytes
    data: bytes  # what the device returned in the data stage (IN requests)
    # One of its packets was captured with errors (bad PID or CRC), so setup
    # or data may not be what was on the bus.
    damaged: bool = False

    @property
    def request_type(self):
        return self.setup[0]

    @property
    def request(self):
        return self.setup[1]

    @property
    def value(self):
        return self.setup[2] | (self.setup[3] << 8)

    @property
    def index(self):
        return self.setup[4] | (self.setup[5] << 8)


def control_transfers(records):
    """The control transfers on endpoint 0 in a capture, in order."""
    packets = [r for r in records if isinstance(r, Packet) and r.data]
    transfers = []
    current = None
    i = 0
    while i < len(packets):
        p = packets[i]
        nxt = packets[i + 1] if i + 1 < len(packets) else None
        after = packets[i + 2] if i + 2 < len(packets) else None
        is_token = len(p.data) == 3 and p.data[0] in (Pid.SETUP, Pid.IN, Pid.OUT)
        if not is_token or token_address(p)[1] != 0:
            i += 1
            continue
        if p.data[0] == Pid.SETUP:
            # SETUP, DATA0 with the 8 setup bytes, ACK from the device.
            if nxt is not None and nxt.data[0] == Pid.DATA0 and len(nxt.data) == 1 + 8 + 2:
                current = ControlTransfer(token_address(p)[0], nxt.data[1:-2], b"",
                                          damaged=not (packet_ok(p.data) and packet_ok(nxt.data)))
                transfers.append(current)
            else:
                current = None
        elif p.data[0] == Pid.IN and current is not None and current.setup[0] & 0x80:
            # Data stage of an IN request. Only data the host acknowledged
            # counts: an unacknowledged packet is sent again.
            if (nxt is not None and nxt.data[0] in DATA_PIDS
                    and after is not None and after.data[0] == Pid.ACK):
                current.data += nxt.data[1:-2]
                if not (packet_ok(p.data) and packet_ok(nxt.data)):
                    current.damaged = True
        elif p.data[0] == Pid.OUT:
            # Status stage of an IN request (or data of an OUT one).
            if current is not None and current.setup[0] & 0x80:
                current = None
        i += 1
    return transfers


def _string(data):
    if len(data) < 2 or data[1] != DESCRIPTOR_STRING:
        return ""
    return data[2:data[0]].decode("utf-16-le", errors="replace").rstrip("\x00")


def identify(records):
    """{vid, pid, manufacturer, product} from the enumeration in a capture,
    or None if there's no complete device descriptor in it. Only from
    transfers captured without errors; a string that wasn't is left empty."""
    device = None
    strings = {}
    for t in control_transfers(records):
        if t.request_type != 0x80 or t.request != GET_DESCRIPTOR or t.damaged:
            continue
        kind, index = t.value >> 8, t.value & 0xFF
        if kind == DESCRIPTOR_DEVICE and len(t.data) >= 18:
            device = t.data
        elif kind == DESCRIPTOR_STRING and index != 0:
            # Possibly read twice, the length first; keep the longest.
            if len(t.data) > len(strings.get(index, b"")):
                strings[index] = t.data
    if device is None:
        return None
    return {
        "vid": device[8] | (device[9] << 8),
        "pid": device[10] | (device[11] << 8),
        "manufacturer": _string(strings.get(device[14], b"")),
        "product": _string(strings.get(device[15], b"")),
    }
