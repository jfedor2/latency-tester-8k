# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Run from the latency-tester directory: python -m unittest tests.test_enumeration"""

import unittest

from latency_tester.capture import Packet, count_packet_errors, crc16_ok, crc5_ok, packet_ok
from latency_tester.enumeration import control_transfers, identify


def token(pid, address, endpoint=0):
    """A token packet with a valid CRC5."""
    for crc in range(32):
        packet = bytes([pid, address | ((endpoint & 1) << 7), (endpoint >> 1) | (crc << 3)])
        if crc5_ok(Packet(0, packet)):
            return packet


def data(pid, payload):
    """A data packet with a valid CRC16."""
    crc = 0xFFFF
    for byte in bytes(payload):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    crc ^= 0xFFFF
    return bytes([pid]) + bytes(payload) + bytes([crc & 0xFF, crc >> 8])


SETUP, IN, OUT, SOF, DATA0, DATA1, ACK, NAK = 0x2D, 0x69, 0xE1, 0xA5, 0xC3, 0x4B, 0xD2, 0x5A


def get_descriptor(address, kind, index, response, max_packet=8, length=None):
    """The packets of a GET_DESCRIPTOR control transfer."""
    length = len(response) if length is None else length
    response = response[:length]
    setup = [0x80, 6, index, kind, 0, 0, length & 0xFF, length >> 8]
    packets = [token(SETUP, address), data(DATA0, setup), bytes([ACK])]
    pid = DATA1
    chunks = [response[i:i + max_packet] for i in range(0, len(response), max_packet)] or [b""]
    for chunk in chunks:
        packets += [token(IN, address), data(pid, chunk), bytes([ACK])]
        pid = DATA0 if pid == DATA1 else DATA1
    packets += [token(OUT, address), data(DATA1, b""), bytes([ACK])]
    return packets


def string_descriptor(text):
    encoded = text.encode("utf-16-le")
    return bytes([2 + len(encoded), 3]) + encoded


DEVICE = bytes([18, 1, 0x00, 0x02, 0, 0, 0, 64, 0xD1, 0x18, 0x00, 0x94, 0x04, 0x04, 1, 2, 3, 1])


class EnumerationTest(unittest.TestCase):

    def records(self, packets):
        return [Packet(i * 100, p) for i, p in enumerate(packets)]

    def test_identify(self):
        packets = []
        # The first 8 bytes at address 0, as hosts do, then SET_ADDRESS.
        packets += get_descriptor(0, 1, 0, DEVICE, max_packet=64, length=8)
        packets += [token(SETUP, 0), data(DATA0, [0x00, 5, 1, 0, 0, 0, 0, 0]), bytes([ACK]),
                    token(IN, 0), data(DATA1, b""), bytes([ACK])]
        packets += get_descriptor(1, 1, 0, DEVICE, max_packet=64)
        packets += get_descriptor(1, 3, 0, bytes([4, 3, 0x09, 0x04]))
        # A string longer than one packet, with a NAK and a packet the host
        # didn't acknowledge (so it's repeated) in the middle.
        product = get_descriptor(1, 3, 2, string_descriptor("PGF"), max_packet=4)
        product[3:3] = [token(IN, 1), bytes([NAK]), token(IN, 1), data(DATA1, string_descriptor("PGF")[:4])]
        packets += product
        packets += get_descriptor(1, 3, 1, string_descriptor("Arasaka"))
        # Traffic on another endpoint is ignored.
        packets += [token(IN, 1, endpoint=1), data(DATA0, [3, 15, 0, 0x40]), bytes([ACK])]

        records = self.records(packets)
        self.assertEqual(identify(records),
                         {"vid": 0x18D1, "pid": 0x9400, "manufacturer": "Arasaka", "product": "PGF"})
        transfers = control_transfers(records)
        self.assertEqual([(t.address, t.request, t.value) for t in transfers],
                         [(0, 6, 0x100), (0, 5, 1), (1, 6, 0x100), (1, 6, 0x300), (1, 6, 0x302), (1, 6, 0x301)])
        self.assertEqual(transfers[0].data, DEVICE[:8])

    def test_no_enumeration(self):
        self.assertIsNone(identify(self.records([token(IN, 1, endpoint=1), bytes([NAK])])))
        # Only the short read of the device descriptor.
        self.assertIsNone(identify(self.records(get_descriptor(0, 1, 0, DEVICE, max_packet=64, length=8))))


class DamagedCaptureTest(unittest.TestCase):

    def test_checks(self):
        good = bytes.fromhex("c3030f0040808080800000007449")
        self.assertTrue(crc16_ok(good))
        self.assertTrue(packet_ok(good))
        # As captured through a bad cable: 1 0 0 read as 1 1 1 in the CRC.
        self.assertFalse(packet_ok(bytes.fromhex("c3030f004080808080000000744f")))
        self.assertTrue(packet_ok(token(SOF, 0x12, 5)))
        self.assertFalse(packet_ok(bytes([SOF, 0x12, 0x00])))
        self.assertTrue(packet_ok(bytes([ACK])))
        # A PID whose check nibble doesn't match.
        self.assertFalse(packet_ok(bytes([0xD3])))

    def test_damaged_string_is_left_out(self):
        packets = get_descriptor(1, 1, 0, DEVICE, max_packet=64)
        packets += get_descriptor(1, 3, 2, string_descriptor("PGF"))
        packets += get_descriptor(1, 3, 1, string_descriptor("Arasaka"))
        # The product string as it was captured through a bad cable.
        damaged = [p[:5] + bytes.fromhex("c701c601") + p[9:] if p[1:-2] == string_descriptor("PGF") else p
                   for p in packets]
        records = [Packet(i * 100, p) for i, p in enumerate(damaged)]
        self.assertEqual(identify(records),
                         {"vid": 0x18D1, "pid": 0x9400, "manufacturer": "Arasaka", "product": ""})
        self.assertEqual(count_packet_errors(records), (len(records), 0, 0, 1))
        self.assertEqual([t.damaged for t in control_transfers(records)], [False, True, False])


if __name__ == "__main__":
    unittest.main()
