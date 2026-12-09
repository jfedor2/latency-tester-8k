# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Turns a capture into latency samples.

Everything is derived from the capture itself: the commanded output changes
(OUTPUT events) only say which rounds there were; the button edges are the
pin levels observed by the gateware (INPUT0 events), and the responses are
found in the USB traffic.

Which report bits are the button is learned from the data: bits that, in
nearly every round, have one value just before the press and the opposite
value just before the release.
"""

import bisect
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .capture import (CLOCK_HZ, DATA_PIDS, Event, Gpio, OtherEvent, Packet, Pid, count_packet_errors,
                      sof_frame, token_address, wire_bits)

NS_PER_CYCLE = 1e9 / CLOCK_HZ

# Register stages between the button pin and its INPUT0 timestamp.
INPUT_SYNC_CYCLES = 2

# Register stages between D+/D- and the gateware's SOP detection.
LINE_SYNC_CYCLES = 2

# Used when the SOP-to-RxActive delay can't be measured (high speed, or the
# gateware didn't see any packets): SYNC plus a few cycles of PHY and ULPI
# latency. An estimate.
DEFAULT_PHY_DELAY_NS = {
    "full": 8 * 1e9 / 12e6 + 100,
    "low": 8 * 1e9 / 1.5e6 + 100,
    "high": 32 * 1e9 / 480e6 + 150,
}

# Host mode: from starting to send a packet until it's on the wire, when it
# can't be measured (high speed). An estimate.
DEFAULT_TX_DELAY_NS = 100

# Sent by the host.
TOKEN_PIDS = {Pid.SOF, Pid.IN, Pid.OUT, Pid.SETUP}

BIT_NS = {"full": 1e9 / 12e6, "low": 1e9 / 1.5e6, "high": 1e9 / 480e6}
SYNC_BITS = {"full": 8, "low": 8, "high": 32}
FRAME_NS = {"full": 1_000_000, "low": 1_000_000, "high": 125_000}

# Garbled SOFs do no harm in themselves, but more than this share of them
# means the capture isn't to be trusted. (A clean high speed setup had 6 in a
# million.)
MAX_SOF_ERROR_RATE = 0.001

# How much the button bits have to agree across rounds.
MASK_AGREEMENT = 0.9

# How long after the commanded change the pin has to follow.
MAX_OUTPUT_TO_INPUT_NS = 100_000


@dataclass
class Round:
    index: int
    press_cmd: Gpio
    release_cmd: Gpio | None
    press_ns: float | None = None  # observed
    release_ns: float | None = None  # observed
    failure: str = ""
    sample: list | None = None


@dataclass
class Result:
    speed: str
    phy_delay_ns: float
    rounds: list
    host_mode: bool = False
    tx_delay_ns: float | None = None
    # How often the button's endpoint is polled, in (micro)frames and
    # nominal ns, and how much of the time the polls were that far apart.
    # Packets in the capture, and how many of them fail their PID check or
    # CRC: captured wrong, which usually means a bad cable. SOFs are counted
    # apart (packet_errors doesn't include them): the odd garbled one is
    # normal at high speed and does no harm.
    packets_checked: int = 0
    packet_errors: int = 0
    sofs_checked: int = 0
    sof_errors: int = 0
    poll_period_slots: int = 1
    period_ns: int = 0
    poll_regularity: float = 1.0
    # (address, endpoint) the button is reported on.
    button_endpoint: tuple | None = None
    masks: dict = field(default_factory=dict)  # (addr, ep, length) -> (mask bytes, released value bytes)
    late_commands: int = 0
    output_to_input_ns: list = field(default_factory=list)
    release_output_to_input_ns: list = field(default_factory=list)
    other_events: list = field(default_factory=list)

    @property
    def capture_failure(self):
        """Why the capture can't be trusted, or an empty string."""
        advice = "check the cables on both sides of Cynthion"
        if self.packet_errors:
            return (f"{self.packet_errors} of {self.packets_checked - self.sofs_checked} packets (not counting "
                    f"SOFs) were captured with errors (bad PID or CRC): {advice}")
        if self.sof_errors > MAX_SOF_ERROR_RATE * self.sofs_checked:
            return f"{self.sof_errors} of {self.sofs_checked} SOFs were captured garbled: {advice}"
        return ""

    @property
    def samples(self):
        return [r.sample for r in self.rounds if r.sample is not None]

    @property
    def failures(self):
        return [r for r in self.rounds if r.sample is None]


def _capture_speed(records):
    for r in records:
        if isinstance(r, OtherEvent):
            if r.code == Event.CAPTURE_START_HIGH:
                return "high"
            if r.code == Event.CAPTURE_START_FULL:
                return "full"
            if r.code == Event.CAPTURE_START_LOW:
                return "low"
    return "full"


def fill_lost_sofs(sof_ns):
    """SOFs do get lost from a capture. They're periodic, so gaps of a whole
    number of periods get the missing ones interpolated."""
    if len(sof_ns) < 3:
        return sof_ns
    period = statistics.median(b - a for a, b in zip(sof_ns, sof_ns[1:]))
    filled = [sof_ns[0]]
    for a, b in zip(sof_ns, sof_ns[1:]):
        n = round((b - a) / period)
        if 2 <= n <= 100 and abs((b - a) - n * period) < 0.01 * period:
            filled += [a + (b - a) * i / n for i in range(1, n)]
        filled.append(b)
    return filled


def poll_grid(slots):
    """The polling schedule of an endpoint, from the (micro)frame numbers of
    its IN tokens: (period, phase, regularity). Polls are in the slots where
    slot % period == phase. A skipped or late poll doesn't move it."""
    slots = sorted(set(slots))
    if len(slots) < 2:
        return 1, 0, 1.0
    steps = Counter(b - a for a, b in zip(slots, slots[1:]))
    period, count = steps.most_common(1)[0]
    phase = Counter(slot % period for slot in slots).most_common(1)[0][0]
    return period, phase, count / (len(slots) - 1)


def analyze(records, pressed_level=0, phy_delay_ns=None, use_commanded_edges=False,
            host_mode=False, tx_delay_ns=None, calibration_rounds=0):
    """calibration_rounds: how many of the first presses were only there to
    find the button's endpoint. They aren't in the result, and the button
    bits are learned from the others (a device may not react to the button
    yet right after it's enumerated), unless there are hardly any others.

    host_mode: Cynthion was the host, so tokens are packets it sent,
    timestamped when it started sending them, tx_delay_ns before they're on
    the wire. Otherwise every packet was received, phy_delay_ns after it
    started on the wire."""
    speed = _capture_speed(records)
    if phy_delay_ns is None:
        phy_delay_ns = DEFAULT_PHY_DELAY_NS[speed]
    if host_mode and tx_delay_ns is None:
        tx_delay_ns = DEFAULT_TX_DELAY_NS
    bit_ns = BIT_NS[speed]
    sync_bits = SYNC_BITS[speed]

    result = Result(speed=speed, phy_delay_ns=phy_delay_ns, rounds=[],
                    host_mode=host_mode, tx_delay_ns=tx_delay_ns)

    packets = [r for r in records if isinstance(r, Packet) and r.data]
    gpio = [r for r in records if isinstance(r, Gpio)]
    result.other_events = [r for r in records if isinstance(r, OtherEvent)]

    def wire_ns(packet):
        if host_mode and packet.data[0] in TOKEN_PIDS:
            return packet.time * NS_PER_CYCLE + tx_delay_ns
        return packet.time * NS_PER_CYCLE - phy_delay_ns

    sof_ns = fill_lost_sofs([wire_ns(p) for p in packets if p.data[0] == Pid.SOF and sof_frame(p) is not None])

    # Device-to-host data: DATA packets right after an IN token. Keyed by
    # (address, endpoint, length).
    streams = defaultdict(lambda: ([], []))  # key -> (start times, packets)
    in_tokens = {}  # id(data packet) -> IN token
    # Every packet that can be checked is. A capture with errors in it isn't
    # to be trusted, and fails the run, even where they don't touch the
    # packets used below. The samples are still worked out, from the packets
    # as captured, to have something to look at.
    (result.packets_checked, result.sofs_checked,
     result.sof_errors, result.packet_errors) = count_packet_errors(packets)

    for prev, p in zip(packets, packets[1:]):
        if p.data[0] in DATA_PIDS and prev.data[0] == Pid.IN and len(prev.data) == 3:
            addr, ep = token_address(prev)
            key = (addr, ep, len(p.data))
            times, pkts = streams[key]
            times.append(wire_ns(p))
            pkts.append(p)
            in_tokens[id(p)] = prev

    def last_before(key, t):
        times, pkts = streams[key]
        i = bisect.bisect_left(times, t)
        return pkts[i - 1] if i > 0 else None

    # Rounds, from the commanded changes.
    outputs = [g for g in gpio if g.kind == Event.OUTPUT]
    inputs = [g for g in gpio if g.kind == Event.INPUT0]
    input_times = [g.time for g in inputs]

    def observed_edge(cmd, level):
        if use_commanded_edges:
            return (cmd.time + 1) * NS_PER_CYCLE
        i = bisect.bisect_left(input_times, cmd.time)
        while i < len(inputs):
            g = inputs[i]
            if (g.time - cmd.time) * NS_PER_CYCLE > MAX_OUTPUT_TO_INPUT_NS:
                break
            if g.level == level:
                return (g.time - INPUT_SYNC_CYCLES) * NS_PER_CYCLE
            i += 1
        return None

    rounds = []
    pending_press = None
    pressed = 0
    for g in outputs:
        # A command repeated after a transfer error changes nothing.
        if g.level == pressed:
            continue
        pressed = g.level
        if g.late:
            result.late_commands += 1
        if g.level == 1:
            if pending_press is not None:
                rounds.append(Round(len(rounds), pending_press, None))
            pending_press = g
        elif pending_press is not None:
            rounds.append(Round(len(rounds), pending_press, g))
            pending_press = None
    if pending_press is not None:
        rounds.append(Round(len(rounds), pending_press, None))
    for r in rounds:
        r.index -= calibration_rounds
    result.rounds = [r for r in rounds if r.index >= 0]

    for r in rounds:
        r.press_ns = observed_edge(r.press_cmd, pressed_level)
        if r.press_ns is not None:
            result.output_to_input_ns.append(r.press_ns - r.press_cmd.time * NS_PER_CYCLE)
        if r.release_cmd is not None:
            r.release_ns = observed_edge(r.release_cmd, 1 - pressed_level)
            if r.release_ns is not None:
                result.release_output_to_input_ns.append(r.release_ns - r.release_cmd.time * NS_PER_CYCLE)

    # Learn the button bits.
    complete = [r for r in rounds if r.press_ns is not None and r.release_ns is not None]
    if len([r for r in complete if r.index >= 0]) >= 3:
        complete = [r for r in complete if r.index >= 0]
    for key in streams:
        before_press = []
        before_release = []
        for r in complete:
            a = last_before(key, r.press_ns)
            b = last_before(key, r.release_ns)
            if a is None or b is None:
                continue
            before_press.append(a.data[1:-2])
            before_release.append(b.data[1:-2])
        if len(before_press) < max(3, len(complete) // 2):
            continue
        length = len(before_press[0])
        mask = bytearray(length)
        released = bytearray(length)
        n = len(before_press)
        for byte in range(length):
            for bit in range(8):
                ones_released = sum((a[byte] >> bit) & 1 for a in before_press)
                released_value = 1 if ones_released * 2 > n else 0
                agree = sum(1 for a, b in zip(before_press, before_release)
                            if (a[byte] >> bit) & 1 == released_value and (b[byte] >> bit) & 1 != released_value)
                if agree >= MASK_AGREEMENT * n:
                    mask[byte] |= 1 << bit
                    released[byte] |= released_value << bit
        if any(mask):
            result.masks[key] = (bytes(mask), bytes(released))

    # The samples are relative to the endpoint's polling schedule, not just
    # the (micro)frame: for a device polled every 4th microframe, what matters
    # is where in those 500 us the press falls. The schedule comes from the IN
    # tokens to the button's endpoint (the most polled one, if several).
    slot_ns = FRAME_NS[speed]
    button_endpoints = {(addr, ep) for addr, ep, _ in result.masks}
    in_slots = defaultdict(list)
    if button_endpoints:
        for p in packets:
            if p.data[0] == Pid.IN and len(p.data) == 3 and token_address(p) in button_endpoints:
                in_slots[token_address(p)].append(bisect.bisect_right(sof_ns, wire_ns(p)) - 1)
    period, phase = 1, 0
    if in_slots:
        result.button_endpoint = max(in_slots, key=lambda endpoint: len(in_slots[endpoint]))
        period, phase, result.poll_regularity = poll_grid(in_slots[result.button_endpoint])
    result.poll_period_slots = period
    result.period_ns = period * slot_ns

    def masked(payload, mask):
        return bytes(p & m for p, m in zip(payload, mask))

    for i, r in enumerate(rounds):
        if r.press_ns is None:
            r.failure = "button edge not observed on the pin"
            continue
        if not result.masks:
            r.failure = "no report bits follow the button"
            continue
        toggle = r.press_ns
        # The response has to be in before the next round's press.
        limit = rounds[i + 1].press_cmd.time * NS_PER_CYCLE if i + 1 < len(rounds) else float("inf")

        response = None
        already_pressed = False
        for key, (mask, released) in result.masks.items():
            times, pkts = streams[key]
            base = last_before(key, toggle)
            if base is not None and masked(base.data[1:-2], mask) != released:
                already_pressed = True
                continue
            j = bisect.bisect_right(times, toggle)
            while j < len(times) and times[j] < limit:
                if masked(pkts[j].data[1:-2], mask) != released:
                    if response is None or times[j] < response[0]:
                        response = (times[j], pkts[j])
                    break
                j += 1
        if response is None:
            r.failure = "button already pressed before the toggle" if already_pressed else "no response"
            continue

        response_start, response_packet = response
        duration = wire_bits(response_packet.data, sync_bits) * bit_ns
        response_end = response_start + duration

        # The start of the polling period the toggle is in, and of the next.
        k = bisect.bisect_right(sof_ns, toggle) - 1
        anchor = k - ((k - phase) % period)
        if k < 0 or anchor < 0 or anchor + period >= len(sof_ns):
            r.failure = "no SOF around the toggle"
            continue
        sof_before, sof_after = sof_ns[anchor], sof_ns[anchor + period]

        in_token = in_tokens[id(response_packet)]
        in_ns = wire_ns(in_token)
        m = bisect.bisect_right(sof_ns, in_ns)
        sof_to_in = in_ns - sof_ns[m - 1] if m > 0 else 0

        r.sample = [
            r.index,
            round(toggle - sof_before),
            round(response_end - sof_after),
            round(response_start - toggle),
            round(sof_to_in),
            round(duration),
            round(sof_after - sof_before),
        ]

    return result


def summarize(result):
    lines = []
    samples = result.samples
    frame_ns = result.period_ns or FRAME_NS[result.speed]
    lines.append(f"speed: {result.speed}, rounds: {len(result.rounds)}, valid samples: {len(samples)}")
    for key, (mask, released) in result.masks.items():
        addr, ep, length = key
        lines.append(f"button bits: device {addr} endpoint {ep} ({length - 3}-byte payload), "
                     f"mask {mask.hex()}, released {released.hex()}")
    if result.period_ns:
        lines.append(f"polled every {result.period_ns / 1000:g} us ({1e9 / result.period_ns:g} Hz)")
        if result.speed != "high" and result.poll_period_slots > 1:
            lines.append("warning: polled less often than every frame (under 1000 Hz)")
        if result.poll_regularity < 0.9:
            lines.append(f"warning: irregular polling, only {100 * result.poll_regularity:.0f}% of polls "
                         "were that far apart")
    if result.capture_failure:
        lines.append("FAILED: " + result.capture_failure)
    elif result.sof_errors:
        lines.append(f"note: {result.sof_errors} of {result.sofs_checked} SOFs were captured garbled "
                     "and their times were interpolated (cable issue?)")
    if result.late_commands:
        lines.append(f"warning: {result.late_commands} commands executed late (scheduled too close or in the past)")
    if result.output_to_input_ns:
        lines.append("pin, command to observed press: " + _fmt_dist(result.output_to_input_ns))
    if result.release_output_to_input_ns:
        lines.append("pin, command to observed release: " + _fmt_dist(result.release_output_to_input_ns))
    if result.host_mode:
        lines.append(f"Cynthion as the host; packet start corrections: received {result.phy_delay_ns:.0f} ns "
                     f"(SOP to RxActive), sent {result.tx_delay_ns:.0f} ns (start of sending to SOP)")
    else:
        lines.append(f"packet start correction (SOP to RxActive): {result.phy_delay_ns:.0f} ns")
    failures = defaultdict(int)
    for r in result.failures:
        failures[r.failure] += 1
    for reason, count in failures.items():
        lines.append(f"failed rounds ({reason}): {count}")
    if not samples:
        return "\n".join(lines)

    latencies = [s[3] + s[5] for s in samples]
    lines.append("")
    lines.append(f"average latency: {statistics.mean(latencies) / 1e6:.3f} ms")
    if len(latencies) > 1:
        lines.append(f"stddev: {statistics.stdev(latencies) / 1e6:.3f} ms")
    q = sorted(latencies)
    lines.append("min / median / p99 / max: " + " / ".join(
        f"{v / 1e6:.3f}" for v in (q[0], q[len(q) // 2], q[min(len(q) - 1, int(len(q) * 0.99))], q[-1])) + " ms")
    frames = defaultdict(int)
    for s in samples:
        frames[(s[1] + s[3] + s[5]) // frame_ns] += 1
    lines.append("response polling period, counted from the toggle's: " + ", ".join(
        f"{100 * c / len(samples):.1f}% F{k}" for k, c in sorted(frames.items())))
    lines.append(f"SOF to IN: {_fmt_dist([s[4] for s in samples])}")
    lines.append(f"response duration: {_fmt_dist([s[5] for s in samples])}")
    lines.append(f"SOF gap: {_fmt_dist([s[6] for s in samples])}")
    return "\n".join(lines)


def _fmt_dist(values):
    if len(values) > 1:
        return f"{statistics.mean(values):.0f} ns ± {statistics.stdev(values):.0f}"
    return f"{values[0]:.0f} ns"
