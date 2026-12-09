# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Input latency tester using Cynthion.

Cynthion toggles the device under test's button (PMOD A pin 1) at scheduled
times relative to SOF packets, records the button pin's actual level changes,
and captures the USB traffic, all on the same clock. This script schedules
the presses, collects the capture and works out the latencies.

The device's USB host is either an external one (a PC, a console) with
Cynthion passively in between (TARGET-C to the host, TARGET-A to the device),
or Cynthion itself, depending on the gateware loaded. This script only talks
to Cynthion's CONTROL port: the machine it runs on doesn't have to be the
device's host, and nothing here depends on it being so.
"""

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
from collections import defaultdict

from . import analysis
from .capture import (CaptureParser, Gpio, Event, OtherEvent, Packet, Pid, crc5_ok, sof_frame,
                          token_address)
from .enumeration import control_transfers, identify
from . import loader
from .version import APP_VERSION, build_id
from .device import (HOST_ERRORS, Action, DeviceNotFound, LatencyTester, OutputMode, Speed,
                         pressed_level)

CYCLES_PER_MS = 60_000

# How far ahead commands are queued.
LOOKAHEAD_MS = 800

MODES = {
    "open-drain": OutputMode.OPEN_DRAIN_ACTIVE_LOW,
    "active-low": OutputMode.PUSH_PULL_ACTIVE_LOW,
    "active-high": OutputMode.PUSH_PULL_ACTIVE_HIGH,
    "open-source": OutputMode.OPEN_SOURCE_ACTIVE_HIGH,
}


class CaptureReader(threading.Thread):
    """Reads the capture stream, keeps the records and tracks the bus's
    current (micro)frame as an unwrapped "slot" number."""

    def __init__(self, dev, raw_file=None, slots_per_frame=1):
        super().__init__(daemon=True)
        self.dev = dev
        self.raw_file = raw_file
        self.slots_per_frame = slots_per_frame
        self.parser = CaptureParser()
        self.records = []
        self.bytes_read = 0
        self.stop_requested = False
        self.error = None

        self.slot = None
        self.last_frame = None
        self.abs_frame = 0
        self.microframe = 0
        self.presses_seen = 0
        self.pressed = 0
        self.implausible_sofs = 0
        # (address, endpoint) -> slots of its IN tokens, while track_polls.
        self.track_polls = False
        self.in_slots = defaultdict(list)

    def run(self):
        try:
            idle_reads = 0
            while True:
                data = self.dev.read()
                if data:
                    idle_reads = 0
                    self.bytes_read += len(data)
                    if self.raw_file:
                        self.raw_file.write(data)
                    for r in self.parser.feed(data):
                        self._track(r)
                        self.records.append(r)
                elif self.stop_requested:
                    idle_reads += 1
                    if idle_reads >= 3:
                        break
        except Exception as e:  # reported by the main thread
            self.error = e

    def _track(self, r):
        if isinstance(r, Packet):
            frame = sof_frame(r, check_crc=True)
            if frame is None:
                if (self.track_polls and self.slot is not None and len(r.data) == 3
                        and r.data[0] == Pid.IN and crc5_ok(r)):
                    self.in_slots[token_address(r)].append(self.slot)
                return
            if self.last_frame is None:
                self.abs_frame = frame
                self.microframe = 0
            else:
                delta = (frame - self.last_frame) & 0x7FF
                # Corrupted frame numbers can get past the CRC; same rule
                # as the gateware.
                if delta > 2 and self.implausible_sofs < 2:
                    self.implausible_sofs += 1
                    return
                self.implausible_sofs = 0
                if self.slots_per_frame > 1:
                    # Microframes by elapsed time, as in the gateware.
                    elapsed = min(7, max(1, round((r.time - self.last_sof_time) / 7500)))
                    expected = self.abs_frame * 8 + self.microframe + elapsed
                    self.abs_frame += delta
                    self.microframe = expected - self.abs_frame * 8 if expected // 8 == self.abs_frame else 0
                else:
                    self.abs_frame += delta
                    self.microframe = 0
            self.last_frame = frame
            self.last_sof_time = r.time
            self.slot = self.abs_frame * self.slots_per_frame + min(self.microframe, self.slots_per_frame - 1)
        elif isinstance(r, Gpio) and r.kind == Event.OUTPUT and r.level != self.pressed:
            # Repeated commands (after a retried transfer) don't count.
            self.pressed = r.level
            self.presses_seen += r.level


def build_schedule(args, slots_per_ms, spread_slots):
    """Returns [(slot, offset_cycles, action)], with slots counted from the
    start of a spread period.

    The spread period is spread_slots (micro)frames: normally the polling
    period of the button's endpoint. The presses' positions in it aren't
    random: n positions evenly spaced over it, each used exactly once, in
    random order.

    Between presses there's a random number of whole spread periods on top
    of the minimum interval, so presses don't line up with anything periodic
    in the device. Like the RP2040 tester, those extra gaps are permutations
    too: each possible value once per block of rounds.
    """
    rng = random.Random(args.seed)
    n = args.samples
    cycles_per_slot = CYCLES_PER_MS // slots_per_ms

    # Position within the spread period, in cycles from its start.
    positions = [k * spread_slots * cycles_per_slot // n for k in range(n)]
    rng.shuffle(positions)

    hold = max(1, round(args.hold_ms * slots_per_ms))
    # In whole spread periods, and long enough that a press's release (up to
    # a spread period later, depending on its position) comes before the
    # next press.
    interval = max(-(-hold // spread_slots) + 1,
                   -(-round(args.interval_ms * slots_per_ms) // spread_slots))
    max_extra = round(args.extra_ms * slots_per_ms) // spread_slots
    extras = []
    while len(extras) < n:
        block = list(range(max_extra + 1))
        rng.shuffle(block)
        extras += block

    commands = []
    start = 0
    for i in range(n):
        press_slot = start + positions[i] // cycles_per_slot
        commands.append((press_slot, positions[i] % cycles_per_slot, Action.PRESS))
        commands.append((press_slot + hold, rng.randrange(cycles_per_slot), Action.RELEASE))
        start += (interval + extras[i]) * spread_slots
    return commands


# Presses before the ones that count, to find out which endpoint the button
# is reported on and when that's polled. In batches, until the device reacts
# to (nearly) all of one: some don't for a while after they're enumerated.
CALIBRATION_ROUNDS = 16
CALIBRATION_ATTEMPTS = 6


def calibration_schedule(args, slots_per_ms, rng):
    """A batch of presses, the same length and at least as far apart as the
    run's, at various positions in the (micro)frame. The gaps between them
    are random so that nothing periodic in the reports (a counter) can pass
    for the button."""
    cycles_per_slot = CYCLES_PER_MS // slots_per_ms
    hold = max(1, round(args.hold_ms * slots_per_ms))
    gap = max(hold + 2 * slots_per_ms, round(args.interval_ms * slots_per_ms))
    commands = []
    slot = 0
    for i in range(CALIBRATION_ROUNDS):
        commands.append((slot, i * cycles_per_slot // CALIBRATION_ROUNDS, Action.PRESS))
        commands.append((slot + hold, 0, Action.RELEASE))
        slot += gap + rng.randrange(16 * slots_per_ms)
    return commands


def execute(dev, reader, commands, base, slots_per_frame, progress=None):
    """Queues the commands, each some time ahead of when it's due, and
    waits until they're done. Their slots count from base. Returns (number
    of commands sent too close to their time, stopped with Ctrl-C)."""
    lead = 100 * slots_per_frame
    # Well ahead, so the host stalling for a while (USB error recovery,
    # say) doesn't make commands late, but less than half the frame
    # number range (1024 ms), beyond which commands look like the past.
    lookahead = LOOKAHEAD_MS * slots_per_frame
    next_cmd = 0
    last_progress = 0
    close_calls = 0
    try:
        while True:
            if reader.error:
                raise reader.error
            current = reader.slot
            while next_cmd < len(commands) and base + commands[next_cmd][0] <= current + lookahead:
                rel, offset, action = commands[next_cmd]
                slot = base + rel
                if not dev.schedule((slot // slots_per_frame) & 0x7FF, offset, action,
                                    slot % slots_per_frame):
                    break  # queue full, try again later
                if slot <= current + 2:
                    close_calls += 1
                next_cmd += 1
            if next_cmd == len(commands) and current > base + commands[-1][0] + lead:
                return close_calls, False
            now = time.monotonic()
            if progress and now - last_progress > 0.5:
                last_progress = now
                progress()
            time.sleep(0.005)
    except KeyboardInterrupt:
        return close_calls, True


def start_slot(reader, slots_per_frame, period=1, phase=0):
    """A slot a little ahead of now with slot % period == phase % period."""
    slot = reader.slot + 100 * slots_per_frame
    return slot + (phase - slot) % period


def calibrate(dev, reader, args, slots_per_frame, analyze):
    """Presses the button a few times. Returns (calibration rounds in the
    capture, the button's endpoint number, its polling period in slots, its
    phase), or None after saying what's wrong."""
    rng = random.Random(args.seed)
    rounds = 0
    for attempt in range(CALIBRATION_ATTEMPTS):
        reader.track_polls = True
        commands = calibration_schedule(args, slots_per_frame, rng)
        _, interrupted = execute(dev, reader, commands, start_slot(reader, slots_per_frame), slots_per_frame)
        reader.track_polls = False
        if interrupted:
            return None
        # Only this batch counts.
        result = analyze(list(reader.records), rounds)
        rounds += len(result.rounds)
        if result.masks or not result.rounds or all(r.press_ns is None for r in result.rounds):
            break
        if attempt == 0:
            print("The device's reports don't follow the button (yet?), trying some more...")
    if not result.masks:
        if not result.rounds:
            print("The button presses didn't happen: none are in the capture.", file=sys.stderr)
        elif all(r.press_ns is None for r in result.rounds):
            print("The button pin doesn't follow the presses. Check what else drives PMOD A pin 1, "
                  "and --mode.", file=sys.stderr)
        else:
            print("Nothing in the device's reports follows the button. Check the wiring between "
                  "PMOD A pin 1 (and ground) and the device's button, and --mode.", file=sys.stderr)
        return None
    address, endpoint = result.button_endpoint
    period, phase, regularity = analysis.poll_grid(reader.in_slots[(address, endpoint)])
    period_us = period * 1000 / slots_per_frame
    print(f"The button is reported on endpoint {endpoint}, polled every {period_us:g} us "
          f"({1e6 / period_us:g} Hz).")
    if regularity < 0.9:
        print(f"warning: irregular polling, only {100 * regularity:.0f}% of polls were that far apart")
    reader.presses_seen = 0
    return rounds, endpoint, period, phase


NO_DUT = {"vid": 0, "pid": 0, "manufacturer": "", "product": ""}


def parse_dut(spec):
    """{vid, pid, manufacturer, product} for a VID:PID given by hand."""
    vid, pid = (int(x, 16) for x in spec.split(":"))
    return {"vid": vid, "pid": pid, "manufacturer": "", "product": ""}


def measure_phy_delay(dev, speed):
    """SOP-to-RxActive delay in ns, measured by the gateware, or None."""
    if speed == Speed.HIGH:
        return None
    values = []
    for _ in range(20):
        s = dev.status()
        if s.sop_delay is not None:
            values.append(s.sop_delay)
        time.sleep(0.005)
    if not values:
        return None
    return (statistics.median(values) + analysis.LINE_SYNC_CYCLES) * analysis.NS_PER_CYCLE


def write_results(path, result, meta):
    failures = result.failures
    # Everything that makes the run not one to rely on, for the web UI to
    # show.
    problems = []
    if result.capture_failure:
        problems.append(result.capture_failure)
    if failures:
        problems.append(f"{len(failures)} failed rounds: " + ", ".join(sorted({r.failure for r in failures})))
    if not result.rounds:
        problems.append("no button presses in the capture")
    data = {
        "format": "latency-tester-run",
        "version": 1,
        "vid": meta["dut"]["vid"],
        "pid": meta["dut"]["pid"],
        "manufacturer": meta["dut"]["manufacturer"],
        "product": meta["dut"]["product"],
        "build_id": build_id(result.host_mode, meta.get("gateware_build", "unknown")),
        "finished_at": meta.get("finished_at", int(time.time())),
        "succeeded": bool(result.samples) and not problems,
        "failure_reason": "; ".join(problems),
        # What the samples' SOF-relative times are relative to: the
        # endpoint's polling period.
        "period_ns": result.period_ns,
        "samples": result.samples,
    }
    with open(path, "w") as f:
        json.dump(data, f)


def results_path(args, meta):
    if args.output:
        return args.output
    d = meta["dut"]
    return f"latency-{d['vid']:04x}-{d['pid']:04x}-{meta['finished_at']}.json"


def wait_for_host_enumeration(dev, timeout=10, pump=None):
    """Host mode: waits for Cynthion to enumerate the device. Returns its
    status, or None (after saying why) if it didn't. pump is called while
    waiting, instead of sleeping."""
    deadline = time.monotonic() + timeout
    while True:
        s = dev.status()
        if s.enumerated:
            return s
        if time.monotonic() > deadline:
            if not s.connected:
                print("Cynthion (as the host) sees no device on TARGET-A.", file=sys.stderr)
            else:
                print("Cynthion couldn't enumerate the device on TARGET-A: "
                      f"{HOST_ERRORS.get(s.host_error, s.host_error)}.", file=sys.stderr)
            return None
        if pump:
            pump()
        else:
            time.sleep(0.05)


def enumerate_device(dev, force_full_speed):
    """Host mode: power-cycles the device and has Cynthion enumerate it
    again, capturing that. Returns (status or None, capture records)."""
    parser = CaptureParser()
    records = []

    def pump():
        records.extend(parser.feed(dev.read(timeout=0.05)))

    def pump_for(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            pump()

    # The speed given here doesn't matter to the host mode gateware.
    dev.start_capture(Speed.HIGH)
    try:
        dev.set_host_control(force_full_speed=force_full_speed)
        pump_for(0.05)
        status = wait_for_host_enumeration(dev, pump=pump)
        pump_for(0.1)
    finally:
        dev.stop_capture()
        pump_for(0.3)
        dev.stop_streaming()
    return status, records


# Analyzer events for the speed it detected when a device attached. It only
# reports changes, so a device at the same speed as the one before it gets
# none: the speed is then the one in the capture's start event, which is what
# the detector had from before.
SPEED_DETECT_EVENTS = {8: Speed.HIGH, 9: Speed.FULL, 10: Speed.LOW}
CAPTURE_START_EVENTS = {Event.CAPTURE_START_HIGH: Speed.HIGH, Event.CAPTURE_START_FULL: Speed.FULL,
                        Event.CAPTURE_START_LOW: Speed.LOW}

# How long to give an external host to start enumerating the device after
# its power comes back, before asking for it to be replugged, and after.
ENUMERATION_START_TIMEOUT = 5
REPLUG_TIMEOUT = 30


def watch_external_enumeration(dev):
    """External host: power-cycles the device, so that the host enumerates
    it again, and captures that. Returns (speed or None, capture records)."""
    parser = CaptureParser()
    records = []
    # What's been seen so far, kept up to date as records come in.
    seen = {"speed": None, "speed_before": None, "last_setup": None, "configured": False}

    def pump():
        new = parser.feed(dev.read(timeout=0.05))
        for r in new:
            if isinstance(r, OtherEvent) and r.code in SPEED_DETECT_EVENTS:
                seen["speed"] = SPEED_DETECT_EVENTS[r.code]
            elif isinstance(r, OtherEvent) and r.code in CAPTURE_START_EVENTS:
                seen["speed_before"] = CAPTURE_START_EVENTS[r.code]
            elif isinstance(r, Packet) and r.data:
                if r.data[0] == Pid.SETUP:
                    seen["last_setup"] = time.monotonic()
                # The setup data of a SET_CONFIGURATION.
                elif r.data[0] == Pid.DATA0 and len(r.data) == 11 and r.data[1:3] == b"\x00\x09":
                    seen["configured"] = True
        records.extend(new)

    def pump_for(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            pump()

    def enumerated():
        # Configured, and no control transfers for a while; or the host never
        # configured it but has clearly finished.
        if seen["last_setup"] is None:
            return False
        quiet = time.monotonic() - seen["last_setup"]
        return quiet > (0.5 if seen["configured"] else 3)

    dev.start_capture_watching_attach()
    try:
        pump_for(0.5)
        dev.set_target_power(True)
        deadline = time.monotonic() + ENUMERATION_START_TIMEOUT
        asked = False
        while not enumerated():
            pump()
            if seen["last_setup"] is None and time.monotonic() > deadline:
                if asked:
                    break
                # A battery-powered device can sit through losing VBUS.
                print("The device didn't re-enumerate. Unplug it and plug it back in "
                      f"(waiting {REPLUG_TIMEOUT} s)...")
                asked = True
                deadline = time.monotonic() + REPLUG_TIMEOUT
    finally:
        dev.stop_capture()
        pump_for(0.3)
        dev.stop_streaming()
    # The earlier speed only counts if a device did turn up.
    if seen["speed"] is None and seen["last_setup"] is not None:
        seen["speed"] = seen["speed_before"]
    return seen["speed"], records


def warn_about_capture_errors(enumeration):
    """Says so if control transfers of the enumeration were captured with
    packets that fail their checks. (Not every packet of that capture: while
    the device powers up and is reset, the PHY reports noise as packets.)
    The run goes on: its own capture decides whether it failed."""
    transfers = control_transfers(enumeration)
    damaged = sum(t.damaged for t in transfers)
    if damaged:
        print(f"warning: {damaged} of {len(transfers)} control transfers of the enumeration were captured "
              "with errors (bad PID or CRC): check the cables on both sides of Cynthion")


def measure_tx_delay(dev):
    """Host mode: from starting to send a packet until it's on the wire, in
    ns, measured by the gateware (full speed only), or None."""
    values = []
    for _ in range(20):
        s = dev.status()
        if s.tx_sop_delay is not None:
            values.append(s.tx_sop_delay)
        time.sleep(0.005)
    if not values:
        return None
    return (statistics.median(values) - analysis.LINE_SYNC_CYCLES) * analysis.NS_PER_CYCLE


def cmd_run(args):
    dev = LatencyTester()
    mode = MODES[args.mode]

    dev.stop_capture()
    dev.clear()
    dev.configure(mode, sense_input0=True, sense_input1=args.aux)
    dev.set_pin(False)

    status = dev.status()
    host_mode = status.host_mode
    if APP_VERSION not in ("?", dev.gateware_build):
        print(f"note: this program is version {APP_VERSION} and the gateware on the Cynthion is "
              f"{dev.gateware_build}")
    if (args.force_full_speed or args.poll_offset_us or args.poll_all_endpoints) and not host_mode:
        print("--force-full-speed, --poll-offset-us and --poll-all-endpoints need the internal host gateware.",
              file=sys.stderr)
        return 1
    dut = None
    if host_mode:
        if args.no_power_cycle:
            if status.force_full_speed != args.force_full_speed:
                if status.force_full_speed:
                    print("The device is currently forced to full speed. Add --force-full-speed to keep "
                          "it that way, or drop --no-power-cycle to change it.", file=sys.stderr)
                else:
                    print("Forcing full speed needs the device power-cycled; "
                          "run once without --no-power-cycle.", file=sys.stderr)
                return 1
            status = wait_for_host_enumeration(dev)
        else:
            # Starting every run from a freshly powered device, and reading
            # what it is from the enumeration.
            print("Power-cycling the device" + (", forcing full speed." if args.force_full_speed else "."))
            status, enumeration = enumerate_device(dev, args.force_full_speed)
            if status is not None:
                dut = identify(enumeration)
                warn_about_capture_errors(enumeration)
        if status is None:
            return 1
        speed = Speed.HIGH if status.high_speed else Speed.FULL
        print(f"Cynthion is the host; it enumerated the device at {speed.name.lower()} speed.")
        if dut:
            print(f"Device: {dut['vid']:04x}:{dut['pid']:04x} {dut['manufacturer']} {dut['product']}".rstrip())
        # The transaction has to be over before the next SOF is due.
        slot_us = 125 if speed == Speed.HIGH else 1000
        latest_us = slot_us - (5 if speed == Speed.HIGH else 150)
        if not 0 <= args.poll_offset_us <= latest_us:
            print(f"--poll-offset-us has to be between 0 and {latest_us} at {speed.name.lower()} speed.",
                  file=sys.stderr)
            return 1
        dev.set_poll_offset(round(args.poll_offset_us * CYCLES_PER_MS / 1000))
        # Every endpoint, until it's known which one the button is on.
        dev.set_poll_endpoint(0)
    else:
        speed = Speed[args.speed.upper()] if args.speed else None
        if args.no_power_cycle:
            if speed is None:
                print("With --no-power-cycle, say what speed the device runs at with --speed.", file=sys.stderr)
                return 1
        else:
            # Starting every run from a freshly powered device, and getting
            # its speed and what it is from the host enumerating it.
            print("Power-cycling the device.")
            detected, enumeration = watch_external_enumeration(dev)
            dut = identify(enumeration)
            warn_about_capture_errors(enumeration)
            if dut:
                print(f"Device: {dut['vid']:04x}:{dut['pid']:04x} {dut['manufacturer']} {dut['product']}".rstrip())
            else:
                print("note: didn't see the host enumerate the device, so the results won't say what it is")
            if detected is not None and speed is not None and detected != speed:
                print(f"note: the device attached at {detected.name.lower()} speed, not {speed.name.lower()}")
            speed = detected if detected is not None else speed
            if speed is None:
                print("Couldn't tell the device's speed (is it connected, and the host on TARGET-C?). "
                      "If it is, say which with --speed.", file=sys.stderr)
                return 1
            print(f"The device runs at {speed.name.lower()} speed.")
        if speed == Speed.LOW:
            print("Low speed devices aren't supported.", file=sys.stderr)
            return 1
    slots_per_frame = 8 if speed == Speed.HIGH else 1
    slots_per_ms = slots_per_frame

    raw_file = open(args.capture, "wb") if args.capture else None
    reader = CaptureReader(dev, raw_file, slots_per_frame)
    dev.start_capture(speed)
    reader.start()

    try:
        deadline = time.monotonic() + 3
        while reader.slot is None:
            if reader.error:
                raise reader.error
            if time.monotonic() > deadline:
                if host_mode:
                    print("No SOF packets in the capture.", file=sys.stderr)
                else:
                    print("No SOF packets seen. Is the device under test connected and enumerated, "
                          f"and is it a {speed.name.lower()} speed device?", file=sys.stderr)
                return 1
            time.sleep(0.01)

        phy_delay_ns = args.phy_delay_ns
        if phy_delay_ns is None:
            phy_delay_ns = measure_phy_delay(dev, speed)
            if phy_delay_ns is None:
                print("note: couldn't measure the SOP-to-RxActive delay, using an estimate")
        tx_delay_ns = None
        if host_mode and speed != Speed.HIGH:
            tx_delay_ns = measure_tx_delay(dev)

        def analyze(records, calibration_rounds=0):
            return analysis.analyze(records, pressed_level=pressed_level(mode), phy_delay_ns=phy_delay_ns,
                                    host_mode=host_mode, tx_delay_ns=tx_delay_ns,
                                    calibration_rounds=calibration_rounds)

        calibration = calibrate(dev, reader, args, slots_per_frame, analyze)
        if calibration is None:
            return 1
        calibration_rounds, button_endpoint, poll_period, poll_phase = calibration
        if host_mode and not args.poll_all_endpoints:
            # From here on only the button's endpoint is polled, so that its
            # IN token is always the first thing after the SOF instead of
            # taking turns with the other endpoints'. (A PC doesn't poll
            # endpoints it has no use for either.)
            dev.set_poll_endpoint(button_endpoint)

        slot_us = 1000 / slots_per_frame
        spread_slots = poll_period
        if args.spread_us is not None:
            spread_slots = round(args.spread_us / slot_us)
            if spread_slots < 1 or abs(spread_slots * slot_us - args.spread_us) > 1e-6:
                print(f"--spread-us has to be a multiple of {slot_us:g} at {speed.name.lower()} speed.",
                      file=sys.stderr)
                return 1
        commands = build_schedule(args, slots_per_frame, spread_slots)
        # Spread periods start where polling periods do.
        base = start_slot(reader, slots_per_frame, spread_slots, poll_phase)
        rounds = args.samples
        print(f"Running {rounds} rounds, spread over {spread_slots * slot_us:g} us, about "
              f"{(commands[-1][0] - commands[0][0]) / slots_per_ms / 1000:.0f} s. Ctrl-C to stop early.")

        close_calls, interrupted = execute(
            dev, reader, commands, base, slots_per_frame,
            progress=lambda: print(f"\r{reader.presses_seen}/{rounds} rounds", end="", flush=True))
        if interrupted:
            print("\nStopping.")
        print(f"\r{reader.presses_seen}/{rounds} rounds")
        if dev.control_retries:
            print(f"note: {dev.control_retries} control transfers had to be retried")
        if close_calls:
            print(f"warning: {close_calls} commands were sent too close to their time")
        status = dev.status()
        if status.overflow:
            print("warning: GPIO event overflow (the pin is chattering?)")
    finally:
        try:
            dev.clear()
            dev.set_pin(False)
            if host_mode:
                dev.set_poll_endpoint(0)
            dev.stop_capture()
        finally:
            reader.stop_requested = True
            reader.join(timeout=5)
            dev.stop_streaming()
            if raw_file:
                raw_file.close()

    if reader.error:
        raise reader.error

    meta = {
        "mode": args.mode,
        "phy_delay_ns": phy_delay_ns,
        "host_mode": host_mode,
        "gateware_build": dev.gateware_build,
        "tx_delay_ns": tx_delay_ns,
        "dut": dut or (parse_dut(args.dut) if args.dut else NO_DUT),
        "finished_at": int(time.time()),
        "calibration_rounds": calibration_rounds,
        "poll_period_slots": poll_period,
    }
    if args.capture:
        with open(args.capture + ".json", "w") as f:
            json.dump(meta, f)
        print(f"Capture saved to {args.capture} ({reader.bytes_read} bytes).")

    return report(reader.records, args, meta)


def report(records, args, meta):
    result = analysis.analyze(records, pressed_level=pressed_level(MODES[meta["mode"]]),
                              phy_delay_ns=meta["phy_delay_ns"],
                              use_commanded_edges=getattr(args, "commanded_edges", False),
                              host_mode=meta.get("host_mode", False),
                              tx_delay_ns=meta.get("tx_delay_ns"),
                              calibration_rounds=meta.get("calibration_rounds", 0))
    print()
    print(analysis.summarize(result))
    expected = meta.get("poll_period_slots")
    if expected and result.masks and result.poll_period_slots != expected:
        print("warning: the polling period changed after the presses were spread over it")
    if args.verbose:
        for r in result.failures:
            print(f"round {r.index}: {r.failure}")
    # Written even for a failed run: it says what went wrong, and has
    # whatever samples there are.
    path = results_path(args, meta)
    write_results(path, result, meta)
    print(f"\nResults written to {path}. Import them in the latency tester web UI to see the charts.")
    return 0 if result.samples and not result.capture_failure else 1


def cmd_analyze(args):
    meta = {"mode": "open-drain", "phy_delay_ns": None,
            "dut": NO_DUT,
            "finished_at": int(os.path.getmtime(args.capture))}
    if os.path.exists(args.capture + ".json"):
        with open(args.capture + ".json") as f:
            meta.update(json.load(f))
    if args.mode:
        meta["mode"] = args.mode
    if args.phy_delay_ns is not None:
        meta["phy_delay_ns"] = args.phy_delay_ns
    if args.dut:
        meta["dut"] = parse_dut(args.dut)
    with open(args.capture, "rb") as f:
        records = CaptureParser().feed(f.read())
    return report(records, args, meta)


def cmd_pin(args):
    dev = LatencyTester()
    dev.configure(MODES[args.mode], sense_input0=True, sense_input1=True)
    if args.state == "press":
        dev.set_pin(True)
    elif args.state == "release":
        dev.set_pin(False)
    time.sleep(0.01)
    s = dev.status()
    print(f"pressed={int(s.pressed)} pin1 level={s.input0} pin2 level={s.input1}")
    return 0


def cmd_load(args):
    """configure and flash."""
    flash = args.command == "flash"
    variant = "internal" if args.internal_host else "external" if args.external_host else None
    if (args.file is None) == (variant is None):
        print("Give either a bitstream file, or --internal-host or --external-host.", file=sys.stderr)
        return 1
    path = args.file
    if path is None:
        path = loader.find_bitstream(variant)
        if path is None:
            print(f"--{variant}-host only works when this program was installed from its wheel or is the "
                  "packaged executable: those have the bitstreams inside. Give the file instead: "
                  f"{args.command} {loader.BITSTREAMS[variant]}", file=sys.stderr)
            return 1
    elif not os.path.isfile(path):
        print(f"No such file: {path}", file=sys.stderr)
        return 1
    print(f"{'Flashing' if flash else 'Loading'} {path}...", flush=True)
    try:
        loader.load(path, flash=flash)
    except loader.LoaderUnavailable as e:
        print(f"This needs the apollo-fpga package, which isn't installed ({e}).\n"
              "Install it with: pip install apollo-fpga", file=sys.stderr)
        return 1
    except (loader.LoaderError, OSError) as e:
        print(e, file=sys.stderr)
        return 1

    # The Cynthion drops off USB and comes back as the latency tester.
    deadline = time.monotonic() + 15
    while True:
        try:
            dev = LatencyTester()
            break
        except DeviceNotFound as e:
            if time.monotonic() > deadline:
                print(f"Done, but the latency tester hasn't turned up: {e}", file=sys.stderr)
                return 1
            time.sleep(0.5)
    host = "internal" if dev.status().host_mode else "external"
    print(f"The Cynthion is running the {host} host gateware, version {dev.gateware_build}.")
    return 0


def cmd_version(args):
    print(APP_VERSION)
    return 0


def cmd_status(args):
    dev = LatencyTester()
    s = dev.status()
    print(f"serial: {dev.serial}")
    print(f"gateware build: {dev.gateware_build}")
    print(f"program version: {APP_VERSION}")
    for k, v in vars(s).items():
        print(f"{k}: {v}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="run a test")
    p.add_argument("--speed", choices=["full", "high"],
                   help="USB speed of the device under test; only needed with an external host and "
                        "--no-power-cycle, since it's otherwise detected")
    p.add_argument("--force-full-speed", action="store_true",
                   help="with Cynthion as the host, run a high speed device at full speed")
    p.add_argument("--mode", choices=MODES, default="open-drain",
                   help="how the button pin is driven (open-drain: pulled low when pressed, high-Z when released)")
    p.add_argument("--samples", type=int, default=2048, help="number of presses")
    p.add_argument("--hold-ms", type=float, default=16, help="how long each press lasts")
    p.add_argument("--interval-ms", type=float, default=29, help="minimum time between presses")
    p.add_argument("--extra-ms", type=float, default=59,
                   help="up to this much, in whole spread periods, is randomly added to each interval")
    p.add_argument("--spread-us", type=float,
                   help="spread the presses evenly over periods this long instead of the polling period of "
                        "the button's endpoint (a multiple of 125 at high speed, of 1000 at full speed)")
    p.add_argument("--no-power-cycle", action="store_true",
                   help="don't power-cycle the device to have it enumerated again before the run (the "
                        "results then aren't labeled with what it is, unless --dut says)")
    p.add_argument("--poll-offset-us", type=float, default=0,
                   help="with Cynthion as the host, send the IN token this long after the SOF "
                        "instead of as early as possible")
    p.add_argument("--poll-all-endpoints", action="store_true",
                   help="with Cynthion as the host, keep polling all of the device's interrupt IN endpoints "
                        "during the run, not just the one the button is reported on")
    p.add_argument("--seed", type=int, default=0x6C617465)
    p.add_argument("--dut", metavar="VID:PID",
                   help="device under test, for labeling the results when it can't be read from "
                        "the device's enumeration (--no-power-cycle)")
    p.add_argument("--capture", metavar="FILE", help="also save the raw capture, for 'analyze'")
    p.add_argument("--output", "-o", metavar="FILE", help="results JSON file")
    p.add_argument("--phy-delay-ns", type=float,
                   help="override the correction for when the PHY reports packet starts")
    p.add_argument("--aux", action="store_true", help="also record edges on PMOD A pin 2")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("analyze", help="analyze a saved capture")
    p.add_argument("capture")
    p.add_argument("--mode", choices=MODES)
    p.add_argument("--phy-delay-ns", type=float)
    p.add_argument("--dut", metavar="VID:PID")
    p.add_argument("--output", "-o", metavar="FILE")
    p.add_argument("--commanded-edges", action="store_true",
                   help="use the commanded pin changes instead of the observed ones")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("pin", help="set the button pin by hand, to check the wiring")
    p.add_argument("state", choices=["press", "release", "read"])
    p.add_argument("--mode", choices=MODES, default="open-drain")
    p.set_defaults(func=cmd_pin)

    p = sub.add_parser("status", help="show the tester's status")
    p.set_defaults(func=cmd_status)

    for name, text in (("configure", "load the gateware onto the Cynthion, until it's next power-cycled"),
                       ("flash", "write the gateware to the Cynthion's flash, to stay")):
        p = sub.add_parser(name, help=text)
        p.add_argument("file", nargs="?", help="bitstream file")
        which = p.add_mutually_exclusive_group()
        which.add_argument("--internal-host", action="store_true",
                           help="use the bundled internal host gateware")
        which.add_argument("--external-host", action="store_true",
                           help="use the bundled external host gateware")
        p.set_defaults(func=cmd_load)

    p = sub.add_parser("version", help="show this program's version (? when run from a checkout)")
    p.set_defaults(func=cmd_version)

    args = parser.parse_args()
    try:
        return args.func(args)
    except DeviceNotFound as e:
        print(e, file=sys.stderr)
        print("Load the gateware with the configure/flash command.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
