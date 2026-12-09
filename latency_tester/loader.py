# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: MIT

"""Puts the gateware on the Cynthion, like `apollo configure` and `apollo
flash-program` do, with the apollo_fpga package."""

import os
import sys
from pathlib import Path

BITSTREAMS = {"internal": "latency-internal-host.bit", "external": "latency-external-host.bit"}


class LoaderUnavailable(Exception):
    """The modules this needs aren't installed."""


class LoaderError(Exception):
    pass


def find_bitstream(variant):
    """The bitstream for the internal or external host gateware that came
    with this program: the wheel and the packaged executables have both
    inside the package. None in a plain checkout."""
    path = Path(__file__).resolve().parent / "bitstreams" / BITSTREAMS[variant]
    return path if path.is_file() else None


def _use_usb1s_libusb():
    """pyusb (which apollo uses) looks for libusb in the system's usual
    places. The copy that comes with the libusb1 package, or with the
    packaged executable, isn't in one of those, so it's pointed there."""
    try:
        import usb.backend.libusb1
        import usb1
    except ImportError:
        return
    names = {"win32": "libusb-1.0.dll", "darwin": "libusb-1.0.dylib"}
    path = os.path.join(os.path.dirname(usb1.__file__), names.get(sys.platform, "libusb-1.0.so.0"))
    if os.path.isfile(path):
        # Remembered by pyusb for when apollo asks for the default backend.
        usb.backend.libusb1.get_backend(find_library=lambda name: path)


def load(path, flash=False):
    """Loads the bitstream into the FPGA: just until it's next power-cycled,
    or with flash=True into its configuration flash, to stay."""
    try:
        from apollo_fpga import ApolloDebugger, DebuggerNotFound
    except ImportError as e:
        raise LoaderUnavailable(str(e)) from e
    _use_usb1s_libusb()

    with open(path, "rb") as f:
        bitstream = f.read()
    try:
        # If gateware has the CONTROL port, it's asked to hand it over.
        device = ApolloDebugger(force_offline=True)
    except DebuggerNotFound as e:
        raise LoaderError(f"No Cynthion found ({e}).") from e
    except ValueError as e:
        # pyusb's "No backend available".
        raise LoaderError(f"Can't use USB: {e}. Is libusb installed?") from e
    try:
        if flash:
            with device.jtag as jtag:
                device.create_jtag_programmer(jtag).unconfigure()
            with device.jtag as jtag:
                device.create_jtag_programmer(jtag).flash(bitstream, offset=0)
            # Has the FPGA configure itself from the flash.
            device.soft_reset()
        else:
            with device.jtag as jtag:
                device.create_jtag_programmer(jtag).configure(bitstream)
        device.allow_fpga_takeover_usb()
    finally:
        device.close()
