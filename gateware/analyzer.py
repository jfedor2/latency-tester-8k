#
# Based on cynthion/gateware/analyzer/analyzer.py from the Cynthion project.
#
# Copyright (c) 2020-2023 Great Scott Gadgets <info@greatscottgadgets.com>
# Copyright (c) 2026 Jacek Fedorynski
# SPDX-License-Identifier: BSD-3-Clause

""" The Cynthion USB analyzer core, plus GPIO events.

The capture format is the stock analyzer's, with two additions:

  * GPIO events: an ordinary event record (0xFF, code, 16-bit time delta)
    with a code from GPIOEvent. It takes part in the time delta chain like any
    other event, but it is written when it can be, which may be some time
    after the edge happened (for example if the edge happened in the middle of
    a packet).

  * A lateness record, which always comes after a GPIO event and before the
    next one (packets and other events can come in between): 0xFF,
    GPIOEvent.LATENESS, and the number of cycles between the edge and the GPIO
    event's own timestamp. This record doesn't advance time.

So the edge happened at (GPIO event's time - lateness).
"""

from amaranth import Signal, Module, Elaboratable, Memory, Mux, Cat, C

from luna.gateware.stream import StreamInterface

from cynthion.gateware.analyzer.speeds import USBAnalyzerSpeed
from cynthion.gateware.analyzer.events import USBAnalyzerEvent


class USBAnalyzer(Elaboratable):
    """ Core USB analyzer; backed by a small ringbuffer in FPGA block RAM.

    Attributes
    ----------
    stream: StreamInterface(), output stream
        Stream that carries USB analyzer data.

    idle, stopped, overrun, capturing, starting: Signal(), output
        As in the stock analyzer.

    gpio_valid: Signal(), input
        A GPIO event is waiting to be written.
    gpio_code: Signal(8), input
        Its event code.
    gpio_lateness: Signal(16), input
        How many cycles ago it happened, as of this cycle.
    gpio_ack: Signal(), output
        Strobed when the GPIO event is written.
    """

    HEADER_SIZE_BYTES = 4
    HEADER_SIZE_WORDS = HEADER_SIZE_BYTES // 2

    EVENT_SIZE_BYTES = 4
    EVENT_SIZE_WORDS = HEADER_SIZE_BYTES // 2

    MAX_PACKET_SIZE_BYTES = 1024 + 1 + 2

    def __init__(self, utmi_interface, session_valid, speed_selection, event_strobe, event_code,
                 lateness_code, mem_depth=4096):
        self.utmi = utmi_interface
        self.session_valid = session_valid
        self.speed_selection = speed_selection
        self.event_strobe = event_strobe
        self.event_code = event_code
        self.lateness_code = lateness_code

        assert (mem_depth % 2) == 0, "mem_depth must be a power of 2"

        self.mem = Memory(width=16, depth=mem_depth, name="analysis_ringbuffer")
        self.mem_size_words = mem_depth
        self.mem_size_bytes = 2 * mem_depth

        self.stream         = StreamInterface(payload_width=16)

        self.capture_enable = Signal()
        self.idle           = Signal()
        self.stopped        = Signal()
        self.overrun        = Signal()
        self.capturing      = Signal()
        self.starting       = Signal()

        self.gpio_valid     = Signal()
        self.gpio_code      = Signal(8)
        self.gpio_lateness  = Signal(16)
        self.gpio_ack       = Signal()


    def elaborate(self, platform):
        m = Module()

        m.submodules.read  = mem_read_port  = self.mem.read_port(domain="sync", transparent=False)
        m.submodules.write = mem_write_port = self.mem.write_port(domain="sync", granularity=8)

        write_byte_addr  = Signal(range(self.mem_size_bytes))

        header_word_addr = Signal.like(mem_write_port.addr)
        write_word_addr  = Signal.like(mem_write_port.addr)
        read_word_addr   = Signal.like(mem_read_port.addr)
        fifo_word_count  = Signal.like(mem_read_port.addr)
        write_odd        = Signal()
        m.d.comb += Cat(write_odd, write_word_addr).eq(write_byte_addr)

        packet_size     = Signal(16)
        packet_time     = Signal(16)
        event_code      = Signal(8)

        # The second word of an event record. The current time delta, except
        # for lateness records.
        event_field     = Signal(16)

        new_packet      = Signal()
        write_packet    = Signal()
        write_header    = Signal()
        write_event     = Signal()

        m.d.comb += self.stream.payload.eq(mem_read_port.data)
        with m.If(~self.stream.valid | self.stream.ready):
            m.d.comb += [
                mem_read_port.en    .eq(fifo_word_count != 0)
            ]
            m.d.sync += [
                self.stream.valid   .eq(mem_read_port.en),
                self.stream.last    .eq(fifo_word_count == 1),
            ]
        with m.Else():
            m.d.comb += mem_read_port.en.eq(0)

        m.d.comb += mem_read_port.addr.eq(read_word_addr)
        with m.If(mem_read_port.en):
            m.d.sync += read_word_addr.eq(read_word_addr + 1)

        fifo_words_popped = Signal(1)
        fifo_words_pending = Signal(11)
        data_commit  = Signal()

        m.d.comb += fifo_words_popped.eq(mem_read_port.en)

        with m.If(self.starting & ~data_commit):
            m.d.sync += [
                self.stream.valid.eq(0),
                write_byte_addr.eq(0),
                fifo_word_count.eq(0),
                read_word_addr.eq(0),
                fifo_words_pending.eq(0),
            ]
        with m.Else():
            fifo_next_count = fifo_word_count - fifo_words_popped
            with m.If(data_commit):
                m.d.sync += fifo_word_count.eq(fifo_next_count + fifo_words_pending)
            with m.Else():
                m.d.sync += fifo_word_count.eq(fifo_next_count)


        current_time = Signal(16)
        m.d.usb += current_time.eq(current_time + 1)

        # Lateness of the last GPIO event written, and whether its lateness
        # record is still to be written.
        lateness_pending = Signal()
        lateness_value   = Signal(16)

        m.d.comb += event_field.eq(current_time)

        with m.FSM(domain="usb") as f:
            m.d.comb += [
                self.idle      .eq(f.ongoing("AWAIT_START") | f.ongoing("AWAIT_PACKET")),
                self.stopped   .eq(f.ongoing("AWAIT_START")),
                self.overrun   .eq(f.ongoing("OVERRUN")),
                self.capturing .eq(f.ongoing("CAPTURE_PACKET")),
                self.starting  .eq(self.stopped & self.capture_enable),
            ]

            with m.State("AWAIT_START"):
                m.d.usb += [
                    current_time.eq(0),
                    lateness_pending.eq(0),
                ]
                with m.If(self.capture_enable & ~self.utmi.rx_active):
                    m.next = "AWAIT_PACKET"
                    m.d.usb += current_time.eq(0)
                    start_event = USBAnalyzerEvent.CAPTURE_START_BASE \
                                      | self.speed_selection
                    m.d.comb += [
                        write_event .eq(1),
                        event_code  .eq(start_event),
                    ]


            with m.State("AWAIT_PACKET"):
                with m.If(~self.capture_enable):
                    m.next = "AWAIT_START"
                    m.d.comb += [
                        write_event        .eq(1),
                        event_code         .eq(USBAnalyzerEvent.CAPTURE_STOP_NORMAL),
                    ]
                with m.Elif(
                    self.utmi.rx_active &
                    self.session_valid &
                    (self.speed_selection != USBAnalyzerSpeed.AUTO)
                ):
                    m.d.comb += new_packet.eq(1)
                    m.next = "CAPTURE_PACKET"
                    m.d.usb += [
                        packet_size        .eq(0),
                        packet_time        .eq(current_time),
                        current_time       .eq(0),
                    ]
                with m.Elif(self.event_strobe):
                    m.d.comb += [
                        write_event        .eq(1),
                        event_code         .eq(self.event_code),
                    ]
                    m.d.usb += current_time.eq(1)
                with m.Elif(current_time == 0xFFFF):
                    m.d.comb += [
                        write_event        .eq(1),
                        event_code         .eq(USBAnalyzerEvent.NONE),
                    ]
                with m.Elif(lateness_pending):
                    # Doesn't touch current_time: this record isn't part of
                    # the time delta chain.
                    m.d.comb += [
                        write_event        .eq(1),
                        event_code         .eq(self.lateness_code),
                        event_field        .eq(lateness_value),
                    ]
                    m.d.usb += lateness_pending.eq(0)
                with m.Elif(self.gpio_valid):
                    m.d.comb += [
                        write_event        .eq(1),
                        event_code         .eq(self.gpio_code),
                        self.gpio_ack      .eq(1),
                    ]
                    m.d.usb += [
                        current_time       .eq(1),
                        lateness_pending   .eq(1),
                        lateness_value     .eq(self.gpio_lateness),
                    ]


            with m.State("CAPTURE_PACKET"):

                byte_received = self.utmi.rx_valid & self.utmi.rx_active

                m.d.comb += [
                    write_packet    .eq(byte_received),
                ]

                with m.If(byte_received):
                    m.d.usb += [
                        packet_size        .eq(packet_size + 1),
                    ]

                    with m.If(fifo_word_count + fifo_words_pending == self.mem_size_words - 1):
                        m.next = "OVERRUN"

                with m.If(~self.utmi.rx_active):
                    m.d.comb += [
                        write_header .eq(1),
                    ]
                    m.next = "AWAIT_PACKET"


            with m.State("OVERRUN"):
                with m.If(~self.capture_enable):
                    m.next = "AWAIT_START"


        next_byte_addr_aligned = Mux(self.starting, 0, write_byte_addr + write_odd)
        next_word_addr = next_byte_addr_aligned[1:]

        with m.FSM(domain="sync"):
            with m.State("START"):
                with m.If(new_packet):
                    m.d.sync += [
                        header_word_addr     .eq(next_word_addr),
                        fifo_words_pending   .eq(self.HEADER_SIZE_WORDS),
                        write_byte_addr      .eq(next_byte_addr_aligned + self.HEADER_SIZE_BYTES),
                    ]
                    m.next = "IDLE"
                with m.Elif(write_packet):
                    m.d.comb += [
                        mem_write_port.addr  .eq(write_word_addr),
                        mem_write_port.data  .eq(self.utmi.rx_data.replicate(2)),
                        mem_write_port.en    .eq(Mux(write_odd, 0b01, 0b10)),
                    ]
                    m.d.sync += [
                        fifo_words_pending   .eq(fifo_words_pending + ~write_odd),
                        write_byte_addr      .eq(write_byte_addr + 1),
                    ]
                    m.next = "IDLE"
                with m.Elif(write_header):
                    m.d.comb += [
                        mem_write_port.addr  .eq(header_word_addr),
                        mem_write_port.data  .eq(packet_size),
                        mem_write_port.en    .eq(0b11)
                    ]
                    m.next = "FINISH_HEADER"
                with m.Elif(write_event):
                    m.d.comb += [
                        mem_write_port.addr  .eq(next_word_addr),
                        mem_write_port.data  .eq(Cat(event_code, C(0xFF, 8))),
                        mem_write_port.en    .eq(0b11),
                    ]
                    m.d.sync += [
                        header_word_addr     .eq(next_word_addr),
                        fifo_words_pending   .eq(self.EVENT_SIZE_WORDS),
                        write_byte_addr      .eq(next_byte_addr_aligned + self.EVENT_SIZE_BYTES),
                    ]
                    m.next = "FINISH_EVENT"

            with m.State("FINISH_HEADER"):
                m.d.comb += [
                        mem_write_port.addr  .eq(header_word_addr + 1),
                        mem_write_port.data  .eq(packet_time),
                        mem_write_port.en    .eq(0b11),
                        data_commit          .eq(1),
                ]
                m.next = "START"

            with m.State("FINISH_EVENT"):
                m.d.comb += [
                        mem_write_port.addr  .eq(header_word_addr + 1),
                        mem_write_port.data  .eq(event_field),
                        mem_write_port.en    .eq(0b11),
                        data_commit          .eq(1),
                ]
                m.next = "START"

            with m.State("IDLE"):
                m.next = "START"


        return m
