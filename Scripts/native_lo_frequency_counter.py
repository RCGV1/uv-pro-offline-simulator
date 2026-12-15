"""Shared virtual frequency counter for the stock LO table builder and RX trim."""
from native_xap_execution import NativeExecutionError


class NativeLOFrequencyCounter:
    _START = {0x248c7: 0xfa13, 0x248c9: 0xfa12, 0x248d7: 0xfa15, 0x248e3: 0xfa15}
    _RESULT = {0x2483f: 0xfa14, 0x24842: 0xfa11, 0x24844: 0xfa10, 0x2484b: 0xfa15,
               0x24866: 0xfa14, 0x2486a: 0xfa15, 0x2486d: 0xfa15}
    _CANCEL = {0x24834: 0xfa15, 0x24837: 0xfa15}

    def __init__(self, radio, *, cold_reset=False):
        self.radio = radio
        self.cold_reset = cold_reset
        self.counts = self.pending = None
        self.measurements = []
        self.rx_counts = None
        self.rx_measurements = []

    def bind_rx(self, counts, *, latency_us):
        """Key each virtual count by the actual programmed window and F021 nibble."""
        if (self.rx_counts is not None or self.radio._saved or self.pending is not None
                or type(counts) is not dict or not 1 <= len(counts) <= 64
                or any(type(k) is not int or not 0 <= k <= 0xffff or type(row) is not tuple
                       or len(row) != 16 or any(type(v) is not int or not 0 <= v <= 0xffffffff
                                               for v in row) for k, row in counts.items())
                or type(latency_us) is not int or not 1 <= latency_us <= 10000):
            raise ValueError("bind RX window rows of 16 uint32 counts and a conversion delay before boot")
        self.rx_counts, self.rx_latency_us = dict(counts), latency_us

    def _rx_scope(self):
        root = [0x13158] if self.cold_reset else []
        return self.radio.cpu.frame_entry_words[:-1] == root + [0x239c4, 0x2d3fc, 0x2d3d0, 0x2033e, 0x24920]

    def bind(self, counts, *, latency_us):
        if (self.counts is not None or self.radio._saved or self.pending is not None
                or type(counts) is not tuple or len(counts) != 128
                or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in counts)
                or type(latency_us) is not int or not 1 <= latency_us <= 10000):
            raise ValueError("bind 128 virtual uint32 counts and an explicit conversion delay before startup")
        self.counts, self.latency_us = counts, latency_us

    def handles(self, cpu, address):
        root = [0x13158, 0x239c4] if self.cold_reset else [0x239c4]
        if cpu is not self.radio.cpu or type(address) is not int or not cpu._executing or cpu.frame_entry_words[:len(root)] != root:
            return False
        scope = cpu.frame_entry_words[-2:]
        for entry, sites in ((0x248a0, self._START), (0x2483d, self._RESULT), (0x24820, self._CANCEL)):
            if scope == [0x20c8a, entry] or (self.rx_counts is not None and scope[-1:] == [entry]
                                              and self._rx_scope()):
                return sites.get(cpu.pc) == address
        return False

    def _now(self):
        cpu = self.radio.cpu
        return cpu.clock_random_input.time_us(cpu.steps)

    def _words(self):
        if self.cold_reset:
            return self.radio.cpu.boot_prelude_input.clock_output_words
        return self.radio.cpu.reference_oscillator.words

    def write(self, pc, address, value):
        if (not self.handles(self.radio.cpu, address) or pc != self.radio.cpu.pc
                or pc not in (0x248c7, 0x248c9, 0x248d7, 0x24837) or type(value) is not int
                or not 0 <= value <= 0xffff):
            raise NativeExecutionError("unsupported-LO-counter-write", address)
        words = self._words()
        if pc == 0x248d7:
            if self._rx_scope():
                rx = self.radio.rx_calibration
                if (rx is None or self.pending is not None or value != 0x45 or words.get(0xfa12) != 0
                        or words.get(0xfa13) != self.radio.cpu.read(0xe66b)
                        or rx.window_operand not in self.rx_counts or rx._value(0xf02b) != rx.window_operand
                        or rx._value(0xf02a) != 0x7b):
                    raise NativeExecutionError("unconfigured-RX-counter-start", address)
                key = (rx.window_operand, rx._value(0xf021) & 15)
            elif (self.pending is not None or value != 0x50 or words.get(0xfa12) != 0
                    or words.get(0xfa13) != 0x1b80 or self.radio.words.get(0xf02a) != 0x7a):
                raise NativeExecutionError("unconfigured-LO-counter-start", address)
            else:
                key = (self.radio.words[0xf014] >> 8) & 127
            self.pending = (key, self._now(), 0x2483f)
        elif pc == 0x24837:
            if value != words[address] & ~0x40:
                raise NativeExecutionError("invalid-LO-counter-cancel", address)
            self.pending = None
        words[address] = value

    def read(self, pc, address):
        if not self.handles(self.radio.cpu, address) or pc != self.radio.cpu.pc:
            raise NativeExecutionError("unsupported-LO-counter-read", address)
        if pc in (0x248e3, 0x24834):
            return self._words()[address]
        rx = self._rx_scope()
        if (self.rx_counts if rx else self.counts) is None or self.pending is None:
            raise NativeExecutionError("missing-LO-counter-observation", address)
        tap, start, next_pc = self.pending
        if pc != next_pc or rx != isinstance(tap, tuple):
            raise NativeExecutionError("out-of-order-LO-counter-read", address)
        if pc == 0x2483f:
            busy = self._now() - start < (self.rx_latency_us if rx else self.latency_us)
            self.pending = (tap, start, 0x24866 if busy else 0x24842)
            return int(busy)
        # 2483d branches on the busy sample, reads it again, then uses the
        # control word twice to estimate remaining time. Poll afresh on reentry.
        if pc in (0x24866, 0x2486a, 0x2486d):
            self.pending = (tap, start, {0x24866: 0x2486a, 0x2486a: 0x2486d, 0x2486d: 0x2483f}[pc])
            return 1 if pc == 0x24866 else self._words()[address]
        count = self.rx_counts[tap[0]][tap[1]] if rx else self.counts[tap]
        if pc == 0x24842:
            self.pending = (tap, start, 0x24844)
            return count & 0xffff
        if pc == 0x24844:
            self.pending = (tap, start, 0x2484b)
            return count >> 16
        log = self.rx_measurements if rx else self.measurements
        if pc != 0x2484b or len(log) >= 128:
            raise NativeExecutionError("unexpected-LO-counter-completion", address)
        log.append((tap, count))
        self.pending = None
        return self._words()[address]
