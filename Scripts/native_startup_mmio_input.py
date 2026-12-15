"""Bounded startup MMIO accesses with no inferred hardware effect."""

from native_xap_execution import NativeExecutionError
from native_boot_clock_capture import LATE_INNER, LATE_POLL, NativeBootClockCapture


# Read PC: (write PC, preceding write PC, preserved bits, set bits).
_CLOCK_CONTROL = {0x13a95: (0x13a98, 0x231c4, 0xffff, 8),
                  0x13aad: (0x13ab1, 0x231c4, 0xf7ff, 0),
                  0x13ab7: (0x13abb, 0x13ab1, 0xffff, 0x0100),
                  0x13aca: (0x13acd, 0x13abb, 0xffff, 8),
                  0x13b12: (0x13b16, 0x13acd, 0xfeff, 0)}


_AUDIO_ROOT = (0x13158, 0x237f9, 0x415fd, 0x412d8)
_RESET_LATCH = ((0x242c2, 0x242c5, 0xffdf, 0),
                (0x242c7, 0x242ca, 0xffff, 0x40),
                (0x245eb, 0x245ef, 0xff7f, 0),
                (0x245f1, 0x245f5, 0xffff, 0x100))
_PIO_LATCH = {
    0x2430f: (0x24312, 0xffdf, 0, None),
    0x24314: (0x24317, 0xffff, 0x40, 0x24312),
    0x24319: (0x2431c, 0xffff, 0x20, 0x24317),
    0x242f8: (0x242fb, 0xffdf, 0, None),
    0x242fd: (0x24300, 0xffbf, 0, 0x242fb),
    0x24302: (0x24305, 0xffff, 0x20, 0x24300),
    0x2456e: (0x24571, 0xffdf, 0, None),
}
_PIO_ENABLE_FRAMES = {(0x24582, 0x244e5, 0x2430b),
    (0x24582, 0x244a7, 0x2430b), (0x244a7, 0x24417, 0x2430b),
    (0x24582, 0x24505, 0x2430b)}
_PIO_DISABLE_FRAMES = {(0x24582, 0x244e5, 0x242f4),
    (0x24582, 0x244a7, 0x242f4), (0x244a7, 0x24417, 0x242f4),
    (0x24582, 0x24505, 0x242f4)}
_CODEC_CLOCK_FRAMES = (_AUDIO_ROOT + (0x2e155, 0x406bb),
                       _AUDIO_ROOT + (0x19bb1, 0x19b70, 0x2e10d, 0x406bb))


def _pio_latch_contract(pc, frames, previous_write, previous_frames):
    contract = _PIO_LATCH.get(pc)
    if contract is None:
        return None
    suffix = tuple(frames[-3:])
    if pc == 0x2456e:
        allowed = tuple(frames[-2:]) == (0x24582, 0x24505)
    elif pc in (0x2430f, 0x24314, 0x24319):
        allowed = suffix in _PIO_ENABLE_FRAMES
    else:
        allowed = suffix in _PIO_DISABLE_FRAMES
    if (not allowed or contract[3] is not None
            and (previous_write != contract[3]
                or previous_frames != tuple(frames))):
        return None
    return contract[:3]


class NativeStartupMMIOInput:
    def __init__(self, label, *, boot_registers=None, f9b4_sample=None,
                 f9c3_sample=None, f800_sample=None, f933_sample=None):
        if (type(label) is not str or not label.strip() or len(label) > 256
                or (boot_registers is not None and (type(boot_registers) is not dict
                    or set(boot_registers) != {0xf032, 0xf990}
                    or any(type(word) is not int or not 0 <= word <= 0xffff
                        for word in boot_registers.values())))
                or f9b4_sample is not None and
                    (type(f9b4_sample) is not int or not 0 <= f9b4_sample <= 0xffff
                     or boot_registers is None)
                or f9c3_sample is not None and
                    (type(f9c3_sample) is not int or not 0 <= f9c3_sample <= 0xffff
                     or f9b4_sample is None)
                or f800_sample is not None and
                    (type(f800_sample) is not int or not 0 <= f800_sample <= 0xffff
                     or f9c3_sample is None)
                or f933_sample is not None and
                    (type(f933_sample) is not int or not 0 <= f933_sample <= 0xffff
                     or f800_sample is None)):
            raise ValueError("startup MMIO shadow requires a synthetic label")
        self.label = label
        self.words = None if boot_registers is None else dict(boot_registers)
        if f9b4_sample is not None:
            self.words[0xf9b4] = f9b4_sample
        if f9c3_sample is not None:
            self.words[0xf9c3] = f9c3_sample
        if f800_sample is not None:
            self.words[0xf800] = f800_sample
        if f933_sample is not None:
            self.words[0xf933] = f933_sample
        self.reads = []
        self.writes = []
        self._latch_pending = None
        self._latch_last_frames = None
        self.clock_capture = None
        self.late_capture = None

    def bind_clock_capture(self, cpu, observations, *, late_observations=None):
        if self.clock_capture is not None or self.words is None or 0xf933 not in self.words or self.writes:
            raise ValueError("bind late clock observations before starting a full reset")
        early = NativeBootClockCapture(cpu, observations)
        self.late_capture = (NativeBootClockCapture(cpu, late_observations, late=True)
                             if late_observations is not None else None)
        self.clock_capture = early

    def bind_final_latch(self, word):
        if (self.words is None or 0xfa4c in self.words or self.writes
                or type(word) is not int or not 0 <= word <= 65535):
            raise ValueError("bind one explicit FA4C latch before reset")
        self.words[0xfa4c] = word

    def bind_scheduler_wake_status(self, word):
        if (self.words is None or 0x58 in self.words or self.writes
                or type(word) is not int or not 0 <= word <= 65535):
            raise ValueError("bind one explicit scheduler wake status before reset")
        self.words[0x58] = word

    def handles(self, address):
        if self.words is not None and 0x58 in self.words and address in (0x57, 0x58):
            return True
        if self.clock_capture is not None and address in (0xf819, 0xf81a, 0xf80f, 0xfa52):
            return True
        return address == 0xf8f0 or (self.words is not None
            and (address in self.words or address == 0xf87d
                or address in (0xf811, 0xf81b, 0xfb9c)
                    and 0xf933 in self.words))

    def read(self, address, pc, frames, executing):
        if address in (0x57, 0x58) and self.handles(address):
            if (executing is not True or (address, pc) != (0x58, 0x14698)
                    or tuple(frames) != (0x1a0bc, 0x14234)):
                raise NativeExecutionError("unexpected-scheduler-wake-status-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xfa4c and self.handles(address):
            index = sum(a == address for _, a, _ in self.writes)
            previous = next((p for p, a, _ in reversed(self.writes)
                if a == address), None)
            contract = (_RESET_LATCH[index][1:] if index < len(_RESET_LATCH)
                and pc == _RESET_LATCH[index][0]
                and tuple(frames) == (0x13158,) else
                _pio_latch_contract(pc, frames, previous, self._latch_last_frames)
                if index >= len(_RESET_LATCH) else None)
            if (executing is not True or index >= 256 or contract is None
                    or self._latch_pending is not None
                    or sum(a == address for _, a, _ in self.reads) != index):
                raise NativeExecutionError("unsupported-reset-final-latch-read", address)
            self._latch_pending = (pc, *contract, tuple(frames))
            self.reads.append((pc, address, self.words[address]))
            return self.words[address]
        if address == 0xf990 and pc == 0x406d6 and self.clock_capture is not None:
            if executing is not True or tuple(frames) not in _CODEC_CLOCK_FRAMES:
                raise NativeExecutionError("unsupported-codec-clock-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if self.clock_capture is not None and address in (0xf819, 0xf81a):
            capture = self.late_capture if tuple(frames) in (LATE_INNER, LATE_POLL) else self.clock_capture
            if capture is None:
                raise NativeExecutionError("missing-late-clock-capture", address)
            value = capture.read(address, pc, frames, executing)
            self.reads.append((pc, address, value))
            return value
        if address == 0xf990 and pc in _CLOCK_CONTROL:
            writes = [r[0] for r in self.writes if r[1] == address]
            if (self.words is None or executing is not True
                    or tuple(frames) != (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or writes[-1:] != [_CLOCK_CONTROL[pc][1]]
                    or len(writes) != sum(r[1] == address for r in self.reads)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf933 and pc in (0x101c9, 0x101cf, 0x101d8):
            expected = ((0x101c9, 0), (0x101cf, 1), (0x101d8, 2))
            index = len([row for row in self.reads if row[1] == 0xf933])
            writes = [row for row in self.writes if row[1] == 0xf933]
            if (self.words is None or 0xf933 not in self.words
                    or executing is not True
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or index >= len(expected) or (pc, len(writes)) != expected[index]
                    or not any(row[:2] == (0x101c7, 0xf800)
                        for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf800 and pc in (0x10130, 0x101bb, 0x101c0, 0x101e1):
            first = (pc == 0x10130
                and not any(row[1] == 0xf800 for row in self.reads))
            second = (pc == 0x101bb
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800)]
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800)])
            third = (pc == 0x101c0
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800), (0x101be, 0xf800)]
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800), (0x101bb, 0xf800)])
            fourth = (pc == 0x101e1
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800), (0x101be, 0xf800),
                        (0x101c7, 0xf800)]
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800), (0x101bb, 0xf800),
                        (0x101c0, 0xf800)]
                and [row[:2] for row in self.writes if row[1] == 0xf933]
                    == [(0x101cd, 0xf933), (0x101d6, 0xf933),
                        (0x101df, 0xf933)])
            if (self.words is None or 0xf800 not in self.words
                    or executing is not True
                    or tuple(frames) != ((0x13158, 0x1364c, 0x10156, 0x10125)
                        if first else (0x13158, 0x1364c, 0x10156))
                    or not any(row[:2] == (0x101b7, 0xf9c3)
                        for row in self.writes)
                    or not (first or second or third or fourth)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf9c3 and pc in (0x1018d, 0x101b4, 0x101ea):
            first = (pc == 0x1018d
                and not any(row[1] == 0xf9c3 for row in self.reads))
            second = (pc == 0x101b4
                and [row[:2] for row in self.writes if row[1] == 0xf9c3]
                    == [(0x10191, 0xf9c3)]
                and [row[:2] for row in self.reads if row[1] == 0xf9c3]
                    == [(0x1018d, 0xf9c3)])
            third = (pc == 0x101ea
                and [row[:2] for row in self.writes if row[1] == 0xf9c3]
                    == [(0x10191, 0xf9c3), (0x101b7, 0xf9c3)]
                and [row[:2] for row in self.reads if row[1] == 0xf9c3]
                    == [(0x1018d, 0xf9c3), (0x101b4, 0xf9c3)]
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800), (0x101be, 0xf800),
                        (0x101c7, 0xf800), (0x101e8, 0xf800)])
            if (self.words is None or 0xf9c3 not in self.words
                    or executing is not True
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or not any(row[:2] == (0x23718, 0xf9b4)
                        for row in self.writes)
                    or not (first or second or third)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf9b4 and pc == 0x23715:
            if (self.words is None or 0xf9b4 not in self.words
                    or executing is not True
                    or tuple(frames) != (0x13158, 0x236d6)
                    or not any(row[:2] == (0x2370e, 0xf87d)
                        for row in self.writes)
                    or any(row[:2] == (pc, address) for row in self.reads)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf990 and pc == 0x1385d:
            writer = next((row for row in reversed(self.writes) if row[1] == address), None)
            if (self.words is None or executing is not True
                    or tuple(frames) !=
                        (0x13158, 0x236d6, 0x236ac, 0x1385b)
                    or writer is None or writer[0] not in (0x13a98, 0x13b16)
                    or writer[2] != self.words[address]
                    or any(row[:2] == (pc, address) for row in self.reads)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if address == 0xf032 and pc == 0x2338c:
            if (self.words is None or executing is not True
                    or tuple(frames) != (0x13158, 0x23293)
                    or not any(row[:2] == (0x226b5, 0xf032)
                        for row in self.writes)
                    or any(row[:2] == (pc, address) for row in self.reads)):
                raise NativeExecutionError("unsupported-startup-mmio-read", address)
            value = self.words[address]
            self.reads.append((pc, address, value))
            return value
        if (self.words is None or executing is not True
                or (address, pc) not in ((0xf032, 0x231bc), (0xf990, 0x231c1))
                or tuple(frames) not in ((0x231b3,), (0x13158, 0x231b3))
                or any(row[1] == address for row in self.reads)):
            raise NativeExecutionError("unsupported-startup-mmio-read", address)
        value = self.words[address]
        self.reads.append((pc, address, value))
        return value

    def write(self, address, value, pc, frames, executing):
        if address in (0x57, 0x58) and self.handles(address):
            if (executing is not True or (address, pc, value) != (0x57, 0x1469b, 1)
                    or type(value) is not int or tuple(frames) != (0x1a0bc, 0x14234)
                    or self.reads[-1:] != [(0x14698, 0x58, 0)]):
                raise NativeExecutionError("unexpected-scheduler-wake-control-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xfa4c and self.handles(address):
            pending = self._latch_pending
            old = self.words[address]
            if (pending is not None and executing is True and type(value) is int
                    and pc == pending[1] and tuple(frames) == pending[4]
                    and self.reads[-1:] == [(pending[0], address, old)]
                    and value == ((old & pending[2]) | pending[3])):
                self.writes.append((pc, address, value))
                self.words[address] = value
                self._latch_pending = None
                self._latch_last_frames = tuple(frames)
                return
            raise NativeExecutionError("unsupported-reset-final-latch-write", address)
        if address == 0xf990 and pc == 0x406df and self.clock_capture is not None:
            if (executing is not True or tuple(frames) not in _CODEC_CLOCK_FRAMES
                    or self.reads[-1:] != [(0x406d6, address, self.words[address])]
                    or type(value) is not int
                    or value != (self.words[address] & 0xfffe) | bool(self.clock_capture.cpu.read(0xe97d))):
                raise NativeExecutionError("unsupported-codec-clock-write", address)
            self.words[address] = value
            self.writes.append((pc, address, value))
            return
        if self.clock_capture is not None and address in (0xf80f, 0xfa52):
            if (executing is not True or type(value) is not int or not 0 <= value <= 0xffff
                    or self.clock_capture.start is None or tuple(frames) != (0x13158, 0x10ab8)
                    or pc != {0xf80f: 0x168bb, 0xfa52: 0x168c7}[address]
                    or any(row[1] == address for row in self.writes)):
                raise NativeExecutionError("unsupported-boot-config-output", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        clock_pair = next(((r, mask, bits) for r, (w, _, mask, bits) in _CLOCK_CONTROL.items()
                           if w == pc), None) if address == 0xf990 else None
        if clock_pair:
            read_pc, mask, bits = clock_pair
            if (self.words is None or executing is not True
                    or tuple(frames) != (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or self.reads[-1:] != [(read_pc, address, self.words[address])]
                    or any(row[:2] == (pc, address) for row in self.writes)
                    or type(value) is not int or value != ((self.words[address] & mask) | bits)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf811 and self.words is not None:
            if tuple(frames) == LATE_INNER:
                if (executing is not True or self.late_capture is None
                        or self.clock_capture.start is None or self.clock_capture.pending is not None
                        or (pc, value) != (0x24964, 0x7f) or type(value) is not int
                        or (0x24964, address, 0) not in self.writes):
                    raise NativeExecutionError("missing-or-invalid-late-clock-arm", address)
                self.late_capture.arm()
                self.writes.append((pc, address, value))
                return
            if (0xf933 not in self.words or executing is not True
                    or (pc, value) != (0x24964, 0)
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156,
                        0x13c83, 0x13c70, 0x2495c)
                    or not any(row == (0x10213, 0xfb9c, 0)
                        for row in self.writes)
                    or any(row[1] == address for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            if self.clock_capture is not None:
                self.clock_capture.arm()
            self.writes.append((pc, address, value))
            return
        if address == 0xfb9c and self.words is not None:
            if (0xf933 not in self.words or executing is not True
                    or (pc, value) != (0x10213, 0)
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or not any(row == (0x10210, 0xf81b, 1)
                        for row in self.writes)
                    or any(row[1] == address for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            return
        if address == 0xf81b and self.words is not None:
            if (0xf933 not in self.words or executing is not True
                    or pc != 0x10210
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or not any(row[:2] == (0x101ee, 0xf9c3)
                        for row in self.writes)
                    or any(row[:2] == (pc, address) for row in self.writes)
                    or type(value) is not int or not 0 <= value <= 0xffff):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            return
        if address == 0xf933 and self.words is not None:
            expected = ((0x101cd, 0x000f), (0x101d6, 0x00f0),
                        (0x101df, 0x0f00))
            reads = [row for row in self.reads if row[1] == 0xf933]
            writes = [row for row in self.writes if row[1] == 0xf933]
            index = len(writes)
            if (0xf933 not in self.words or executing is not True
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or index >= len(expected) or len(reads) != index + 1
                    or pc != expected[index][0]
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or (value ^ self.words[address]) & ~expected[index][1]):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf800 and self.words is not None:
            if 0xf800 not in self.words or type(value) is not int:
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            first = (pc == 0x10136
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800)]
                and not any(row[1] == 0xf800 for row in self.writes)
                and value == ((self.words[address] & 0xf0ff) | 0x0900))
            second = (pc == 0x101be
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800), (0x101bb, 0xf800)]
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800)]
                and value == (self.words[address] | 0x000f))
            third = (pc == 0x101c7
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800), (0x101bb, 0xf800),
                        (0x101c0, 0xf800)]
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800), (0x101be, 0xf800)]
                and (value ^ self.words[address]) & 0xff0f == 0)
            fourth = (pc == 0x101e8
                and [row[:2] for row in self.reads if row[1] == 0xf800]
                    == [(0x10130, 0xf800), (0x101bb, 0xf800),
                        (0x101c0, 0xf800), (0x101e1, 0xf800)]
                and [row[:2] for row in self.writes if row[1] == 0xf800]
                    == [(0x10136, 0xf800), (0x101be, 0xf800),
                        (0x101c7, 0xf800)]
                and (value ^ self.words[address]) & 0x0fff == 0)
            if (0xf800 not in self.words or executing is not True
                    or type(value) is not int
                    or not 0 <= value <= 0xffff
                    or tuple(frames) != ((0x13158, 0x1364c, 0x10156, 0x10125)
                        if first else (0x13158, 0x1364c, 0x10156))
                    or not (first or second or third or fourth)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf9c3 and self.words is not None:
            if 0xf9c3 not in self.words:
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            first = (pc == 0x10191
                and [row[:2] for row in self.reads if row[1] == 0xf9c3]
                    == [(0x1018d, 0xf9c3)]
                and not any(row[1] == 0xf9c3 for row in self.writes)
                and value == (self.words[address] | 0x039c))
            second = (pc == 0x101b7
                and [row[:2] for row in self.reads if row[1] == 0xf9c3]
                    == [(0x1018d, 0xf9c3), (0x101b4, 0xf9c3)]
                and [row[:2] for row in self.writes if row[1] == 0xf9c3]
                    == [(0x10191, 0xf9c3)]
                and value == (self.words[address] | 0x0002))
            third = (pc == 0x101ee
                and [row[:2] for row in self.reads if row[1] == 0xf9c3]
                    == [(0x1018d, 0xf9c3), (0x101b4, 0xf9c3),
                        (0x101ea, 0xf9c3)]
                and [row[:2] for row in self.writes if row[1] == 0xf9c3]
                    == [(0x10191, 0xf9c3), (0x101b7, 0xf9c3)]
                and value == (self.words[address] | 0x1000))
            if (0xf9c3 not in self.words or executing is not True
                    or tuple(frames) != (0x13158, 0x1364c, 0x10156)
                    or type(value) is not int
                    or not (first or second or third)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf9b4 and self.words is not None:
            if (0xf9b4 not in self.words or executing is not True
                    or pc != 0x23718
                    or tuple(frames) != (0x13158, 0x236d6)
                    or not any(row[:2] == (0x23715, 0xf9b4)
                        for row in self.reads)
                    or any(row[:2] == (pc, address) for row in self.writes)
                    or type(value) is not int
                    or value != (self.words[address] | 0x0006)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf87d and self.words is not None:
            if (executing is not True or pc != 0x2370e
                    or tuple(frames) != (0x13158, 0x236d6)
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or any(row[:2] == (pc, address) for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            return
        if address == 0xf032 and pc == 0x2338f:
            if (self.words is None or executing is not True
                    or tuple(frames) != (0x13158, 0x23293)
                    or not any(row[:2] == (0x2338c, 0xf032)
                        for row in self.reads)
                    or any(row[:2] == (pc, address) for row in self.writes)
                    or type(value) is not int
                    or value != (self.words[address] | 0x0008)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        if address == 0xf8f0:
            if (executing is not True or (pc, value) != (0x131dc, 0x84)
                    or tuple(frames) not in ((), (0x13158,))
                    or any(row[1] == 0xf8f0 for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            return
        if (self.words is not None and address == 0xf032 and pc == 0x226b5):
            if (executing is not True or type(value) is not int or value != 0
                    or tuple(frames[-1:]) != (0x13158,)
                    or any(row[0] == pc for row in self.writes)):
                raise NativeExecutionError("unsupported-startup-mmio-write", address)
            self.writes.append((pc, address, value))
            self.words[address] = value
            return
        expected = ((0xf032, 0x231bf, 0x0008), (0xf990, 0x231c4, 0x0002))
        match = next((row for row in expected if row[:2] == (address, pc)), None)
        if (self.words is None or executing is not True or match is None
                or tuple(frames) not in ((0x231b3,), (0x13158, 0x231b3))
                or not any(row[1] == address for row in self.reads)
                or any(row[1] == address and row[0] != 0x226b5
                    for row in self.writes)
                or type(value) is not int
                or value != (self.words[address] | match[2])):
            raise NativeExecutionError("unsupported-startup-mmio-write", address)
        self.writes.append((pc, address, value))
        self.words[address] = value

    def checkpoint(self):
        return (None if self.words is None else dict(self.words),
            len(self.reads), len(self.writes), None if self.clock_capture is None else
            (self.clock_capture.start, self.clock_capture.pending), None if self.late_capture is None else
            (self.late_capture.start, self.late_capture.pending),
            self._latch_pending, self._latch_last_frames)

    def restore(self, checkpoint):
        self.words = None if checkpoint[0] is None else dict(checkpoint[0])
        del self.reads[checkpoint[1]:]
        del self.writes[checkpoint[2]:]
        if checkpoint[3] is not None:
            self.clock_capture.start, self.clock_capture.pending = checkpoint[3]
        if checkpoint[4] is not None:
            self.late_capture.start, self.late_capture.pending = checkpoint[4]
        self._latch_pending, self._latch_last_frames = checkpoint[5:7]

    def to_report(self):
        return {"kind": "SYNTHETIC_STARTUP_MMIO_SHADOW",
            "label": self.label, "reads": list(self.reads),
            "writes": list(self.writes),
            "currentWords": None if self.words is None else
                {f"{address:04x}": word for address, word in sorted(self.words.items())},
            "virtualClockCapture": None if self.clock_capture is None else {
                "observations": self.clock_capture.observations, "armedAtUs": self.clock_capture.start},
            "lateCapture": None if self.late_capture is None else {
                "observations": self.late_capture.observations, "armedAtUs": self.late_capture.start},
            "hardwareEffects": False}
