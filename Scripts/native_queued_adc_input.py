"""Synthetic MMIO for queued source 4 and the inline source-6 followup."""

from native_xap_execution import NativeExecutionError


class NativeQueuedADCInput:
    """One bounded sample, as register state only; never returns from ROM or sends messages."""

    _QUEUED_GATE = 0xf99a
    _READ_FRAMES = {
        (0xfa1e, 0x21155): 0x21151, (0xfa1e, 0x2115c): 0x21158,
        (0xfa1e, 0x212b6): 0x2127a, (0xfa1e, 0x212e1): 0x2127a,
        (0xf80c, 0x211a8): 0x211a3, (0xf80c, 0x211cf): 0x211c3,
        (0xf80c, 0x2116a): 0x2115f,
        (0xf99a, 0x3f827): 0x3f7d2, (0xf99a, 0x3f84d): 0x3f7d2,
    }
    _STATUS_IDLE = (0x21295, 0x2129f, 0x212aa)
    _STATUS_RISING = (0x212bb, 0x212c5, 0x212d0)
    _STATUS_FALLING = (0x212e8, 0x212f3, 0x212ff, 0x2130b)
    _WRITE_RULES = {
        (0xfa1e, 0x211a7): (0x211a3, 0, 0, True),
        (0xfa1e, 0x211e9): (0x211c3, 0, 0x0038, True),
        (0xfa1e, 0x212b9): (0x2127a, 0x0038, 0x00b8, True),
        (0xfa1e, 0x212e4): (0x2127a, 0x00b8, 0x0038, True),
        (0xfa1e, 0x2130d): (0x2127a, 0x0038, 0, True),
        (0xfa1e, 0x21166): (0x2115f, 0, 0, True),
        (0xf80c, 0x211ab): (0x211a3, 8, 0, False),
        (0xf80c, 0x211d2): (0x211c3, 0, 8, False),
        (0xf80c, 0x2116d): (0x2115f, 8, 0, False),
        (0xf99a, 0x3f82b): (0x3f7d2, 0, 0x0400, False),
        (0xf99a, 0x3f859): (0x3f7d2, 0x0400, 0, False),
    }

    # Source 6 selects converter 2 inside AdcRequest, without the source-4
    # scheduler, standalone reset or F99A gate.
    _INLINE_ROOT = (0x4ee6a, 0x309f2, 0x3f7d2)
    _INLINE_READS = {
        (0xf3b1, 0x21155): 0x21151, (0xf3b1, 0x2115c): 0x21158,
        (0xf3aa, 0x211d8): 0x211c3, (0xf3aa, 0x21173): 0x2115f,
        (0xf3b1, 0x212b6): 0x2127a, (0xf3b1, 0x212e1): 0x2127a,
    }
    _INLINE_WRITES = {
        (0xf3aa, 0x211dc): (0x211c3, 0, 0x1000, True),
        (0xf3b1, 0x211e9): (0x211c3, 0, 0x0039, True),
        (0xf3b1, 0x212b9): (0x2127a, 0x0039, 0x00b9, True),
        (0xf3b1, 0x212e4): (0x2127a, 0x00b9, 0x0039, True),
        (0xf3b1, 0x2130d): (0x2127a, 0x0039, 0, True),
        (0xf3b1, 0x21166): (0x2115f, 0, 0, True),
        (0xf3aa, 0x21177): (0x2115f, 0x1000, 0, True),
    }

    def __init__(self, raw_sample, label, *, rise_ticks, fall_ticks, f80c, f99a,
                 control_address=0xfa1e, inline_control=0x0039):
        if (type(raw_sample) is not int or not 0 <= raw_sample <= 1023
                or type(label) is not str or not label.strip() or len(label) > 256
                or any(type(v) is not int or not 1 <= v <= 10 for v in (rise_ticks, fall_ticks))
                or any(type(v) is not int or not 0 <= v <= 65535 for v in (f80c, f99a))
                or f99a & 0x0400 or type(control_address) is not int or control_address not in (0xfa1e, 0xf3b1)
                or type(inline_control) is not int or not 0 <= inline_control <= 0xffff
                or inline_control & 0x80):
            raise ValueError("queued ADC requires explicit synthetic sample, timing and idle latches")
        self.raw_sample, self.label, self.control_address = raw_sample, label, control_address
        self.rise_ticks, self.fall_ticks = rise_ticks, fall_ticks
        self.status_address = control_address + 2
        if control_address == 0xf3b1:
            self.latches = {0xf3b1: 0, 0xf3aa: 0}
            self._reads = self._INLINE_READS
            self._writes = {**self._INLINE_WRITES,
                (0xf3b1, 0x211e9): (0x211c3, 0, inline_control, True),
                (0xf3b1, 0x212b9): (0x2127a, inline_control, inline_control | 0x80, True),
                (0xf3b1, 0x212e4): (0x2127a, inline_control | 0x80, inline_control, True),
                (0xf3b1, 0x2130d): (0x2127a, inline_control, 0, True)}
        else:
            self.latches = {0xfa1e: 0, 0xf80c: f80c, 0xf99a: f99a}
            self._reads, self._writes = self._READ_FRAMES, self._WRITE_RULES
        self.phase, self.edge_tick = "idle", None
        self.accesses = []

    def handles(self, address):
        return address == self.status_address or address in self.latches

    def _guard(self, address, frames, executing, counter, frame):
        if self.control_address == 0xf3b1:
            if frame in (0x21151, 0x21158):
                suffix = (0x1fc5d if self.phase == "complete" else 0x1fc70, frame)
            elif frame == 0x211c3:
                suffix = (0x2127a, frame)
            else:
                suffix = (frame,)
            valid = tuple(frames) == self._INLINE_ROOT + suffix
        else:
            valid = len(frames) == 1 if frame == 0x211a3 else tuple(frames[:2]) == (0x1f7f7, 0x3f7d2)
        if (executing is not True or frame is None or not frames or frames[-1] != frame or not valid
                or type(counter) is not int or not 0 <= counter <= 0xffffffff
                or len(self.accesses) >= 256):
            raise NativeExecutionError("unsupported-queued-adc-access", address)

    def _elapsed(self, counter):
        return (counter - self.edge_tick) & 0xffffffff

    def read(self, address, pc, frames, executing, counter):
        frame = self._reads.get((address, pc))
        if address == self.status_address and pc in (*self._STATUS_IDLE, *self._STATUS_RISING, *self._STATUS_FALLING):
            frame = 0x2127a
        self._guard(address, frames, executing, counter, frame)
        if address != self.status_address:
            value = self.latches[address]
        elif pc in self._STATUS_IDLE and self.phase == "idle":
            value = 0
        elif pc in self._STATUS_RISING and self.phase == "rising":
            value = 0x0010 if self._elapsed(counter) >= self.rise_ticks else 0
        elif pc in self._STATUS_FALLING and self.phase == "falling":
            value = (0x0010 if self._elapsed(counter) < self.fall_ticks
                     else (self.raw_sample << 6) | 0x0020)
        else:
            raise NativeExecutionError("queued-adc-status-phase-mismatch", address)
        self.accesses.append(("read", pc, address, value, counter))
        return value

    def write(self, address, value, pc, frames, executing, counter):
        frame, previous, next_word, exact = self._writes.get((address, pc), (None, 0, 0, False))
        self._guard(address, frames, executing, counter, frame)
        latch = self.latches[address]
        expected = next_word if exact else (latch & ~previous) | next_word
        if type(value) is not int or value != expected or (exact and latch != previous):
            detail = ("queued-adc-control-mismatch" if type(value) is not int else
                      f"queued-adc-control-mismatch-expected-{expected:04x}-got-{value:04x}-pc-{pc:x}")
            raise NativeExecutionError(detail, address)
        if pc == 0x212b9:
            powered = (self.latches[0xf3aa] & 0x1000 if self.control_address == 0xf3b1
                       else self.latches[0xf80c] & 8 and self.latches[self._QUEUED_GATE] & 0x0400)
            if self.phase != "idle" or not powered:
                raise NativeExecutionError("queued-adc-start-while-not-idle-or-powered", address)
            self.phase, self.edge_tick = "rising", counter
        elif pc == 0x212e4:
            if self.phase != "rising" or self._elapsed(counter) < self.rise_ticks:
                raise NativeExecutionError("queued-adc-stop-before-busy", address)
            self.phase, self.edge_tick = "falling", counter
        elif pc == 0x2130d:
            if self.phase != "falling" or self._elapsed(counter) < self.fall_ticks:
                raise NativeExecutionError("queued-adc-reset-before-ready", address)
            self.phase = "complete"
        self.latches[address] = value
        self.accesses.append(("write", pc, address, value, counter))
