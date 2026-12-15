"""Explicit, time-indexed observations for the reset ROM's F819:F81A handshake."""
from native_xap_execution import NativeExecutionError


_OUTER = (0x13158, 0x1364c, 0x10156, 0x13c83)
_INNER = _OUTER + (0x13c70, 0x2495c)
LATE_INNER = (0x13158, 0x1363f, 0x13f55, 0x13cfe, 0x13c70, 0x2495c)
LATE_POLL = (0x13158, 0x1363f, 0x13f55, 0x13ee4)
_PAIRS = {0x2496e: (0x24971, _INNER), 0x2497c: (0x2497f, _INNER),
          0x13c91: (0x13c94, _OUTER), 0x13c9f: (0x13ca2, _OUTER),
          0x13ca7: (0x13ca9, _OUTER)}


class NativeBootClockCapture:
    def __init__(self, cpu, observations, *, late=False):
        if (type(observations) is not tuple or not 1 <= len(observations) <= 16
                or any(type(row) is not tuple or len(row) != 2
                       or any(type(x) is not int or not 0 <= x <= 0xffffffff for x in row)
                       for row in observations)
                or observations[0][0] != 0 or any(a[0] >= b[0] for a, b in zip(observations, observations[1:]))
                or cpu.clock_random_input is None):
            raise ValueError("supply a native clock and increasing (elapsed us, uint32 observation) pairs starting at zero")
        self.cpu, self.observations = cpu, observations
        self.pairs = ({0x2496e: (0x24971, LATE_INNER), 0x2497c: (0x2497f, LATE_INNER),
                       0x13ee9: (0x13eec, LATE_POLL), 0x13ef9: (0x13efc, LATE_POLL)}
                      if late else _PAIRS)
        self.start = self.pending = None

    def now(self):
        return self.cpu.clock_random_input.time_us(self.cpu.steps)

    def arm(self):
        if self.start is not None:
            raise NativeExecutionError("boot-capture-already-armed", 0xf811)
        self.start = self.now()

    def read(self, address, pc, frames, executing):
        if executing is not True or self.start is None:
            raise NativeExecutionError("unarmed-boot-capture", address)
        if address == 0xf81a and pc in self.pairs and tuple(frames) == self.pairs[pc][1] and self.pending is None:
            elapsed = self.now() - self.start
            if elapsed < 0:
                raise NativeExecutionError("boot-capture-clock-reversed", address)
            word = next(v for t, v in reversed(self.observations) if t <= elapsed)
            self.pending = (self.pairs[pc][0], tuple(frames), word >> 16)
            return word & 0xffff
        if address == 0xf819 and self.pending is not None and (pc, tuple(frames)) == self.pending[:2]:
            high = self.pending[2]
            self.pending = None
            return high
        raise NativeExecutionError("unpaired-boot-capture-read", address)
