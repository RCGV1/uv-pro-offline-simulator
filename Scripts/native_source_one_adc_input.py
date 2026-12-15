"""One opt-in source-1 (0x8002) conversion on the SDK reference board."""

from native_queued_adc_input import NativeQueuedADCInput
from native_xap_execution import NativeExecutionError


def _selected(word):
    # 3f6c6 with AL=1 keeps the even bits. Odd bits survive only if
    # the following bit was also set. F99F uses just its low ten bits.
    return (word & 0x5555) | (word & (word >> 1) & 0xaaaa)


class NativeSourceOneADCInput(NativeQueuedADCInput):
    """Explicit idle latches, with the original ROM responsible for every write."""

    _QUEUED_GATE = 0xf997
    _ROOT = (0x1f7f7, 0x3f7d2)

    def __init__(self, raw_sample, label, *, rise_ticks, fall_ticks, f80c, f99f, f027, f1af, f430, f997):
        super().__init__(raw_sample, label, rise_ticks=rise_ticks, fall_ticks=fall_ticks,
                         f80c=f80c, f99a=0)
        if (any(type(v) is not int or not 0 <= v <= 0xffff for v in (f99f, f027, f1af, f430, f997))
                or f997 & 0x400 or f80c & 8):
            raise ValueError("source 1 requires explicit idle analog latches")
        self.latches = {0xfa1e: 0, 0xf80c: f80c, 0xf99f: f99f, 0xf027: f027,
                        0xf1af: f1af, 0xf430: f430, 0xf997: f997}
        self._initial = self.latches.copy()
        self._reads, self._writes = {}, {}
        self._order = []
        self._index = 0

        # Encode the observed latch operations, independently of the variable
        # number of status polls. The superclass checks each old/new word.
        state = self.latches.copy()

        def access(suffix, address, *operations):
            frames = self._ROOT + suffix
            for op in operations:
                if isinstance(op, tuple):
                    pc, value = op
                    self._writes[address, pc] = (frames[-1], state[address], value, True)
                    state[address] = value
                else:
                    pc = op
                    self._reads[address, pc] = frames[-1]
                self._order.append((address, pc, frames))

        setup, restore = (0x3f6c6,), (0x3f769,)
        access((0x1fc70, 0x21151), 0xfa1e, 0x21155)
        access((0x1fc70, 0x21158), 0xfa1e, 0x2115c)
        access(setup, 0xf99f, 0x3f6d7, 0x3f6de, (0x3f6f0, (f99f & 0xfc00) | _selected(f99f & 0x3ff)))
        access(setup, 0xf027, 0x3f6f2, 0x3f6f5, 0x3f70e,
               (0x3f716, (f027 & 0xff00) | (_selected(f027) & 0xff)), 0x3f718, (0x3f71f, _selected(f027)))
        access(setup, 0xf1af, 0x3f721, 0x3f724, 0x3f73d,
               (0x3f745, (f1af & 0xff00) | (_selected(f1af) & 0xff)), 0x3f747, (0x3f74e, _selected(f1af)))
        access(setup, 0xf430, 0x3f750, 0x3f75a, (0x3f766, f430 & ~0x2000))
        access((), 0xf997, 0x3f806, (0x3f80a, f997 | 0x400))
        access((0x2127a, 0x211c3), 0xf80c, 0x211cf, (0x211d2, f80c | 8))
        access((0x2127a, 0x211c3), 0xfa1e, (0x211e9, 0x3d))
        access((0x2127a,), 0xfa1e, 0x212b6, (0x212b9, 0xbd), 0x212e1, (0x212e4, 0x3d), (0x2130d, 0))
        access((0x2115f,), 0xfa1e, (0x21166, 0))
        access((0x2115f,), 0xf80c, 0x2116a, (0x2116d, f80c))
        access((0x1fc5d, 0x21151), 0xfa1e, 0x21155)
        access((0x1fc5d, 0x21158), 0xfa1e, 0x2115c)
        access(restore, 0xf99f, 0x3f76b, (0x3f771, f99f))
        access(restore, 0xf027, 0x3f773, (0x3f77c, (_selected(f027) & 0xff00) | (f027 & 0xff)),
               0x3f77e, (0x3f786, f027))
        access(restore, 0xf1af, 0x3f788, (0x3f792, (_selected(f1af) & 0xff00) | (f1af & 0xff)),
               0x3f794, (0x3f79b, f1af))
        access(restore, 0xf430, 0x3f79d, (0x3f7a7, f430))
        access((), 0xf997, 0x3f871, (0x3f875, f997))

    @property
    def restored(self):
        return self._index == len(self._order) and self.phase == "complete" and self.latches == self._initial

    def _check(self, address, pc, frames):
        if self._index < len(self._order):
            expected = self._order[self._index]
            if address == self.status_address:
                if expected[1] in (0x212b6, 0x212e1, 0x2130d) and tuple(frames) == self._ROOT + (0x2127a,):
                    return
            elif (address, pc, tuple(frames)) == expected:
                return
        raise NativeExecutionError("unexpected-source-one-adc-access", address)

    def read(self, address, pc, frames, executing, counter):
        self._check(address, pc, frames)
        value = super().read(address, pc, frames, executing, counter)
        if address != self.status_address:
            self._index += 1
        return value

    def write(self, address, value, pc, frames, executing, counter):
        self._check(address, pc, frames)
        super().write(address, value, pc, frames, executing, counter)
        self._index += 1
