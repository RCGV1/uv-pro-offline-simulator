"""Offline F23F measurements gated by the stock F231 strobe and delay."""
from native_xap_execution import NativeExecutionError


class NativeRXMetric:
    # The same peripheral is strobed by five original loops. Values come
    # from programmed hardware fields, never from the requesting instruction.
    PULSES = ((0x207cf, 0x207d2, 0x207d7), (0x20840, 0x20843, 0x20848),
              (0x2089b, 0x2089e, 0x208a3), (0x208f0, 0x208f3, 0x208f8),
              (0x20956, 0x20959, 0x2095e))
    RISE = {a: b for a, b, _ in PULSES}
    FALL = {b: r for _, b, r in PULSES}
    READ = frozenset(r for _, _, r in PULSES)

    def __init__(self, rx):
        self.rx = rx
        self.surfaces = self.pending = None
        self.samples = []
        self.commits = []

    def bind(self, surfaces):
        # A compact synthetic response surface: one contribution from each
        # programmed axis. Their sum must fit in a single hardware word.
        if (self.surfaces is not None or self.rx._tap is not None or type(surfaces) is not dict
                or not 1 <= len(surfaces) <= 8):
            raise ValueError("bind metric response surfaces before calibration")
        for mode, axes in surfaces.items():
            if (type(mode) is not int or not 0 <= mode <= 65535 or type(axes) is not tuple
                    or len(axes) != 4 or any(type(row) is not tuple or len(row) != n or
                        any(type(v) is not int or not 0 <= v <= 65535 for v in row)
                        for row, n in zip(axes, (64, 64, 64, 32))) or sum(map(max, axes)) > 65535):
                raise ValueError("metric surfaces need bounded gain, low, high and trim rows")
        self.surfaces = dict(surfaces)

    def _setting(self):
        word = self.rx._value
        pair = word(0xf00a)
        return (word(0xf0f7), word(0xf000), pair & 63, pair >> 8 & 63, word(0xf00d) & 31)

    def edge(self, pc, old, value):
        if pc in self.RISE:
            if self.pending is not None or old & 0x300 or value != (old | 0x300):
                raise NativeExecutionError("invalid-RX-metric-rising-edge", 0xf231)
            self.pending = (self.RISE[pc], self._setting())
        else:
            setting = self._setting()
            if self.pending != (pc, setting) or old & 0x300 != 0x300 or value != (old & ~0x300):
                raise NativeExecutionError("invalid-RX-metric-falling-edge", 0xf231)
            self.pending = (self.FALL[pc], setting)

    def read(self, pc):
        setting = self._setting()
        if (self.pending != (pc, setting) or self.rx._value(0xf231) & 0x300 or
                self.rx.cpu.instruction_words[-2:] != [0x1c639, pc]):
            raise NativeExecutionError("unstrobed-or-unsettled-RX-metric", 0xf23f)
        mode, *indices = setting
        axes = (self.surfaces or {}).get(mode)
        if axes is None or indices[0] >= len(axes[0]):
            raise NativeExecutionError("missing-RX-metric-observation", 0xf23f)
        if len(self.samples) >= 2048:
            raise NativeExecutionError("RX-metric-sample-limit", 0xf23f)
        value = sum(axis[i] for axis, i in zip(axes, indices))
        self.samples.append((pc, setting, value))
        self.pending = None
        return value

    def report(self):
        return {"reads": {hex(pc): sum(p == pc for p, _, _ in self.samples) for pc in sorted(self.READ)},
                "trimWrites": [(hex(pc), value) for pc, value in self.commits]}
