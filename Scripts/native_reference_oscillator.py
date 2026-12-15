"""Offline oscillator registers for the SDK 19.9 clock initializer at 23293."""
from native_xap_execution import NativeExecutionError


# Only latches owned by this clock routine. F80C and F99E belong to the
# existing DSP and PSU models, including when the clock code changes a bit.
_READ = {
    0xfa1a: (0x232a1, 0x232a9, 0x232b5, 0x232c0, 0x232e7),
    0xfa18: (0x232cc, 0x232d9), 0xf99b: (0x232f6,), 0xfff4: (0x24774,),
    0xf995: (0x13814, 0x13aa7), 0xfa15: (0x248e3, 0x2484b),
    0xfa14: (0x2483f,), 0xfa11: (0x24842,), 0xfa10: (0x24844,),
    0xf990: (0x13aad, 0x13ab7, 0x13aca, 0x13b12),
    0xf994: (0x136f5, 0x13a11, 0x13714), 0xf991: (0x13a0b,),
    0xf992: (0x13a0e, 0x137ba), 0xfa27: (0x13aea, 0x13aff),
    0xf999: (0x23377,), 0xfa26: (0x13722,), 0xf032: (0x2338c,),
    0xf993: (0x23391,),
}
_WRITE = {
    0xfa1a: (0x232a7, 0x232b3, 0x232be, 0x232ca, 0x232f4),
    0xfa18: (0x232d7, 0x232e5), 0xf99b: (0x23301,), 0xfff4: (0x24770,),
    0xf995: (0x13820, 0x13aab), 0xfa13: (0x248c7,), 0xfa12: (0x248c9,),
    0xfa15: (0x248d7,), 0xf990: (0x13ab1, 0x13abb, 0x13acd, 0x13b16),
    0xf994: (0x136fe, 0x24785, 0x1371e), 0xf992: (0x24784, 0x137be),
    0xf993: (0x24786,), 0xf991: (0x24787,), 0xf999: (0x2337e,),
    0xf032: (0x2338f,),
}
_ADDRESSES = _READ.keys() | _WRITE.keys()


class NativeReferenceOscillator:
    def __init__(self, window):
        if (type(window) is not tuple or len(window) != 2
                or any(type(tap) is not int for tap in window) or not 0 <= window[0] <= window[1] <= 15):
            raise ValueError("virtual oscillator requires two ordered four-bit trim thresholds")
        self.window = window
        # Synthetic register samples, not returned frequency or PLL-lock evidence.
        self.words = {0xfa1a: 0xa000, 0xfa18: 0x4800, 0xf99b: 0x0200, 0xf995: 0x5234,
                      0xfa14: 0, 0xfa11: 0x1234, 0xfa10: 0x5678, 0xf990: 2,
                      0xf994: 0x35, 0xf991: 0, 0xf992: 0x1234, 0xf999: 0,
                      0xfa26: 1, 0xf032: 0}
        self.taps = []

    def handles(self, cpu, address):
        if address == 0xf995 and cpu.audio_control_registers is not None and cpu.audio_control_registers.handles(address):
            return False
        return address in _ADDRESSES and cpu._executing and cpu.frame_entry_words[:1] == [0x23293]

    def read(self, pc, address):
        if pc not in _READ.get(address, ()):
            raise NativeExecutionError("unsupported-oscillator-read", address)
        if address == 0xfa27:
            if not self.taps:
                raise NativeExecutionError("oscillator-feedback-before-trim", address)
            tap = self.words[0xf992] & 15
            lo, hi = self.window
            return (8 if tap < lo else 0) | (4 if tap >= hi else 0)
        if address not in self.words:
            raise NativeExecutionError("uninitialized-clock-register", address)
        return self.words[address]

    def write(self, pc, address, value):
        if pc not in _WRITE.get(address, ()) or type(value) is not int or not 0 <= value <= 0xffff:
            raise NativeExecutionError("unsupported-oscillator-write", address)
        if pc == 0x137be:
            if len(self.taps) >= 17:
                raise NativeExecutionError("oscillator-trim-budget", address)
            self.taps.append(value & 15)
        self.words[address] = value
