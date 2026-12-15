"""Explicit, unverified EFED input for the original native DSP-ready initializer."""
from native_xap_execution import NativeExecutionError


class NativeDSPReadinessInput:
    def __init__(self, efed, label):
        if type(efed) is not int or not 0 <= efed <= 0xffff:
            raise ValueError("DSP readiness input requires an exact uint16 EFED word")
        if (type(label) is not str or not 1 <= len(label) <= 128 or not label.strip()
                or any(not 32 <= ord(character) <= 126 for character in label)):
            raise ValueError("DSP readiness input requires a printable fixture label")
        self.efed, self.label = efed, label

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_DSP_READINESS_WORD",
            "initialEFED": self.efed, "label": self.label,
            "hardwareResetValueVerified": False, "hardwareIRQDelivered": False}


class NativeDSPReadinessWord:
    # 224a2 is the original BootSetPreservedWord checksum loop reading the
    # same retained EFED cell; it does not synthesize DSP readiness.
    READ_PCS = frozenset((0x14e7a, 0x14e7d, 0x224a2, 0x2420e, 0x24219, 0x24260, 0x4559b))
    WRITE_PCS = frozenset((0x14e81, 0x2421d, 0x24264, 0x4559f))

    def __init__(self, input):
        if type(input) is not NativeDSPReadinessInput:
            raise ValueError("DSP readiness word requires validated explicit input")
        self.input, self.word, self.accesses = input, input.efed, []

    def handles(self, address):
        return address == 0xefed

    def read(self, address, pc, executing):
        if address != 0xefed or executing is not True or pc not in self.READ_PCS:
            raise NativeExecutionError("dsp-readiness-read-outside-original-instruction", address)
        if len(self.accesses) >= 64:
            raise NativeExecutionError("dsp-readiness-access-budget", address)
        self.accesses.append(("read", pc, self.word))
        return self.word

    def write(self, address, value, pc, executing):
        if address != 0xefed or executing is not True or pc not in self.WRITE_PCS:
            raise NativeExecutionError("dsp-readiness-write-outside-original-instruction", address)
        if type(value) is not int or not 0 <= value <= 0xffff:
            raise ValueError("DSP readiness write requires exact uint16")
        if len(self.accesses) >= 64:
            raise NativeExecutionError("dsp-readiness-access-budget", address)
        self.word = value
        self.accesses.append(("write", pc, value))

    def checkpoint(self):
        return self.word, len(self.accesses)

    def restore(self, state):
        self.word, count = state
        del self.accesses[count:]

    def snapshot(self):
        return {"input": self.input.to_report(), "currentEFED": self.word,
            "accesses": [{"operation": operation, "pcWord": pc, "value": value}
                for operation, pc, value in self.accesses]}
