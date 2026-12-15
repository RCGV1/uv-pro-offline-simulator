"""Reference SDK19.9 native DSP-event gate word, not a hardware event bridge."""

from native_xap_execution import NativeExecutionError


class NativeDSPEventGate:
    ADDRESS = 0xDE89
    READ_PCS = frozenset((0x10B55, 0x10B86, 0x10BA5, 0x10DCE, 0x10E0A))
    WRITE_VALUES = {0x10B42: 0, 0x10DDB: 1}
    MAX_ACCESSES = 128

    def __init__(self):
        self.word = None
        self.accesses = []

    def handles(self, address):
        return address == self.ADDRESS

    def read(self, address, pc, executing):
        if (address != self.ADDRESS or executing is not True
                or pc not in self.READ_PCS):
            raise NativeExecutionError("dsp-event-gate-read-outside-original-instruction", address)
        if self.word is None:
            raise NativeExecutionError("uninitialized-dsp-event-gate", address)
        self._record("read", pc, self.word)
        return self.word

    def write(self, address, value, pc, executing):
        if (address != self.ADDRESS or executing is not True
                or self.WRITE_VALUES.get(pc) != value):
            raise NativeExecutionError("dsp-event-gate-write-outside-original-instruction", address)
        self._record("write", pc, value)
        self.word = value

    def _record(self, operation, pc, value):
        if len(self.accesses) >= self.MAX_ACCESSES:
            raise NativeExecutionError("dsp-event-gate-access-budget", self.ADDRESS)
        self.accesses.append((operation, pc, value))

    def checkpoint(self):
        return self.word, len(self.accesses)

    def restore(self, state):
        self.word, count = state
        del self.accesses[count:]

    def snapshot(self):
        return {"word": self.word,
            "accesses": [{"operation": operation, "pcWord": pc, "value": value}
                for operation, pc, value in self.accesses],
            "physicalRegisterMappingVerified": False,
            "hardwareIRQDelivered": False, "dspMessageDelivered": False}
