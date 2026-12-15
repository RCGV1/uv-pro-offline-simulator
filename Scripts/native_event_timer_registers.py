"""Scoped original XAP timer stores; no timer clock or interrupt delivery."""

from native_xap_execution import NativeExecutionError


_INITIALIZER = ((0x146e2, 0x0002, 0), (0x146e3, 0xf813, 0),
    (0x146e5, 0xf814, 0), (0x146eb, 0xf815, 1), (0x146ee, 0x0002, 1))
_ADDRESSES = frozenset((0x0002, 0x0009, 0x000a, 0xf813, 0xf814, 0xf815))


class NativeEventTimerRegisters:
    MAX_ARMS = 4096

    def __init__(self):
        self.control = None
        self._init_cursor = 0
        self._arm_phase = 0
        self._high = None
        self._low = None
        self._deadlines = []

    @property
    def initialized(self):
        return self._init_cursor == len(_INITIALIZER)

    def handles(self, address):
        return type(address) is int and address in _ADDRESSES

    def _access(self, address, pc, executing):
        if not self.handles(address) or type(pc) is not int or executing is not True:
            raise NativeExecutionError("timer-register-outside-original-instruction", address)

    def read(self, address, pc, executing):
        self._access(address, pc, executing)
        if (address != 0x0002 or not self.initialized
                or (pc, self._arm_phase) not in ((0x146f5, 0), (0x146fe, 3))):
            raise NativeExecutionError("timer-control-read-before-original-initialization-or-arm", address)
        return self.control

    def write(self, address, value, pc, executing):
        self._access(address, pc, executing)
        if type(value) is not int or not 0 <= value <= 0xffff:
            raise ValueError("timer register write requires exact uint16")
        if (pc, address, value) == (0x226c1, 0x0002, 0) and self._init_cursor == 0:
            self.control = 0
            return
        if not self.initialized:
            if (pc, address, value) != _INITIALIZER[self._init_cursor]:
                raise NativeExecutionError("timer-original-initializer-out-of-sequence", address)
            self._init_cursor += 1
            if address == 0x0002:
                self.control = value
            return
        if (pc, address, self._arm_phase) == (0x146f7, 0x0002, 0):
            if value != self.control & ~2:
                raise NativeExecutionError("timer-compare-disable-mismatch", address)
            self.control = value
            self._arm_phase = 1
        elif (pc, address, self._arm_phase) == (0x146fa, 0x0009, 1):
            self._high = value
            self._arm_phase = 2
        elif (pc, address, self._arm_phase) == (0x146fb, 0x000a, 2):
            self._low = value
            self._arm_phase = 3
        elif (pc, address, self._arm_phase) == (0x14700, 0x0002, 3):
            if value != self.control | 2:
                raise NativeExecutionError("timer-compare-enable-mismatch", address)
            if len(self._deadlines) >= self.MAX_ARMS:
                raise NativeExecutionError("timer-arm-log-limit", address)
            self.control = value
            self._deadlines.append((self._high << 16) | self._low)
            self._arm_phase = 0
            self._high = self._low = None
        else:
            raise NativeExecutionError("timer-register-write-outside-original-sequence", address)

    def checkpoint(self):
        return (self.control, self._init_cursor, self._arm_phase,
            self._high, self._low, len(self._deadlines))

    def restore(self, checkpoint):
        (self.control, self._init_cursor, self._arm_phase,
            self._high, self._low, count) = checkpoint
        del self._deadlines[count:]

    def snapshot(self):
        return {"initializedByOriginalCode": self.initialized, "control": self.control,
            "armPhase": self._arm_phase, "armedDeadlineCount": len(self._deadlines),
            "lastDeadline": self._deadlines[-1] if self._deadlines else None,
            "timerInterruptsGenerated": 0, "hardwareTimingVerified": False,
            "siliconResetValueKnown": False}
