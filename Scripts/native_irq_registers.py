"""Original reference IRQ configuration storage, not interrupt delivery.

No reset values are seeded. Only original 14AB5 initializer stores establish
the configuration. Words37/52 remain write-only; their physical behavior is unknown.
"""
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


RESET_STORES = ((0x14ab8, 0x51), (0x14aba, 0x50), (0x14abc, 0x52),
    *((0x14abd + n, 0x42 + n) for n in range(8)), (0x14ac9, 0x37))
_ADDRESSES = frozenset(address for _, address in RESET_STORES)
_MASK_READS = MappingProxyType({0x51: frozenset((0x14afd, 0x14b09, 0x14b1d)),
    0x50: frozenset((0x14aff, 0x14b0b, 0x14b1e))})
_MASK_WRITES = MappingProxyType({0x51: frozenset((0x14b19, 0x14b24, 0x14b32)),
    0x50: frozenset((0x14b1a, 0x14b26, 0x14b34))})
_SOURCE_MASK_READS = frozenset((0x14afd, 0x14aff, 0x14b09, 0x14b0b))
_SCHEDULER_STROBE = ((0x14b8b, 0), (0x14b8e, 1), (0x14b90, 0))
_HOST_STROBE = ((0x168ec, 0), (0x168ee, 1), (0x168f0, 0))
_TIMER_STROBE = ((0x105eb, 0), (0x105ed, 4), (0x105ee, 0))


class NativeIRQRegisters:
    MAX_EVENTS = 4096

    def __init__(self):
        self._words = {}
        self._reset_cursor = 0
        self._strobe_cursor = 0
        self._strobe_count = 0
        self._reads, self._writes = [], []
        self._checkpoint = None

    @property
    def initialized(self):
        return self._reset_cursor == len(RESET_STORES)

    def handles(self, address):
        return type(address) is int and address in _ADDRESSES

    def _access(self, address, pc, executing):
        if type(address) is not int or type(pc) is not int:
            raise ValueError("IRQ access requires exact integer address and instruction")
        if not self.handles(address) or executing is not True:
            raise NativeExecutionError("irq-configuration-outside-original-instruction", address)

    @staticmethod
    def _source(source, address):
        if type(source) is not int or not 0 <= source < 32:
            raise NativeExecutionError("irq-source-outside-configuration-range", address)

    def read(self, address, pc, executing, *, source=None, priority=None):
        self._access(address, pc, executing)
        if not self.initialized:
            raise NativeExecutionError("uninitialized-irq-configuration", address)
        if 0x42 <= address <= 0x49 and pc in (0x14ad5, 0x14aed):
            self._source(source, address)
            if address != 0x42 + (source >> 2):
                raise NativeExecutionError("irq-priority-word-does-not-match-source", address)
            if pc == 0x14ad5 and (type(priority) is not int or not 0 <= priority < 16):
                raise NativeExecutionError("irq-priority-outside-nibble", address)
        elif pc in _MASK_READS.get(address, ()):
            if pc in _SOURCE_MASK_READS:
                self._source(source, address)
        else:
            raise NativeExecutionError("irq-read-outside-configuration-contract", address)
        if len(self._reads) >= self.MAX_EVENTS:
            raise NativeExecutionError("irq-read-log-limit", address)
        value = self._words[address]
        self._reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing, *, shift=None, priority=None):
        self._access(address, pc, executing)
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError("IRQ configuration write requires exact uint16")
        reset = not self.initialized
        strobe = next((seq for seq in (_SCHEDULER_STROBE, _HOST_STROBE, _TIMER_STROBE)
                       if (pc, value) == seq[self._strobe_cursor]), None) if address == 0x52 else None
        if reset:
            if (pc, address) != RESET_STORES[self._reset_cursor] or value != 0:
                raise NativeExecutionError("irq-reset-store-out-of-sequence", address)
        elif 0x42 <= address <= 0x49 and pc == 0x14ae4:
            if (type(shift) is not int or shift not in (0, 4, 8, 12)
                    or type(priority) is not int or not 0 <= priority < 16):
                raise NativeExecutionError("irq-priority-outside-nibble", address)
            mask = 15 << shift
            expected = (self._words[address] & (65535 ^ mask)) | (priority << shift)
            if value != expected:
                raise NativeExecutionError("irq-priority-preservation-violation", address)
        elif pc in _MASK_WRITES.get(address, ()):
            if pc in (0x14b24, 0x14b26) and value != 0:
                raise NativeExecutionError("irq-suspend-mask-not-cleared", address)
        elif strobe is not None:
            if self._strobe_cursor:
                prev_pc, prev_value = strobe[self._strobe_cursor - 1]
                if self._writes[-1:] != [(0x52, prev_pc, prev_value)]:
                    raise NativeExecutionError("irq-strobe-source-changed", address)
        else:
            raise NativeExecutionError("irq-write-outside-configuration-contract", address)
        if len(self._writes) >= self.MAX_EVENTS:
            raise NativeExecutionError("irq-write-log-limit", address)
        self._words[address] = value
        self._writes.append((address, pc, value))
        if reset:
            self._reset_cursor += 1
        elif strobe is not None:
            self._strobe_cursor = (self._strobe_cursor + 1) % len(_SCHEDULER_STROBE)
            if self._strobe_cursor == 0:
                self._strobe_count += 1

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, dict(self._words), self._reset_cursor,
            self._strobe_cursor, self._strobe_count,
            len(self._reads), len(self._writes))
        return token

    def restore(self, token):
        saved = self._checkpoint
        if saved is None or token is not saved[0]:
            raise ValueError("stale or foreign IRQ configuration checkpoint")
        (_, self._words, self._reset_cursor, self._strobe_cursor,
            self._strobe_count, reads, writes) = saved
        del self._reads[reads:]
        del self._writes[writes:]
        self._checkpoint = None

    def snapshot(self):
        def tail(log):
            return [{"address": a, "pc": pc, "value": value} for a, pc, value in log[-32:]]
        return {"kind": "ORIGINAL_NATIVE_IRQ_CONFIGURATION_STORAGE",
            "initialized": self.initialized, "resetStores": self._reset_cursor,
            "schedulerStrobeCount": self._strobe_count,
            "words": {f"{address:04x}": self._words.get(address) for address in sorted(_ADDRESSES)},
            "readCount": len(self._reads), "writeCount": len(self._writes),
            "readTail": tail(self._reads), "writeTail": tail(self._writes),
            "initializationPolicy": "uninitialized until original14AB5 stores; no seeded reset values",
            "writeOnlyWords": [0x37, 0x52], "hardwareMappingVerified": False,
            "interruptsGenerated": 0, "timersGenerated": 0,
            "nativeResetExecuted": False, "completeBoot": False}
