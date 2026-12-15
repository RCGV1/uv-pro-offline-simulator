"""Finite raw register samples for the stock native UART RX interrupt path.

The four words are diagnostic inputs, not decoded UART bytes or silicon state.
"""

from native_xap_execution import NativeExecutionError


class NativeUARTRXSamples:
    SITES = ((0x22737, 0xf870), (0x2273a, 0xf873),
        (0x2273e, 0xf873), (0x2cd31, 0xf8b9), (0x2cd33, 0xf8b8))

    def __init__(self, *, f870, f873, f8b9, f8b8):
        values = (f870, f873, f873, f8b9, f8b8)
        if any(type(value) is not int or not 0 <= value <= 0xffff for value in values):
            raise ValueError("native UART RX samples require exact raw uint16 words")
        self.values = values
        self.cursor = 0
        self.read_events = []

    def handles(self, address, pc):
        return (type(address) is int and type(pc) is int
            and (pc, address) in self.SITES)

    def read(self, address, pc, executing):
        if (executing is not True or self.cursor >= len(self.SITES)
                or (pc, address) != self.SITES[self.cursor]):
            raise NativeExecutionError("native-uart-rx-sample-order-or-budget", address)
        value = self.values[self.cursor]
        self.cursor += 1
        self.read_events.append((pc, address, value))
        return value

    def checkpoint(self):
        return self.cursor, len(self.read_events)

    def restore(self, checkpoint):
        self.cursor, count = checkpoint
        del self.read_events[count:]

    def snapshot(self):
        return {"rawSamples": {"f870": self.values[0], "f873": self.values[1],
                "f8b9": self.values[3], "f8b8": self.values[4]},
            "readEvents": [{"word": hex(pc), "address": hex(address), "value": value}
                for pc, address, value in self.read_events],
            "samplesConsumed": self.cursor, "hardwareVerified": False,
            "byteSemanticsVerified": False}
