"""Original IRQ-vector F80D stores and optional synthetic FFE6 sample."""

from native_xap_execution import NativeExecutionError


class NativeIRQEntryOutput:
    ADDRESS = 0xf80d
    ENTRY_STORE_PC = 0x1001d
    EXIT_STORE_PC = 0x1009e
    SAMPLE_ADDRESS = 0xffe6
    SAMPLE_PC = 0x10033
    MAX_STORES = 16

    def __init__(self, *, ffe6_sample=None, max_stores=MAX_STORES):
        if ffe6_sample is not None and (type(ffe6_sample) is not int
                                        or not 0 <= ffe6_sample <= 0xffff):
            raise ValueError("FFE6 diagnostic sample requires an exact uint16")
        if type(max_stores) is not int or not 1 <= max_stores <= 1024:
            raise ValueError("IRQ entry output requires a bounded store budget")
        self.ffe6_sample = ffe6_sample
        self.max_stores = max_stores
        self.writes = []
        self.reads = []

    def handles(self, address):
        return type(address) is int and (address == self.ADDRESS
            or address == self.SAMPLE_ADDRESS and self.ffe6_sample is not None)

    def read(self, address, pc, executing):
        if (address != self.SAMPLE_ADDRESS or self.ffe6_sample is None
                or type(pc) is not int or pc != self.SAMPLE_PC
                or executing is not True or len(self.reads) >= self.max_stores):
            raise NativeExecutionError("irq-entry-input-outside-diagnostic-sample", address)
        self.reads.append((pc, address, self.ffe6_sample))
        return self.ffe6_sample

    def write(self, address, value, pc, executing):
        if (address != self.ADDRESS or type(value) is not int or not 0 <= value <= 0xffff
                or type(pc) is not int or pc not in (self.ENTRY_STORE_PC, self.EXIT_STORE_PC)
                or pc == self.ENTRY_STORE_PC and value != 0
                or executing is not True or len(self.writes) >= self.max_stores):
            raise NativeExecutionError("irq-entry-output-outside-original-store", address)
        self.writes.append((pc, address, value))

    def checkpoint(self):
        return len(self.writes), len(self.reads)

    def restore(self, checkpoint):
        writes, reads = checkpoint
        del self.writes[writes:]
        del self.reads[reads:]

    def snapshot(self):
        return {"originalStores": [{"pc": hex(pc), "address": hex(address), "value": value}
                                   for pc, address, value in self.writes],
                "syntheticFFE6Sample": self.ffe6_sample,
                "sampleReads": [{"pc": hex(pc), "address": hex(address), "value": value}
                                for pc, address, value in self.reads],
                "hardwareEffectVerified": False}
