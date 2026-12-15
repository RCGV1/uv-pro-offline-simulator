"""Source-qualified buffer latches and optional finite raw MMU samples.

Evidence: pinned SDK19.9 XPV, .local/native-hci-startup/trace.py --head
1D3A3 26, and .local/native-buffer-directory-audit/contracts.md. Signed
operand bytes select F8xx, not F9xx aliases. These stores establish no MMU
mapping, physical backing, hardware behavior, or buffer readiness. Directory
and ramp writes, fill/frame semantics, and allocator integration are external.
Finite optional F8AB/F8AA samples are consumed in original read order. Selector
save/restore retains only source-written latch values. An optional reference
page backend supplies separate, explicitly unverified window effects.
"""
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


_WRITES = MappingProxyType({
    0x1D3B0: (0xF8A6, 0x81EC),
    0x1D3B2: (0xF8A5, 0),
    0x1D3C1: (0xF8A9, 0x8331),
    0x1D3C3: (0xF8A8, 0),
    0x1D3C6: (0xF8E3, 0),
    0x1D3C8: (0xF8E8, 0),
})
_ADDRESSES = frozenset(address for address, _ in _WRITES.values())
_SELECTOR_WRITES = MappingProxyType({0x10076: 0xF8E3, 0x1007A: 0xF8E8,
    0x4DF04: 0xF8E3, 0x4DF0E: 0xF8E3,
    0x4DF14: 0xF8E8, 0x4DF1D: 0xF8E8,
    0x1C455: 0xF8E3, 0x1C458: 0xF8E8,
    0x1E05A: 0xF8E3, 0x1E05D: 0xF8E8, 0x1E066: 0xF8E3, 0x1E069: 0xF8E8,
    0x31BF0: 0xF8E3, 0x31BF3: 0xF8E8,
    0x31BFF: 0xF8E3, 0x31C02: 0xF8E8})
_SELECTOR_READS = MappingProxyType({0x10043: 0xF8E3, 0x10046: 0xF8E8,
    0x1C43A: 0xF8E3, 0x1C43D: 0xF8E8, 0x1E04C: 0xF8E3, 0x1E04F: 0xF8E8,
    0x31BE0: 0xF8E3, 0x31BE3: 0xF8E8})
_BUFFER_COPY_RESTORE = {0x10076: 0x10043, 0x1007A: 0x10046,
                        0x1E05A: 0x1E04C, 0x1E05D: 0x1E04F,
                        0x1E066: 0x1E04C, 0x1E069: 0x1E04F,
                        0x31BF0: 0x31BE0, 0x31BF3: 0x31BE3,
                        0x31BFF: 0x31BE0, 0x31C02: 0x31BE3}
_SAMPLE_READS = MappingProxyType({0x1CB6B: 0xF8AB, 0x1CB6D: 0xF8AA})


def _uint16(value):
    return type(value) is int and 0 <= value <= 0xFFFF


class NativeBufferRegisters:
    def __init__(self, validated_input=None, *, page_model=None):
        if validated_input is not None:
            from native_mmu_input import NativeMMUInput
            if type(validated_input) is not NativeMMUInput:
                raise ValueError("MMU samples must be validated NativeMMUInput")
        if page_model is not None:
            from native_mmu_pages import NativeMMUPages
            if type(page_model) is not NativeMMUPages or validated_input is not None:
                raise ValueError("reference MMU pages and finite samples are mutually exclusive")
        self._input = validated_input
        self._page_model = page_model
        self._read_contract = validated_input is not None or page_model is not None
        self._pending_values = None
        self._sample_cursor, self._sample_pending = 0, False
        self._words = {}
        self._writes, self._reads = [], []
        self._checkpoint = None

    def handles(self, addr):
        return type(addr) is int and (addr in _ADDRESSES
            or self._read_contract and addr in (0xF8AA, 0xF8AB))

    def read(self, addr, pc, executing):
        if not _uint16(addr):
            raise ValueError("buffer address requires exact uint16")
        if not self._read_contract:
            raise NativeExecutionError("buffer-register-read-unsupported", addr)
        if (type(pc) is not int or executing is not True
                or not self.handles(addr) or len(self._reads) >= 4096):
            raise NativeExecutionError("buffer-read-outside-original-instruction-or-budget", addr)
        if _SAMPLE_READS.get(pc) == addr:
            if self._input is not None and self._sample_cursor >= len(self._input.samples):
                raise NativeExecutionError("explicit-mmu-samples-exhausted", addr)
            first = addr == 0xF8AB
            if first == self._sample_pending:
                raise NativeExecutionError("mmu-sample-read-order", addr)
            if first:
                self._pending_values = (self._input.samples[self._sample_cursor]
                    if self._input is not None else self._page_model.capacity_pair())
            value = self._pending_values[0 if first else 1]
            self._sample_pending = first
            if not first:
                self._sample_cursor += 1
                self._pending_values = None
        elif _SELECTOR_READS.get(pc) == addr:
            if addr not in self._words:
                raise NativeExecutionError("uninitialized-buffer-selector", addr)
            value = self._words[addr]
        else:
            raise NativeExecutionError("buffer-read-outside-original-instruction-or-budget", addr)
        self._reads.append((addr, pc, value))
        return value

    def write(self, addr, value, pc, executing):
        if not _uint16(addr) or not _uint16(value):
            raise ValueError("buffer address and write require exact uint16")
        allowed = _WRITES.get(pc) if type(pc) is int else None
        selector = (self._read_contract and type(pc) is int
            and _SELECTOR_WRITES.get(pc) == addr)
        if (not self.handles(addr) or executing is not True
                or not selector and (allowed is None or allowed[0] != addr)):
            raise NativeExecutionError("buffer-access-outside-original-instruction", addr)
        if (not selector and value != allowed[1]) or pc in (0x4DF0E, 0x4DF1D) and value != 0:
            raise NativeExecutionError("buffer-write-value-violation", addr)
        if pc in _BUFFER_COPY_RESTORE:
            observed = next((v for a, p, v in reversed(self._reads)
                             if a == addr and p == _BUFFER_COPY_RESTORE[pc]), None)
            if value != observed:
                raise NativeExecutionError("buffer-copy-selector-restore-mismatch", addr)
        if len(self._writes) >= 4096:
            raise NativeExecutionError("buffer-write-log-limit", addr)
        self._writes.append((addr, pc, value))
        self._words[addr] = value

    def window_selector(self):
        if self._page_model is None or 0xF8E8 not in self._words:
            raise NativeExecutionError("reference-mmu-selector-not-initialized", 0xF8E8)
        return self._words[0xF8E8]

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, dict(self._words), len(self._writes), len(self._reads),
            self._sample_cursor, self._sample_pending, self._pending_values)
        return token

    def restore(self, checkpoint):
        saved = self._checkpoint
        if saved is None or checkpoint is not saved[0]:
            raise ValueError("stale or foreign buffer checkpoint")
        _, words, writes, reads, cursor, pending, pending_values = saved
        self._words = words
        del self._writes[writes:]
        del self._reads[reads:]
        self._sample_cursor, self._sample_pending = cursor, pending
        self._pending_values = pending_values
        self._checkpoint = None

    def snapshot(self):
        return {"words": {f"{a:04x}": v for a, v in self._words.items()},
                "readCount": len(self._reads), "readTail": [
                    {"address": a, "pc": pc, "value": v} for a, pc, v in self._reads[-32:]],
                "explicitMMUInput": None if self._input is None else self._input.to_report(),
                "referencePageContractEnabled": self._page_model is not None,
                "samplePairsConsumed": self._sample_cursor, "samplePairPending": self._sample_pending,
                "writeCount": len(self._writes),
                "writeTail": [{"address": a, "pc": pc, "value": v}
                              for a, pc, v in self._writes[-32:]],
                "readiness": False, "physicalVerified": False,
                "hardwareVerified": False, "mappingVerified": False,
                "MMUWindowMapped": self._page_model is not None and self._page_model.is_bound,
                "MMUWindowMappingKind": "unverified-reference-pages" if self._page_model is not None else "unmapped"}
