"""Opt-in reference link-policy startup and a scoped compiler copy inference.

The pinned GCC movstrqi lowering emits BC2 with its supplied count, without a
zero guard. This one native empty-body copy uses the compiler-level no-memory
effect. Enhanced silicon BC2 zero-count behavior remains unverified.
"""
from native_rfcomm_tasks import ExperimentalRFCOMMCPU


class LinkPolicyCPU(ExperimentalRFCOMMCPU):
    def __init__(self, *args, **options):
        self.link_policy_producers = []
        super().__init__(*args, **options)

    def write(self, address, value):
        result = super().write(address, value)
        if self._executing and self.pc == 0x60bca and value == 0xa0f:
            if len(self.link_policy_producers) >= 16:
                raise ValueError("native link-policy producer observation budget")
            self.link_policy_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        return result

    def _step_with_devices(self):
        count = len(self.link_policy_producers)
        try:
            return super()._step_with_devices()
        except ValueError:
            del self.link_policy_producers[count:]
            raise

    def _compiler_block_copy(self, item):
        if item.start != 0x60c12 or self.reg["AL"] != 0:
            return super()._compiler_block_copy(item)
        source, destination = self.reg["X"], self.reg["AH"]
        ordinary = lambda pointer: (type(pointer) is int and 0 <= pointer < 0xf000
            and self._is_ram(pointer) and pointer not in self._alias_words)
        if (len(self._copy_events) >= 4096 or not ordinary(destination)
                or not (type(source) is int and source == 0 or ordinary(source))):
            raise ValueError("empty native completion copy requires ordinary RAM destination and null/RAM source with event capacity")
        self.reg["AL"] = 0
        self._unknown_registers.update(("AH", "X"))
        self._unknown_flags.update(self.flags)
        self._copy_events.append({"word": item.start, "sourceWord": source, "destinationWord": destination,
            "words": 0, "scope": "pinned GCC movstrqi empty-copy effect at native completion site; silicon unverified",
            "emptyCopyInference": True, "memoryReadOrWritten": False})
        self.pc, self.steps = item.next_address, self.steps + 1

    def snapshot(self):
        result = super().snapshot()
        result["experimentalEmptyCompletionCopy"] = {"enabled": True, "word": 0x60c12,
            "source": "pinned GCC xap.c:4194..4217 / xap.md:2335..2347",
            "compilerDataEffect": "zero words read or written; AH/X/flags remain unknown",
            "otherZeroCountSitesSupported": False, "hardwareVerified": False}
        result["nativeLinkPolicyProducerStores"] = [dict(row) for row in self.link_policy_producers]
        return result
