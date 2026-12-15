"""Source-qualified reference controller latches, not verified UV-Pro MMIO.

Output observations have no readback. The software strobe records a pending
request only; no interrupt, timer callback or peripheral completion is delivered.
"""
from copy import deepcopy

from native_baseband_input import NativeBasebandInput
from native_xap_execution import NativeExecutionError


_ACCESS = {
    0xf033: ((0x239d8, 0x22542), (0x226be, 0x239dc, 0x417b2, 0x22549)),
    0xf804: ((0x20aea, 0x226a8, 0x226ae),
             (0x20af2, 0x226ac, 0x226b2)),
    0xf01e: ((0x20bb5, 0x20bca), (0x20bbc, 0x20bce)),
    0xf01f: ((0x20bbe, 0x20bf3, 0x1fa78), (0x20bc5, 0x20bf7)),
    0xf022: ((0x20bd0,), (0x20bd3,)),
    0xf01c: ((0x20bd5,), (0x20bd9,)),
    0xf00c: ((0x20be5,), (0x20be9,)),
    0xf00a: ((0x20beb,), (0x20bf1,)),
    0xf020: ((0x20bf9,), (0x20bfd,)),
    0xf00d: ((0x20bff,), (0x20c03,)),
    0xf249: ((0x20c05,), (0x20c0b,)),
    0xf0cf: ((0x20c0d, 0x20c24), (0x20c10, 0x20c27)),
    0xf222: ((0x20c12,), (0x20c16,)),
    0xf00e: ((0x20c18,), (0x20c1c,)),
    0xf998: ((0x20c29, 0x20c2b), (0x20c37,)),
    0xf025: ((0x20c39, 0x20c3e, 0x20c44), (0x20c3c, 0x20c42, 0x20c4a)),
    0xf026: ((0x20c4c, 0x20c62), (0x20c53, 0x20c66)),
    0xf053: ((0x20c7e,), (0x20c86,)),
    0xf09f: ((0x22140, 0x22146), (0x22144, 0x2214e, 0x226c3)),
    0xf111: ((0x417a8,), (0x417ac,)),
    0x0022: ((0x23cc2,), (0x23cc5,)),
    0xf106: ((0x2398a,), (0x2396f,)),
    0xf0d0: ((0x2399b, 0x2399f), (0x2395f,)),
    0xf0ce: ((0x2397e,), (0x2396a,)),
    0xf0f1: ((0x239a1,), (0x23973,)),
}
_STORE_CREATED = frozenset((0xf106, 0xf0d0, 0xf0ce, 0xf0f1))
_DIRECT_PCS = (
    0x1fa39, 0x1fa3b, 0x1fc9d, 0x1fca0, 0x1fca3, 0x1fca6,
    0x1fca9, 0x1fcac, 0x1fcaf, 0x1fcb2, 0x1fcb5, 0x1fcb8,
    0x20b0a, 0x20b0d, 0x20b10, 0x20b13, 0x20b16, 0x20b49,
    0x20b6a, 0x20b6d, 0x20b70, 0x20b73, 0x20b76, 0x20b79,
    0x20b7c, 0x20b7f, 0x20b82, 0x20b8a, 0x20b8d, 0x20b90,
    0x20b93, 0x20b96, 0x20b99, 0x20b9c, 0x20b9f, 0x20ba2,
    0x20ba5, 0x20c22, 0x20c7c, 0x2213b, 0x2213e, 0x22151,
    0x23977, 0x2397c, 0x23d09, 0x23d0c, 0x23d0f, 0x23d12,
    0x23d15, 0x23d18, 0x23d1b, 0x23d1e, 0x23d21, 0x23d24,
    0x41775, 0x41778, 0x4177b, 0x4177e, 0x417af, 0x417b5,
    0x417b7, 0x417ba,
)
_INDEXED = {
    0x20b41: range(0xf114, 0xf123), 0x4173e: range(0xf270, 0xf277),
    0x41754: range(0xf2c1, 0xf2d8, 2), 0x41755: range(0xf2c0, 0xf2d8, 2),
    0x4175c: range(0xf2e0, 0xf2ec), 0x41763: range(0xf2f0, 0xf2fc),
    0x41791: range(0xf281, 0xf298, 2), 0x41792: range(0xf280, 0xf298, 2),
    0x41799: range(0xf2a0, 0xf2ac), 0x417a0: range(0xf2b0, 0xf2bc),
}
_STROBE = ((0x12fc6, 0), (0x12fc8, 8), (0x12fc9, 0))


class NativeBasebandRegisters:
    MAX_ACCESSES = 512
    MAX_OUTPUTS = 256

    def __init__(self, source, code):
        if type(source) is not NativeBasebandInput:
            raise ValueError("baseband registers require validated explicit input")
        self.source = source
        self._words = {int(key, 16): word for key, word in source.latched_words.items()}
        self._words.update(dict.fromkeys(_STORE_CREATED))
        self._direct = {}
        for pc in _DIRECT_PCS:
            item = code.instruction(pc)
            address = item.operand & 65535
            if item.mnemonic != "st" or item.mode != 1 or not 0xf000 <= address < 0xfc00:
                raise ValueError("baseband output contract does not match pinned direct store")
            self._direct[pc] = address
        for pc in _INDEXED:
            item = code.instruction(pc)
            if item.mnemonic != "st" or item.mode != 2:
                raise ValueError("baseband indexed contract does not match pinned store")
        self._outputs = frozenset(self._direct.values()).union(*_INDEXED.values())
        if self._outputs.intersection(self._words):
            raise ValueError("baseband write-only output overlaps readable latches")
        self.accesses, self.outputs = [], []
        self.software_writes, self.software_requests = [], []
        self.empty_enumerations, self.copy_inferences = [], []
        self._strobe_cursor, self._checkpoint = 0, None

    def handles(self, address):
        return type(address) is int and (address in self._words or address in self._outputs)

    @staticmethod
    def handles_software_write(address, pc):
        return type(address) is int and address == 0x52 and pc in (0x12fc6, 0x12fc8, 0x12fc9)

    @staticmethod
    def _context(address, pc, executing):
        if type(address) is not int or type(pc) is not int or executing is not True:
            raise NativeExecutionError("baseband-access-outside-original-instruction", address)

    def read(self, address, pc, executing):
        self._context(address, pc, executing)
        if address not in _ACCESS or pc not in _ACCESS[address][0]:
            raise NativeExecutionError("baseband-read-outside-source-contract", address)
        value = self._words[address]
        if value is None:
            raise NativeExecutionError("uninitialized-baseband-configuration-latch", address)
        if len(self.accesses) >= self.MAX_ACCESSES:
            raise NativeExecutionError("baseband-access-budget", address)
        self.accesses.append((address, pc, "read", value))
        return value

    def write(self, address, value, pc, executing):
        self._context(address, pc, executing)
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError("baseband write requires an exact uint16")
        if address in _ACCESS and pc in _ACCESS[address][1]:
            if pc == 0x22549 and (not self.accesses
                    or self.accesses[-1] != (address, 0x22542, "read", self._words[address])
                    or value != (self._words[address] | 0x0100)):
                raise NativeExecutionError("baseband-scheduler-enable-violation", address)
            if pc in (0x226be, 0x226c3) and value != 0:
                raise NativeExecutionError("baseband-boot-zero-store-violation", address)
            boot_mask = {0x226ac: 0x0400, 0x226b2: 0x0800}.get(pc)
            if boot_mask is not None and value != (self._words[address] & ~boot_mask):
                raise NativeExecutionError("baseband-boot-mask-violation", address)
            if len(self.accesses) >= self.MAX_ACCESSES:
                raise NativeExecutionError("baseband-access-budget", address)
            self._words[address] = value
            self.accesses.append((address, pc, "write", value))
        elif self._direct.get(pc) == address or address in _INDEXED.get(pc, ()):
            if len(self.outputs) >= self.MAX_OUTPUTS:
                raise NativeExecutionError("baseband-output-budget", address)
            self.outputs.append({"pc": pc, "address": address, "value": value,
                                 "readbackImplemented": False})
        else:
            raise NativeExecutionError("baseband-write-outside-source-contract", address)

    def software_write(self, value, pc, executing, frames, step, irq):
        self._context(0x52, pc, executing)
        if (type(value) is not int or self._strobe_cursor >= len(_STROBE)
                or (pc, value) != _STROBE[self._strobe_cursor]
                or not frames or frames[-1] != 0x12f52 or irq is None or not irq.initialized):
            raise NativeExecutionError("baseband-software-strobe-out-of-sequence", 0x52)
        words = irq.snapshot()["words"]
        self.software_writes.append({"pc": pc, "value": value, "nativeStep": step})
        if value:
            self.software_requests.append({"softwareSource": 3, "nativeIRQSource": 31,
                "priority": (words["0049"] >> 12) & 15,
                "enabled": bool(words["0050"] & 0x8000), "nativeStep": step,
                "pending": True, "delivered": False, "eventsSynthesized": 0,
                "hardwareMappingVerified": False})
        self._strobe_cursor += 1

    def empty_enumeration(self, key, frames):
        if key not in (0x419, 0x8419) or 0x239c4 not in frames or len(self.empty_enumerations) >= 2:
            raise ValueError("baseband banked-PS enumeration is outside the bounded empty-store contract")
        self.empty_enumerations.append({"entryWord": 0x407bc, "key": key,
            "replacementEntryWord": 0x22792, "originalFunctionBodyExecuted": False,
            "policy": "explicit complete empty banked NVM input"})

    def prepare_copy(self, cpu):
        if cpu.pc != 0x20c5a:
            return None
        source = cpu.reg["X"]
        if (not cpu.frame_entry_words or cpu.frame_entry_words[-1] != 0x20adf
                or (cpu.reg["AL"], source, cpu.reg["AH"]) != (5, cpu.reg["Y"] + 99, 0xe7ca)
                or self.copy_inferences):
            raise ValueError("baseband chained copy requires its exact source frame and operands")
        return source

    def finish_copy(self, cpu, source):
        if source is None:
            return
        inference = {"pc": 0x20c5a, "postX": source + 5,
            "evidence": "adjacent original configuration copies5+2 then explicitword106",
            "physicalOpcodeVerified": False}
        cpu.reg["X"] = source + 5
        cpu._unknown_registers.discard("X")
        cpu._copy_events[-1]["siteRegisterInference"] = deepcopy(inference)
        self.copy_inferences.append(inference)

    def checkpoint(self):
        token = object()
        logs = (self.accesses, self.outputs, self.software_writes, self.software_requests,
                self.empty_enumerations, self.copy_inferences)
        self._checkpoint = token, dict(self._words), self._strobe_cursor, tuple(map(len, logs))
        return token

    def restore(self, token):
        if self._checkpoint is None or token is not self._checkpoint[0]:
            raise ValueError("stale or foreign baseband checkpoint")
        _, self._words, self._strobe_cursor, lengths = self._checkpoint
        for log, count in zip((self.accesses, self.outputs, self.software_writes,
                self.software_requests, self.empty_enumerations, self.copy_inferences), lengths):
            del log[count:]
        self._checkpoint = None

    def snapshot(self):
        return deepcopy({"kind": "EXPLICIT_REFERENCE_BASEBAND_REGISTERS", "input": self.source.to_report(),
            "words": {f"{a:04x}": value for a, value in sorted(self._words.items())},
            "storeCreatedWords": [f"{a:04x}" for a in sorted(_STORE_CREATED)],
            "accessCount": len(self.accesses), "accessTail": self.accesses[-32:],
            "writeOnlyOutputs": self.outputs, "softwareIRQWrites": self.software_writes,
            "softwareIRQRequests": self.software_requests, "softwareStrobePhase": self._strobe_cursor,
            "emptyBankedEnumeration": self.empty_enumerations, "copyInferences": self.copy_inferences,
            "interruptsGenerated": 0, "timersGenerated": 0, "hardwareMappingVerified": False,
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False})
