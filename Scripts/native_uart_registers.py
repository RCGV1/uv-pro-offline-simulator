"""Explicit synthetic UART configuration latches, not a UART device.

Static evidence: pinned SDK19.9 XPV, decoded by
.local/native-hci-startup/trace.py. StreamUartConfigure 4F25E gates on
10854's original DDF4 selection; this model never assigns that RAM word.
hostInterfaceWord is raw PS01F9 input for the parent's 10986 path, not a
selection override. Driver PS01C2 (15BEB -> 16865 -> 15BEF) is separate
explicit parent input, never inferred from hostInterfaceWord.

The default model covers 15BE1's F87C store, 4F25E's configuration,
2368B's old-rate read, 2366D's conditional rate writes, and interrupt-7 priority.
The reset diagnostic also follows the native host driver's PS-backed F87C
store, pin mux and initialization strobes. It does not produce UART traffic.
109B4 -> 109AA supplies interrupt 7 / priority 2 to 14ACB: address
42 + (7 >> 2) = 43, shift (7 & 3) * 4 = 12. No ownership of charger
0046 or enable 0050/0051. Lower PS/task/ROM helpers remain external.
No FIFO, bytes, ready bits, IRQ delivery, callbacks, or timing events.
"""
import hashlib
import json
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


_KEYS = frozenset({"f87c", "f87e", "f86e", "0043"})
_TX_DESCRIPTOR_REGISTERS = frozenset({0xf876, 0xf878, 0xf879})
_READ_PCS = MappingProxyType({
    0xF87C: frozenset({0x4F266, 0x188D8}),
    0xF87E: frozenset({0x23670, 0x2368B}),
    0xF86E: frozenset({0x1883D, 0x18868, 0x1888D, 0x23676, 0x23680, 0x23685}),
    0x0043: frozenset({0x14AD5}),
})
_VM_LOADER_READ_PCS = MappingProxyType({
    0xF87C: frozenset({0x15BCB, 0x226D6, 0x226DB, 0x4DB22}),
    0xF880: frozenset({0x226E4}),
    0xF87E: frozenset({0x10129}),
    0xFA29: frozenset({0x2b184, 0x2b188, 0x2b18f, 0x2b193}),
    0xF86E: frozenset({0x16948, 0x1694D, 0x18957, 0x226E8, 0x226ED, 0x2369C, 0x2C85A}),
})
# (destination, permitted changes). Full-word PS/rate operands have no
# proven narrower mask; do not mistake intended fields for bounded inputs.
_WRITES = MappingProxyType({
    0x15BEF: (0xF87C, 0xFFFF),
    0x4F294: (0xF87C, 0x0007),
    0x2367C: (0xF87E, 0xFFFF),
    0x18840: (0xF86E, 0x0004),
    0x1886B: (0xF86E, 0x0004),
    0x18890: (0xF86E, 0x0004),
    0x23683: (0xF86E, 0x0008),
    0x23688: (0xF86E, 0x0008),
    0x14AE4: (0x0043, 0xF000),
    0x2274A: (0xF876, 0xFFFF),
    0x2274E: (0xF879, 0xFFFF),
    0x22750: (0xF878, 0xFFFF),
})
_VM_LOADER_WRITES = MappingProxyType({
    0x2b18b: (0xfa29, 1), 0x2b196: (0xfa29, 2),
    0x1694B: (0xF86E, 2), 0x16950: (0xF86E, 4),
    0x16EDB: (0xF874, 0xFFFF),
    0x1895A: (0xF86E, 0x0002),
    0x22699: (0xF86E, 0xFFFF),
    0x226EB: (0xF86E, 0x0004),
    0x226F0: (0xF86E, 0x0002),
    0x226D9: (0xF87C, 0x0010),
    0x226E1: (0xF87C, 0x0020),
    0x236A3: (0xF86E, 0x0008),
    0x2C85F: (0xF86E, 0x0020),
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native UART-input key")
        result[key] = value
    return result


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


class NativeUARTInput:
    __slots__ = ("host_interface_word", "latched_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native UART input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native UART input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native UART input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native UART input requires bounded JSON bytes")
        try:
            value = json.loads(raw, object_pairs_hook=_object)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native UART JSON: " + str(error)) from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "hostInterfaceWord", "latchedWords"}
                or value["kind"] != "UVPRO_NATIVE_UART_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native UART input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip() or len(provenance["label"]) > 1024):
            raise ValueError("explicit synthetic-fixture provenance required")
        words = value["latchedWords"]
        if type(words) is not dict or set(words) != _KEYS:
            raise ValueError("exact native UART latched word keys required")
        if not _uint16(value["hostInterfaceWord"]) or not all(
                _uint16(word) for word in words.values()):
            raise ValueError("native UART words require exact uint16")
        object.__setattr__(self, "host_interface_word", value["hostInterfaceWord"])
        object.__setattr__(self, "latched_words", MappingProxyType(dict(words)))
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "label", provenance["label"])

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_UART_INPUT", "sha256": self.sha256,
                "label": self.label, "hostInterfaceWord": self.host_interface_word,
                "latchedWords": dict(self.latched_words),
                "physicalVerified": False, "hardwareVerified": False,
                "timingVerified": False, "uartEvents": False}


class NativeUARTRegisters:
    def __init__(self, validatedinput, *, vm_loader_diagnostic=False):
        if type(validatedinput) is not NativeUARTInput:
            raise ValueError("UART input must be validated NativeUARTInput")
        if type(vm_loader_diagnostic) is not bool:
            raise ValueError("VM-loader UART diagnostic must be an explicit boolean")
        self._input = validatedinput
        self._vm_loader_diagnostic = vm_loader_diagnostic
        self._words = {int(key, 16): value for key, value in validatedinput.latched_words.items()}
        self._reads, self._writes = [], []
        self._checkpoint = None

    def handles(self, addr):
        return type(addr) is int and (addr in self._words or addr in _TX_DESCRIPTOR_REGISTERS
            or self._vm_loader_diagnostic and addr == 0xf874)

    def bind_host_pin_sample(self, value):
        if (not self._vm_loader_diagnostic or not _uint16(value) or self._reads or self._writes
                or 0xfa29 in self._words):
            raise ValueError("bind one explicit UART pin-latch sample before boot")
        self._words[0xfa29] = value

    def bind_host_dispatch_status(self, value):
        if (not self._vm_loader_diagnostic or not _uint16(value) or self._reads or self._writes
                or 0xf880 in self._words):
            raise ValueError("bind one explicit host dispatch status before boot")
        self._words[0xf880] = value

    def write_host_configuration(self, cpu, value):
        # 1686c loads the one-word PsRetrieve result; 1686d returns directly
        # to this store. Do not substitute the baud rate or the driver ID.
        if (not self._vm_loader_diagnostic or cpu.pc != 0x1695f or cpu._executing is not True
                or tuple(cpu.frame_entry_words) != (0x13158, 0x1cb4d, 0x1084a, 0x16953)
                or cpu.instruction_words[-3:] != [0x1686c, 0x1686d, 0x1695f]
                or not _uint16(value) or value != cpu.reg["AL"] or value != cpu.read(cpu.reg["Y"] - 3)):
            raise NativeExecutionError("uart-missing-host-configuration-return", 0xf87c)
        self._record(0xf87c, cpu.pc, value)

    def _access(self, addr, pc, executing, write=False):
        if type(addr) is not int:
            raise ValueError("UART address requires exact integer")
        if type(pc) is int:
            if write:
                spec = (_VM_LOADER_WRITES.get(pc) if self._vm_loader_diagnostic else None)
                allowed = (spec or _WRITES.get(pc, (None,)))[0] == addr
            else:
                allowed = (pc in _READ_PCS.get(addr, ()) or self._vm_loader_diagnostic
                    and pc in _VM_LOADER_READ_PCS.get(addr, ()))
        else:
            allowed = False
        if not self.handles(addr) or executing is not True or not allowed:
            raise NativeExecutionError("uart-access-outside-original-instruction", addr)

    def read(self, addr, pc, executing):
        self._access(addr, pc, executing)
        if len(self._reads) >= 4096:
            raise NativeExecutionError("uart-read-log-limit", addr)
        value = self._words[addr]
        self._reads.append((addr, pc, value))
        return value

    def write(self, addr, value, pc, executing):
        self._access(addr, pc, executing, write=True)
        if not _uint16(value):
            raise ValueError("UART write requires exact uint16")
        mask = (_VM_LOADER_WRITES.get(pc) if self._vm_loader_diagnostic else None)
        mask = (mask or _WRITES[pc])[1]
        if mask != 0xffff and (self._words[addr] ^ value) & (0xFFFF ^ mask):
            raise NativeExecutionError("uart-write-preservation-violation", addr)
        required = {0x23683: (8, 0), 0x23688: (8, 8), 0x14AE4: (0xF000, 0x2000)}
        if pc in required and value & required[pc][0] != required[pc][1]:
            raise NativeExecutionError("uart-write-value-violation", addr)
        if pc == 0x22699 and value != 0:
            raise NativeExecutionError("uart-boot-zero-write-violation", addr)
        if pc == 0x1886b and value != (self._words[addr] | 4):
            raise NativeExecutionError("uart-unexpected-transfer-enable", addr)
        if pc == 0x18890 and value != (self._words[addr] & ~4):
            raise NativeExecutionError("uart-unexpected-transfer-disable", addr)
        boot_clear = {0x226EB: 0x0004, 0x226F0: 0x0002}.get(pc)
        if boot_clear is not None and value != (self._words[addr] & ~boot_clear):
            raise NativeExecutionError("uart-boot-clear-violation", addr)
        if pc == 0x16edb and value != 0xffff:
            raise NativeExecutionError("uart-unexpected-host-reset-word", addr)
        if addr == 0xfa29:
            old = self._words[addr]
            expected = ({0x2b184: old | 1, 0x2b188: old & ~1} if pc == 0x2b18b else
                        {0x2b18f: old & ~2, 0x2b193: old | 2})
            if (not self._reads or self._reads[-1][::2] != (addr, old)
                    or expected.get(self._reads[-1][1]) != value):
                raise NativeExecutionError("uart-unexpected-host-pin-update", addr)
        if pc in (0x1694b, 0x16950) and value != (self._words[addr] | 2 if pc == 0x1694b else self._words[addr] & ~4):
            raise NativeExecutionError("uart-unexpected-host-enable-mask", addr)
        self._record(addr, pc, value)

    def _record(self, addr, pc, value):
        if len(self._writes) >= 4096:
            raise NativeExecutionError("uart-write-log-limit", addr)
        self._writes.append((addr, pc, value))
        self._words[addr] = value

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, dict(self._words), len(self._reads), len(self._writes))
        return token

    def restore(self, checkpoint):
        saved = self._checkpoint
        if saved is None or checkpoint is not saved[0]:
            raise ValueError("stale or foreign UART checkpoint")
        _, words, reads, writes = saved
        self._words = words
        del self._reads[reads:]
        del self._writes[writes:]
        self._checkpoint = None

    def snapshot(self):
        def tail(log):
            return [{"address": a, "pc": pc, "value": v} for a, pc, v in log[-32:]]
        return {"input": self._input.to_report(),
                "vmLoaderDiagnostic": self._vm_loader_diagnostic,
                "words": {f"{a:04x}": v for a, v in self._words.items()},
                "readCount": len(self._reads), "writeCount": len(self._writes),
                "readTail": tail(self._reads), "writeTail": tail(self._writes),
                "physicalVerified": False, "hardwareVerified": False,
                "timingVerified": False, "uartEvents": False}
