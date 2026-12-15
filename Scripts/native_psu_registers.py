"""Explicit synthetic PSU latches, not hardware or a PSU API return value.

Primary: .local/native-hci-startup/trace.py, hash-pinned SDK19.9 XPV;
.local/charger-pin-init-audit/contracts.md. Only original 225DA..22697,
1C0BF..1C156, 1FBF3..1FC3B and the 13190 boot-power sample are admitted. F3C6 is raw:
0800 selects the native external-supply branch, not a fabricated API result.
The other branch's detector, 1C021/1C096, clocks and IRQs are not modeled.
1FBF3's 1C632 waits must use the runtime's existing clock, never ready bits.
The original post-clock 13741/13745 pair clears only F99E bit eight.
"""
import hashlib
import json
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


_RO = ("f3c6",)
_LATCHES = ("f99e", "f942", "f8c0", "f39f", "f3bd", "f99c", "f39e")
_READ_PCS = MappingProxyType({
    0xF3C6: frozenset({0x22567, 0x22570, 0x22636, 0x13190}),
    0xF99E: frozenset({0x13159, 0x13A83, 0x13741, 0x137B5, 0x137C0, 0x21109, 0x21117,
                       0x225AE, 0x225E4,
                       0x1C114, 0x1C11C, 0x1C12C}),
    0xF942: frozenset(),
    0xF8C0: frozenset({0x225ED, 0x225FC}),
    0xF39F: frozenset({0x2257D, 0x22588, 0x22594, 0x225C4, 0x225CA,
                        0x225D0, 0x2260C, 0x22612, 0x22618, 0x2261D,
                        0x22623, 0x1C097, 0x1C09D, 0x1C13A}),
    0xF3BD: frozenset({0x2259F, 0x225A4, 0x225A9, 0x225B3,
                        0x1C0E0, 0x1C0E9, 0x1C0F4, 0x1C102}),
    0xF99C: frozenset({0x1FBF6, 0x1FBFE, 0x1FC07, 0x1FC0C, 0x1FC2C, 0x1FC32}),
    0xF39E: frozenset({0x22583, 0x2258E, 0x225BE,
                        0x1C147, 0x1FC1A, 0x1FC20}),
})
# Prefix PCs, destination and locally proven change mask. 225FA ORs
# unbounded PS words (frame+2 directly, frame+3 << 4, frame+2 << 8),
# so the apparent F8C0 field layout cannot justify any preserved bit.
# 1C10D joins four branches changing bits 0,1,6,8; AH is zero or a
# branch-local constant, unlike the unbounded operand at 225FA.
_WRITES = MappingProxyType({
    0x1315D: (0xF99E, 0x0200),
    0x13A86: (0xF99E, 0x0001),
    0x137B8: (0xF99E, 0x0001),
    0x137C3: (0xF99E, 0x0001),
    0x13745: (0xF99E, 0x0100),
    0x2110D: (0xF99E, 0x2000),
    0x2111B: (0xF99E, 0x2000),
    0x22581: (0xF39F, 0x0080), 0x2258C: (0xF39F, 0x0080),
    0x22592: (0xF39E, 0x0200), 0x22597: (0xF39F, 0x0001),
    0x225A2: (0xF3BD, 0x0001), 0x225A7: (0xF3BD, 0x0002),
    0x225AC: (0xF3BD, 0x0040), 0x225B1: (0xF99E, 0x0004),
    0x225B7: (0xF3BD, 0x0100), 0x225C2: (0xF39E, 0x0400),
    0x225C8: (0xF39F, 0x0400), 0x225CE: (0xF39F, 0x0800),
    0x225D4: (0xF39F, 0x0400),
    0x225E7: (0xF99E, 0x0040), 0x225EB: (0xF942, 0xFFFF),
    0x225FA: (0xF8C0, 0xFFFF), 0x22600: (0xF8C0, 0x1000),
    0x22603: (0xF942, 0xFFFF), 0x22610: (0xF39F, 0x0400),
    0x22616: (0xF39F, 0x0800), 0x22621: (0xF39F, 0x0400),
    0x22627: (0xF39F, 0x0C00), 0x1C09B: (0xF39F, 0x0400),
    0x1C0A1: (0xF39F, 0x0800), 0x1C10D: (0xF3BD, 0x0143),
    0x1C11F: (0xF99E, 0x0004), 0x1C135: (0xF99E, 0x0008),
    0x1C145: (0xF39F, 0x0080), 0x1C152: (0xF39E, 0x0200),
    0x1FBF9: (0xF99C, 0x0040), 0x1FC01: (0xF99C, 0x0010),
    0x1FC0A: (0xF99C, 0x0010), 0x1FC0F: (0xF99C, 0x0040),
    0x1FC1D: (0xF39E, 0x0004), 0x1FC23: (0xF39E, 0x0004),
    0x1FC2F: (0xF99C, 0x0020), 0x1FC35: (0xF99C, 0x0020),
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native PSU-input key")
        result[key] = value
    return result


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


class NativePSUInput:
    __slots__ = ("read_only_words", "latched_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native PSU input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native PSU input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native PSU input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native PSU input requires bounded JSON bytes")
        try:
            value = json.loads(raw, object_pairs_hook=_object)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native PSU JSON: " + str(error)) from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "readOnlyWords", "latchedWords"}
                or value["kind"] != "UVPRO_NATIVE_PSU_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native PSU input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip() or len(provenance["label"]) > 1024):
            raise ValueError("explicit synthetic-fixture provenance required")
        for name, keys in (("readOnlyWords", _RO), ("latchedWords", _LATCHES)):
            words = value[name]
            if type(words) is not dict or set(words) != set(keys):
                raise ValueError("exact native PSU word keys required: " + name)
            if not all(_uint16(word) for word in words.values()):
                raise ValueError("native PSU words require exact uint16")
        object.__setattr__(self, "read_only_words", MappingProxyType(dict(value["readOnlyWords"])))
        object.__setattr__(self, "latched_words", MappingProxyType(dict(value["latchedWords"])))
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "label", provenance["label"])

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_PSU_INPUT", "sha256": self.sha256,
                "label": self.label, "readOnlyWords": dict(self.read_only_words),
                "latchedWords": dict(self.latched_words),
                "physicalVerified": False, "hardwareVerified": False, "timingVerified": False,
                "powerEvents": False, "chargerEvents": False, "irqEvents": False}


class NativePSURegisters:
    def __init__(self, validatedinput):
        if type(validatedinput) is not NativePSUInput:
            raise ValueError("PSU input must be validated NativePSUInput")
        self._input = validatedinput
        self._words = {int(key, 16): value for words in
                       (validatedinput.read_only_words, validatedinput.latched_words)
                       for key, value in words.items()}
        self._reads, self._writes = [], []
        self._checkpoint = None

    def handles(self, address):
        return type(address) is int and address in self._words

    def _access(self, address, pc, executing, write=False):
        if type(address) is not int:
            raise ValueError("PSU address requires exact integer")
        allowed = (_WRITES.get(pc, (None,))[0] == address if write
                   else pc in _READ_PCS.get(address, ())) if type(pc) is int else False
        if not self.handles(address) or executing is not True or not allowed:
            detail = ("psu-write" if write else "psu-read") + "-outside-original-instruction"
            if type(pc) is int:
                detail += f"-pc-{pc:#x}"
            raise NativeExecutionError(detail, address)

    def read(self, address, pc, executing):
        self._access(address, pc, executing)
        if len(self._reads) >= 4096:
            raise NativeExecutionError("psu-read-log-limit", address)
        value = self._words[address]
        self._reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        self._access(address, pc, executing, write=True)
        if not _uint16(value):
            raise ValueError("PSU write requires exact uint16")
        mask = _WRITES[pc][1]
        if (self._words[address] ^ value) & (0xFFFF ^ mask):
            raise NativeExecutionError("psu-write-preservation-violation", address)
        if pc == 0x1315D and value != (self._words[address] | 0x0200):
            raise NativeExecutionError("psu-boot-bit-set-violation", address)
        if pc in (0x13A86, 0x137B8) and value != (self._words[address] & 0xFFFE):
            raise NativeExecutionError("psu-clock-bit-clear-violation", address)
        if pc == 0x137C3 and value != (self._words[address] | 1):
            raise NativeExecutionError("psu-clock-bit-set-violation", address)
        if pc == 0x13745 and value != (self._words[address] & 0xFEFF):
            raise NativeExecutionError("psu-post-clock-bit-clear-violation", address)
        if pc == 0x2110D and value != (self._words[address] | 0x2000):
            raise NativeExecutionError("psu-adc-bit-set-violation", address)
        if pc == 0x2111B and value != (self._words[address] & 0xDFFF):
            raise NativeExecutionError("psu-adc-bit-clear-violation", address)
        if len(self._writes) >= 4096:
            raise NativeExecutionError("psu-write-log-limit", address)
        self._writes.append((address, pc, value))
        self._words[address] = value

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, dict(self._words), len(self._reads), len(self._writes))
        return token

    def restore(self, checkpoint):
        saved = self._checkpoint
        if saved is None or checkpoint is not saved[0]:
            raise ValueError("stale or foreign PSU checkpoint")
        _, words, reads, writes = saved
        self._words = words
        del self._reads[reads:]
        del self._writes[writes:]
        self._checkpoint = None

    def snapshot(self):
        def tail(log):
            return [{"address": a, "pc": pc, "value": v} for a, pc, v in log[-32:]]
        return {"input": self._input.to_report(),
                "words": {f"{a:04x}": v for a, v in self._words.items()},
                "readCount": len(self._reads), "writeCount": len(self._writes),
                "readTail": tail(self._reads), "writeTail": tail(self._writes),
                "physicalVerified": False, "hardwareVerified": False, "timingVerified": False,
                "powerEvents": False, "chargerEvents": False, "irqEvents": False}
