"""Synthetic static charger words and narrow latches, never charger hardware.

Evidence: pinned SDK19.9 XPV (a4be78a6...422d8), decoded by
.local/native-hci-startup/trace.py; .local/charger-startup-audit/contracts.md
and .local/charger-pin-init-audit/contracts.md. Configuration ends at 1BFAD;
1BFAE's status/sampler path is deliberately excluded.
Only 2404C's scoped control accesses, 23E75/23F14/23FE6, 1C082 and
key7's 23F48 and 1BE6B -> 1BE7D configuration are modeled. IRQ delivery,
callbacks, samplers, timers and other MMIO remain external; no events generated.
"""
import hashlib
import json
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


POWER_SAMPLE_PCS = frozenset({0x1BFCD, 0x1BFD5, 0x24003, 0x2403B})
_RO = ("fc35", "fc36", "fe81")
_LATCHES = ("f3a8", "f39d", "f39c", "f3c3", "f3a0", "0046", "0050", "0051",
            "f3bb", "f3cc", "f856", "f80e", "001d", "001e",
            "fa2b", "fa2c", "fa2d", "fa2e") + tuple(f"{a:04x}" for a in range(0xF85A, 0xF86A))
_READ_PCS = MappingProxyType({
    0xF3BB: frozenset({0x1BE85, 0x1BE8A, 0x1BEF3, 0x1BF12, 0x1BF18, 0x1BF96}),
    0xF80E: frozenset({0x1BEDF, 0x1BEFB, 0x1BF82, 0x1BF9E}),
    0x001D: frozenset({0x1BEEF, 0x1BF07, 0x1BF92, 0x1BFAA}),
    0x001E: frozenset({0x1BEEB, 0x1BF04, 0x1BF8E, 0x1BFA7}),
    0xFA2B: frozenset({0x1BE9C, 0x1BF2B}),
    0xFA2C: frozenset({0x1BEAD, 0x1BF40}),
    0xFA2D: frozenset({0x1BEBF, 0x1BF56}),
    0xFA2E: frozenset({0x1BECD, 0x1BF69}),
    0x0046: frozenset({0x14AD5}),
    0x0050: frozenset({0x14AFF, 0x14B0B}), 0x0051: frozenset({0x14AFD, 0x14B09}),
    0xFC36: frozenset({0x23DFF}), 0xFC35: frozenset({0x23E02}),
    0xFE81: frozenset({0x13334, 0x21081, 0x23E96, 0x23EA0, 0x23FE7,
                       0x24007, 0x2410F, 0x24116}),
    0xF3A8: frozenset({0x240E7, 0x240ED, 0x240F7, 0x24100,
                      0x23F4D, 0x23F6F, 0x23F76}),
    0xF39D: frozenset({0x24109}),
    0xF39C: frozenset({0x23E78, 0x23EB8, 0x23EC1, 0x23ED3, 0x23EE2,
                      0x23EE8, 0x23EFE, 0x23F09, 0x23F17, 0x23F1C,
                      0x23F25, 0x24042, 0x24046, 0x2411E, 0x24125,
                      0x24131, 0x24139, 0x24158, 0x23E53}),
    0xF3C3: frozenset({0x2418D}),
    0xF3A0: frozenset({0x1C086, 0x1C08C, 0x241A2}),
})
# (destination, bits permitted to change). Prefix words are instruction PCs.
# Unbounded RAM/PS operands are NOT assumed to fit the intended field:
# 23EEE/23F03/23F23 shift by one, 241A9 shifts by nine. Key7 shifts
# unmodeled E817/arithmetic by twelve. These masks enforce only local proof.
_WRITES = MappingProxyType({
    0x1BE88: (0xF3BB, 0x0006), 0x1BE8D: (0xF3BB, 0x0001),
    0x1BEF6: (0xF3BB, 0x0001), 0x1BF16: (0xF3BB, 0x0060),
    0x1BF1B: (0xF3BB, 0x0010), 0x1BF99: (0xF3BB, 0x0010),
    0x1BE93: (0xF3CC, 0xFFFF), 0x1BF22: (0xF3CC, 0xFFFF),
    0x1BE96: (0xF856, 0xFFFF), 0x1BF25: (0xF856, 0xFFFF),
    0x1BEA6: (0xFA2B, "nibble"), 0x1BEB8: (0xFA2C, "nibble"),
    0x1BECA: (0xFA2D, "nibble"), 0x1BED8: (0xFA2E, "nibble"),
    0x1BF39: (0xFA2B, "nibble"), 0x1BF4F: (0xFA2C, "nibble"),
    0x1BF66: (0xFA2D, "nibble"), 0x1BF79: (0xFA2E, "nibble"),
    0x1BEE9: (0xF80E, "bit"), 0x1BF02: (0xF80E, "bit"),
    0x1BF8C: (0xF80E, "bit"), 0x1BFA5: (0xF80E, "bit"),
    0x1BEEE: (0x001E, "bit"), 0x1BF06: (0x001E, "bit"),
    0x1BF91: (0x001E, "bit"), 0x1BFA9: (0x001E, "bit"),
    0x1BF09: (0x001D, "bit"), 0x1BFAC: (0x001D, "bit"),
    0x14AE4: (0x0046, 0xFFFF), 0x14B19: (0x0051, 0xFFFF), 0x14B1A: (0x0050, 0xFFFF),
    0x240EB: (0xF3A8, 0x000F), 0x240F5: (0xF3A8, 0x00F0),
    0x240FE: (0xF3A8, 0x7000), 0x24107: (0xF3A8, 0x0F00),
    0x23F55: (0xF3A8, 0xF000), 0x23F73: (0xF3A8, 0x7000),
    0x23F7C: (0xF3A8, 0xF000), 0x2410D: (0xF39D, 0x000F),
    0x2412F: (0xF39C, None), 0x24137: (0xF39C, 0x0060),
    0x24140: (0xF39C, 0x0180), 0x2416A: (0xF39C, 0x1000),
    0x23EBB: (0xF39C, 0x001E), 0x23ED6: (0xF39C, 0x021E),
    0x23E5B: (0xF39C, 0x0003),
    0x23EE6: (0xF39C, 0x0200), 0x23EEE: (0xF39C, 0xFFFE),
    0x23F03: (0xF39C, 0xFFFE), 0x23F0D: (0xF39C, 0x0200),
    0x23F23: (0xF39C, 0xFFFE), 0x23F30: (0xF39C, 0x4000),
    0x24049: (0xF39C, 0x0001), 0x24195: (0xF3C3, 0x0001),
    0x1C08A: (0xF3A0, 0x0100), 0x1C090: (0xF3A0, 0x0100),
    0x241A9: (0xF3A0, 0xFE00),
})
# Only these two indirect stores, not arbitrary computed MMIO. Each writes 1F.
_DYNAMIC_WRITES = MappingProxyType({pc: range(0xF85A, 0xF86A)
                                   for pc in (0x1BEDE, 0x1BF81)})
_CONSTANT_WRITES = MappingProxyType({
    0x1BE93: 2, 0x1BF22: 2, 0x1BE96: 0x22, 0x1BF25: 0x22,
    0x1BEDE: 0x1F, 0x1BF81: 0x1F,
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native charger-input key")
        result[key] = value
    return result


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


class NativeChargerInput:
    __slots__ = ("read_only_words", "latched_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native charger input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native charger input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native charger input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native charger input requires bounded JSON bytes")
        try:
            value = json.loads(raw, object_pairs_hook=_object)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native charger JSON: " + str(error)) from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "readOnlyWords", "latchedWords"}
                or value["kind"] != "UVPRO_NATIVE_CHARGER_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native charger input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip() or len(provenance["label"]) > 1024):
            raise ValueError("explicit synthetic-fixture provenance required")
        for name, keys in (("readOnlyWords", _RO), ("latchedWords", _LATCHES)):
            words = value[name]
            if type(words) is not dict or set(words) != set(keys):
                raise ValueError("exact native charger word keys required: " + name)
            if not all(_uint16(word) for word in words.values()):
                raise ValueError("native charger words require exact uint16")
        object.__setattr__(self, "read_only_words", MappingProxyType(dict(value["readOnlyWords"])))
        object.__setattr__(self, "latched_words", MappingProxyType(dict(value["latchedWords"])))
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "label", provenance["label"])

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_CHARGER_INPUT", "sha256": self.sha256,
                "label": self.label, "readOnlyWords": dict(self.read_only_words),
                "latchedWords": dict(self.latched_words), "physicalVerified": False,
                "hardwareVerified": False, "timingVerified": False,
                "powerEvents": False, "chargerEvents": False}


class NativeChargerRegisters:
    def __init__(self, validatedinput):
        if type(validatedinput) is not NativeChargerInput:
            raise ValueError("charger input must be validated NativeChargerInput")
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
            raise ValueError("charger address requires exact integer")
        allowed = ((_WRITES.get(pc, (None,))[0] == address
                    or address in _DYNAMIC_WRITES.get(pc, ())) if write
                   else pc in _READ_PCS.get(address, ())) if type(pc) is int else False
        if not self.handles(address) or executing is not True or not allowed:
            raise NativeExecutionError("charger-access-outside-original-instruction", address)

    def read(self, address, pc, executing):
        self._access(address, pc, executing)
        if len(self._reads) >= 4096:
            raise NativeExecutionError("charger-read-log-limit", address)
        value = self._words[address]
        self._reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        self._access(address, pc, executing, write=True)
        if not _uint16(value):
            raise ValueError("charger write requires exact uint16")
        mask = _WRITES[pc][1] if pc in _WRITES else 0xFFFF
        if mask is None:
            revision = self._words[0xFE81]
            mask = 0x0E00 if revision >> 12 == 1 and revision & 0x0F00 == 0 else 0x0C00
        before = self._words[address]
        # Pin globals are not inputs here (compiled 25C1/25C2 are 8/9, not
        # FFFF). Without execution context, prove only preservation within one
        # nibble/bit, not which pin was selected or that its PS path ran.
        if mask in ("nibble", "bit"):
            width = 4 if mask == "nibble" else 1
            candidates = [((1 << width) - 1) << shift for shift in range(0, 16, width)]
            mask = next((m for m in candidates if not (before ^ value) & (0xFFFF ^ m)), 0)
        if pc in _CONSTANT_WRITES and value != _CONSTANT_WRITES[pc]:
            raise NativeExecutionError("charger-write-value-violation", address)
        if (before ^ value) & (0xFFFF ^ mask):
            raise NativeExecutionError("charger-write-preservation-violation", address)
        if len(self._writes) >= 4096:
            raise NativeExecutionError("charger-write-log-limit", address)
        self._writes.append((address, pc, value))
        self._words[address] = value

    def checkpoint(self):
        # Opaque latest-only token; callers cannot supply or alter saved state.
        token = object()
        self._checkpoint = (token, dict(self._words), len(self._reads), len(self._writes))
        return token

    def restore(self, checkpoint):
        saved = self._checkpoint
        if saved is None or checkpoint is not saved[0]:
            raise ValueError("stale or foreign charger checkpoint")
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
                "physicalVerified": False, "hardwareVerified": False,
                "timingVerified": False, "powerEvents": False, "chargerEvents": False}
