"""Explicit synthetic micbias latches, not physical power or audio behavior.

Static evidence: .local/native-hci-startup/trace.py, hash-pinned SDK19.9 XPV.
Table 5367=(0404,F7BF), native 4F7BF -> 43E31 -> 645CB; the first
actual F434 read is 645B0, not the wrapper entry. Only the original accesses
below are admitted. Change masks are source-local, not hardware semantics.
No native execution, events, timers, physical power, audio or IRQs are modeled.
"""
import hashlib
import json
from types import MappingProxyType

from native_xap_execution import NativeExecutionError


_READ_PCS = MappingProxyType({
    0xF433: frozenset({0x41219, 0x41233}),
    0xF434: frozenset({0x645B0, 0x645BF, 0x64609, 0x64615}),
})
_WRITES = MappingProxyType({
    0x41236: (0xF433, 0x0002),
    0x645C8: (0xF434, 0x0005),
    0x6461E: (0xF434, 0x000A),
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native micbias-input key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-JSON numeric constant in native micbias input")


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


def _unverified():
    return {"physicalVerified": False, "hardwareVerified": False,
            "timingVerified": False, "powerEvents": False, "audioEvents": False,
            "irqEvents": False, "timerEvents": False, "eventsGenerated": 0}


class NativeMicbiasInput:
    __slots__ = ("latched_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native micbias input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native micbias input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native micbias input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native micbias input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                               parse_constant=_constant)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native micbias JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "latchedWords"}
                or value["kind"] != "UVPRO_NATIVE_MICBIAS_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native micbias input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip()):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            label_bytes = provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("native micbias label requires valid UTF-8") from error
        if len(label_bytes) > 1024:
            raise ValueError("native micbias label exceeds UTF-8 byte budget")
        words = value["latchedWords"]
        if type(words) is not dict or set(words) != {"f433", "f434"}:
            raise ValueError("exact native micbias latch keys required")
        if not all(_uint16(word) for word in words.values()):
            raise ValueError("native micbias words require exact uint16")
        object.__setattr__(self, "latched_words", MappingProxyType(dict(words)))
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "label", provenance["label"])

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_MICBIAS_INPUT", "sha256": self.sha256,
                "label": self.label, "latchedWords": dict(self.latched_words),
                **_unverified()}


class NativeMicbiasRegisters:
    def __init__(self, validatedinput, *, first_stream_connect=False):
        if type(validatedinput) is not NativeMicbiasInput:
            raise ValueError("micbias input must be validated NativeMicbiasInput")
        if type(first_stream_connect) is not bool:
            raise ValueError("first StreamConnect profile must be an explicit boolean")
        self._read_pcs, self._write_masks = _READ_PCS, _WRITES
        if first_stream_connect:
            self._read_pcs = {**_READ_PCS, 0xf433: _READ_PCS[0xf433].union(
                (0x4e4b8, 0x4e4bd, 0x4e4c2, 0x4e72a, 0x4e752))}
            self._write_masks = {**_WRITES, 0x4e4bb: (0xf433, 0x10),
                0x4e4c0: (0xf433, 0x20), 0x4e4e4: (0xf433, 0xc0),
                0x4e72e: (0xf433, 0xc0), 0x4e757: (0xf433, 0xc0)}
        self._input = validatedinput
        self._words = {int(key, 16): value
                       for key, value in validatedinput.latched_words.items()}
        self._reads, self._writes = [], []
        self._checkpoint = None

    def bind_boot_selector(self):
        """Enable the PS-driven initializer's bit-zero update on the shared F433 latch."""
        if self._reads or self._writes or 0x64695 in self._write_masks:
            raise ValueError("bind micbias boot selector once before execution")
        self._read_pcs = {**self._read_pcs, 0xf433: self._read_pcs[0xf433].union((0x64688, 0x64692))}
        self._write_masks = {**self._write_masks, 0x64695: (0xf433, 1)}

    def handles(self, address):
        return type(address) is int and address in self._words

    def _access(self, address, pc, executing, write=False):
        if type(address) is not int:
            raise ValueError("micbias address requires exact integer")
        allowed = (self._write_masks.get(pc, (None,))[0] == address if write
                   else pc in self._read_pcs.get(address, ())) if type(pc) is int else False
        if not self.handles(address) or executing is not True or not allowed:
            raise NativeExecutionError("micbias-access-outside-original-instruction", address)

    def read(self, address, pc, executing):
        self._access(address, pc, executing)
        if len(self._reads) >= 4096:
            raise NativeExecutionError("micbias-read-log-limit", address)
        value = self._words[address]
        self._reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        self._access(address, pc, executing, write=True)
        if not _uint16(value):
            raise ValueError("micbias write requires exact uint16")
        mask = self._write_masks[pc][1]
        if (self._words[address] ^ value) & (0xFFFF ^ mask):
            raise NativeExecutionError("micbias-write-preservation-violation", address)
        if len(self._writes) >= 4096:
            raise NativeExecutionError("micbias-write-log-limit", address)
        self._writes.append((address, pc, value))
        self._words[address] = value

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, dict(self._words), len(self._reads), len(self._writes))
        return token

    def restore(self, token):
        saved = self._checkpoint
        if saved is None or token is not saved[0]:
            raise ValueError("stale or foreign micbias checkpoint")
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
                **_unverified()}
