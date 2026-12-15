"""Explicit synthetic F86A input, not a reset controller or cause enum.

The only admitted read is the original SDK19.9 instruction at 4F8C6,
whose words are F800 6A15. No reset, timing, or hardware behavior is modeled.
"""
import hashlib
import json

from native_xap_execution import NativeExecutionError


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate native reset-input key")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("non-JSON numeric constant in native reset input")


class NativeResetInput:
    __slots__ = ("register_word", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native reset input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native reset input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native reset input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native reset input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                               parse_constant=_constant)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native reset JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "readOnlyWords"}
                or value["kind"] != "UVPRO_NATIVE_RESET_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native reset input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip()):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            label_bytes = provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("native reset label requires valid UTF-8") from error
        if len(label_bytes) > 1024:
            raise ValueError("native reset label exceeds UTF-8 byte budget")
        words = value["readOnlyWords"]
        if type(words) is not dict or set(words) != {"f86a"}:
            raise ValueError("exact native reset read-only word required")
        word = words["f86a"]
        if type(word) is not int or not 0 <= word <= 65535:
            raise ValueError("native reset word requires exact uint16")
        object.__setattr__(self, "register_word", word)
        object.__setattr__(self, "label", provenance["label"])
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_RESET_INPUT",
                "sha256": self.sha256, "label": self.label,
                "readOnlyWords": {"f86a": self.register_word},
                "physicalVerified": False, "hardwareVerified": False,
                "resetExecuted": False, "eventsGenerated": 0}


class NativeResetRegister:
    def __init__(self, validatedInput):
        if type(validatedInput) is not NativeResetInput:
            raise ValueError("reset input must be validated NativeResetInput")
        self._input = validatedInput
        self._reads = []
        self._checkpoint = None

    def handles(self, addr):
        return type(addr) is int and addr == 0xF86A

    def read(self, addr, pc, executing):
        if type(addr) is not int:
            raise ValueError("reset address requires exact integer")
        if (not self.handles(addr) or type(pc) is not int or pc != 0x4F8C6
                or executing is not True):
            raise NativeExecutionError("reset-access-outside-original-instruction", addr)
        if len(self._reads) >= 256:
            raise NativeExecutionError("reset-read-log-limit", addr)
        word = self._input.register_word
        self._reads.append((addr, pc, word))
        return word

    def write(self, addr, value, pc, executing):
        if type(addr) is not int:
            raise ValueError("reset address requires exact integer")
        raise NativeExecutionError("reset-register-read-only", addr)

    def checkpoint(self):
        token = object()
        self._checkpoint = (token, len(self._reads))
        return token

    def restore(self, checkpoint):
        saved = self._checkpoint
        if saved is None or checkpoint is not saved[0]:
            raise ValueError("stale or foreign reset checkpoint")
        del self._reads[saved[1]:]
        self._checkpoint = None

    def snapshot(self):
        return {"input": self._input.to_report(), "readCount": len(self._reads),
                "readTail": [{"address": addr, "pc": pc, "value": word}
                             for addr, pc, word in self._reads[-32:]],
                "physicalVerified": False, "hardwareVerified": False,
                "resetExecuted": False, "eventsGenerated": 0}
