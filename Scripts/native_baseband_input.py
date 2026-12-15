"""Explicit synthetic baseband latches, never hardware identity or boot evidence.

Source-created F106/F0D0/F0CE/F0F1 cells are not fixture inputs. No latch
defaults, repair, native execution, or physical behavior is supplied here.
"""
import hashlib
import json
from types import MappingProxyType


_KEYS = frozenset({
    "0022", "f033", "f804", "f01e", "f01f", "f022", "f01c",
    "f00c", "f00a", "f020", "f00d", "f249", "f0cf", "f222",
    "f00e", "f998", "f025", "f026", "f053", "f09f", "f111",
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native baseband-input key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-JSON numeric constant in native baseband input")


class NativeBasebandInput:
    __slots__ = ("latched_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native baseband input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native baseband input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native baseband input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native baseband input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                               parse_constant=_constant)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native baseband JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "latchedWords"}
                or value["kind"] != "UVPRO_NATIVE_BASEBAND_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native baseband input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip()):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            label_bytes = provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("native baseband label requires valid UTF-8") from error
        if len(label_bytes) > 1024:
            raise ValueError("native baseband label exceeds UTF-8 byte budget")
        words = value["latchedWords"]
        if type(words) is not dict or set(words) != _KEYS:
            raise ValueError("exact native baseband latch keys required")
        if any(type(word) is not int or not 0 <= word <= 65535
               for word in words.values()):
            raise ValueError("native baseband words require exact uint16s")
        object.__setattr__(self, "latched_words", MappingProxyType(dict(words)))
        object.__setattr__(self, "label", provenance["label"])
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_BASEBAND_INPUT",
                "sha256": self.sha256,
                "provenance": {"kind": "synthetic-fixture", "label": self.label},
                "latchedWords": dict(self.latched_words),
                "hardwareMappingVerified": False, "physicalVerified": False,
                "nativeResetExecuted": False, "completeBoot": False,
                "interruptsGenerated": 0}
