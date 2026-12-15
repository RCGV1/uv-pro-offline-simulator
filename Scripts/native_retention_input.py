"""Explicit synthetic raw retention RAM, outside CRT zeroing through EFDF.

EFE0..EFE9 and EFEB..EFF1 must be supplied, never inferred from a boot flag or
repaired into valid magic/checksum contents. This is not a hardware capture.
"""
import hashlib
import json


_ADDRESSES = (*range(0xEFE0, 0xEFEA), *range(0xEFEB, 0xEFF2))
_KEYS = tuple(format(address, "04x") for address in _ADDRESSES)


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate native retention-input key")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("non-JSON numeric constant in native retention input")


class NativeRetentionInput:
    __slots__ = ("retained_words", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native retention input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native retention input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native retention input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native retention input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                               parse_constant=_constant)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native retention JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "retainedWords"}
                or value["kind"] != "UVPRO_NATIVE_RETENTION_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native retention input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip()):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            label_bytes = provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("native retention label requires valid UTF-8") from error
        if len(label_bytes) > 1024:
            raise ValueError("native retention label exceeds UTF-8 byte budget")
        words = value["retainedWords"]
        if type(words) is not dict or set(words) != set(_KEYS):
            raise ValueError("exact native retention words required")
        if any(type(word) is not int or not 0 <= word <= 65535
               for word in words.values()):
            raise ValueError("native retention words require exact uint16s")
        object.__setattr__(self, "retained_words", tuple(words[key] for key in _KEYS))
        object.__setattr__(self, "label", provenance["label"])
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())

    def memory_inputs(self):
        return dict(zip(_ADDRESSES, self.retained_words))

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_RETENTION_INPUT",
                "sha256": self.sha256,
                "provenance": {"kind": "synthetic-fixture", "label": self.label},
                "retainedWords": dict(zip(_KEYS, self.retained_words)),
                "hardwareVerified": False, "nativeResetExecuted": False}
