"""Bounded raw external synthetic-capacity reads, not hardware captures.

Pairs are ordered F8AB, F8AA inputs only. They establish neither MMU mapping
nor page/peripheral readiness. No pointer, ready value, or sample is inferred.
"""
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native MMU-input key")
        result[key] = value
    return result


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


class NativeMMUInput:
    __slots__ = ("samples", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("native MMU input is immutable")

    def __delattr__(self, name):
        raise AttributeError("native MMU input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("native MMU input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 32768:
            raise ValueError("native MMU input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid native MMU JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "samples"}
                or value["kind"] != "UVPRO_NATIVE_MMU_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native MMU input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip() or len(provenance["label"]) > 1024):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("invalid native MMU label Unicode") from error
        samples = value["samples"]
        if type(samples) is not list or not 1 <= len(samples) <= 128:
            raise ValueError("native MMU input requires 1..128 explicit samples")
        for sample in samples:
            if type(sample) is not dict or set(sample) != {"f8ab", "f8aa"}:
                raise ValueError("exact native MMU raw sample keys required")
            if not all(_uint16(word) for word in sample.values()):
                raise ValueError("native MMU raw samples require exact uint16")
        object.__setattr__(self, "samples", tuple(
            (sample["f8ab"], sample["f8aa"]) for sample in samples))
        object.__setattr__(self, "label", provenance["label"])
        object.__setattr__(self, "sha256", hashlib.sha256(raw).hexdigest())

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_MMU_INPUT", "sha256": self.sha256,
                "label": self.label,
                "rawSamplePairs": [{"f8ab": ab, "f8aa": aa} for ab, aa in self.samples],
                "semantics": "RAW_EXTERNAL_SYNTHETIC_CAPACITY_READS",
                "hardwareVerified": False, "mappingVerified": False,
                "peripheralReady": False, "pageReady": False}
