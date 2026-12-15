"""Explicit static power-register fixture, not measured UV-Pro power state."""
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native power-input key")
        result[key] = value
    return result


class NativePowerInput:
    __slots__ = ("register_word", "sha256", "label")

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("native power-input configuration is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("native power-input attributes cannot be deleted")

    def __init__(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native power input requires bounded JSON bytes")
        value = json.loads(raw, object_pairs_hook=_object)
        if (type(value) is not dict or set(value) != {"kind", "schema", "provenance", "registerF3C5"}
                or value["kind"] != "UVPRO_NATIVE_POWER_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native power input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or len(provenance["label"]) > 1024):
            raise ValueError("native power input requires explicit synthetic-fixture provenance")
        if type(value["registerF3C5"]) is not int or not 0 <= value["registerF3C5"] <= 65535:
            raise ValueError("native power register requires an exact uint16 word")
        self.register_word = value["registerF3C5"]
        self.sha256, self.label = hashlib.sha256(raw).hexdigest(), provenance["label"]

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_POWER_INPUT", "sha256": self.sha256,
            "label": self.label, "registerF3C5": self.register_word,
            "physicalStateCaptured": False, "hardwareRegisterVerified": False,
            "powerTransitionsImplemented": False, "chargerEventsGenerated": 0}
