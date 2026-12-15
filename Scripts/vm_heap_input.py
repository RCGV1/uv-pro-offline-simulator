"""Explicit deterministic assisted-heap backing, not malloc zeroing or a dump."""
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate assisted heap-input key")
        result[key] = value
    return result


class AssistedHeapInput:
    __slots__ = ("fill_word", "sha256", "label")

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("assisted heap-input configuration is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("assisted heap-input attributes cannot be deleted")

    def __init__(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("assisted heap input requires bounded JSON bytes")
        value = json.loads(raw, object_pairs_hook=_object)
        if (type(value) is not dict or set(value) != {"kind", "schema", "provenance", "startWord", "wordCount", "fillWord"}
                or value["kind"] != "UVPRO_ASSISTED_HEAP_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1
                or type(value["startWord"]) is not int or value["startWord"] != 0x1000
                or type(value["wordCount"]) is not int or value["wordCount"] != 0x3000):
            raise ValueError("assisted heap input requires the exact bounded logical heap schema")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or len(provenance["label"]) > 1024):
            raise ValueError("assisted heap input requires explicit synthetic-fixture provenance")
        fill = value["fillWord"]
        if type(fill) is not int or not 0 <= fill <= 65535:
            raise ValueError("assisted heap fill must be an explicit uint16 word")
        self.fill_word, self.sha256, self.label = fill, hashlib.sha256(raw).hexdigest(), provenance["label"]

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_ASSISTED_HEAP_BACKING", "sha256": self.sha256, "label": self.label,
            "startWord": 0x1000, "wordCount": 0x3000, "fillWord": self.fill_word,
            "hardwareCaptureVerified": False, "physicalLayoutVerified": False,
            "allocationInitializesMemory": False, "reuseClearsStorage": False,
            "guestWritesTrackedSeparately": True, "nativeHeapShared": False}
