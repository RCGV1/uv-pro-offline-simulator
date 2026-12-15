"""Explicit unverified reference page inputs, not an ASIC specification.

No mapping, silicon compatibility, or readiness is established here. Tokens are
opaque: runtime must verify them against ORIGINAL source RAM before binding.
"""
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate reference MMU page-input key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-JSON numeric constant")


def _uint16(value):
    return type(value) is int and 0 <= value <= 65535


class NativeMMUPageInput:
    __slots__ = ("page_words", "window_start", "window_end", "directory_start",
                 "directory_end", "backing_bias", "free_start", "free_end",
                 "capacity_end", "capacity_high_word", "tokens",
                 "initial_page_word", "sha256", "label")

    def __setattr__(self, name, value):
        raise AttributeError("reference MMU page input is immutable")

    def __delattr__(self, name):
        raise AttributeError("reference MMU page input is immutable")

    def __init__(self, raw):
        if hasattr(self, "sha256"):
            raise AttributeError("reference MMU page input is immutable")
        if type(raw) is not bytes or not 0 < len(raw) <= 65536:
            raise ValueError("reference MMU page input requires bounded JSON bytes")
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                               parse_constant=_constant)
        except (RecursionError, UnicodeError, ValueError) as error:
            raise ValueError("invalid reference MMU page JSON") from error
        if (type(value) is not dict or set(value) != {
                "kind", "schema", "provenance", "pageWords", "windowWordRange",
                "directoryWordRange", "backingAddressBias", "freeTokenRAMRange",
                "capacityEndWord", "capacityHighWord", "freePageTokens",
                "initialPageWord", "tokenEncoding"}
                or value["kind"] != "UVPRO_REFERENCE_MMU_PAGE_INPUT"
                or value["tokenEncoding"] != "opaque-direct-uint16"):
            raise ValueError("reference MMU page input schema mismatch")
        for key, expected in (("schema", 1), ("pageWords", 64),
                              ("backingAddressBias", 0x8000),
                              ("capacityEndWord", 0x8331)):
            if type(value[key]) is not int or value[key] != expected:
                raise ValueError("exact reference MMU page constants required")
        for key, expected in (("windowWordRange", [0x6000, 0x8000]),
                              ("directoryWordRange", [0x8000, 0x81ec]),
                              ("freeTokenRAMRange", [0x81ec, 0x8331])):
            words = value[key]
            if (type(words) is not list or len(words) != 2
                    or any(type(word) is not int for word in words)
                    or words != expected):
                raise ValueError("exact reference MMU page ranges required")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip()):
            raise ValueError("explicit synthetic-fixture provenance required")
        try:
            label_bytes = provenance["label"].encode("utf-8")
        except UnicodeError as error:
            raise ValueError("invalid reference MMU label Unicode") from error
        if len(label_bytes) > 1024:
            raise ValueError("reference MMU label exceeds 1024 UTF-8 bytes")
        if not all(_uint16(value[key]) for key in ("capacityHighWord", "initialPageWord")):
            raise ValueError("reference MMU page words require exact uint16")
        tokens = value["freePageTokens"]
        if (type(tokens) is not list or len(tokens) != 325
                or any(not _uint16(token) or token == 0 for token in tokens)
                or len(set(tokens)) != 325):
            raise ValueError("325 unique nonzero exact uint16 tokens required")
        fields = {
            "page_words": value["pageWords"],
            "window_start": value["windowWordRange"][0],
            "window_end": value["windowWordRange"][1],
            "directory_start": value["directoryWordRange"][0],
            "directory_end": value["directoryWordRange"][1],
            "backing_bias": value["backingAddressBias"],
            "free_start": value["freeTokenRAMRange"][0],
            "free_end": value["freeTokenRAMRange"][1],
            "capacity_end": value["capacityEndWord"],
            "capacity_high_word": value["capacityHighWord"],
            "tokens": tuple(tokens), "initial_page_word": value["initialPageWord"],
            "label": provenance["label"], "sha256": hashlib.sha256(raw).hexdigest(),
        }
        for name, item in fields.items():
            object.__setattr__(self, name, item)

    def to_report(self):
        return {
            "kind": "EXPLICIT_UNVERIFIED_REFERENCE_MMU_PAGE_INPUT",
            "schema": 1, "sha256": self.sha256, "label": self.label,
            "provenance": {"kind": "synthetic-fixture", "label": self.label},
            "pageWords": self.page_words,
            "windowWordRange": [self.window_start, self.window_end],
            "directoryWordRange": [self.directory_start, self.directory_end],
            "backingAddressBias": self.backing_bias,
            "freeTokenRAMRange": [self.free_start, self.free_end],
            "capacityEndWord": self.capacity_end,
            "capacityHighWord": self.capacity_high_word,
            "freePageTokens": list(self.tokens),
            "initialPageWord": self.initial_page_word,
            "tokenEncoding": "opaque-direct-uint16",
            "hardwareVerified": False, "siliconCompatible": False,
            "mappingVerified": False, "peripheralReady": False,
        }
