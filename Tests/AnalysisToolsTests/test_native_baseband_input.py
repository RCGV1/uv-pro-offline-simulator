"""Offline synthetic input validation; no execution or hardware access."""
import hashlib
import json
from types import MappingProxyType
import unittest
from unittest.mock import patch

import native_baseband_input as baseband


KEYS = ("0022", "f033", "f804", "f01e", "f01f", "f022", "f01c",
        "f00c", "f00a", "f020", "f00d", "f249", "f0cf", "f222",
        "f00e", "f998", "f025", "f026", "f053", "f09f", "f111")


def document():
    return {"kind": "UVPRO_NATIVE_BASEBAND_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "offline baseband"},
            "latchedWords": {key: 0xA500 + index for index, key in enumerate(KEYS)}}


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def fixture(value):
    return baseband.NativeBasebandInput(encoded(value))


class NativeBasebandInputTests(unittest.TestCase):
    def test_requires_explicit_exact_bounded_bytes(self):
        class BytesSubclass(bytes):
            pass

        raw = encoded(document())
        with self.assertRaises(TypeError):
            baseband.NativeBasebandInput()
        for bad in (None, {}, raw.decode(), bytearray(raw), memoryview(raw),
                    BytesSubclass(raw), b"", raw + b" " * (8193 - len(raw))):
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                baseband.NativeBasebandInput(bad)
        padded = raw + b" " * (8192 - len(raw))
        self.assertEqual(baseband.NativeBasebandInput(padded).sha256,
                         hashlib.sha256(padded).hexdigest())

    def test_malformed_json_encoding_and_root_shapes(self):
        raw = encoded(document())
        for bad in (b"{", b"\xff", b"null", b"[]", b"true", b"1", b'"text"',
                    raw + raw, raw + b"x", b"\xef\xbb\xbf" + raw,
                    raw.decode().encode("utf-16"), raw.decode().encode("utf-32"),
                    raw.replace(b"offline baseband", b"invalid\xed\xa0\x80"),
                    raw.replace(b"offline baseband", b"invalid\x00")):
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                baseband.NativeBasebandInput(bad)

    def test_deep_recursion_is_value_error(self):
        raw = encoded(document())
        nested = b"[" * 3000 + b"0" + b"]" * 3000
        for bad in (nested, raw.replace(b"42240", nested)):
            self.assertLessEqual(len(bad), 8192)
            with self.assertRaises(ValueError):
                baseband.NativeBasebandInput(bad)
        with patch.object(baseband.json, "loads", side_effect=RecursionError):
            with self.assertRaises(ValueError):
                baseband.NativeBasebandInput(raw)

    def test_non_json_numeric_constants_rejected_anywhere(self):
        raw = encoded(document())
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            for original in (b"42240", b'"offline baseband"', b'"synthetic-fixture"', b'"schema":1'):
                replacement = b'"schema":' + constant if original == b'"schema":1' else constant
                with self.subTest(constant=constant, field=original), self.assertRaises(ValueError):
                    baseband.NativeBasebandInput(raw.replace(original, replacement))

    def test_duplicate_keys_at_every_level(self):
        value = document()
        raw = encoded(value)
        for section in (value, value["provenance"], value["latchedWords"]):
            for key, item in section.items():
                member = encoded(key) + b":" + encoded(item)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    baseband.NativeBasebandInput(raw.replace(member, member + b"," + member))
        for original, alias in ((b'"schema":1', b'"sch\\u0065ma":1'),
                                (b'"0022":42240', b'"002\\u0032":42240'),
                                (b'"label":"offline baseband"', b'"lab\\u0065l":"other"')):
            with self.assertRaises(ValueError):
                baseband.NativeBasebandInput(raw.replace(original, original + b"," + alias))
        with self.assertRaises(ValueError):
            baseband.NativeBasebandInput(raw.replace(b"42240", b'{"x":1,"x":2}'))

    def test_exact_required_keys_no_defaults(self):
        for section in (None, "provenance", "latchedWords"):
            sample = document() if section is None else document()[section]
            for key in (*sample, "unknown"):
                value = document()
                target = value if section is None else value[section]
                if key == "unknown":
                    target[key] = 1
                else:
                    del target[key]
                with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                    fixture(value)
            if section:
                for bad in (None, [], 0, True, "value", [sample]):
                    value = document()
                    value[section] = bad
                    with self.subTest(section=section, bad=bad), self.assertRaises(ValueError):
                        fixture(value)

    def test_lowercase_hex_keys_only(self):
        for key in ("F033", "0xf033", "f33", "0f033", "f033 ", "f03\u0437", "\ud800"):
            value = document()
            value["latchedWords"][key] = value["latchedWords"].pop("f033")
            with self.subTest(key=repr(key)), self.assertRaises(ValueError):
                fixture(value)

    def test_source_created_cells_never_admitted(self):
        for key in ("f106", "f0d0", "f0ce", "f0f1", "F106", "F0D0", "F0CE", "F0F1"):
            for replace in (False, True):
                value = document()
                value["latchedWords"][key] = 0
                if replace:
                    del value["latchedWords"]["0022"]
                with self.subTest(key=key, replace=replace), self.assertRaises(ValueError):
                    fixture(value)

    def test_exact_schema_and_kind(self):
        for key, bads in (
                ("kind", (None, [], {}, True, 1, "UVPRO_NATIVE_MICBIAS_INPUT")),
                ("schema", (True, False, 1.0, "1", None, 0, 2, [], {}))):
            for bad in bads:
                value = document()
                value[key] = bad
                with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                    fixture(value)

    def test_explicit_synthetic_provenance_only(self):
        for bad in (None, [], {}, True, 1, "physical-capture", "synthetic-fixture "):
            value = document()
            value["provenance"]["kind"] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fixture(value)
        for section in (None, "provenance"):
            for key in ("hardwareMappingVerified", "physicalVerified", "physicalIdentity", "serialNumber"):
                value = document()
                (value if section is None else value[section])[key] = True
                with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                    fixture(value)

    def test_label_requires_nonempty_utf8_with_byte_budget(self):
        for bad in (None, [], {}, True, 1, "", " \t\r\n", "\u2003",
                    "x" * 1025, "\u00e9" * 513, "\U0001f600" * 257,
                    "\ud800", "\udfff", "x\ud800y"):
            value = document()
            value["provenance"]["label"] = bad
            with self.subTest(bad=repr(bad)[:60]), self.assertRaises(ValueError):
                fixture(value)
        for label in ("x", " preserved label ", "x" * 1024, "\u00e9" * 512, "\U0001f600" * 256):
            value = document()
            value["provenance"]["label"] = label
            for raw in (encoded(value), json.dumps(value, ensure_ascii=False).encode("utf-8")):
                with self.subTest(label=repr(label)[:60]):
                    self.assertEqual(baseband.NativeBasebandInput(raw).label, label)

    def test_all_21_words_are_preserved_without_repair(self):
        self.assertEqual(len(KEYS), 21)
        for key in KEYS:
            for word in (0, 1, 0x8000, 0xA5A5, 0xFFFF):
                value = document()
                value["latchedWords"][key] = word
                source = fixture(value)
                self.assertEqual(dict(source.latched_words), value["latchedWords"])
                self.assertEqual(source.to_report()["latchedWords"], value["latchedWords"])
        value = document()
        value["latchedWords"] = dict.fromkeys(KEYS, 0)
        self.assertEqual(dict(fixture(value).latched_words), value["latchedWords"])

    def test_every_word_requires_exact_uint16(self):
        for key in KEYS:
            for bad in (True, False, -1, 65536, 1.0, 0.0, "1", None, [], {},
                        float("nan"), float("inf"), float("-inf")):
                value = document()
                value["latchedWords"][key] = bad
                with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                    fixture(value)
        raw = encoded(document())
        for token in (b"1e0", b"1e999", b"-1e999", b"65535.0", b"9" * 5000):
            with self.subTest(token=token[:20]), self.assertRaises(ValueError):
                baseband.NativeBasebandInput(raw.replace(b"42240", token))

    def test_integer_subclasses_rejected_after_decode(self):
        class IntSubclass(int):
            pass

        for key in ("schema", *KEYS):
            value = document()
            if key == "schema":
                value[key] = IntSubclass(1)
            else:
                value["latchedWords"][key] = IntSubclass(1)
            with patch.object(baseband.json, "loads", return_value=value):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    baseband.NativeBasebandInput(b"{}")

    def test_immutable_slots_and_mapping(self):
        raw = encoded(document())
        source = baseband.NativeBasebandInput(raw)
        self.assertFalse(hasattr(source, "__dict__"))
        self.assertIs(type(source.latched_words), MappingProxyType)
        self.assertTrue(all(type(key) is str for key in source.latched_words))
        self.assertTrue(all(type(word) is int for word in source.latched_words.values()))
        for name in (*source.__slots__, "extra"):
            with self.subTest(name=name), self.assertRaises(AttributeError):
                setattr(source, name, None)
            with self.subTest(name=name), self.assertRaises(AttributeError):
                delattr(source, name)
        with self.assertRaises(TypeError):
            source.latched_words["0022"] = 0
        with self.assertRaises(TypeError):
            del source.latched_words["0022"]
        with self.assertRaises(AttributeError):
            source.__init__(raw)
        with self.assertRaises(AttributeError):
            source.__init__(b"invalid")

    def test_raw_hash_not_normalized(self):
        raw = encoded(document())
        source = baseband.NativeBasebandInput(raw)
        self.assertEqual(source.sha256, hashlib.sha256(raw).hexdigest())
        padded = baseband.NativeBasebandInput(raw + b" ")
        self.assertNotEqual(source.sha256, padded.sha256)
        self.assertEqual(dict(source.latched_words), dict(padded.latched_words))

    def test_report_is_detached_and_explicitly_unverified(self):
        value = document()
        source = fixture(value)
        before = source.to_report()
        self.assertEqual(before, {
            "kind": "EXPLICIT_SYNTHETIC_NATIVE_BASEBAND_INPUT",
            "sha256": hashlib.sha256(encoded(value)).hexdigest(),
            "provenance": dict(value["provenance"]),
            "latchedWords": dict(value["latchedWords"]),
            "hardwareMappingVerified": False, "physicalVerified": False,
            "nativeResetExecuted": False, "completeBoot": False,
            "interruptsGenerated": 0,
        })
        for key in ("hardwareMappingVerified", "physicalVerified", "nativeResetExecuted", "completeBoot"):
            self.assertIs(before[key], False)
        self.assertIs(type(before["interruptsGenerated"]), int)
        report = source.to_report()
        report["latchedWords"].clear()
        report["provenance"]["label"] = "changed"
        report["provenance"]["kind"] = "physical-capture"
        report["physicalVerified"] = True
        value["latchedWords"].clear()
        value["provenance"].clear()
        self.assertEqual(source.to_report(), before)
        self.assertIsNot(source.to_report()["provenance"], source.to_report()["provenance"])
        self.assertIsNot(source.to_report()["latchedWords"], source.to_report()["latchedWords"])

    def test_decoded_dictionary_not_retained(self):
        value = document()
        expected = dict(value["latchedWords"])
        with patch.object(baseband.json, "loads", return_value=value):
            source = baseband.NativeBasebandInput(b"{}")
        value["latchedWords"].clear()
        value["provenance"]["label"] = "changed"
        self.assertEqual(dict(source.latched_words), expected)
        self.assertEqual(source.label, "offline baseband")


if __name__ == "__main__":
    unittest.main()
