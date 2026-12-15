"""Synthetic security-input validation only; no hardware or native heap evidence."""
import hashlib
import json
import unittest
from unittest.mock import patch

from native_security_heap import NativeSecurityHeapInput


def source_fixture(**changes):
    value = {
        "kind": "UVPRO_NATIVE_SECURITY_HEAP_INPUT",
        "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "unit-test synthetic input"},
        "tailWords": [0x1234, 0xabcd],
    }
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value).encode("utf-8")


def security_input(**changes):
    return NativeSecurityHeapInput(encoded(source_fixture(**changes)))


class NativeSecurityInputTests(unittest.TestCase):
    def test_raw_requires_exact_bytes(self):
        class BytesSubclass(bytes):
            pass

        raw = encoded(source_fixture())
        for invalid in (None, True, 1, {}, [], raw.decode(), bytearray(raw),
                        memoryview(raw), BytesSubclass(raw)):
            with self.subTest(raw=repr(invalid)[:80]), self.assertRaises(ValueError):
                NativeSecurityHeapInput(invalid)

    def test_raw_length_boundary_and_digest_include_whitespace(self):
        raw = encoded(source_fixture())
        bounded = raw + b" " * (8192 - len(raw))
        value = NativeSecurityHeapInput(bounded)
        self.assertEqual(value.tail_words, (0x1234, 0xabcd))
        self.assertEqual(value.sha256, hashlib.sha256(bounded).hexdigest())
        self.assertNotEqual(value.sha256, NativeSecurityHeapInput(raw).sha256)
        for invalid in (b"", b" ", bounded + b" ", raw + b" " * 8192):
            with self.subTest(length=len(invalid)), self.assertRaises(ValueError):
                NativeSecurityHeapInput(invalid)

    def test_malformed_json_and_non_object_roots_are_rejected(self):
        for raw in (b"{", b"{} trailing", b"\xff", b"null", b"[]", b"1", b"true", b'"input"'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                NativeSecurityHeapInput(raw)

    def test_exact_required_top_level_keys(self):
        for key in source_fixture():
            value = source_fixture()
            del value[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                NativeSecurityHeapInput(encoded(value))
        for key in ("extra", "cursor", "hardwareCaptureVerified", "fullNativeVMHeapBackend"):
            with self.subTest(extra=key), self.assertRaises(ValueError):
                security_input(**{key: False})

    def test_kind_and_schema_are_exact(self):
        for kind in (None, True, 1, [], {}, "", "UVPRO_NATIVE_SECURITY_INPUT",
                     "UVPRO_NATIVE_SECURITY_HEAP_INPUT "):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                security_input(kind=kind)
        for schema in (None, True, False, 0, -1, 2, 1.0, "1", [], {}):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                security_input(schema=schema)

    def test_provenance_requires_exact_synthetic_shape(self):
        invalid = (None, True, 1, [], "synthetic-fixture", {},
                   {"kind": "synthetic-fixture"}, {"label": "test"},
                   {"kind": "hardware-capture", "label": "test"},
                   {"kind": None, "label": "test"},
                   {"kind": "synthetic-fixture", "label": "test", "verified": False})
        for provenance in invalid:
            with self.subTest(provenance=provenance), self.assertRaises(ValueError):
                security_input(provenance=provenance)

    def test_label_is_nonblank_bounded_string(self):
        for label in (None, True, 0, [], {}, "", " \t\r\n", "\u2003", "x" * 1025):
            with self.subTest(label=repr(label)[:80]), self.assertRaises(ValueError):
                security_input(provenance={"kind": "synthetic-fixture", "label": label})
        for label in ("x", "x" * 1024, "  explicit fixture  ", "synthetic \u2603"):
            with self.subTest(label=label):
                value = security_input(provenance={"kind": "synthetic-fixture", "label": label})
                self.assertEqual(value.label, label)

    def test_tail_requires_exactly_two_uint16_words(self):
        for words in ([0, 65535], [65535, 0], [0, 0], [65535, 65535]):
            with self.subTest(words=words):
                self.assertEqual(security_input(tailWords=words).tail_words, tuple(words))
        for words in (None, True, 2, "0,1", {}, [], [0], [0, 1, 2]):
            with self.subTest(words=words), self.assertRaises(ValueError):
                security_input(tailWords=words)
        for word in (-1, 65536, True, False, 0.0, 1.0, "0", None, [], {}):
            for index in range(2):
                words = [0, 0]
                words[index] = word
                with self.subTest(word=word, index=index), self.assertRaises(ValueError):
                    security_input(tailWords=words)

    def test_parser_values_do_not_allow_integer_or_container_subclasses(self):
        class IntSubclass(int):
            pass

        class ListSubclass(list):
            pass

        class StrSubclass(str):
            pass

        # JSON cannot encode subclass identity; inject decoded values at the parser boundary.
        invalid = [source_fixture(schema=IntSubclass(1)),
                   source_fixture(tailWords=(0, 1)),
                   source_fixture(tailWords=ListSubclass([0, 1])),
                   source_fixture(provenance={"kind": "synthetic-fixture",
                                              "label": StrSubclass("test")})]
        for index in range(2):
            words = [0, 0]
            words[index] = IntSubclass(0)
            invalid.append(source_fixture(tailWords=words))
        for value in invalid:
            with self.subTest(value=value), patch("native_security_heap.json.loads", return_value=value):
                with self.assertRaises(ValueError):
                    NativeSecurityHeapInput(encoded(source_fixture()))

    def test_duplicate_keys_rejected_even_when_values_agree(self):
        raw = encoded(source_fixture())
        duplicates = []
        for key, value in source_fixture().items():
            prefix = encoded({key: value})[:-1] + b", "
            duplicates.append(prefix + raw[1:])
        for key, value in source_fixture()["provenance"].items():
            token = encoded(key) + b": " + encoded(value)
            duplicates.append(raw.replace(token, token + b", " + token))
        duplicates.append(b'{"sch\\u0065ma": 1, ' + raw[1:])
        for duplicate in duplicates:
            with self.subTest(raw=duplicate), self.assertRaises(ValueError):
                NativeSecurityHeapInput(duplicate)

    def test_configuration_is_slotted_immutable_and_has_no_cursor(self):
        value = security_input()
        self.assertFalse(hasattr(value, "__dict__"))
        self.assertIs(type(value.tail_words), tuple)
        self.assertFalse(hasattr(value, "cursor"))
        before = value.to_report()
        for name in ("tail_words", "sha256", "label"):
            with self.subTest(assignment=name), self.assertRaises(AttributeError):
                setattr(value, name, getattr(value, name))
            with self.subTest(deletion=name), self.assertRaises(AttributeError):
                delattr(value, name)
        for name in ("cursor", "extra"):
            with self.subTest(assignment=name), self.assertRaises(AttributeError):
                setattr(value, name, 0)
            with self.subTest(deletion=name), self.assertRaises(AttributeError):
                delattr(value, name)
        with self.assertRaises(TypeError):
            value.tail_words[0] = 0
        with self.assertRaises(AttributeError):
            value.tail_words += (0,)
        self.assertEqual(value.to_report(), before)

    def test_report_exact_contract_and_detached_mutable_containers(self):
        raw = encoded(source_fixture())
        value = NativeSecurityHeapInput(raw)
        expected = {
            "kind": "EXPLICIT_SYNTHETIC_SECURITY_HEAP_INPUT",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "label": source_fixture()["provenance"]["label"],
            "tailWords": [0x1234, 0xabcd],
            "guestOffsets": [26, 27],
            "hardwareCaptureVerified": False,
            "fullNativeVMHeapBackend": False,
        }
        first, second = value.to_report(), value.to_report()
        self.assertIs(type(first), dict)
        self.assertEqual(first, expected)
        self.assertEqual(second, expected)
        self.assertEqual(value.sha256, expected["sha256"])
        self.assertEqual(value.label, expected["label"])
        for key in ("hardwareCaptureVerified", "fullNativeVMHeapBackend"):
            self.assertIs(first[key], False)
        self.assertIsNot(first, second)
        for key in ("tailWords", "guestOffsets"):
            self.assertIs(type(first[key]), list)
            self.assertIsNot(first[key], second[key])
            first[key][:] = [999]
        first["label"] = "changed"
        first.clear()
        self.assertEqual(second, expected)
        self.assertEqual(value.to_report(), expected)
        self.assertEqual(value.tail_words, (0x1234, 0xabcd))


if __name__ == "__main__":
    unittest.main()
