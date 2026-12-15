"""Offline reference-contract validation only; no hardware or native execution."""
import hashlib
import json
import unittest

from native_mmu_page_input import NativeMMUPageInput


def document():
    return {
        "kind": "UVPRO_REFERENCE_MMU_PAGE_INPUT", "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "offline reference"},
        "pageWords": 64, "windowWordRange": [0x6000, 0x8000],
        "directoryWordRange": [0x8000, 0x81ec], "backingAddressBias": 0x8000,
        "freeTokenRAMRange": [0x81ec, 0x8331], "capacityEndWord": 0x8331,
        "capacityHighWord": 0x1234, "freePageTokens": list(range(325, 0, -1)),
        "initialPageWord": 0xabcd, "tokenEncoding": "opaque-direct-uint16",
    }


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def page_input(value=None):
    return NativeMMUPageInput(encoded(document() if value is None else value))


class NativeMMUPageInputTests(unittest.TestCase):
    def test_exact_bytes_and_size_boundaries(self):
        class BytesSubclass(bytes):
            pass
        raw = encoded(document())
        for size in (65535, 65536):
            data = raw + b" " * (size - len(raw))
            self.assertEqual(NativeMMUPageInput(data).sha256, hashlib.sha256(data).hexdigest())
        for bad in (None, {}, raw.decode(), bytearray(raw), memoryview(raw),
                    BytesSubclass(raw), b"", raw + b" " * (65537 - len(raw))):
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                NativeMMUPageInput(bad)
        with self.assertRaises(TypeError):
            NativeMMUPageInput()

    def test_hash_exact_byte_identity(self):
        raw = encoded(document())
        variants = (raw, raw + b" ", b"\n" + raw,
                    json.dumps(document(), indent=2).encode(),
                    raw.replace(b'"schema"', b'"sch\\u0065ma"'))
        hashes = []
        for data in variants:
            source = NativeMMUPageInput(data)
            self.assertEqual(source.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(source.tokens, tuple(document()["freePageTokens"]))
            hashes.append(source.sha256)
        self.assertEqual(len(set(hashes)), len(variants))

    def test_all_keys_required_and_extras_rejected(self):
        for section in ("root", "provenance"):
            for key in (*self.target(document(), section), "unknown", "ready", "pointer",
                        "hardwareVerified", "pageReady", "fill"):
                value = document()
                target = self.target(value, section)
                if key in target:
                    del target[key]
                else:
                    target[key] = 0
                with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                    page_input(value)

    @staticmethod
    def target(value, section):
        return value if section == "root" else value[section]

    def test_duplicates_and_escaped_aliases_at_every_level(self):
        raw = encoded(document())
        for section in ("root", "provenance"):
            for key, item in self.target(document(), section).items():
                member = encoded(key) + b":" + encoded(item)
                alias = ('"\\u%04x%s"' % (ord(key[0]), key[1:])).encode()
                for duplicate in (member, alias + b":" + encoded(item)):
                    with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                        NativeMMUPageInput(raw.replace(member, member + b"," + duplicate, 1))

    def test_fixed_numeric_fields_are_exact(self):
        for key in ("schema", "pageWords", "backingAddressBias", "capacityEndWord"):
            good = document()[key]
            for bad in (True, False, float(good), str(good), None, [], {}, good - 1,
                        good + 1, float("nan"), float("inf"), -float("inf")):
                value = document()
                value[key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                    page_input(value)

    def test_exact_ranges_and_elements(self):
        for key in ("windowWordRange", "directoryWordRange", "freeTokenRAMRange"):
            for bad in (None, {}, True, "range", [], document()[key][:1],
                        document()[key] + [0], list(reversed(document()[key]))):
                value = document()
                value[key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                    page_input(value)
            for index in (0, 1):
                for bad in (True, False, float(document()[key][index]), "1", None,
                            [], {}, document()[key][index] + 1):
                    value = document()
                    value[key][index] = bad
                    with self.subTest(key=key, index=index, value=bad), self.assertRaises(ValueError):
                        page_input(value)

    def test_explicit_uint16_words(self):
        for key, attr in (("capacityHighWord", "capacity_high_word"),
                          ("initialPageWord", "initial_page_word")):
            for good in (0, 1, 32768, 65535):
                value = document()
                value[key] = good
                self.assertEqual(getattr(page_input(value), attr), good)
            for bad in (True, False, -1, 65536, 1.0, "1", None, [], {},
                        float("nan"), float("inf"), -float("inf")):
                value = document()
                value[key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                    page_input(value)

    def test_token_count_type_uniqueness_and_uint16(self):
        for bad in (None, {}, True, 325, "tokens", [], list(range(1, 325)),
                    list(range(1, 327)), [1] * 325):
            value = document()
            value["freePageTokens"] = bad
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                page_input(value)
        for index in (0, 162, 324):
            for bad in (0, -1, 65536, True, False, 1.0, "1", None, [], {},
                        float("nan"), float("inf"), -float("inf")):
                value = document()
                value["freePageTokens"][index] = bad
                with self.subTest(index=index, value=bad), self.assertRaises(ValueError):
                    page_input(value)

    def test_opaque_tokens_preserve_order_without_ramp_inference(self):
        value = document()
        tokens = [65535, 1, 0x8123] + list(range(1000, 1322))
        value["freePageTokens"] = tokens
        self.assertEqual(page_input(value).tokens, tuple(tokens))
        value["freePageTokens"] = tokens[::-1]
        self.assertEqual(page_input(value).tokens, tuple(tokens[::-1]))

    def test_schema_strings_and_provenance(self):
        for section, key in (("root", "kind"), ("root", "tokenEncoding"),
                             ("provenance", "kind")):
            for bad in (None, [], {}, True, 1, "", "hardware-capture", "other"):
                value = document()
                self.target(value, section)[key] = bad
                with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                    page_input(value)
        for bad in (None, [], True, 1, "synthetic-fixture"):
            value = document()
            value["provenance"] = bad
            with self.assertRaises(ValueError):
                page_input(value)

    def test_label_utf8_byte_boundaries(self):
        for good in ("x" * 1024, "\u00e9" * 512, "\U0001f4fb" * 256, " reference "):
            value = document()
            value["provenance"]["label"] = good
            self.assertEqual(page_input(value).label, good)
        for bad in (None, True, 1, [], {}, "", " \t\n", "\u2003", "x" * 1025,
                    "\u00e9" * 513, "\U0001f4fb" * 257, "\ud800", "\udfff"):
            value = document()
            value["provenance"]["label"] = bad
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                page_input(value)

    def test_malformed_utf8_recursion_and_extra_json_values(self):
        raw = encoded(document())
        for bad in (b"{", b"\xff", b"null", b"[]", b"true", b"1", b'"text"',
                    raw + raw, raw + b" null", raw + b"\x00",
                    b"[" * 3000 + b"]" * 3000, raw.decode().encode("utf-16"),
                    b"\xef\xbb\xbf" + raw,
                    raw.replace(b"offline reference", b"\xed\xa0\x80"),
                    raw.replace(b"offline reference", b"\\ud800"),
                    raw.replace(b"offline reference", b"\\udfff")):
            with self.subTest(value=repr(bad)[:60]), self.assertRaises(ValueError):
                NativeMMUPageInput(bad)

    def test_immutable_exact_slots_and_no_reinitialization(self):
        source = page_input()
        self.assertEqual(source.__slots__, (
            "page_words", "window_start", "window_end", "directory_start",
            "directory_end", "backing_bias", "free_start", "free_end",
            "capacity_end", "capacity_high_word", "tokens", "initial_page_word",
            "sha256", "label"))
        self.assertFalse(hasattr(source, "__dict__"))
        self.assertIs(type(source.tokens), tuple)
        for name in (*source.__slots__, "extra"):
            with self.assertRaises(AttributeError):
                setattr(source, name, None)
            with self.assertRaises(AttributeError):
                delattr(source, name)
        with self.assertRaises(TypeError):
            source.tokens[0] = 2
        with self.assertRaises(AttributeError):
            source.__init__(encoded(document()))

    def test_detached_report_is_explicitly_unverified_reference(self):
        source = page_input()
        before = source.to_report()
        self.assertEqual(before["kind"], "EXPLICIT_UNVERIFIED_REFERENCE_MMU_PAGE_INPUT")
        self.assertEqual(before["sha256"], source.sha256)
        self.assertEqual(before["label"], source.label)
        for key, item in document().items():
            if key != "kind":
                self.assertEqual(before[key], item)
        for key in ("hardwareVerified", "siliconCompatible", "mappingVerified", "peripheralReady"):
            self.assertIs(before[key], False)
        report = source.to_report()
        for key in ("windowWordRange", "directoryWordRange", "freeTokenRAMRange", "freePageTokens"):
            report[key][0] = 0
            report[key].clear()
        report["provenance"]["label"] = "changed"
        report.clear()
        self.assertEqual(source.to_report(), before)


if __name__ == "__main__":
    unittest.main()
