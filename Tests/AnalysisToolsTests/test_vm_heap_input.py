"""Explicit synthetic heap backing is neither ownership nor guest initialization."""
import hashlib
import json
import unittest

from vm_assisted_hle import AssistedMemoryVM
from vm_compiler_model import UninitializedVMRead
from vm_heap_input import AssistedHeapInput
from vm_isa_model import UnsupportedInstruction


def fixture(**changes):
    value = {
        "kind": "UVPRO_ASSISTED_HEAP_INPUT",
        "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "heap test fixture"},
        "startWord": 4096,
        "wordCount": 12288,
        "fillWord": 0x1357,
    }
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


class AssistedHeapInputTests(unittest.TestCase):
    def test_valid_uint16_endpoints_and_report_contract(self):
        for fill in (0, 1, 0x1357, 65535):
            with self.subTest(fill=fill):
                raw = encoded(fixture(fillWord=fill))
                source = AssistedHeapInput(raw)
                self.assertEqual(source.fill_word, fill)
                self.assertEqual(source.label, "heap test fixture")
                self.assertEqual(source.sha256, hashlib.sha256(raw).hexdigest())
                self.assertEqual(source.to_report(), {
                    "kind": "EXPLICIT_SYNTHETIC_ASSISTED_HEAP_BACKING",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "label": "heap test fixture",
                    "startWord": 4096,
                    "wordCount": 12288,
                    "fillWord": fill,
                    "hardwareCaptureVerified": False,
                    "physicalLayoutVerified": False,
                    "allocationInitializesMemory": False,
                    "reuseClearsStorage": False,
                    "guestWritesTrackedSeparately": True,
                    "nativeHeapShared": False,
                })

    def test_raw_input_requires_exact_bounded_bytes(self):
        class BytesSubclass(bytes):
            pass

        raw = encoded(fixture())
        for invalid in (None, True, {}, raw.decode(), bytearray(raw), memoryview(raw),
                        BytesSubclass(raw), b"", raw + b" " * (8193 - len(raw))):
            with self.subTest(raw_type=type(invalid), length=getattr(invalid, "__len__", lambda: 0)()):
                with self.assertRaises(ValueError):
                    AssistedHeapInput(invalid)
        bounded = raw + b" " * (8192 - len(raw))
        self.assertEqual(AssistedHeapInput(bounded).sha256, hashlib.sha256(bounded).hexdigest())

    def test_malformed_json_and_non_object_roots_are_rejected(self):
        for raw in (b"{", b"{} trailing", b"\xff", b"null", b"true", b"1", b'"fixture"', b"[]"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                AssistedHeapInput(raw)

    def test_schema_requires_exact_fields(self):
        for field in fixture():
            value = fixture()
            del value[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                AssistedHeapInput(encoded(value))
        with self.assertRaises(ValueError):
            AssistedHeapInput(encoded(fixture(extra=0)))

    def test_duplicate_keys_are_rejected_even_when_values_agree(self):
        raw = encoded(fixture())
        for field, value in fixture().items():
            duplicate = b"{" + encoded(field) + b":" + encoded(value) + b"," + raw[1:]
            with self.subTest(field=field), self.assertRaises(ValueError):
                AssistedHeapInput(duplicate)
        for field, value in fixture()["provenance"].items():
            duplicate = raw.replace(b'"provenance":{',
                                    b'"provenance":{' + encoded(field) + b":" + encoded(value) + b",")
            with self.subTest(provenance=field), self.assertRaises(ValueError):
                AssistedHeapInput(duplicate)

    def test_kind_and_fixed_integer_fields_are_exact(self):
        cases = {
            "kind": (None, True, 1, [], {}, "", "UVPRO_ASSISTED_HEAP_INPUT "),
            "schema": (None, True, False, 1.0, "1", [], {}, 0, 2),
            "startWord": (None, True, False, 4096.0, "4096", [], {}, 4095, 4097, -1),
            "wordCount": (None, True, False, 12288.0, "12288", [], {}, 12287, 12289, -1),
        }
        for field, invalids in cases.items():
            for invalid in invalids:
                with self.subTest(field=field, value=invalid), self.assertRaises(ValueError):
                    AssistedHeapInput(encoded(fixture(**{field: invalid})))

    def test_fill_requires_exact_uint16_integer(self):
        for invalid in (None, True, False, 0.0, 65535.0, "0", [], {}, -1, 65536, 2 ** 64):
            with self.subTest(fill=invalid), self.assertRaises(ValueError):
                AssistedHeapInput(encoded(fixture(fillWord=invalid)))

    def test_provenance_requires_exact_synthetic_schema(self):
        invalids = (None, True, "synthetic-fixture", [], {},
                    {"kind": "synthetic-fixture"}, {"label": "fixture"},
                    {"kind": "synthetic-fixture", "label": "fixture", "extra": 0})
        for invalid in invalids:
            with self.subTest(provenance=invalid), self.assertRaises(ValueError):
                AssistedHeapInput(encoded(fixture(provenance=invalid)))
        for kind in (None, True, 1, [], {}, "captured-heap", "synthetic-fixture "):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                AssistedHeapInput(encoded(fixture(provenance={"kind": kind, "label": "fixture"})))

    def test_provenance_label_is_nonblank_string_of_at_most_1024_characters(self):
        for label in (None, True, 1, [], {}, "", " \t\r\n", "x" * 1025):
            with self.subTest(label=label), self.assertRaises(ValueError):
                AssistedHeapInput(encoded(fixture(provenance={"kind": "synthetic-fixture", "label": label})))
        for label in ("x", " x ", "x" * 1024):
            with self.subTest(length=len(label)):
                source = AssistedHeapInput(encoded(fixture(provenance={"kind": "synthetic-fixture", "label": label})))
                self.assertEqual(source.label, label)

    def test_all_configuration_is_immutable(self):
        source = AssistedHeapInput(encoded(fixture()))
        before = source.to_report()
        for name, value in (("fill_word", 0), ("sha256", "changed"), ("label", "changed"),
                            ("startWord", 0), ("wordCount", 1), ("extra", True)):
            with self.subTest(attribute=name):
                with self.assertRaises(AttributeError):
                    setattr(source, name, value)
                with self.assertRaises(AttributeError):
                    delattr(source, name)
                self.assertEqual(source.to_report(), before)
        self.assertFalse(hasattr(source, "__dict__"))

    def test_reports_are_fresh_and_detached(self):
        source = AssistedHeapInput(encoded(fixture()))
        original = source.to_report()
        report = source.to_report()
        self.assertIsNot(report, original)
        for key in report:
            report[key] = None
        report["extra"] = []
        report.clear()
        self.assertEqual(source.to_report(), original)
        self.assertEqual(source.fill_word, 0x1357)
        self.assertEqual(source.label, "heap test fixture")


class AssistedHeapMemoryTests(unittest.TestCase):
    def machine(self, **options):
        return AssistedMemoryVM([], (), AssistedMemoryVM.IMPLEMENTED, **options)

    def backed_machine(self, fill=0x1357):
        return self.machine(logical_stack_contract=True,
                            heap_input=AssistedHeapInput(encoded(fixture(fillWord=fill))))

    def test_backing_seeds_only_the_exact_heap_extent(self):
        baseline = self.machine(logical_stack_contract=True)
        for fill in (0, 0x1357, 65535):
            with self.subTest(fill=fill):
                machine = self.backed_machine(fill)
                self.assertEqual(machine.memory[:0x1000], baseline.memory[:0x1000])
                self.assertEqual(machine.memory[0x1000:0x4000], [fill] * 0x3000)
                self.assertEqual(machine.memory[0x4000:], baseline.memory[0x4000:])
                self.assertEqual(machine.initialized_data, set())
                self.assertEqual(machine.heap.blocks, {})

    def test_allocation_allows_supplied_words_without_marking_guest_writes(self):
        for fill in (0, 0x1357, 65535):
            with self.subTest(fill=fill):
                machine = self.backed_machine(fill)
                pointer = machine.heap.allocate(0x3000)
                self.assertEqual(pointer, 0x1000)
                self.assertEqual(machine.initialized_data, set())
                self.assertEqual([machine.read(word) for word in range(0x1000, 0x4000)],
                                 [fill] * 0x3000)
                self.assertEqual(machine.initialized_data, set())

    def test_unowned_and_freed_heap_reads_remain_rejected(self):
        machine = self.backed_machine()
        for address in (0x1000, 0x1001, 0x3fff):
            with self.subTest(unowned=address), self.assertRaisesRegex(UnsupportedInstruction, "unowned assisted heap"):
                machine.read(address)
        pointer = machine.heap.allocate(2)
        machine.write(pointer, 0x2468)
        with self.assertRaisesRegex(UnsupportedInstruction, "unowned assisted heap"):
            machine.read(pointer + 2)
        machine.release_message(pointer)
        for address in (pointer, pointer + 1):
            with self.subTest(freed=address), self.assertRaisesRegex(UnsupportedInstruction, "unowned assisted heap"):
                machine.read(address)

    def test_reallocation_preserves_guest_storage_for_zero_and_nonzero_fill(self):
        for fill in (0, 0x1357):
            with self.subTest(fill=fill):
                machine = self.backed_machine(fill)
                pointer = machine.heap.allocate(3)
                other = machine.heap.allocate(1)
                machine.write(pointer, 0xbeef)
                machine.write(pointer + 1, 0)
                machine.write(other, 0x5678)
                self.assertEqual(machine.initialized_data, {pointer, pointer + 1, other})
                expected = [0xbeef, 0, fill]
                machine.release_message(pointer)
                self.assertEqual(machine.initialized_data, {other})
                self.assertEqual(machine.memory[pointer:pointer + 3], expected)
                reused = machine.heap.allocate(3)
                self.assertEqual(reused, pointer)
                self.assertEqual([machine.read(reused + offset) for offset in range(3)], expected)
                self.assertEqual(machine.initialized_data, {other})
                machine.write(reused + 2, 0xabcd)
                self.assertEqual(machine.initialized_data, {other, reused + 2})
                machine.release_message(reused)
                self.assertEqual(machine.initialized_data, {other})
                self.assertEqual(machine.read(other), 0x5678)

    def test_heap_input_does_not_initialize_globals_stack_or_mmio(self):
        machine = self.backed_machine()
        for address in (0x100, 0x4ff, 0x500, 0x8f6, 0xfff, 0x4000, 0x7000, 0xff00, 0xffff):
            with self.subTest(address=hex(address)):
                with self.assertRaises(UninitializedVMRead) as error:
                    machine.read(address)
                self.assertEqual(error.exception.data_address, address)
        self.assertEqual(machine.initialized_data, set())

    def test_without_input_owned_words_still_require_guest_initialization(self):
        for logical in (False, True):
            with self.subTest(logical_stack=logical):
                machine = self.machine(logical_stack_contract=logical)
                pointer = machine.heap.allocate(2)
                with self.assertRaises(UninitializedVMRead):
                    machine.read(pointer)
                machine.write(pointer, 0x2468)
                self.assertEqual(machine.read(pointer), 0x2468)
                with self.assertRaises(UninitializedVMRead):
                    machine.read(pointer + 1)
                machine.release_message(pointer)
                self.assertEqual(machine.heap.allocate(2), pointer)
                with self.assertRaises(UninitializedVMRead):
                    machine.read(pointer)

    def test_input_requires_exact_validated_type(self):
        class InputSubclass(AssistedHeapInput):
            pass

        raw = encoded(fixture())
        for invalid in (True, False, {}, fixture(), raw, object(), InputSubclass(raw)):
            with self.subTest(input_type=type(invalid)), self.assertRaises(ValueError):
                self.machine(logical_stack_contract=True, heap_input=invalid)

    def test_input_requires_explicit_true_logical_stack_contract(self):
        source = AssistedHeapInput(encoded(fixture()))
        with self.assertRaises(ValueError):
            self.machine(heap_input=source)
        for flag in (False, None, 0, 1, "true", [], {}):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.machine(logical_stack_contract=flag, heap_input=source)


if __name__ == "__main__":
    unittest.main()
