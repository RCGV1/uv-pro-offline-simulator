"""Explicit reference SQIF fixtures, not mount or physical-layout evidence."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from firmware_filesystem import FirmwareFilesystem
from native_filesystem import FilesystemCPU, NativeFilesystemInput
from native_link_policy import LinkPolicyCPU
from native_xap_execution import NativeExecutionError
from test_native_link_policy_copy import native_table


ROOT = Path(__file__).resolve().parents[2]
OTA = ROOT / ".local/decoded-v147/stock-v147.bin"
OTA_SHA256 = "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c"
IMAGE_SHA256 = "ac975e3a3afeb476555d46c3ee87a059ae063880fe334115d5c214ee394031e6"


def document(**changes):
    # Independent literals matching the reference document, never loaded from it.
    value = {
        "kind": "UVPRO_NATIVE_FILESYSTEM_INPUT",
        "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label":
            "Explicit reference virtual SQIF layout carrying pinned stock iFel bytes; not a radio capture"},
        "initialBank": 0x3000,
        "jedecIdWords": [0x62, 0x1612],
        "resourceStartWord": 0x1000,
        "partitionTableWords": [
            0x48b5, 0xf15f, 0, 2, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0x1000, 8, 0x2a64, 1, 0, 0, 0,
        ],
    }
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value).encode("utf-8")


class NativeFilesystemExactClassTests(unittest.TestCase):
    def test_non_stock_objects_and_subclasses_cannot_supply_backing(self):
        class DerivedFilesystem(FirmwareFilesystem):
            pass

        class Lookalike:
            image_bytes = b"iFel"

        for backing in (None, True, {}, b"iFel", Lookalike(),
                        object.__new__(DerivedFilesystem)):
            with self.subTest(type=type(backing).__name__), self.assertRaisesRegex(
                    ValueError, "validated stock filesystem"):
                NativeFilesystemInput(encoded(document()), backing)


class StockFilesystemCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not OTA.is_file():
            raise unittest.SkipTest("requires the optional local pinned stock v147 OTA")
        raw = OTA.read_bytes()
        if hashlib.sha256(raw).hexdigest() != OTA_SHA256:
            raise AssertionError("local v147 OTA does not match the independent stock pin")
        cls.filesystem = FirmwareFilesystem(raw)

    def make_input(self, **changes):
        return NativeFilesystemInput(encoded(document(**changes)), self.filesystem)


class NativeFilesystemInputTests(StockFilesystemCase):
    def test_literal_reference_input_uses_validated_stock_backing(self):
        value = self.make_input()
        self.assertIs(value.filesystem, self.filesystem)
        self.assertEqual(self.filesystem.sha256, OTA_SHA256)
        self.assertEqual(self.filesystem.image_sha256, IMAGE_SHA256)
        self.assertEqual(len(self.filesystem.image_bytes), 1070280)
        self.assertEqual(value.initial_bank, 0x3000)
        self.assertEqual(value.resource_start, 0x1000)
        self.assertEqual(value.table_words, tuple(document()["partitionTableWords"]))
        self.assertEqual(value.jedec_words, (0x62, 0x1612))

    def test_raw_requires_exact_bounded_json_bytes(self):
        class DerivedBytes(bytes):
            pass

        raw = encoded(document())
        invalid = (None, True, 1, {}, raw.decode(), bytearray(raw), memoryview(raw),
                   DerivedBytes(raw), b"", b" " * 8193, b"{", b"\xff", b"null",
                   b"[]", b"1", b"true", b'"text"', raw + b"{}")
        for item in invalid:
            with self.subTest(raw=repr(item)[:80]), self.assertRaises(ValueError):
                NativeFilesystemInput(item, self.filesystem)
        padded = raw + b" " * (8192 - len(raw))
        value = NativeFilesystemInput(padded, self.filesystem)
        self.assertEqual(value.sha256, hashlib.sha256(padded).hexdigest())
        self.assertNotEqual(value.sha256, hashlib.sha256(raw).hexdigest())

    def test_exact_keys_kind_and_schema(self):
        for key in document():
            value = document()
            del value[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                NativeFilesystemInput(encoded(value), self.filesystem)
        for changes in ({"extra": 0}, {"filesystemPath": str(OTA)},
                        {"kind": None}, {"kind": "EXPLICIT_REFERENCE_SQIF_FILESYSTEM_INPUT"},
                        *({"schema": value} for value in (None, True, False, 1.0, "1", 0, 2))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.make_input(**changes)

    def test_duplicate_keys_are_rejected_even_with_identical_values(self):
        raw = encoded(document())
        duplicates = [b'{"schema": 1,' + raw[1:]]
        for key in ("kind", "label"):
            provenance = document()["provenance"]
            token = encoded(key) + b": " + encoded(provenance[key])
            duplicates.append(raw.replace(token, token + b", " + token))
        for duplicate in duplicates:
            with self.subTest(raw=duplicate), self.assertRaisesRegex(ValueError, "duplicate"):
                NativeFilesystemInput(duplicate, self.filesystem)

    def test_provenance_requires_exact_synthetic_shape_and_bounded_label(self):
        invalid = [None, [], "synthetic-fixture", {}, {"kind": "synthetic-fixture"},
                   {"label": "test"}, {"kind": "hardware-capture", "label": "test"},
                   {"kind": "synthetic-fixture", "label": "test", "verified": True}]
        invalid.extend({"kind": "synthetic-fixture", "label": label}
                       for label in (None, True, 1, [], "", " \t\n", "x" * 1025))
        for provenance in invalid:
            with self.subTest(provenance=provenance), self.assertRaises(ValueError):
                self.make_input(provenance=provenance)
        for label in ("x", "x" * 1024):
            self.assertEqual(self.make_input(provenance={
                "kind": "synthetic-fixture", "label": label}).label, label)

    def test_initial_bank_is_explicit_uint16_not_a_mapping_validation(self):
        for bank in (0, 0x3000, 0x3001, 0xffff):
            self.assertEqual(self.make_input(initialBank=bank).initial_bank, bank)
        for bank in (-1, 65536, True, False, 12288.0, "12288", None, [], {}):
            with self.subTest(bank=bank), self.assertRaises(ValueError):
                self.make_input(initialBank=bank)

    def test_resource_bounds_alignment_and_nonoverlap(self):
        words = len(self.filesystem.image_bytes) // 2
        last_start = ((0x400000 - words) // 0x1000) * 0x1000
        for start in (0x1000, 0x2000, last_start):
            value = self.make_input(resourceStartWord=start)
            bank = 0x3000 + (start // 0x1000) * 2
            self.assertEqual(value.read_word(bank, 0x4000), 0x4669)
        invalid = (None, True, False, 4096.0, "4096", [], {}, -0x1000,
                   0, 1, 23, 24, 0xfff, 0x1001, last_start + 0x1000,
                   0x3ff000, 0x400000)
        for start in invalid:
            with self.subTest(start=start), self.assertRaises(ValueError):
                self.make_input(resourceStartWord=start)

    def test_table_is_exactly_24_explicit_uint16_words(self):
        invalid = [None, True, 24, "words", {}, [], [0] * 23, [0] * 25]
        for index in range(24):
            for word in (-1, 65536, True, False, 0.0, "0", None, [], {}):
                table = document()["partitionTableWords"]
                table[index] = word
                invalid.append(table)
        for table in invalid:
            with self.subTest(table=table), self.assertRaises(ValueError):
                self.make_input(partitionTableWords=table)
        table = [0, 65535] * 12
        self.assertEqual(self.make_input(partitionTableWords=table).table_words, tuple(table))

    def test_jedec_requires_the_exact_two_pinned_integer_words(self):
        invalid = [None, True, "words", {}, [], [0x62], [0x62, 0x1612, 0],
                   [0x1612, 0x62], [0, 0], [0x62, 0x1613]]
        for index in range(2):
            for word in (-1, 65536, True, False, 98.0, "98", None, [], {}):
                identity = [0x62, 0x1612]
                identity[index] = word
                invalid.append(identity)
        for identity in invalid:
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                self.make_input(jedecIdWords=identity)

    def test_configuration_is_slotted_immutable_and_reports_are_detached(self):
        value = self.make_input()
        before = value.to_report()
        self.assertFalse(hasattr(value, "__dict__"))
        for name in NativeFilesystemInput.__slots__:
            with self.subTest(assign=name), self.assertRaises(AttributeError):
                setattr(value, name, getattr(value, name))
            with self.subTest(delete=name), self.assertRaises(AttributeError):
                delattr(value, name)
        with self.assertRaises(AttributeError):
            value.extra = 1
        self.assertIsInstance(value.table_words, tuple)
        self.assertIsInstance(value.jedec_words, tuple)
        report = value.to_report()
        report["partitionTableWords"][0] = 0
        report["jedecIdWords"].clear()
        report["label"] = "changed"
        self.assertEqual(value.to_report(), before)
        self.assertEqual(value.read_word(0x3000, 0x4000), 0x48b5)

    def test_report_hashes_inventory_and_unverified_claims(self):
        report = self.make_input().to_report()
        self.assertEqual(report["kind"], "EXPLICIT_REFERENCE_SQIF_FILESYSTEM_INPUT")
        self.assertEqual(report["sha256"], hashlib.sha256(encoded(document())).hexdigest())
        self.assertEqual(report["label"], document()["provenance"]["label"])
        self.assertEqual(report["initialBank"], 0x3000)
        self.assertEqual(report["resourceStartWord"], 0x1000)
        self.assertEqual(report["resourceWords"], 535140)
        self.assertEqual(report["stockOTASHA256"], OTA_SHA256)
        self.assertEqual(report["filesystemSHA256"], IMAGE_SHA256)
        self.assertEqual(report["fileCount"], len(self.filesystem.files))
        for key in ("partitionLayoutCaptured", "bankRegisterHardwareVerified",
                    "physicalMappingVerified", "flashWritesImplemented"):
            self.assertIs(report[key], False)
        json.dumps(report, allow_nan=False)

    def test_table_and_raw_little_endian_filesystem_words(self):
        value = self.make_input()
        self.assertEqual([value.read_word(0x3000, 0x4000 + i) for i in range(24)],
                         document()["partitionTableWords"])
        self.assertEqual(value.read_word(0x3002, 0x4000), 0x4669)
        self.assertEqual(value.read_word(0x3002, 0x4001), 0x6c65)

    def test_cross_page_and_last_word_exclude_ota_trailer(self):
        value = self.make_input()
        image = self.filesystem.image_bytes
        for relative in (0xffe, 0xfff, 0x1000, 0x1001, len(image) // 2 - 1):
            bank = 0x3002 + 2 * (relative // 0x1000)
            address = 0x4000 + relative % 0x1000
            with self.subTest(relative=relative):
                self.assertEqual(value.read_word(bank, address),
                                 int.from_bytes(image[relative * 2:relative * 2 + 2], "little"))
        end = value.resource_start + len(image) // 2
        for offset in (24, 0xfff, end, end + 1, end + 79):
            with self.subTest(offset=offset), self.assertRaises(NativeExecutionError) as error:
                value.read_word(0x3000 + 2 * (offset // 0x1000), 0x4000 + offset % 0x1000)
            self.assertEqual(error.exception.kind, "unbacked-sqif-word")
            self.assertEqual(error.exception.address, offset)
            self.assertEqual(error.exception.space, "sqif")

    def test_unsupported_banks_odd_banks_addresses_and_mmio_never_zero_fill(self):
        value = self.make_input()
        invalid_banks = (None, True, 12288.0, "12288", -1, 0x2ffe,
                         0x3001, 0x3003, 0xffff, 0x10000)
        invalid_addresses = (None, True, 16384.0, "16384", -1, 0x3fff,
                             0x5000, 0xf8df, 0xffff, 0x10000)
        for bank, address in ([(bank, 0x4000) for bank in invalid_banks]
                              + [(0x3000, address) for address in invalid_addresses]):
            with self.subTest(bank=bank, address=address), self.assertRaises(NativeExecutionError) as error:
                value.read_word(bank, address)
            self.assertEqual(error.exception.kind, "unsupported-sqif-window")
        with self.assertRaisesRegex(NativeExecutionError, "unbacked-sqif-word"):
            value.read_word(0xfffe, 0x4000)


class NativeFilesystemCPUTests(StockFilesystemCase):
    def make_cpu(self, **options):
        return FilesystemCPU(native_table("code", {0x123400: 0xfd09}),
            entry=0x123400, fixture_provenance="synthetic filesystem window test; not hardware evidence",
            filesystem_input=self.make_input(), **options)

    def test_local_steps_match_full_filesystem_and_message_rollback_path(self):
        # Exercise the entire CPU hierarchy with the same arithmetic, stack
        # access and divide fault on both sides. No device state should change.
        words = (0x4214, 0x0027, 0x0013, 0x0130, 0x0094)
        code = native_table("code", dict(enumerate(words, 0x123400)))

        def make_cpu():
            return FilesystemCPU(code, entry=0x123400, filesystem_input=self.make_input(),
                fixture_provenance="synthetic instruction test; not hardware evidence",
                registers={"Y": 0x8800}, ram_ranges=((0x8400, 0x8c00),))

        local, checked = make_cpu(), make_cpu()
        with patch.object(checked, "_local_instruction", return_value=False), \
                patch.object(local, "_step_with_devices", side_effect=AssertionError):
            for _ in range(4):
                self.assertEqual(local.step(), checked.step())
                self.assertEqual(local.snapshot(), checked.snapshot())
            for cpu in (local, checked):
                with self.assertRaisesRegex(ValueError, "division by zero"):
                    cpu.step()
            self.assertEqual(local.snapshot(), checked.snapshot())
            self.assertEqual(local.instruction_words, checked.instruction_words)

    def test_observed_sites_require_device_handling_even_with_local_operands(self):
        sites = (0x100f7, 0x1478e, 0x1486f, 0x60bca, 0x71ceb, 0x4f46d,
                 0x15966, 0x2acfd, 0x30a36, 0x57011, 0x1afef, 0x22ebd)
        code = native_table("code", dict.fromkeys(sites, 0x0027))
        cpu = FilesystemCPU(code, entry=sites[0], filesystem_input=self.make_input(),
            fixture_provenance="synthetic instruction test; not hardware evidence",
            registers={"Y": 0x8800}, ram_ranges=((0x8400, 0x8c00),))
        for pc in sites:
            with self.subTest(pc=hex(pc)):
                cpu.pc = pc
                self.assertFalse(cpu._local_instruction())

    def test_requires_exact_input_class(self):
        class DerivedInput(NativeFilesystemInput):
            pass

        for backing in (None, {}, self.filesystem,
                        DerivedInput(encoded(document()), self.filesystem)):
            with self.subTest(type=type(backing).__name__), self.assertRaises(ValueError):
                FilesystemCPU(native_table("code", {}), filesystem_input=backing)

    def test_bank_latch_and_read_only_window(self):
        cpu = self.make_cpu()
        self.assertEqual(cpu.read(0xf8df), 0x3000)
        self.assertEqual(cpu.read(0x4000), 0x48b5)
        cpu.write(0xf8df, 0x3002)
        self.assertEqual(cpu.read(0xf8df), 0x3002)
        self.assertEqual(cpu.read(0x4000), 0x4669)
        self.assertEqual(cpu.flash_reads, [])
        self.assertEqual(cpu.flash_bank_writes, [
            {"word": 0x123400, "value": 0x3002, "originalInstruction": False}])
        for address in (0x4000, 0x4fff):
            with self.subTest(address=address), self.assertRaisesRegex(
                    NativeExecutionError, "read-only-sqif-window"):
                cpu.write(address, 0)
        for bank in (-1, 65536, True, 12288.0, None):
            with self.subTest(bank=bank), self.assertRaises(ValueError):
                cpu.write(0xf8df, bank)
        self.assertEqual(cpu.flash_bank, 0x3002)
        cpu.write(0xf8df, 0x3001)
        with self.assertRaisesRegex(NativeExecutionError, "unsupported-sqif-window"):
            cpu.read(0x4000)

    def test_instruction_io_rolls_back_and_terminal_fault_blocks_bank_writes(self):
        cpu = self.make_cpu()
        cpu.write(0xf8df, 0x3002)
        before = deepcopy((cpu.flash_bank, cpu.flash_reads, cpu.flash_bank_writes))

        def failing_instruction():
            # Isolate the filesystem wrapper's transaction from opcode semantics.
            cpu._executing = True
            try:
                cpu.read(0x4000)
                cpu.write(0xf8df, 0x3000)
                cpu.read(0x4018)
            finally:
                cpu._executing = False

        with patch.object(LinkPolicyCPU, "_step_with_devices", side_effect=failing_instruction):
            with self.assertRaisesRegex(NativeExecutionError, "unbacked-sqif-word"):
                cpu.step()
        self.assertEqual((cpu.flash_bank, cpu.flash_reads, cpu.flash_bank_writes), before)
        stopped = cpu.snapshot()
        self.assertEqual(stopped["fault"]["kind"], "unbacked-sqif-word")
        self.assertEqual(stopped["stop"]["kind"], "fault")
        self.assertFalse(stopped["canResume"])
        self.assertEqual(cpu.run(max_steps=2), stopped)
        for action in (cpu.step, lambda: cpu.write(0xf8df, 0x3000)):
            with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
                action()
        self.assertEqual((cpu.flash_bank, cpu.flash_reads, cpu.flash_bank_writes), before)

    def test_snapshot_detaches_bank_events_and_input_report(self):
        cpu = self.make_cpu()
        cpu.write(0xf8df, 0x3002)
        before = cpu.snapshot()
        report = cpu.snapshot()["nativeFilesystemBacking"]
        self.assertIs(report["physicalHardwareAccess"], False)
        report["input"]["partitionTableWords"][0] = 0
        report["bankWriteTail"][0]["value"] = 0
        report["readTail"].append({"value": 0})
        self.assertEqual(cpu.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
