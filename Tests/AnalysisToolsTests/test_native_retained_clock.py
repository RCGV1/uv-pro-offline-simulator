"""Original retention validation and epoch initialization, not cold reset."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import test_native_charger_startup as startup_tests
import test_native_clock_input as clock_tests
from native_retention_input import NativeRetentionInput


def retention_input(*, warm=False, checksum_valid=True):
    words = {f"{address:04x}": 0 for address in
             (*range(0xefe0, 0xefea), *range(0xefeb, 0xeff2))}
    if warm:
        words.update(efe0=0x94a1, efe1=0x7777, efe5=0xabcd, efe6=0x1237)
        # The original validator first clears EFE1, then sums EFE1..EFE6.
        words["efe7"] = (0x94a2 + sum(words[f"{address:04x}"] for address in range(0xefe2, 0xefe7))) & 65535
        if not checksum_valid:
            words["efe7"] ^= 1
    return NativeRetentionInput(json.dumps({"kind": "UVPRO_NATIVE_RETENTION_INPUT", "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "Explicit raw retained-clock test input"},
        "retainedWords": words}).encode())


class NativeRetainedClockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.NativeChargerStartupTests.setUpClass.__func__(cls)

    runtime = clock_tests.PinnedNativeClockInputTests.runtime
    initialized = startup_tests.NativeChargerStartupTests.initialized

    def test_original_cold_validation_reads_ps_epoch_and_returns_cleanly(self):
        raw = retention_input()
        native = self.initialized(retention_input=raw)
        before_input = deepcopy(raw.to_report())
        start = len(native.cpu.instruction_words)
        result = native.initialize_reference_retained_clock()
        self.assertEqual(result["validatedRetentionFlag"], 0)
        self.assertEqual(result["retainedEpochWords"], (0, 0))
        for pc in (0x224d4, 0x2af19, 0x1d399, 0x73c81):
            self.assertIn(pc, native.cpu.instruction_words[start:])
        self.assertTrue(result["originalFunctionsReturned"])
        self.assertGreater(result["nativeInstructions"], 100)
        self.assertEqual(raw.to_report(), before_input)
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertEqual(native.cpu.frame_entry_words, [])
        self.assertIsNone(native.cpu._fault)
        for key in ("hardwareClockVerified", "nativeResetExecuted", "completeBoot"):
            self.assertFalse(result[key])

    def test_original_valid_checksum_preserves_masked_epoch_without_ps_substitution(self):
        native = self.initialized(retention_input=retention_input(warm=True))
        start = len(native.cpu.instruction_words)
        result = native.initialize_reference_retained_clock()
        self.assertEqual(result["validatedRetentionFlag"], 1)
        self.assertEqual(native.cpu.read(0xefe0), 0x94a2)
        self.assertEqual(result["retainedEpochWords"], (0xbcd, 0x1234))
        self.assertIn(0x2248c, native.cpu.instruction_words[start:])
        self.assertNotIn(0x1d399, native.cpu.instruction_words[start:])
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)

    def test_original_bad_checksum_rejects_supplied_epoch_and_uses_ps(self):
        native = self.initialized(retention_input=retention_input(warm=True, checksum_valid=False))
        start = len(native.cpu.instruction_words)
        result = native.initialize_reference_retained_clock()
        self.assertEqual(result["validatedRetentionFlag"], 0)
        self.assertEqual(result["retainedEpochWords"], (0, 0))
        self.assertIn(0x1d399, native.cpu.instruction_words[start:])
        self.assertEqual(native.retention_input.to_report()["retainedWords"]["efe5"], 0xabcd)

    def test_profiles_repeat_dirty_frames_and_budgets_reject_before_execution(self):
        for invalid in ({}, True, b"{}", retention_input()):
            with self.assertRaisesRegex(ValueError, "native retention RAM"):
                self.runtime(retention_input=invalid)
        native = self.initialized()
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.initialize_reference_retained_clock()
        self.assertEqual(native.cpu.snapshot(), before)
        native = self.initialized(retention_input=retention_input())
        for owner, name, value in ((native, "crt_startup", None), (native, "requests", [{}]),
                (native, "rfcomm_requests", [{}]), (native.cpu, "frame_stack", [0]),
                (native.cpu, "frame_entry_words", [0x224d4]),
                (native.cpu, "max_steps", native.cpu.steps + 40001)):
            with self.subTest(name=name), patch.object(owner, name, value):
                before = deepcopy(native.cpu.snapshot())
                with patch.object(native, "_call", wraps=native._call) as calls:
                    with self.assertRaises(ValueError):
                        native.initialize_reference_retained_clock()
                    calls.assert_not_called()
                self.assertEqual(native.cpu.snapshot(), before)
        native.initialize_reference_retained_clock()
        before = deepcopy(native.snapshot())
        with self.assertRaises(ValueError):
            native.initialize_reference_retained_clock()
        self.assertEqual(native.snapshot(), before)

    def test_reports_detach_and_preserve_explicit_input_hash_and_original_pins(self):
        native = self.initialized(retention_input=retention_input())
        self.assertEqual(tuple(self.code.read(0x224d4 + n) for n in range(4)),
            (0xfd0b, 0x0014, 0xf000, 0xe125))
        self.assertEqual(tuple(self.code.read(0x2af19 + n) for n in range(4)),
            (0xfe0b, 0xff00, 0x7600, 0xd09c))
        result = native.initialize_reference_retained_clock()
        expected = deepcopy(result)
        result["validatedRetentionFlag"] = 99
        report = native.snapshot()
        report["retainedClockInitialization"].clear()
        report["nativeRetentionInput"]["retainedWords"].clear()
        self.assertEqual(native.snapshot()["retainedClockInitialization"], expected)
        self.assertEqual(native.snapshot()["nativeRetentionInput"]["sha256"], native.retention_input.sha256)


if __name__ == "__main__":
    unittest.main()
