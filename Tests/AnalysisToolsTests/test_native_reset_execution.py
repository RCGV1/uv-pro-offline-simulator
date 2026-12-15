"""Original reset decoder with explicit raw causes, not a physical reset."""
import json
import unittest
from unittest.mock import patch

import test_native_clock_input as clock_tests
from native_reset_input import NativeResetInput
from native_xap_execution import NativeExecutionError


def reset_input(word):
    return NativeResetInput(json.dumps({"kind": "UVPRO_NATIVE_RESET_INPUT", "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "explicit native reset decoder test"},
        "readOnlyWords": {"f86a": word}}).encode())


class NativeResetExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        clock_tests.PinnedNativeClockInputTests.setUpClass.__func__(cls)

    runtime = clock_tests.PinnedNativeClockInputTests.runtime

    def test_original_decoder_all_enum_branches_and_unexpected_inputs(self):
        for raw, expected in ((0, 0), (1, 4), (2, 4), (3, 1), (4, 4), (5, 2), (6, 3), (7, 4), (65535, 4)):
            with self.subTest(raw=raw):
                native = self.runtime(clock_tests.clock_input(), reset_input=reset_input(raw))
                result = native.query_reset_source()
                self.assertEqual((result["rawCauseWord"], result["returnedResetSource"]), (raw, expected))
                self.assertEqual(native.cpu.instruction_words[0], 0x4f8c6)
                self.assertEqual(native.cpu._code.instruction(0x4f8c6).words, (0xf800, 0x6a15))
                self.assertGreater(result["nativeInstructions"], 3)
                self.assertTrue(result["originalFunctionReturned"])
                self.assertFalse(result["hardwareResetExecuted"])
                self.assertEqual(result["resetEventsGenerated"], 0)
                self.assertEqual(native.cpu.reg["AL"], expected)
                self.assertEqual(native.cpu.frame_stack, [])
                self.assertIsNone(native.cpu._fault)
                self.assertFalse(native.snapshot()["completeBoot"])

    def test_absent_input_and_bad_profiles_cannot_supply_a_power_on_default(self):
        native = self.runtime(clock_tests.clock_input())
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.query_reset_source()
        self.assertEqual(native.cpu.snapshot(), before)
        native.cpu.pc = 0x4f8c6
        with self.assertRaises(NativeExecutionError):
            native.cpu.step()
        self.assertEqual(native.cpu._fault["address"], 0xf86a)
        for source in ({}, True, b"{}", reset_input(0)):
            with self.assertRaisesRegex(ValueError, "reset cause"):
                self.runtime(reset_input=source)

    def test_post_read_instruction_fault_restores_log_registers_flags_and_clock(self):
        native = self.runtime(clock_tests.clock_input(), reset_input=reset_input(3))
        cpu = native.cpu
        cpu.pc = 0x4f8c6
        before = (cpu.reset_register.snapshot(), cpu.steps, cpu.reg.copy(), cpu.flags.copy(),
                  native.clock_random_input.cursor)
        read = cpu.reset_register.read

        def failed_read(*args):
            read(*args)
            raise ValueError("injected reset read failure")

        with patch.object(cpu.reset_register, "read", side_effect=failed_read):
            with self.assertRaisesRegex(ValueError, "reset read failure"):
                cpu.step()
        self.assertEqual((cpu.reset_register.snapshot(), cpu.steps, cpu.reg, cpu.flags,
                          native.clock_random_input.cursor), before)
        self.assertEqual(cpu.pc, 0x4f8c6)
        self.assertIsNotNone(cpu._fault)
        with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
            cpu.step()

    def test_reports_are_detached_and_query_budget_is_checked_before_execution(self):
        native = self.runtime(clock_tests.clock_input(), reset_input=reset_input(5))
        result = native.query_reset_source()
        result["returnedResetSource"] = 0
        report = native.snapshot()
        report["resetCauseQueries"][0]["returnedResetSource"] = 0
        self.assertEqual(native.snapshot()["resetCauseQueries"][0]["returnedResetSource"], 2)
        for _ in range(255):
            self.assertEqual(native.query_reset_source()["returnedResetSource"], 2)
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.query_reset_source()
        self.assertEqual(native.cpu.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
