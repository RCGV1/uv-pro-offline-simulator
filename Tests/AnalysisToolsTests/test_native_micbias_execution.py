"""Original micbias configuration instructions against explicit register latches."""
import json
import unittest
from unittest.mock import patch

import test_native_charger_startup as startup_tests
import test_native_clock_input as clock_tests
import test_native_reference_mmu as mmu_tests
import test_native_uart_registers as uart_tests
from native_micbias_registers import NativeMicbiasInput
from native_xap_execution import NativeExecutionError
from test_native_reset_execution import reset_input
from vm_uart_replay import VMUARTReplayCapture


def micbias_input(word=0xa5a5):
    return NativeMicbiasInput(json.dumps({"kind": "UVPRO_NATIVE_MICBIAS_INPUT", "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "explicit virtual analog latch test"},
        "latchedWords": {"f433": word, "f434": word}}).encode())


class NativeMicbiasExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.NativeChargerStartupTests.setUpClass.__func__(cls)

    runtime = startup_tests.NativeChargerStartupTests.runtime
    initialized = startup_tests.NativeChargerStartupTests.initialized

    def test_original_function_updates_modes_and_enable_bits_without_host_returns(self):
        native = self.initialized(micbias_input=micbias_input())
        self.assertEqual(tuple(self.data.read(0x5367 + n) for n in range(2)), (0x0404, 0xf7bf))
        self.assertEqual(tuple(self.code.read(0x4f7bf + n) for n in range(7)),
                         (0xfd0b, 0x031b, 0x002b, 0xff00, 0x4600, 0x6d9c, 0xfd0f))
        for arguments, expected_words in (
                ((0, 0, 2), {"f433": 0xa5a7, "f434": 0xa5a5}),
                ((0, 0, 0), {"f433": 0xa5a5, "f434": 0xa5a4}),
                ((0, 1, 1), {"f433": 0xa5a5, "f434": 0xa5a6}),
                ((1, 1, 1), {"f433": 0xa5a5, "f434": 0xa5ae}),
                ((0, 1, 0), {"f433": 0xa5a5, "f434": 0xa5ac}),
                ((1, 1, 0), {"f433": 0xa5a5, "f434": 0xa5a4})):
            with self.subTest(arguments=arguments):
                start = native.cpu.steps
                result = native.configure_micbias(*arguments)
                self.assertEqual(result["returnedBoolean"], 1)
                self.assertEqual(result["nativeInstructions"], native.cpu.steps - start)
                self.assertGreater(result["nativeInstructions"], 20)
                self.assertEqual(native.cpu.micbias_registers.snapshot()["words"], expected_words)
                self.assertEqual(native.cpu.frame_stack, [])
                self.assertIsNone(native.cpu._fault)
                self.assertTrue(result["originalFunctionReturned"])
                self.assertFalse(result["physicalMicbiasAccess"])
                self.assertEqual(result["audioSamplesGenerated"], 0)
                self.assertEqual(result["powerEventsGenerated"], 0)
        self.assertIn(0x4b5f8, native.cpu.instruction_words)
        self.assertIn(0x41214, native.cpu.instruction_words)
        self.assertFalse(native.snapshot()["completeBoot"])

    def test_original_invalid_bias_key_and_enable_value_return_false_without_mmio(self):
        native = self.initialized(micbias_input=micbias_input())
        for arguments in ((2, 0, 0), (2, 1, 1), (65535, 1, 0), (0, 2, 0),
                          (0, 65535, 1), (0, 1, 2), (1, 1, 65535)):
            with self.subTest(arguments=arguments):
                before = native.cpu.micbias_registers.snapshot()
                self.assertEqual(native.configure_micbias(*arguments)["returnedBoolean"], 0)
                self.assertEqual(native.cpu.micbias_registers.snapshot(), before)

    def test_explicit_input_argument_types_detached_results_and_budget(self):
        native = self.runtime(clock_tests.clock_input())
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.configure_micbias(0, 0, 0)
        self.assertEqual(native.cpu.snapshot(), before)
        for invalid in ({}, True, b"{}", micbias_input()):
            with self.assertRaisesRegex(ValueError, "native micbias"):
                self.runtime(micbias_input=invalid)
        native = self.initialized(micbias_input=micbias_input())
        before = native.cpu.snapshot()
        for bad in (True, False, 0.0, "0", -1, 65536, None, [], {}):
            for arguments in ((bad, 0, 0), (0, bad, 0), (0, 0, bad)):
                with self.assertRaises(ValueError):
                    native.configure_micbias(*arguments)
                self.assertEqual(native.cpu.snapshot(), before)
        result = native.configure_micbias(2, 0, 0)
        result["returnedBoolean"] = 1
        report = native.snapshot()
        report["micbiasConfigurations"][0]["returnedBoolean"] = 1
        self.assertEqual(native.snapshot()["micbiasConfigurations"][0]["returnedBoolean"], 0)
        for _ in range(1023):
            native.configure_micbias(2, 0, 0)
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.configure_micbias(0, 0, 0)
        self.assertEqual(native.cpu.snapshot(), before)

    def test_fault_after_register_write_rolls_back_latch_log_cpu_and_clock(self):
        native = self.initialized(micbias_input=micbias_input())
        cpu = native.cpu
        cpu.pc = 0x645c8
        cpu.write(0xffe0, 0xa5a4)
        before = (cpu.micbias_registers.snapshot(), cpu.reg.copy(), cpu.flags.copy(), cpu.steps,
                  native.clock_random_input.cursor)
        write = cpu.micbias_registers.write

        def fault_after_write(*args):
            write(*args)
            raise ValueError("injected micbias write failure")

        with patch.object(cpu.micbias_registers, "write", side_effect=fault_after_write):
            with self.assertRaisesRegex(ValueError, "micbias write failure"):
                cpu.step()
        self.assertEqual((cpu.micbias_registers.snapshot(), cpu.reg, cpu.flags, cpu.steps,
                          native.clock_random_input.cursor), before)
        self.assertEqual(cpu.pc, 0x645c8)
        with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
            cpu.step()


class CoupledMicbiasStartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.CoupledPowerStartupTests.setUpClass.__func__(cls)

    runtime = startup_tests.NativeChargerStartupTests.runtime
    initialized = startup_tests.NativeChargerStartupTests.initialized
    session = startup_tests.CoupledPowerStartupTests.session

    def test_original_guest_initializes_att_handler_after_registration_and_reaches_send(self):
        native = self.initialized(native_buffer_startup=True, native_ps_reads=True,
            mmu_page_input=mmu_tests.page_input(), uart_input=uart_tests.fixture(),
            reset_input=reset_input(0), micbias_input=micbias_input())
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.initialize_reference_power_source()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=startup_tests.AssistedHeapInput(startup_tests.heap_tests.encoded(
                startup_tests.heap_tests.fixture(fillWord=0))),
            uart_input=startup_tests.VirtualUARTInput(startup_tests.uart_tests.encoded(
                startup_tests.uart_tests.fixture(capacityWords=1024))))
        report = session.advance(150000)
        self.assertEqual(report["pendingTrap"]["selector"], 181, report["stop"])
        self.assertEqual(report["pendingTrap"]["sdkAPIName"], "VmSendAttPrim")
        self.assertGreater(report["guestInstructionsModeled"], 98000)
        self.assertEqual([(row["bias"], row["key"], row["value"], row["returnedBoolean"])
            for row in native.micbias_configurations], [(0, 0, 0, 1), (1, 0, 0, 1)])
        self.assertEqual(native.cpu.micbias_registers.snapshot()["words"], {"f433": 0xa5a5, "f434": 0xa5a0})
        self.assertEqual(report["hostTasks"]["attTask"], 0x16b7)
        self.assertEqual([session.model.read(0x16b7 + n) for n in range(2)], [3, 0x9ccc])
        self.assertTrue({0x16b7, 0x16b8} <= session.model.initialized_data)
        registration = next(row for row in report["hleCalls"] if row["selector"] == 197)
        self.assertTrue(registration["handlerMayBeInitializedLater"])
        self.assertEqual(registration["attEventsGenerated"], 0)
        self.assertEqual(report["hostTasks"]["controllerMessagesGenerated"], 0)
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)
        capture = VMUARTReplayCapture("Original guest startup under explicit reference inputs")
        for chunk in session.model.uart.transmissions:
            capture.append(chunk)
        self.assertEqual(capture.to_report()["transmittedBytes"], 0)
        self.assertFalse(capture.to_report()["replayEligible"])
        self.assertEqual(capture.to_report()["replayRejections"], ["empty capture"])
        for field in ("completeBoot", "producedUARTTraffic", "producedUARTDrawing", "hardwareAccess"):
            self.assertFalse(report[field])


if __name__ == "__main__":
    unittest.main()
