"""Original PSU/charger calls under explicit virtual board inputs, not reset."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import test_native_clock_input as clock_tests
import test_native_filesystem_input as filesystem_tests
import test_native_filesystem_mount as mount_tests
import test_native_power_input as power_tests
import test_native_security_input as security_tests
import test_vm_heap_input as heap_tests
import test_vm_reference_startup as startup_tests
import test_vm_uart_stream as uart_tests
from native_filesystem import NativeFilesystemInput
from vm_isa_model import UnsupportedInstruction
from vm_heap_input import AssistedHeapInput
from vm_uart_stream import VirtualUARTInput


class NativeChargerStartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mount_tests.NativeFilesystemMountTests.setUpClass.__func__(cls)

    runtime = clock_tests.PinnedNativeClockInputTests.runtime

    def initialized(self, *, supply=0x800, power_word=8, trim=(65535, 65535), revision=0, native_ps_reads=False, uart_input=None,
                    native_buffer_startup=False, mmu_input=None, mmu_page_input=None, reset_input=None,
                    micbias_input=None, audio_control_input=None, dsp_control_input=None,
                    vm_control_input=None,
                    native_att_startup=False, native_adc_requests=False,
                    native_payload_aliases=False, retention_input=None, native_sdp_startup=False,
                    native_irq_configuration=False, baseband_input=None,
                    scheduler_guard_sample=False, complete_crt_bank_startup=False,
                    native_vm_loader_diagnostic=False, ota_pmalloc_input=None, native_le_connection=False,
                    le_clock_trim_window=None, le_radio_samples=None, start=True):
        from native_charger_registers import NativeChargerInput, _LATCHES
        from native_psu_registers import NativePSUInput
        charger = NativeChargerInput(json.dumps({"kind": "UVPRO_NATIVE_CHARGER_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "explicit original-startup fixture"},
            "readOnlyWords": {"fc35": trim[0], "fc36": trim[1], "fe81": revision},
            "latchedWords": dict.fromkeys(_LATCHES, 0)}).encode())
        psu = NativePSUInput(json.dumps({"kind": "UVPRO_NATIVE_PSU_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "explicit virtual supply input"},
            "readOnlyWords": {"f3c6": supply}, "latchedWords": dict.fromkeys(
                ("f99e", "f942", "f8c0", "f39f", "f3bd", "f99c", "f39e"), 0)}).encode())
        native = self.runtime(clock_tests.clock_input(initialCounter=0, instructionsPerQuantum=32,
            ticksPerQuantum=32, entropyWords=[0x1234, 0xabcd] * 24),
            security_heap_input=security_tests.security_input(), native_link_policy=True,
            filesystem_input=NativeFilesystemInput(filesystem_tests.encoded(filesystem_tests.document()), self.filesystem),
            power_input=power_tests.power_input(registerF3C5=power_word), charger_input=charger, psu_input=psu,
            native_ps_reads=native_ps_reads, uart_input=uart_input, native_buffer_startup=native_buffer_startup,
            mmu_input=mmu_input, mmu_page_input=mmu_page_input, reset_input=reset_input, micbias_input=micbias_input,
            audio_control_input=audio_control_input, dsp_control_input=dsp_control_input,
            vm_control_input=vm_control_input,
            native_att_startup=native_att_startup, native_adc_requests=native_adc_requests,
            native_payload_aliases=native_payload_aliases, retention_input=retention_input,
            native_sdp_startup=native_sdp_startup, native_irq_configuration=native_irq_configuration,
            baseband_input=baseband_input, scheduler_guard_sample=scheduler_guard_sample,
            complete_crt_bank_startup=complete_crt_bank_startup,
            native_vm_loader_diagnostic=native_vm_loader_diagnostic,
            ota_pmalloc_input=ota_pmalloc_input, native_le_connection=native_le_connection,
            le_clock_trim_window=le_clock_trim_window, le_radio_samples=le_radio_samples)
        if start:
            native.initialize_reference_controller()
            native.initialize_reference_protocols()
        return native

    def test_full_original_psu_and_charger_initializers_return_without_injected_pin_words(self):
        native = self.initialized()
        before = native.cpu.steps
        psu = native.initialize_reference_psu()
        self.assertEqual((psu["vregPinWord"], psu["chargerPinWord"], psu["psuModeWord"]), (8, 9, 1))
        self.assertEqual([native.cpu.read(address) for address in (0xe7df, 0xe7e0, 0xe7e1)], [100, 3000, 125])
        charger = native.initialize_reference_charger()
        self.assertEqual((charger["trimWord"], charger["maximumVoltageWord"], charger["voltageStepWord"]), (0, 4200, 33))
        self.assertGreater(native.cpu.steps - before, 5000)
        for pc in (0x225da, 0x22676, 0x2267d, 0x22697, 0x2404c, 0x240e5, 0x241ab):
            self.assertIn(pc, native.cpu.instruction_words)
        self.assertTrue(psu["originalFunctionReturned"])
        self.assertTrue(charger["originalFunctionReturned"])
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)
        self.assertFalse(native.snapshot()["completeBoot"])
        self.assertFalse(native.snapshot()["peripheralReady"])

    def test_key7_preserves_original_false_and_register_side_effects(self):
        native = self.initialized()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        before = native.cpu.charger_registers.snapshot()
        result = native.configure_charger(7, 8200)
        after = native.cpu.charger_registers.snapshot()
        self.assertEqual(result["returnedBoolean"], 0)
        self.assertGreater(result["nativeInstructions"], 0)
        self.assertEqual(after["writeCount"], before["writeCount"] + 1)
        self.assertEqual(after["writeTail"][-1]["pc"], 0x23f55)
        self.assertFalse(result["hardwareChargerAccess"])

    def test_order_repeat_and_uninitialized_configuration_fail_before_execution(self):
        native = self.initialized()
        for action in (native.initialize_reference_charger, lambda: native.configure_charger(7, 8200)):
            before = native.cpu.snapshot()
            with self.assertRaises(ValueError):
                action()
            self.assertEqual(native.cpu.snapshot(), before)
        native.initialize_reference_psu()
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.initialize_reference_psu()
        self.assertEqual(native.cpu.snapshot(), before)
        native.initialize_reference_charger()
        before = native.cpu.snapshot()
        with self.assertRaises(ValueError):
            native.initialize_reference_charger()
        self.assertEqual(native.cpu.snapshot(), before)

    def test_reports_detach_native_startup_and_control_state(self):
        native = self.initialized()
        native.initialize_reference_psu()
        result = native.initialize_reference_charger()
        saved = deepcopy(native.charger_startup_calls)
        result["trimWord"] = 99
        report = native.snapshot()
        report["chargerStartupCalls"][0]["trimWord"] = 99
        report["cpu"]["chargerRegisters"]["words"].clear()
        self.assertEqual(native.charger_startup_calls, saved)

    def test_real_trim_decode_changes_calibration_without_host_global_writes(self):
        native = self.initialized(trim=(0x1234, 0xabcd), revision=0x1000)
        native.initialize_reference_psu()
        result = native.initialize_reference_charger()
        self.assertEqual(result["trimWord"], 3)
        self.assertEqual(native.cpu.read(0xe817), 3)
        self.assertEqual(native.cpu.charger_registers.snapshot()["words"]["f3a8"] & 0x7000, 0x3000)
        self.assertEqual(native.cpu.frame_stack, [])

    def test_unmodeled_supply_detector_branch_does_not_return_a_fabricated_initialization(self):
        native = self.initialized(supply=0)
        with self.assertRaises(UnsupportedInstruction):
            native.initialize_reference_psu()
        self.assertEqual(native.psu_startup_calls, [])
        self.assertEqual(native.charger_startup_calls, [])
        self.assertIsNotNone(native.cpu._fault)
        self.assertFalse(native.snapshot()["completeBoot"])

    def test_instruction_fault_rolls_back_both_peripheral_models_and_native_cpu_state(self):
        for peripheral, pc, value in (("psu_registers", 0x1fbf9, 0x40),
                                       ("charger_registers", 0x240eb, 0xf)):
            with self.subTest(peripheral=peripheral):
                native = self.initialized()
                cpu = native.cpu
                cpu.pc = pc
                cpu.write(0xffe1, value)
                registers = getattr(cpu, peripheral)
                write = registers.write
                before = (cpu.psu_registers.snapshot(), cpu.charger_registers.snapshot(), cpu.steps, cpu.reg.copy())

                def failed_write(*args):
                    write(*args)
                    raise ValueError("injected post-write fault")

                with patch.object(registers, "write", side_effect=failed_write):
                    with self.assertRaisesRegex(ValueError, "post-write fault"):
                        cpu.step()
                self.assertEqual((cpu.psu_registers.snapshot(), cpu.charger_registers.snapshot(), cpu.steps, cpu.reg), before)
                self.assertIsNotNone(cpu._fault)
                self.assertEqual(cpu.pc, pc)


class CoupledPowerStartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.ReferenceStartupTests.setUpClass.__func__(cls)
        mount_tests.NativeFilesystemMountTests.setUpClass.__func__(cls)

    runtime = clock_tests.PinnedNativeClockInputTests.runtime
    initialized = NativeChargerStartupTests.initialized
    session = startup_tests.ReferenceStartupTests.session

    def test_guest_consumes_real_charger_false_and_native_ps_absence_then_reaches_audio(self):
        native = self.initialized(native_ps_reads=True)
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=AssistedHeapInput(heap_tests.encoded(heap_tests.fixture(fillWord=0))),
            uart_input=VirtualUARTInput(uart_tests.encoded(uart_tests.fixture(capacityWords=1024))))
        report = session.advance(100000)
        self.assertEqual(report["stop"]["reason"], "unsupported-runtime-boundary")
        self.assertEqual(report["pendingTrap"]["selector"], 107, report["stop"])
        self.assertGreater(report["guestInstructionsModeled"], 80000)
        self.assertEqual([(row["key"], row["returnedBoolean"]) for row in native.charger_configurations], [(3, 0), (7, 0)])
        self.assertTrue(any(row["key"] == 951 and row["lookupSucceeded"] is False for row in native.ps_reads))
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)
        self.assertEqual(report["virtualUART"]["transmissions"], [])
        for field in ("producedUARTTraffic", "producedUARTDrawing", "completeBoot", "hardwareAccess"):
            self.assertFalse(report[field])
        self.assertEqual(session.advance(100), report)


if __name__ == "__main__":
    unittest.main()
