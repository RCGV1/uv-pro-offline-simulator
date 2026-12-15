"""Original ADC acceptance through the guest ABI; no synthesized conversion."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_native_charger_startup as startup_tests
import test_native_uart_registers as uart_tests
import test_vm_assisted_hle as assisted_tests
import test_vm_reference_board as board_tests
from test_native_micbias_execution import micbias_input
from test_native_reference_mmu import page_input
from test_native_reset_execution import reset_input
from vm_assisted_hle import AssistedMemoryVM
from vm_isa_model import UnsupportedInstruction


class NativeADCHLETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.CoupledPowerStartupTests.setUpClass.__func__(cls)

    runtime = startup_tests.NativeChargerStartupTests.runtime
    initialized = startup_tests.NativeChargerStartupTests.initialized
    session = startup_tests.CoupledPowerStartupTests.session
    reach_hub = assisted_tests.AssistedMemoryTests.reach_hub
    board = board_tests.ReferenceBoardTests.board

    def native(self, enabled=True):
        native = self.initialized(native_att_startup=True, native_adc_requests=enabled,
            native_buffer_startup=True, native_ps_reads=True,
            mmu_page_input=page_input(), uart_input=uart_tests.fixture(),
            reset_input=reset_input(0), micbias_input=micbias_input())
        native.initialize_reference_att()
        return native

    def machine(self, native, selector=46):
        base = assisted_tests.AssistedMemoryTests().fixture(selector)
        model = AssistedMemoryVM(base.words, (), {**base.api_names, 46: "AdcRequest"},
            logical_stack_contract=True, virtual_scheduler=True, reference_board=self.board(), native_controller=native)
        task = model.heap.allocate(43)
        model.write(task, 0)
        model.write(task + 1, 1)
        model.reg.update(AL=task, AH=4)
        return model, task

    def test_canonical_wrapper_preserves_actual_boolean_and_class3_ah_projection(self):
        native = self.native()
        model, task = self.machine(native)
        for returned in (1, 0):
            model.pc = 0
            model.reg.update(AL=task, AH=4)
            self.reach_hub(model)
            model.step()
            self.assertEqual((model.pc, model.reg["AL"], model.reg["AH"]), (1, returned, 0))
            self.assertEqual(model.messages.pending, ())
            self.assertEqual(model.hle_calls[-1]["returnedBoolean"], returned)
            self.assertEqual(model.hle_calls[-1]["adcResultMessagesGenerated"], 0)
            self.assertFalse(model.hle_calls[-1]["hardwareConversionExecuted"])
        self.assertIn(task, model.registered_tasks())
        self.assertEqual(model.host_tasks.snapshot()["attTask"], 0)
        self.assertIsNone(native.cpu._fault)
        self.assertEqual(native.cpu.frame_stack, [])

    def test_missing_profile_invalid_handler_and_queued_descriptor_fail_before_native_effects(self):
        native = self.native(False)
        model, task = self.machine(native)
        self.reach_hub(model)
        before = deepcopy(native.snapshot())
        with self.assertRaisesRegex(UnsupportedInstruction, "unimplemented assisted service 46"):
            model.step()
        self.assertEqual(native.snapshot(), before)
        native = self.native()
        for mode in ("handler", "queue", "interior"):
            model, task = self.machine(native)
            if mode == "handler":
                model.write(task + 1, 0)
            elif mode == "queue":
                model.queued_payloads.add(task)
            else:
                model.write(task + 2, 1)
                model.reg["AL"] = task + 1
            self.reach_hub(model)
            before = deepcopy(native.snapshot())
            with self.assertRaises(UnsupportedInstruction):
                model.step()
            self.assertEqual(native.snapshot(), before)
            self.assertEqual(native.adc_requests.requests, [])

    def test_live_adc_descriptor_cannot_be_freed_reallocated_or_flushed(self):
        native = self.native()
        model, task = self.machine(native)
        self.reach_hub(model)
        model.step()
        for selector in (1, 2, 21):
            model, task = self.machine(native, selector)
            model.reg["AH"] = 44
            self.reach_hub(model)
            before = deepcopy((model.heap.blocks, model.memory, native.adc_requests.snapshot()))
            with self.assertRaisesRegex(UnsupportedInstruction, "registered task|firmware/native recipients"):
                model.step()
            self.assertEqual((model.heap.blocks, model.memory, native.adc_requests.snapshot()), before)
        model, task = self.machine(native)
        model.reg.update(AL=task, AH=5, Y=0x4f0)
        for offset, value in ((3, task), (4, 0), (5, 0)):
            model.write(model.reg["Y"] + offset, value)
        before = deepcopy((model.heap.blocks, model.messages.pending, model.queued_payloads))
        with self.assertRaisesRegex(UnsupportedInstruction, "registered task descriptor"):
            model.queue_service(16, {})
        self.assertEqual((model.heap.blocks, model.messages.pending, model.queued_payloads), before)

    def test_actual_startup_passes_adc_and_keeps_unconverted_work_owned(self):
        native = self.native()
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
        self.assertGreater(report["guestInstructionsModeled"], 101042)
        self.assertNotEqual(report["pendingTrap"]["selector"], 46, report["stop"])
        calls = [row for row in report["hleCalls"] if row["selector"] == 46]
        self.assertEqual(len(calls), 1)
        row = calls[0]
        self.assertEqual((row["guestTask"], row["source"], row["returnedBoolean"]), (0x15e0, 4, 1))
        binding = native.adc_requests._validate_binding()
        self.assertEqual(binding["copiedDescriptor"], (2, 0x7e66))
        self.assertNotEqual(binding["nativeTask"], native.vm_messages.att_binding["nativeTask"])
        self.assertEqual(native.cpu.read(0xe2d0), binding["nativeTask"])
        self.assertEqual(native.cpu.read(0xe8e8), 1)
        self.assertEqual(native.adc_requests._pending_records(), row["pendingRecords"])
        for task, source, descriptor in ((0x92d2, 1, (0, 0xff63)), (0x92d3, True, (0, 0xff63)),
                (0x92d3, 1, (0, 0))):
            before = native.cpu.steps
            with self.assertRaisesRegex(ValueError, "unknown static ADC recipient"):
                native.adc_requests.request_while_busy(task, source, descriptor)
            self.assertEqual(native.cpu.steps, before)
        busy = native.adc_requests.request_while_busy(0x92d3, 1, (0, 0xff63))
        self.assertEqual(busy["returnedBoolean"], 0)
        self.assertEqual(busy["pendingTask"], binding["nativeTask"])
        self.assertEqual(native.adc_requests._pending_records(), row["pendingRecords"])
        self.assertEqual(session.model.uart.transmissions, [])
        self.assertEqual(native.adc_requests.snapshot()["adcResultMessagesGenerated"], 0)
        for field in ("completeBoot", "producedUARTTraffic", "producedUARTDrawing", "hardwareAccess"):
            self.assertFalse(report[field])

    def test_original_scan_replies_interleave_and_release_without_stealing_adc_storage(self):
        native = self.native()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.initialize_reference_power_source()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=startup_tests.AssistedHeapInput(startup_tests.heap_tests.encoded(
                startup_tests.heap_tests.fixture(fillWord=0))),
            uart_input=startup_tests.VirtualUARTInput(startup_tests.uart_tests.encoded(
                startup_tests.uart_tests.fixture(capacityWords=1024))))
        service = session.model.service

        def stop_after_two_scan_replies():
            service()
            if len([row for row in native.vm_messages.transfers if row.get("primitiveType") == 0xe1a]) == 2:
                raise UnsupportedInstruction("test pause after two original scan-confirmation transfers")

        with patch.object(session.model, "service", side_effect=stop_after_two_scan_replies):
            report = session.advance(150000)
        self.assertIn("test pause", report["stop"]["detail"])
        bridge, cpu = native.vm_messages, native.cpu
        self.assertIsNone(cpu._fault)
        self.assertEqual(cpu.frame_stack, [])
        replies = [row for row in bridge.transfers if row.get("primitiveType") == 0xe1a]
        requests = [row for row in native.requests if row["words"][0] == 0x312]
        self.assertEqual(len(requests), 2)
        self.assertEqual(tuple(self.data.read(0x549a + n) for n in range(2)), (3, 0x3baf))
        self.assertEqual(tuple(self.data.read(0x5c34 + n) for n in range(2)), (0xf6, 0x1000))
        self.assertEqual(self.data.read(0x6177), 0x1464)
        for reply, request in zip(replies, requests):
            self.assertEqual(reply["messageID"], 0x8004)
            self.assertEqual(reply["deliveredWords"], (0xe1a, 0x10, 0))
            self.assertEqual(reply["nativeProducerStore"]["storeWord"], 0x60bca)
            self.assertGreater(reply["nativeProducerStore"]["nativeStep"], request["nativeStepsAfterSend"])
            self.assertEqual(reply["primitiveWordCount"], 3)
            self.assertFalse(reply["payloadCopied"])
            self.assertFalse(reply["released"])
        self.assertEqual(len({row["logicalPayload"] for row in replies}), 2)
        for pc in (0x33baf, 0x33b91, 0x60bca):
            self.assertIn(pc, cpu.instruction_words)
        pending = deepcopy(native.adc_requests._pending_records())
        for reply in reversed(replies):
            pointer = reply["logicalPayload"]
            before = deepcopy((cpu.snapshot(), bridge.snapshot()))
            with self.assertRaises(ValueError):
                bridge.release(0x8006, pointer)
            self.assertEqual((cpu.snapshot(), bridge.snapshot()), before)
            self.assertTrue(bridge.release(0x8004, pointer)["nativeMessageFreeExecuted"])
            self.assertEqual(native.adc_requests._pending_records(), pending)
            native.adc_requests._validate_binding()
            bridge._validate_att_binding()
        self.assertTrue(all(row["released"] for row in bridge.transfers if row.get("primitiveType") == 0xe1a))
        self.assertTrue(all(not row["released"] for row in bridge.transfers[6:9]))
        self.assertEqual(session.model.uart.transmissions, [])

    def test_original_scan_header_observation_rolls_back_with_faulted_store(self):
        native = self.native()
        cpu = native.cpu
        self.assertEqual(tuple(self.code.read(0x60bc8 + n) for n in range(3)), (0x0117, 0x021b, 0x0026))
        native._call(0x1474b, 3)
        payload = cpu.reg["AL"]
        cpu.reg.update(X=payload, AL=0xe1a)
        cpu.pc = 0x60bca
        before = deepcopy((cpu._ram, cpu.reg, cpu.flags, cpu.steps, cpu.scan_enable_producers))
        write = cpu.write

        def fault_after_store(*arguments):
            write(*arguments)
            self.assertEqual(cpu.scan_enable_producers[-1]["storeWord"], 0x60bca)
            raise ValueError("injected scan header store failure")

        with patch.object(cpu, "write", side_effect=fault_after_store):
            with self.assertRaisesRegex(ValueError, "scan header store failure"):
                cpu.step()
        self.assertEqual((cpu._ram, cpu.reg, cpu.flags, cpu.steps, cpu.scan_enable_producers), before)
        self.assertIsNotNone(cpu._fault)


if __name__ == "__main__":
    unittest.main()
