"""Original whole-startup E59 delivery and ownership, never synthetic replies."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_native_baseband_input as input_tests
import test_native_charger_startup as startup_tests
import test_native_payload_aliases as alias_tests
from native_inquiry_power import confirmation
from native_vm_messages import NativeVMCPU
from test_native_retained_clock import retention_input
from vm_isa_model import UnsupportedInstruction


def baseband_input():
    value = input_tests.document()
    value["latchedWords"] = dict.fromkeys(input_tests.KEYS, 0)
    return input_tests.fixture(value)


class NativeInquiryPowerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        alias_tests.NativePayloadAliasTests.setUpClass.__func__(cls)

    runtime = alias_tests.NativePayloadAliasTests.runtime
    initialized = alias_tests.NativePayloadAliasTests.initialized
    session = alias_tests.NativePayloadAliasTests.session
    native = alias_tests.NativePayloadAliasTests.native

    def pending(self, *, failure=False, producer_fault=False, pause_e59=True):
        native = self.native(baseband_input=baseband_input(), native_irq_configuration=True,
            native_sdp_startup=True, retention_input=retention_input())
        self.assertIsNotNone(native.baseband_startup.initialization)
        self.assertIn(0x239c4, native.cpu.instruction_words)
        self.assertIn(0x23db2, native.cpu.instruction_words)
        native.initialize_reference_att()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.initialize_reference_power_source()
        native.sdp_startup.initialize()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=startup_tests.AssistedHeapInput(startup_tests.heap_tests.encoded(
                startup_tests.heap_tests.fixture(fillWord=0))),
            uart_input=startup_tests.VirtualUARTInput(startup_tests.uart_tests.encoded(
                startup_tests.uart_tests.fixture(capacityWords=1024))))
        bridge, cpu = native.vm_messages, native.cpu
        take, send, write = bridge.take_confirmation, native.send_dm, cpu.write

        def pause(consumer, *, now_ms):
            reply = native.primitive_confirmation()
            if pause_e59 and reply is not None and reply["words"][0] == 0xe59:
                raise UnsupportedInstruction("test pause before original inquiry-power delivery")
            if not pause_e59 and reply is not None and reply["words"][0] == 0xe45:
                raise UnsupportedInstruction("test pause after original inquiry-power delivery")
            return take(consumer, now_ms=now_ms)

        def send_request(pointer, words):
            if failure and words[0] == 0xc59:
                # Fault input to the original handler, not an outgoing reply.
                cpu.write(0xe9c8, cpu.read(0xe9c8) & ~0x200)
            return send(pointer, words)

        self.fault_before = None

        def fail_after_header(address, value):
            if producer_fault and cpu._executing and cpu.pc == 0x60bca and value == 0xe59:
                self.fault_before = (address, cpu._ram.get(address), deepcopy(cpu.inquiry_power_producers))
                write(address, value)
                raise ValueError("test injected after original inquiry-power header")
            return write(address, value)

        with patch.object(bridge, "take_confirmation", side_effect=pause), \
                patch.object(native, "send_dm", side_effect=send_request), \
                patch.object(cpu, "write", side_effect=fail_after_header):
            report = session.advance(200000)
        if not producer_fault:
            expected = ("test pause before original inquiry-power delivery" if pause_e59
                else "test pause after original inquiry-power delivery")
            self.assertIn(expected, report["stop"]["detail"])
            if pause_e59:
                self.assertIsNone(cpu._fault)
                self.assertEqual(cpu.frame_stack, [])
        return native, session

    def rejected_take(self, native, session):
        before = deepcopy((native.cpu.snapshot(), native.cpu._ram, native.vm_messages.snapshot()))
        with patch.object(native, "_call", wraps=native._call) as calls:
            with self.assertRaises(ValueError):
                native.vm_messages.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        calls.assert_not_called()
        self.assertEqual((native.cpu.snapshot(), native.cpu._ram, native.vm_messages.snapshot()), before)

    def test_cpu_opt_in_is_strict_and_not_forwarded_as_an_unknown_option(self):
        for flag in (None, 0, 1, "true", [], {}):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "baseband producer"):
                NativeVMCPU(baseband_startup_contract=flag)
        with self.assertRaisesRegex(ValueError, "baseband producer"):
            NativeVMCPU(baseband_startup_contract=True)
        native = self.native(start=False)
        self.assertFalse(native.cpu.baseband_startup_contract)
        self.assertEqual(native.cpu.inquiry_power_producers, [])
        with self.assertRaisesRegex(ValueError, "whole original baseband"):
            confirmation(native, 0)

    def test_original_provenance_transfer_padding_and_outer_free(self):
        native, session = self.pending()
        cpu, bridge = native.cpu, native.vm_messages
        pending = native.primitive_confirmation()
        self.assertEqual(pending["words"], (0xe59, 0x10, 0))
        self.assertEqual(pending["nativeInquiryPowerRequest"]["words"], (0xc59, 3, 0))
        self.assertEqual(pending["nativeInquiryPowerRequestLoad"]["words"], (0xc59, 0, 0))
        self.assertEqual(pending["nativeInquiryPowerClone"]["words"], (0xc59, 0, 0))
        self.assertEqual(pending["nativeInquiryPowerIngress"]["words"], (0xc59, 3, 0))
        store = pending["nativeProducerStore"]
        self.assertEqual(store["storeWord"], 0x60bca)
        self.assertEqual(store["nativeAllocationStep"], cpu.pool_lifetimes[pending["nativePayload"]]["allocatedStep"])
        with patch.object(native, "_call", wraps=native._call) as calls:
            row = bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        self.assertEqual([call.args[0] for call in calls.call_args_list], [0x3072f, 0x4f116])
        self.assertEqual((row["messageID"], row["primitiveWordCount"], row["words"]), (0x8004, 3, 4))
        self.assertEqual(row["deliveredWords"], pending["words"])
        self.assertEqual(row["nativePayload"], pending["nativePayload"])
        self.assertFalse(row["payloadCopied"])
        row["nativeProducerStore"]["nativeStep"] = -1
        self.assertEqual(bridge.owned[row["logicalPayload"]]["nativeProducerStore"], store)
        # Uninitialized allocator padding is deliberately not semantic body data.
        cpu.write(row["nativePayload"] + 3, 0xa55a)
        start = len(cpu.instruction_words)
        lifetimes = deepcopy(cpu.pool_lifetimes)
        with patch.object(native, "_call", wraps=native._call) as calls:
            freed = bridge.release(0x8004, row["logicalPayload"])
        calls.assert_called_once_with(0x4f0c8, 0x8004, ah=row["nativeLogicalPayload"])
        self.assertTrue(freed["nativeMessageFreeExecuted"])
        for pc in (0x4f0c8, 0x1563e, 0x1b91d, 0x1480d):
            self.assertIn(pc, cpu.instruction_words[start:])
        life = cpu.pool_lifetimes[row["nativePayload"]]
        self.assertEqual(life["allocatedStep"], store["nativeAllocationStep"])
        self.assertIsNotNone(life["freedStep"])
        self.assertEqual([pointer for pointer, value in cpu.pool_lifetimes.items()
            if value != lifetimes.get(pointer)], [row["nativePayload"]])
        with self.assertRaises(ValueError):
            bridge.release(0x8004, row["logicalPayload"])
        with self.assertRaises(ValueError):
            confirmation(native, row["nativePayload"])
        bridge._validate_att_binding()

    def test_nonzero_status_is_original_and_not_substituted(self):
        native, session = self.pending(failure=True)
        self.assertEqual(native.primitive_confirmation()["words"], (0xe59, 0x10, 0x11))
        row = native.vm_messages.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        self.assertEqual(row["deliveredWords"], (0xe59, 0x10, 0x11))
        native.vm_messages.release(0x8004, row["logicalPayload"])

    def test_orphan_replay_epoch_order_extent_and_request_mutations_preflight(self):
        native, session = self.pending()
        cpu = native.cpu
        payload = native.primitive_confirmation()["nativePayload"]
        store = deepcopy(cpu.inquiry_power_producers[0])
        with patch.object(cpu, "inquiry_power_producers", []):
            self.rejected_take(native, session)
        with patch.object(cpu, "inquiry_power_producers", [store, deepcopy(store)]):
            self.rejected_take(native, session)
        for key, value in (("nativeAllocationStep", -1), ("nativeStep", 0), ("storeWord", 0x60bac)):
            with self.subTest(key=key), patch.dict(cpu.inquiry_power_producers[0], {key: value}):
                self.rejected_take(native, session)
        with patch.dict(cpu.pool_lifetimes[payload], {"allocatedStep": store["nativeAllocationStep"] + 1}):
            self.rejected_take(native, session)
        with patch.dict(cpu.pool_lifetimes[payload], {"freedStep": cpu.steps}):
            self.rejected_take(native, session)
        with patch.object(native.baseband_startup, "initialization", None):
            self.rejected_take(native, session)
        request = next(row for row in native.requests if row["words"][0] == 0xc59)
        with patch.dict(request, {"words": (0xc59, 3, 1)}):
            self.rejected_take(native, session)
        with patch.dict(cpu.inquiry_power_requests[0], {"words": (0xc59, 0x10, 3)}):
            self.rejected_take(native, session)
        with patch.object(native, "live_pool_allocation_words", return_value=8):
            self.rejected_take(native, session)
        native.vm_messages.transfers.append({"primitiveType": 0xe59, "nativeProducerStore": store})
        self.rejected_take(native, session)
        native.vm_messages.transfers.pop()
        self.assertEqual(native.primitive_confirmation()["words"][0], 0xe59)

    def test_all_semantic_words_alias_bitmap_epoch_and_duplicate_free_are_immutable(self):
        native, session = self.pending()
        cpu, bridge = native.cpu, native.vm_messages
        row = bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        pointer, logical, payload = row["logicalPayload"], row["nativeLogicalPayload"], row["nativePayload"]

        def rejected(message=0x8004, address=pointer):
            before = deepcopy((cpu.snapshot(), cpu._ram, bridge.snapshot()))
            with patch.object(native, "_call", wraps=native._call) as calls:
                with self.assertRaises(ValueError):
                    bridge.release(message, address)
            calls.assert_not_called()
            self.assertEqual((cpu.snapshot(), cpu._ram, bridge.snapshot()), before)

        for message, address in ((0x8006, pointer), (0x8004, pointer + 1), (0x8004, logical), (0x8004, payload)):
            rejected(message, address)
        for offset in range(3):
            old = cpu.read(payload + offset)
            cpu.write(payload + offset, old ^ 1)
            rejected()
            cpu.write(payload + offset, old)
        with patch.dict(cpu.pool_lifetimes[payload], {"allocatedStep": -1}):
            rejected()
        bitmap = 0xe20e + ((logical >> 8) >> 4)
        old = cpu.read(bitmap)
        cpu.write(bitmap, old & ~(1 << ((logical >> 8) & 15)))
        rejected()
        cpu.write(bitmap, old)
        bridge.release(0x8004, pointer)
        rejected()

    def test_original_header_observer_rolls_back_on_post_store_fault(self):
        native, _ = self.pending(producer_fault=True)
        self.assertIsNotNone(self.fault_before)
        address, old, ledger = self.fault_before
        self.assertEqual(native.cpu._ram.get(address), old)
        self.assertEqual(native.cpu.inquiry_power_producers, ledger)
        self.assertIsNotNone(native.cpu._fault)

    def test_actual_guest_continues_past_e59_to_next_explicit_boundary(self):
        native, session = self.pending(pause_e59=False)
        replies = [row for row in native.vm_messages.transfers if row.get("primitiveType") == 0xe59]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["deliveredWords"], (0xe59, 0x10, 0))
        self.assertIsNone(native.cpu._fault)
        self.assertEqual(native.primitive_confirmation()["words"][0], 0xe45)
        self.assertEqual(native.requests[-1]["words"][0], 0xc45)
        self.assertEqual(session.model.uart.transmissions, [])
        self.assertFalse(native.snapshot()["completeBoot"])


if __name__ == "__main__":
    unittest.main()
