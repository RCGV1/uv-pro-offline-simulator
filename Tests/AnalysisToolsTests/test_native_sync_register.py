"""Original DM sync-register confirmation and its four-word pool lifetime."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_native_charger_startup as startup_tests
import test_native_payload_aliases as alias_tests
from native_sync_register import confirmation
from test_native_inquiry_power import baseband_input
from test_native_retained_clock import retention_input
from vm_isa_model import UnsupportedInstruction
from native_xap_execution import NativeExecutionError


class NativeSyncRegisterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        alias_tests.NativePayloadAliasTests.setUpClass.__func__(cls)

    runtime = alias_tests.NativePayloadAliasTests.runtime
    native = alias_tests.NativePayloadAliasTests.native
    initialized = alias_tests.NativePayloadAliasTests.initialized
    session = alias_tests.NativePayloadAliasTests.session

    def replay(self, *, pause=False, pause_eir=False, pause_eir_reply=False,
               audio_control_input=None, dsp_control_input=None, dsp_readiness_input=None,
               complete_crt_bank_startup=False, session_options=None, native_le_connection=False,
               le_clock_trim_window=None, native_vm_loader_diagnostic=False):
        native = self.native(baseband_input=baseband_input(), native_irq_configuration=True,
            native_sdp_startup=True, retention_input=retention_input(),
            audio_control_input=audio_control_input, dsp_control_input=dsp_control_input,
            complete_crt_bank_startup=complete_crt_bank_startup, native_le_connection=native_le_connection,
            le_clock_trim_window=le_clock_trim_window,
            native_vm_loader_diagnostic=native_vm_loader_diagnostic)
        native.initialize_reference_att()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        if dsp_readiness_input is not None:
            native.initialize_reference_dsp_readiness(dsp_readiness_input)
        native.initialize_reference_uart()
        native.initialize_reference_power_source()
        native.sdp_startup.initialize()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=startup_tests.AssistedHeapInput(startup_tests.heap_tests.encoded(
                startup_tests.heap_tests.fixture(fillWord=0))),
            uart_input=startup_tests.VirtualUARTInput(startup_tests.uart_tests.encoded(
                startup_tests.uart_tests.fixture(capacityWords=1024))), **(session_options or {}))
        if pause:
            take = native.vm_messages.take_confirmation

            def stop_before_sync(consumer, *, now_ms):
                reply = native.primitive_confirmation()
                if reply is not None and reply["words"][0] == 0x2c0:
                    raise UnsupportedInstruction("test pause before original sync-register transfer")
                return take(consumer, now_ms=now_ms)

            with patch.object(native.vm_messages, "take_confirmation", side_effect=stop_before_sync):
                report = session.advance(200000)
        elif pause_eir:
            with patch.object(native.eir_startup, "export",
                    side_effect=UnsupportedInstruction("test pause before original EIR export")):
                report = session.advance(200000)
        elif pause_eir_reply:
            take = native.vm_messages.take_confirmation

            def stop_before_eir_reply(consumer, *, now_ms):
                reply = native.primitive_confirmation()
                if reply is not None and reply["words"][0] == 0xe52:
                    raise UnsupportedInstruction("test pause before original EIR confirmation transfer")
                return take(consumer, now_ms=now_ms)

            with patch.object(native.vm_messages, "take_confirmation", side_effect=stop_before_eir_reply):
                report = session.advance(200000)
        else:
            report = session.advance(200000)
        if pause or pause_eir or pause_eir_reply:
            self.assertIsNone(native.cpu._fault)
        return native, session, report

    def test_original_request_lowering_producer_transfer_and_free(self):
        native, session, report = self.replay(pause=True)
        self.assertIn("test pause before original sync-register transfer", report["stop"]["detail"])
        cpu, bridge = native.cpu, native.vm_messages
        pending = native.primitive_confirmation()
        payload = pending["nativePayload"]
        self.assertEqual(pending["words"], (0x2c0, 0x10, 0x1090))
        self.assertEqual(native.live_pool_allocation_words(payload), 4)
        self.assertEqual(pending["nativeProducerStore"]["storeWord"], 0x36d48)
        self.assertEqual(pending["nativeSyncRegisterRequest"]["words"],
            (0x280, 0, 0x1090, 0x15a3, 0x31e, 0))
        self.assertEqual(pending["nativeSyncRegisterLowering"]["words"],
            (0x280, 0x10, 0x1090, 0x15a3, 0x31e, 0))
        self.assertEqual(pending["nativeSyncRegisterIngress"]["words"],
            pending["nativeSyncRegisterLowering"]["words"])
        self.assertEqual(pending["nativeSyncRegisterCompletedStore"]["words"], pending["words"])

        def rejected():
            before = deepcopy((cpu._ram, cpu.pool_lifetimes, bridge.snapshot()))
            steps = cpu.steps
            with patch.object(native, "_call", wraps=native._call) as calls:
                with self.assertRaises(ValueError):
                    bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
            calls.assert_not_called()
            self.assertEqual(cpu.steps, steps)
            self.assertEqual((cpu._ram, cpu.pool_lifetimes, bridge.snapshot()), before)

        with patch.object(cpu, "sync_register_producers", []):
            rejected()
        with patch.dict(cpu.pool_lifetimes[payload], {"allocatedStep": -1}):
            rejected()
        request = next(row for row in native.requests if row["words"][0] == 0x280)
        with patch.dict(request, {"words": (0x280, 0, 0x1091, 0x15a3, 0x31e, 0)}):
            rejected()
        with patch.dict(cpu.sync_register_lowerings[0], {"words": (0x280, 0, 0x1090, 0x15a3, 0x31e, 0)}):
            rejected()
        with patch.dict(cpu.sync_register_completions[0], {"words": (0x2c0, 0x10, 0x1091)}):
            rejected()

        row = bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        self.assertEqual((row["messageID"], row["primitiveWordCount"], row["words"]),
            (0x8004, 3, 4))
        self.assertEqual(row["deliveredWords"], pending["words"])
        cpu.write(payload + 3, 0xa55a)
        released = bridge.release(0x8004, row["logicalPayload"])
        self.assertTrue(released["nativeMessageFreeExecuted"])
        self.assertIsNotNone(cpu.pool_lifetimes[payload]["freedStep"])
        self.assertEqual(cpu.pool_lifetimes[payload]["freeStoreWord"], 0x1486f)
        with self.assertRaises(ValueError):
            bridge.release(0x8004, row["logicalPayload"])

    def test_guest_exports_eir_and_consumes_original_reply_without_screen_claim(self):
        native, session, report = self.replay()
        self.assertEqual(report["guestInstructionsModeled"], 198503)
        self.assertEqual(report["stop"]["reason"], "instruction-budget")
        self.assertIsNone(native.cpu._fault)
        row = next(item for item in native.vm_messages.transfers
            if item.get("primitiveType") == 0x2c0)
        self.assertEqual(row["deliveredWords"], (0x2c0, 0x10, 0x1090))
        self.assertTrue(row["released"])
        export = native.eir_startup.exports[0]
        self.assertEqual(export["guestPointer"], 5643)
        self.assertEqual(export["state"], "retained")
        self.assertEqual(bytes(export["words"][19:28]), b"CSR - bc7")
        self.assertNotIn(5643, session.model.heap.blocks)
        self.assertEqual(native.requests[-1]["words"],
            (0xc52, 11, 0, export["nativeHandle"]) + (0,) * 7)
        reply = next(item for item in native.vm_messages.transfers
            if item.get("primitiveType") == 0xe52)
        self.assertEqual(reply["deliveredWords"], (0xe52, 0x10, 0))
        self.assertEqual(reply["nativeProducerStore"]["storeWord"], 0x60bca)
        self.assertTrue(reply["released"])
        self.assertIsNotNone(native.cpu.pool_lifetimes[export["nativeHandle"]]["freedStep"])
        copy = next(item for item in native.cpu._copy_events if item["word"] == 0x66510)
        self.assertEqual((copy["sourceWord"], copy["destinationWord"], copy["words"],
            copy["inferredAHAfter"]), (export["nativeHandle"], 0x6000, 32, 0x6020))
        self.assertFalse(report["completeBoot"])
        self.assertFalse(report["producedUARTDrawing"])
        self.assertFalse(report["producedUARTTraffic"])

    def test_original_audio_source_configure_stops_at_unmodeled_register(self):
        native, _, _ = self.replay()
        source = native.reference_stream_setup(107, 3, 0, 0)["returnedAL"]
        self.assertIn(source, native._reference_audio_live)
        with self.assertRaisesRegex(NativeExecutionError, "0xf431"):
            native.configure_reference_audio_source(source, 0x302, 0, 16)
        self.assertEqual(native.cpu._fault["address"], 0xf431)
        self.assertFalse(any(row["selector"] == 79 for row in native.reference_stream_setup_calls))


if __name__ == "__main__":
    unittest.main()
