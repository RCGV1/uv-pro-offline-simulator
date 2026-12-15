"""Stock guest continues after an explicitly host-selected reference READY path."""

from pathlib import Path
import unittest
from unittest.mock import patch

import test_native_sync_register as sync_tests
from native_audio_control_registers import NativeAudioControlInput, NativeAudioControlRegisters
from native_dsp_control_registers import NativeDSPControlInput
from native_dsp_readiness import NativeDSPReadinessInput
from native_xap_execution import NativeExecutionError
from vm_isa_model import UnsupportedInstruction


IMAGE = Path(__file__).resolve().parents[2] / ".local/decoded-v147/vm.normalized.bin"
STREAM_WORDS = {0xf1e6: 0x005a, 0xf1e9: 0x8001, 0xf207: 0x55,
    0xf1ea: 0x45, 0xf1f6: 0xabcf}
CONNECTOR_WORDS = {0xf995: 0x55, 0xfa02: 0x10, 0xf1fc: 0, 0xf1e1: 0, 0xf1f8: 0}


class FirstConnectorRegisterTests(unittest.TestCase):
    def test_connector_samples_extend_but_do_not_replace_stream_profile(self):
        for stream, extra in ((None, CONNECTOR_WORDS), (STREAM_WORDS, {}),
                (STREAM_WORDS, {**CONNECTOR_WORDS, 0xf433: 0}),
                (STREAM_WORDS, {**CONNECTOR_WORDS, 0xf995: True})):
            with self.subTest(stream=stream, extra=extra), self.assertRaises(ValueError):
                NativeAudioControlInput(0, "connector", initial_f1f4=0,
                    stream_words=stream, connector_words=extra)

    def test_connector_fields_and_full_word_save_restore(self):
        audio = NativeAudioControlRegisters(NativeAudioControlInput(0, "connector",
            initial_f1f4=0, stream_words=STREAM_WORDS, connector_words=CONNECTOR_WORDS))
        self.assertFalse(audio.handles(0xf433))
        with self.assertRaises(NativeExecutionError):
            audio.read(0xf1f9, 0x4e704, True)
        audio.write(0xf1f9, 0xa55a, 0x4ea14, True)
        self.assertEqual(audio.read(0xf1f9, 0x4e704, True), 0xa55a)
        audio.write(0xf1f9, 0, 0x4e708, True)
        with self.assertRaises(NativeExecutionError):
            audio.write(0xf1f9, 1, 0x4e789, True)
        audio.write(0xf1f9, 0xa55a, 0x4e789, True)
        before = audio.checkpoint()
        for address, pc, forbidden_bit in ((0xf995, 0x4e4b6, 1), (0xfa02, 0x4e70d, 1),
                (0xf207, 0x4e73a, 2), (0xf1e1, 0x2e4b2, 0x100), (0xf1f8, 0x2e592, 8),
                (0xf1e9, 0x2e2de, 0x100), (0xf1ea, 0x2e2e9, 0x10), (0xf1f4, 0x4e96b, 4)):
            with self.subTest(pc=hex(pc)), self.assertRaises(NativeExecutionError):
                audio.write(address, audio.words[address] ^ forbidden_bit, pc, True)
        with self.assertRaises(NativeExecutionError):
            audio.read(0xf995, 0x4e4d0, True)
        with self.assertRaises(NativeExecutionError):
            audio.write(0xf1fc, 0, 0x30b85, True)
        self.assertEqual(audio.checkpoint(), before)


class GuestKalimbaReadyLoadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sync_tests.NativeSyncRegisterTests.setUpClass()

    def make_guest_session(self, *, fae9=None, fae0=None, stream_words=None, connector_words=None, session_options=None,
                           native_le_connection=False, le_clock_trim_window=None,
                           native_vm_loader_diagnostic=False, eeprom_image=None):
        controls = NativeDSPControlInput(0, 0, 1, 0xc9,
            "bounded controls for host-selected READY before guest load",
            fafe=0, faea=0, fae9=fae9, fae0=fae0, fb00=0, fb06=0, fb0e=0, event_budget=4096)
        readiness = NativeDSPReadinessInput(0,
            "synthetic EFED zero; hardware reset value unknown")
        audio = NativeAudioControlInput(0, "synthetic zero codec latches",
            initial_f1f4=0, initial_f20a=0, stream_words=stream_words, connector_words=connector_words)
        native, session, _ = sync_tests.NativeSyncRegisterTests().replay(
            audio_control_input=audio, dsp_control_input=controls,
            dsp_readiness_input=readiness, session_options=session_options, native_le_connection=native_le_connection,
            le_clock_trim_window=le_clock_trim_window,
            native_vm_loader_diagnostic=native_vm_loader_diagnostic)
        native.initialize_reference_dsp_event_gate()
        session.enable_guest_clock_diagnostic(1000)
        session.model.enable_i2c_no_peer_diagnostic()
        session.enable_vm_image_diagnostic(IMAGE.read_bytes())
        eeprom = bytearray(65536)
        eeprom[:8] = bytes((0xaa, 1, 0x40, 0, 1, 0, 0, 0x20))
        eeprom[1057] = 1
        session.model.enable_i2c_eeprom_diagnostic(bytes(eeprom) if eeprom_image is None else eeprom_image)
        return native, session

    def test_vm_loader_and_first_stream_share_the_same_constant_word(self):
        native, _ = self.make_guest_session(stream_words=STREAM_WORDS,
            connector_words=CONNECTOR_WORDS, native_vm_loader_diagnostic=True)
        aliases = native.cpu._alias_words
        self.assertEqual([aliases[address] for address in range(0x222b, 0x2233)],
            list(range(0x622b, 0x6233)))
        self.assertEqual(sum(1 for alias in native.cpu._aliases
            if alias.cpu_start <= 0x222b < alias.cpu_start + alias.count), 1)

    def test_original_guest_load_returns_success_after_host_selected_ready(self):
        native, session = self.make_guest_session()

        with self.assertRaisesRegex(ValueError, "exact 16-bit"):
            session.advance(1, stop_before_service=True)
        checkpoint = session.advance(700000, stop_before_service=136)
        self.assertEqual(checkpoint["stop"],
            {"reason": "service-checkpoint", "word": 0x289, "selector": 136})
        self.assertTrue(checkpoint["session"]["canResume"])
        self.assertEqual(native.cpu.read(0xe2cf), 0xb966)
        self.assertEqual(native.vm_image_diagnostic.dsp_file_index, 100)

        native._call(0x4f4ee, 100, max_steps=100000)
        self.assertEqual(native.cpu.reg["AL"], 0)
        native.diagnose_reference_dsp_ready_queue(pending_loader=True)
        native.diagnose_reference_second_dsp_ready_queue()
        self.assertEqual(native.cpu.read(0xddbe), 1)
        report = session.advance(1000, stop_before_service=138)
        self.assertEqual(report["stop"],
            {"reason": "service-checkpoint", "word": 0x289, "selector": 138})
        self.assertTrue(report["session"]["canResume"])
        loads = [row for row in session.model.hle_calls if row["selector"] == 136]
        self.assertEqual(len(loads), 1)
        self.assertEqual((loads[0]["nativeEntryWord"], loads[0]["returnedNativeAL"]),
            (0x4f4ee, 1))
        self.assertTrue(loads[0]["hostSelectedReadyPriorToGuestCall"])
        self.assertFalse(loads[0]["dspCodeExecuted"])
        self.assertFalse(loads[0]["dspMessagesDelivered"])
        self.assertFalse(loads[0].get("syntheticDSPResult", False))
        self.assertTrue(native.reference_dsp_load_attempted)
        self.assertEqual(tuple(native.cpu.read(address) for address in
            (0xdd84, 0xdd85, 0xe820, 0xddbe)), (2, 0, 1, 1))
        self.assertIsNone(native.cpu._fault)

        postload = native.diagnose_reference_postload_dsp_ready_queue()
        self.assertTrue(postload["hostSelectedPostloadReady"])
        self.assertFalse(postload["hardwareIRQDelivered"])
        machine = session.model
        request = (machine.reg["AL"], machine.reg["AH"],
            *(machine.read(machine.reg["Y"] + 3 + offset) for offset in range(3)))
        self.assertEqual(request[0], 0x2001)
        first_send = session.advance(1)
        self.assertEqual(first_send["stop"]["reason"], "instruction-budget")
        second_send = session.advance(1000, stop_before_service=138)
        self.assertEqual(second_send["stop"],
            {"reason": "service-checkpoint", "word": 0x289, "selector": 138})
        self.assertEqual(session.model.reg["AL"], 0x1026)
        sends = [row for row in session.model.hle_calls if row["selector"] == 138]
        self.assertEqual(len(sends), 1)
        self.assertEqual(sends[0]["arguments"], request)
        self.assertTrue(sends[0]["nativeDSPMessageSendExecuted"])
        self.assertEqual(sends[0]["nativeEventWrite"], (0xfaff, 0x10bdb, 0x2001))
        self.assertEqual(sends[0]["nativeMailboxWords"], (0, 0x790c, 2, 0))
        self.assertEqual((sends[0]["nativeSequenceWordsBefore"],
            sends[0]["nativeSequenceWordsAfter"]), ((0, 0), (0, 1)))
        self.assertFalse(sends[0]["hostSelectedACKBeforeSend"])
        self.assertFalse(sends[0]["dspMessageDelivered"])
        self.assertFalse(sends[0]["hardwareAcknowledgmentModeled"])
        self.assertTrue(second_send["session"]["canResume"])
        after_second_send = session.advance(1)
        self.assertEqual(after_second_send["stop"]["reason"], "instruction-budget")
        sends = [row for row in session.model.hle_calls if row["selector"] == 138]
        self.assertEqual(len(sends), 2)
        self.assertEqual((sends[1]["AL"], sends[1]["returnedNativeAL"],
            sends[1]["nativeEventWrite"]), (0x1026, 0, None))
        self.assertIsNone(sends[1]["nativeMailboxWords"])
        self.assertEqual((sends[1]["nativeSequenceWordsBefore"],
            sends[1]["nativeSequenceWordsAfter"]), ((0, 1), (0, 1)))
        self.assertFalse(sends[1]["hostSelectedACKBeforeSend"])
        snapshot = native.snapshot()
        self.assertTrue(snapshot["referenceDSPHostReadyLoadSucceeded"])
        self.assertEqual([row["returnedNativeAL"] for row in
            snapshot["referenceDSPSendMessages"]], [1, 0])
        self.assertTrue(all(not row["dspMessageDelivered"] for row in
            snapshot["referenceDSPSendMessages"]))
        self.assertIsNone(native.cpu._fault)
        stopped = session.advance(1000)
        self.assertEqual(stopped["pendingTrap"]["selector"], 7)
        self.assertIn("PanicNull panic condition", stopped["stop"]["detail"])
        self.assertFalse(stopped["session"]["canResume"])

    def test_host_selected_ack_allows_second_original_guest_send(self):
        self.check_connector(None)

    def test_original_connector_programs_audio_route_before_clock_boundary(self):
        self.check_connector(STREAM_WORDS)

    def test_first_original_guest_connector_returns_before_source_synchronise(self):
        self.check_connector(STREAM_WORDS, connector_words=CONNECTOR_WORDS)

    def check_connector(self, stream_words, *, connector_words=None):
        native, session = self.make_guest_session(fae9=0, stream_words=stream_words,
            connector_words=connector_words)
        ports = native.initialize_reference_dsp_stream_ports()
        self.assertEqual((ports["nativeEntryWord"], ports["nativePortCount"]),
            (0x1c80d, 11))
        self.assertFalse(ports["physicalDSPModeled"])
        connection = native.initialize_reference_stream_connection_manager()
        self.assertEqual((connection["nativeEntryWord"], connection["globalWord"],
            connection["globalValue"]), (0x11f28, 0xdec1, 0))
        self.assertTrue(native.snapshot()["referenceStreamConnectionInitialized"])
        checkpoint = session.advance(700000, stop_before_service=136)
        self.assertEqual(checkpoint["stop"]["reason"], "service-checkpoint")
        native._call(0x4f4ee, 100, max_steps=100000)
        self.assertEqual(native.cpu.reg["AL"], 0)
        native.diagnose_reference_dsp_ready_queue(pending_loader=True)
        native.diagnose_reference_second_dsp_ready_queue()
        first_send = session.advance(1000, stop_before_service=138)
        self.assertEqual(first_send["stop"]["reason"], "service-checkpoint")
        native.diagnose_reference_postload_dsp_ready_queue()
        session.advance(1)
        ack = native.diagnose_reference_host_selected_dsp_ack()
        self.assertEqual(ack["nativeSequenceWords"], (1, 1))
        self.assertTrue(ack["hostSelectedACK"])
        self.assertFalse(ack["hardwareAcknowledgmentObserved"])
        with self.assertRaisesRegex(ValueError, "one unacknowledged"):
            native.diagnose_reference_host_selected_dsp_ack()
        second_send = session.advance(1000, stop_before_service=138)
        self.assertEqual(second_send["stop"]["reason"], "service-checkpoint")
        self.assertEqual(session.model.reg["AL"], 0x1026)
        session.advance(1)
        sends = [row for row in session.model.hle_calls if row["selector"] == 138]
        self.assertEqual([(row["AL"], row["returnedNativeAL"], row["nativeEventWrite"])
            for row in sends], [(0x2001, 1, (0xfaff, 0x10bdb, 0x2001)),
                               (0x1026, 1, (0xfaff, 0x10bdb, 0x1026))])
        self.assertEqual([row["hostSelectedACKBeforeSend"] for row in sends],
            [False, True])
        self.assertEqual([row["nativeMailboxWords"] for row in sends],
            [(0, 0x790c, 2, 0), (0, 0, 0, 0)])
        self.assertEqual(tuple(native.cpu.read(address) for address in
            (0xde69, 0xde88)), (1, 2))
        self.assertFalse(native.snapshot()["referenceDSPSendMessages"][1]["dspMessageDelivered"])
        self.assertTrue(native.snapshot()["referenceDSPHostSelectedACK"])
        self.assertIsNone(native.cpu._fault)
        continuation = session.advance(1000, stop_before_service=75 if connector_words else None)
        sink_calls = [row for row in session.model.hle_calls if row["selector"] == 135]
        self.assertEqual(len(sink_calls), 1)
        self.assertEqual((sink_calls[0]["nativeEntryWord"], sink_calls[0]["port"]),
            (0x4f51a, 4))
        self.assertNotEqual(sink_calls[0]["returnedNativeAL"], 0)
        self.assertTrue(sink_calls[0]["virtualSinkHandle"])
        self.assertFalse(sink_calls[0]["audioSamplesExchanged"])
        source_calls = [row for row in session.model.hle_calls if row["selector"] == 81
            and row.get("virtualKalimbaSinkSource")]
        self.assertEqual(len(source_calls), 1)
        self.assertEqual(source_calls[0]["arguments"][0],
            sink_calls[0]["returnedNativeAL"])
        self.assertNotEqual(source_calls[0]["returnedAL"], 0)
        self.assertFalse(source_calls[0]["audioSamplesExchanged"])
        if connector_words:
            self.assertEqual(continuation["stop"]["selector"], 75)
            self.check_first_return(native, session, source_calls[0]["returnedAL"])
            return
        self.assertNotIn(0x222b, native.cpu._alias_words)
        with self.assertRaises(NativeExecutionError):
            native.cpu.micbias_registers.read(0xf433, 0x4e4b8, True)
        with self.assertRaises(NativeExecutionError):
            native.cpu.audio_control_registers.read(0xf1f4, 0x4e941, True)
        self.assertEqual((continuation["pendingTrap"]["selector"],
            continuation["pendingTrap"]["sdkAPIName"]), (75, "StreamConnect"))
        self.assertFalse(continuation["session"]["canResume"])
        connect_source = continuation["pendingTrap"]["AL"]
        connect_sink = continuation["pendingTrap"]["AH"]
        self.assertNotEqual(connect_source, 0)
        self.assertNotEqual(connect_sink, 0)
        with self.assertRaises(NativeExecutionError) as failure:
            native._call(0x1d234, connect_source, ah=connect_sink, max_steps=100000)
        if stream_words is None:
            self.assertEqual(str(failure.exception),
                "unimplemented-register-or-MMIO: data word 0xf1e6")
            self.assertEqual(native.cpu.pc, 0x30ab1)
        else:
            self.assertEqual(str(failure.exception),
                "unimplemented-register-or-MMIO: data word 0xf995")
            self.assertEqual(native.cpu.pc, 0x4e4b2)
            audio = native.cpu.audio_control_registers
            self.assertEqual([row for row in audio.writes if row[0] in
                (*stream_words, 0xf20c, 0xf205)], [
                (0xf1e9, 0x30b48, 0x8401), (0xf207, 0x31153, 0x45),
                (0xf20c, 0x311f7, 2), (0xf205, 0x311fa, 0),
                (0xf1ea, 0x2e37e, 5), (0xf1f6, 0x31243, 0xabce),
                (0xf1f6, 0x3124b, 0xabcc), (0xf1f6, 0x30bb8, 0xabc8),
                (0xf1f6, 0x30bc0, 0xabc0)])
        self.assertEqual(native.cpu.dsp_control_registers.writes[-3:], [
            (0xfae9, 0x1b20a, 0), (0xfad4, 0x1b20d, 0x63),
            (0xfae9, 0x1b213, 0x10)])

    def check_first_return(self, native, session, source):
        machine, cpu = session.model, native.cpu
        sink = machine.reg["AH"]
        self.assertEqual(machine.reg["AL"], source)
        self.assertIn(sink, native._reference_audio_sinks)
        self.assertEqual([cpu._alias_words.get(a) for a in range(0x222a, 0x2234)],
            [None, *range(0x622b, 0x6233), None])
        with patch.object(native, "_call", wraps=native._call) as call:
            for pair in ((sink, source), (next(iter(native._reference_audio_live)), sink),
                         (source, native.reference_dsp_stream_sinks[0]["returnedNativeAL"])):
                with self.assertRaisesRegex(ValueError, "owned returned endpoints"):
                    native.connect_first_reference_stream(*pair)
            for flag in ("reference_dsp_host_selected_ack", "reference_dsp_host_ready_success"):
                with patch.object(native, flag, False), self.assertRaises(ValueError):
                    native.connect_first_reference_stream(source, sink)
            with patch.object(machine, "frame_entry_words", [0x230bd, 0xf2]):
                with self.assertRaisesRegex(UnsupportedInstruction, "first original guest call site"):
                    machine._service()
            call.assert_not_called()
        report = session.advance(1)
        self.assertEqual(report["stop"], {"reason": "instruction-budget", "word": 0x234e4})
        row = machine.hle_calls[-1]
        self.assertEqual((row["selector"], row["nativeEntryWord"], row["arguments"]),
            (75, 0x1d234, [source, sink]))
        self.assertEqual((row["returnedNativeAL"], machine.reg["AL"]), (cpu.reg["AL"], cpu.reg["AL"]))
        self.assertEqual(cpu.reg["AL"], 7199)
        self.assertTrue(row["originalFunctionReturned"])
        self.assertFalse(row["audioSamplesExchanged"])
        self.assertIn((0xf995, 0x4e4b6, 0x155), cpu.audio_control_registers.writes)
        micbias = cpu.micbias_registers.snapshot()
        self.assertEqual([write["pc"] for write in micbias["writeTail"] if
            write["address"] == 0xf433 and write["pc"] >= 0x4e000],
            [0x4e4bb, 0x4e4c0, 0x4e4e4, 0x4e72e, 0x4e757])
        with self.assertRaises(NativeExecutionError):
            cpu.micbias_registers.write(0xf433, micbias["words"]["f433"] ^ 1, 0x4e757, True)
        with self.assertRaises(ValueError):
            native.connect_first_reference_stream(source, sink)
        next_stop = session.advance(1000)
        self.assertEqual((next_stop["pendingTrap"]["selector"], next_stop["pendingTrap"]["sdkAPIName"]),
            (87, "SourceSynchronise"))
        self.assertFalse(next_stop["session"]["canResume"])
        self.assertIsNone(cpu._fault)


if __name__ == "__main__":
    unittest.main()
