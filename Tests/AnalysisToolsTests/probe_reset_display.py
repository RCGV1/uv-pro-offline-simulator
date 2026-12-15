"""Trace stock v147 from reset; optional captured inputs are explicit in the report."""
import argparse
from contextlib import ExitStack, nullcontext
import json
from pathlib import Path

from firmware_link import LinkStreamDecoder
import test_guest_kalimba_ready_load as guest_tests
from vm_uart_replay import VMUARTReplayCapture
from vm_assisted_hle import PersistentInput


DISPLAY_TASK = 0x9470


def make_reference_native_uart_bridge():
    from native_uart_transfer_probe import NativeUARTFrameBridge
    from test_native_reference_mmu import NativeReferenceMMUTests, page_input
    from test_native_retained_clock import retention_input
    import test_native_uart_registers as uart_tests

    NativeReferenceMMUTests.setUpClass()
    native = NativeReferenceMMUTests().initialized(start=True, native_buffer_startup=True,
        native_ps_reads=True, mmu_page_input=page_input(),
        uart_input=uart_tests.fixture(), native_irq_configuration=True,
        retention_input=retention_input(), native_vm_loader_diagnostic=True)
    native.initialize_reference_psu()
    native.initialize_reference_charger()
    native.initialize_reference_uart()
    native.reference_stream_setup(105, 0x161e, 0, 0)
    sink = native.reference_stream_setup(104, 0)["returnedAL"]
    return NativeUARTFrameBridge(native, sink)


def make_session(audio_profile, *, extended=False, stereo_board=False, captured_voice=False, voice_ports=False,
                 queue_message_limit=None, native_le_connection=False, le_clock_trim_window=None,
                 native_guest_entry_replay=False, native_vm_loader_diagnostic=False,
                 eeprom_image=None, vm_ps_input=None, monitor_storage=False):
    guest_tests.GuestKalimbaReadyLoadTests.setUpClass()
    options = {"queue_message_limit": 25000} if extended else {}
    if queue_message_limit is not None:
        options["queue_message_limit"] = queue_message_limit
    if native_guest_entry_replay:
        options["native_guest_entry_replay"] = True
    if audio_profile in ("auto-none", "stock-priorities"):
        # v147 config_definition block 574, stored in VM PS record 27. Word 17
        # carries the seven audio source priorities and the low-power codec bit.
        word = 1 if audio_profile == "auto-none" else 0x2f75
        options["persistent_input"] = PersistentInput(json.dumps({
            "kind": "UVPRO_OFFLINE_PERSISTENT_INPUT", "schema": 1, "complete": True,
            "records": {"27": [80,20,0,24,0,208,16384,224,0,0,10,600,10,10,100,2815,65535,word,52]},
            "provenance": {"kind": "synthetic-fixture", "label": "v147 audio source priorities: " + audio_profile}
        }).encode())
    elif audio_profile != "blank":
        raise ValueError("unknown audio profile")
    if vm_ps_input is not None:
        options["persistent_input"] = vm_ps_input
    if monitor_storage:
        options["monitor_storage"] = True
    board = {"stream_words": guest_tests.STREAM_WORDS,
             "connector_words": guest_tests.CONNECTOR_WORDS} if stereo_board else {}
    if captured_voice:
        board["fae0"] = 0x8000
    if voice_ports:
        board["fae9"] = 0
    native, session = guest_tests.GuestKalimbaReadyLoadTests().make_guest_session(
        session_options=options, native_le_connection=native_le_connection,
        le_clock_trim_window=le_clock_trim_window,
        native_vm_loader_diagnostic=native_vm_loader_diagnostic, eeprom_image=eeprom_image, **board)
    if voice_ports:
        native.initialize_reference_dsp_stream_ports()
        native.initialize_reference_stream_connection_manager()
    return native, session


def configure_voice(native, session, *, captured_voice, voice_messages, postload_peer_send,
                    mic_latches, voice_rate, post_rate):
    if postload_peer_send is not None:
        if not (captured_voice and voice_messages and callable(postload_peer_send)):
            raise ValueError("DSP peer requires a captured voice load and message exchange")
        from native_voice_stream import NativeVoiceStreamRoute
        session.model._native_voice_route = NativeVoiceStreamRoute(session.model, synthetic_mic_latches=mic_latches)
        if mic_latches:
            from native_voice_no_link import NativeVoiceNoLink
            session.model._voice_no_link = NativeVoiceNoLink(session.model)
        if voice_rate:
            session.model._voice_rate_peer = postload_peer_send
        if post_rate:
            from native_voice_post_rate import NativeVoicePostRate
            session.model._post_rate = NativeVoicePostRate(session.model)
        native.postload_peer_send = postload_peer_send
    if captured_voice:
        fixtures = Path(__file__).parent / "fixtures"
        session.model.enable_captured_kalimba_load(*[json.loads((fixtures / name).read_text()) for name in
            ("kalsim_cvsd_outer_boot_store.json", "kalsim_cvsd_ready_boundary.json")], back_voice_task=True)


def run(*, audio_profile="blank", live_mcu=False, first_screen=False, last_screen=False, home_screen=False,
        extended=False, stereo_board=False, guest_timed=False, captured_voice=False, voice_messages=False,
        postload_peer_send=None, mic_latches=False, voice_rate=False, post_rate=False,
        native_guest_entry_replay=False, reference_native_uart=False):
    if post_rate and not voice_rate:
        raise ValueError("post-rate native continuation requires the voice rate exchange")
    if voice_rate and not mic_latches:
        raise ValueError("voice rate exchange requires the completed microphone route")
    if mic_latches and (not stereo_board or postload_peer_send is None):
        raise ValueError("microphone latch samples require the stereo board and postload DSP peer")
    if voice_messages and not captured_voice:
        raise ValueError("voice messages require the captured native load")
    if sum((first_screen, last_screen, home_screen)) > 1:
        raise ValueError("choose a single panel capture boundary")
    if reference_native_uart and not live_mcu:
        raise ValueError("reference native UART requires a live MCU")
    native, session = make_session(audio_profile, extended=extended, stereo_board=stereo_board,
        captured_voice=captured_voice, voice_ports=postload_peer_send is not None,
        native_guest_entry_replay=native_guest_entry_replay,
        native_vm_loader_diagnostic=reference_native_uart)
    configure_voice(native, session, captured_voice=captured_voice, voice_messages=voice_messages,
                    postload_peer_send=postload_peer_send, mic_latches=mic_latches,
                    voice_rate=voice_rate, post_rate=post_rate)
    checkpoint = None if voice_messages else 138 if captured_voice else 136
    if (first_screen or last_screen or home_screen) and not live_mcu:
        raise ValueError("panel capture requires a live MCU")
    session.MAX_ATTEMPTS = 4600000 if extended else 2000000
    guest_steps = 4200000 if extended else 1600000
    if extended:
        session.model.MAX_HLE_CALLS = 180000
        native.cpu.extended_name_trace = True
        session.model.enable_native_ui_resources()
        if post_rate or reference_native_uart:
            # Mailbox polling and shared UART IRQs consume the same controller
            # lifetime budget as guest services. Extend only the observation
            # span; keep each call's bound and the clock rate unchanged.
            native.cpu.max_steps = native.clock_random_input.enable_extended_boot_trace()
    live = None
    png = None
    if reference_native_uart:
        from native_uart_transfer_probe import NativeUARTFrameBridge
        uart_bridge = NativeUARTFrameBridge(native, session.model.uart.sink(),
            source=session.model.uart.rx_source)
    else:
        uart_bridge = None
    envelope = nullcontext()
    if postload_peer_send is not None:
        from native_dsp_envelope_delivery import captured_dsp_envelope_delivery
        envelope = captured_dsp_envelope_delivery(native, session.model)
    with envelope as delivery:
        if live_mcu:
            from vm_mcu_live_handoff import interleave_guest_and_stock_mcu
            session.model.enable_uart_rx_diagnostic()
            handoff = interleave_guest_and_stock_mcu(session,
                guest_tests.IMAGE.with_name("dis_firmware.arm.bin").read_bytes(),
                guest_steps=guest_steps, guest_slice=10000, mcu_slice=100000 if guest_timed else 25000,
                seconds_per_mcu_slice=300 if uart_bridge is not None else 180,
                stop_before_service=checkpoint,
                mcu_instruction_limit=50000000 if last_screen or home_screen else 16000000 if extended else 8000000,
                capture_first_screen=first_screen, capture_last_screen=last_screen, capture_home=home_screen,
                guest_timed=guest_timed,
                native_uart_transmit=uart_bridge.transmit if uart_bridge is not None else None,
                native_uart_receive=uart_bridge.receive if uart_bridge is not None else None)
            snapshot = handoff["guest"]
        else:
            snapshot = session.advance(guest_steps, stop_before_service=checkpoint)
        dsp_envelope = delivery.snapshot() if delivery is not None else None
    if live_mcu:
        live = {k: handoff[k] for k in ("guestFramesQueued", "guestFramesNotQueued", "mcuFramesAccepted",
            "mcuFramesAcceptedBeforeSeal", "mcuBytesDelivered", "mcuBytesNotDelivered",
            "bootMCUBytesDelivered", "sharedClock")}
        live["imageSHA256"] = handoff["mcu"]["imageSHA256"]
        live["mockedFunctions"] = handoff["mcu"]["mockedFunctions"]
        live["nonBlackPixels"] = handoff["mcu"]["panel"]["nonBlackPixels"]
        live["parserErrors"] = handoff["mcu"]["uartReplay"]["nativeState"]["parserErrors"]
        live["stop"] = handoff["mcu"]["stop"]["reason"]
        if uart_bridge is not None:
            live["nativeUARTTransferBridge"] = handoff["nativeUARTTransferBridge"]
            live["nativeUARTReceiveBridge"] = handoff["nativeUARTReceiveBridge"]
            live["nativeUARTSharedGuestController"] = uart_bridge.native is native
            live["nativeUARTTransfers"] = len(uart_bridge.probe.transfers)
            live["nativeUARTBytesCaptured"] = sum(map(len, uart_bridge.probe.transfers))
            live["nativeUARTIRQDeliveries"] = len(uart_bridge.probe.deliveries)
            live["nativeUARTRXInterrupts"] = sum(1 for _, address, value
                in uart_bridge.probe.fabric.write_events if address == 0xf9b3 and value == 2)
            live["nativeUARTControllerInstructions"] = uart_bridge.cpu.steps
            live["nativeUARTMCUSliceSeconds"] = 300
        live["guestElapsedTiming"] = handoff["mcu"].get("guestElapsedTiming")
        if home_screen:
            live["homeDispatch"] = handoff["homeDispatch"]
        png = handoff.get("homePanelPNG" if home_screen else "lastScreenPNG" if last_screen else "firstScreenPNG")
    m = session.model
    capture = VMUARTReplayCapture("Stock VM execution from word zero on the offline reference profile")
    for chunk in m.uart.transmissions:
        capture.append(chunk)
    replay = capture.replay_json()
    decoder = LinkStreamDecoder()
    payloads = [frame.payload for chunk in m.uart.transmissions for frame in decoder.feed(chunk)]
    decoder.finish()
    calls = snapshot["hleCalls"]
    tone_start = next((i for i, row in enumerate(calls) if row["selector"] == 106), len(calls))
    tone_route = [{k: row[k] for k in ("selector", "sdkAPIName", "arguments", "nativeEntryWord",
        "returnedNativeAL", "returnedAL", "nativeInstructions") if k in row}
        for row in calls[tone_start:] if row["selector"] in (106, 108, 80, 86, 75)
        or row.get("stockToneSinkTask")]
    ui = [{"operation": row["sdkAPIName"], **{key: row[key] for key in
        ("messageID", "delayMilliseconds", "deadlineMilliseconds", "virtualMilliseconds")
        if key in row}} for row in calls if row.get("task") == DISPLAY_TASK
        and row["selector"] in (16, 18)]
    deliveries = [row for row in calls if row["selector"] == 18 and "messageID" in row]
    last = deliveries[-1] if deliveries else {}
    return {"kind": "UVPRO_STOCK_VM_RESET_DISPLAY_TRACE", "schema": 1,
        "initialVMWord": session.initial_pc, "stop": snapshot["stop"],
        "nativeGuestEntryReplay": session._metadata["nativeGuestEntryReplay"],
        "vmSHA256": snapshot["imageSHA256"], "guestInstructions": m.steps,
        "controllerInstructions": native.cpu.steps, "controllerInstructionLimit": native.cpu.max_steps,
        "adcBusyReturns": [
            {"source": row["source"], "returnedBoolean": row["returnedBoolean"],
             "queuedTail": row.get("pendingRecords", {}).get("queuedTail"),
             "adcResultMessagesGenerated": row["adcResultMessagesGenerated"]}
            for row in (native.adc_requests.requests if native.adc_requests else ())
            if row["stage"] == "original-busy-return"],
        "extendedTrace": extended, "serviceCallCount": len(calls),
        "messageAdmissions": m.messages.accepted_messages,
        "toneAudioRoute": tone_route,
        "pendingTrap": snapshot["pendingTrap"],
        "nativeFault": native.cpu._fault,
        "activeNativeCallerWords": list(native.cpu.frame_entry_words[-12:]),
        "activeCallerWords": list(m.frame_entry_words[-12:]),
        "uiState": (m.read(0x663) >> 10) & 31, "uiActive": bool(m.read(0x664) & 0x200),
        "displayTaskEvents": ui, "pendingDisplayMessages": [
            {"messageID": event.message_id, "dueMilliseconds": event.due_ms}
            for event in m.messages.pending if event.task == DISPLAY_TASK],
        "virtualMilliseconds": m.messages.now_ms,
        "lastDelivery": {key: last[key] for key in ("task", "messageID") if key in last},
        "uartFrames": len(payloads),
        "drawingBatches": sum(p[:1] == b"\x0d" and len(p) > 2 for p in payloads),
        "wireSHA256": capture.to_report()["captureSHA256"],
        "hostSelectedDSPReady": native.reference_dsp_host_ready_success,
        "capturedVoiceLoads": [{k: r[k] for k in ("returnedNativeAL", "statusAtRead", "liveDSPCoupled",
            "hostScheduledInterleave", "stockTaskValidationReads") if k in r}
            for r in calls if r.get("capturedKalimbaLoad")],
        "nativeVoiceMessages": [{k: r[k] for k in ("arguments", "nativeMailboxWords", "returnedNativeAL",
            "nativeEventWrite", "nativeSequenceWordsBefore", "nativeSequenceWordsAfter")}
            for r in calls if r.get("nativeDSPMessageSendExecuted")],
        "postloadPeerACKs": native.reference_dsp_peer_acks,
        "voiceRateExchange": m._voice_rate_result,
        "dspNotification": dsp_envelope,
        "syntheticMicrophoneLatches": mic_latches,
        "voiceStreamCalls": [{k: r[k] for k in ("selector", "sdkAPIName", "arguments",
            "guestReturnWord", "nativeEntryWord", "returnedNativeAL", "voiceRouteBasis",
            "nativeSequenceWordsAfter", "peerStepped", "nativeMailboxTimedOut", "audioSamplesExchanged") if k in r}
            for r in calls if r.get("voiceRouteBasis")],
        "audioPrioritiesFixture": audio_profile, "syntheticStereoRegisters": stereo_board, "liveMCU": live,
        "fixture": "SDK reference controller, synthetic EEPROM and board inputs",
        "homeScreenBootVerified": bool(home_screen and png and live and live["homeDispatch"]),
        "completeBoot": False, "physicalRadioAccess": False}, replay, png


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--audio-profile", choices=("blank", "auto-none", "stock-priorities"), default="blank")
    parser.add_argument("--live-mcu", action="store_true", help="run the stock display processor and return its UART replies")
    parser.add_argument("--extended", action="store_true", help="retain a longer bounded service trace and bind stock UI files")
    parser.add_argument("--stereo-board", action="store_true", help="supply explicit synthetic stereo codec register samples")
    parser.add_argument("--guest-timed", action="store_true", help="pace the display MCU against synthetic guest time")
    parser.add_argument("--native-entry-replay", action="store_true",
        help="seed the measured cold-reset guest state; later controller services remain assisted")
    parser.add_argument("--reference-native-uart", action="store_true",
        help="route guest frames and MCU replies through isolated native UART routines and reference IRQ/page models")
    parser.add_argument("--captured-voice", action="store_true", help="replay three captured DSP events during the original voice load")
    parser.add_argument("--voice-messages", action="store_true", help="continue the completed captured load through the guest's outbound voice messages")
    parser.add_argument("--live-voice-peer", action="store_true",
        help="use the offline Docker Kalsim peer for the two postload messages; implies --captured-voice and --voice-messages")
    parser.add_argument("--mic-latches", action="store_true", help="supply explicit synthetic register fields on the last microphone connection")
    parser.add_argument("--voice-rate", action="store_true", help="use the four-frame peer to follow the post-connection voice rate request")
    parser.add_argument("--post-rate", action="store_true", help="continue the native controller with the DSP paused after the rate exchange")
    capture = parser.add_mutually_exclusive_group()
    capture.add_argument("--first-screen", action="store_true", help="stop at the first draw and drain it on the live MCU")
    capture.add_argument("--last-screen", action="store_true", help="drain all queued frames after the guest stops")
    capture.add_argument("--home-screen", action="store_true", help="capture only a completed stock home-screen dispatch")
    args = parser.parse_args()
    if args.new_directory.exists():
        parser.error("use a new directory")
    if args.live_voice_peer and args.audio_profile == "auto-none":
        parser.error("the Auto/None profile does not load the voice DSP")
    if args.mic_latches and not (args.live_voice_peer and args.stereo_board):
        parser.error("--mic-latches requires --live-voice-peer and --stereo-board")
    if args.voice_rate and not args.mic_latches:
        parser.error("--voice-rate requires --mic-latches")
    if args.post_rate and not args.voice_rate:
        parser.error("--post-rate requires --voice-rate")
    with ExitStack() as resources:
        peer = None
        def send(msg, words):
            nonlocal peer
            from kalsim_postload_client import KalsimPostloadClient
            if peer is None:
                if args.voice_rate:
                    from kalsim_voice_continuation_client import KalsimVoiceContinuationClient
                    peer = resources.enter_context(KalsimVoiceContinuationClient())
                else:
                    peer = resources.enter_context(KalsimPostloadClient())
            return peer.send(msg, words)
        report, replay, png = run(audio_profile=args.audio_profile,
            live_mcu=args.live_mcu or args.first_screen or args.last_screen or args.home_screen or args.guest_timed,
            first_screen=args.first_screen, last_screen=args.last_screen, home_screen=args.home_screen,
            extended=args.extended, stereo_board=args.stereo_board, guest_timed=args.guest_timed,
            captured_voice=args.captured_voice or args.live_voice_peer, voice_messages=args.voice_messages or args.live_voice_peer,
            postload_peer_send=send if args.live_voice_peer else None, mic_latches=args.mic_latches,
            voice_rate=args.voice_rate, post_rate=args.post_rate,
            native_guest_entry_replay=args.native_entry_replay,
            reference_native_uart=args.reference_native_uart)
        report["livePostloadDSPStarted"] = peer is not None
    args.new_directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    (args.new_directory / "reset-report.json").write_text(json.dumps(report, indent=2) + "\n")
    (args.new_directory / "uart-replay.json").write_bytes(replay)
    if png is not None:
        name = "home-panel.png" if args.home_screen else "last-panel.png" if args.last_screen else "startup-panel.png"
        (args.new_directory / name).write_bytes(png)
    print(f"VM reset at word {report['initialVMWord']}; UI state {report['uiState']}; "
          f"UART frames: {report['uartFrames']}; drawing batches: {report['drawingBatches']}")
    if png is not None:
        live = report["liveMCU"]
        print(f"Stock MCU accepted {live['mcuFramesAccepted']}/{live['guestFramesQueued']} frames; "
              f"nonblack pixels: {live['nonBlackPixels']}; parser errors: {live['parserErrors']}")
    if png is None or args.last_screen:
        print(f"VM stop: {report['stop']}")
    if (args.first_screen or args.last_screen or args.home_screen) and png is None:
        parser.exit(1, "No verified panel capture; see reset-report.json\n")
    if args.live_voice_peer and not (report["livePostloadDSPStarted"] and len(report["postloadPeerACKs"]) == 2):
        parser.exit(1, "Incomplete live postload DSP exchange; see reset-report.json\n")
    if args.voice_rate and not (report["voiceRateExchange"] or {}).get("returnedNativeAL"):
        parser.exit(1, "Original voice rate send did not complete; see reset-report.json\n")


if __name__ == "__main__":
    main()
