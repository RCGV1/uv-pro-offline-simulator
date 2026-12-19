"""Retained, offline v147 guest and panel MCU driven by explicit key commands."""
from contextlib import ExitStack
from copy import deepcopy
import os
from pathlib import Path
import struct
import sys
import unittest
import zlib

from emulate_radio_mcu import RadioMCURunner
from firmware_link import MAX_REPLAY_FRAMES, MAX_REPLAY_WIRE_BYTES, LinkStreamDecoder
from mcu_down_key import DOWN_BITMAP, DownKeyContact, DownPioNotification
from mcu_menu_key import KEY_OPCODE, MENU_BITMAP, MenuKeyPin
from mcu_up_key import UP_BITMAP, UpKeyContact, UpPioNotification
from reset_home_frame import HomeDispatch
from stock_panel_back import tap_back
from stock_panel_channel import CHANNEL_STATE
from stock_panel_raw_keys import RAW_KEY_BITS, stock_action, tap_raw_key
from stock_panel_general import (
    MAIN_MENU_ID, bluetooth_panel, general_panel, menu_id, tap_bluetooth, tap_general, tap_settings_back,
)
from vm_menu_pio import MenuPioNotification


ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / ".local/decoded-v147/vm.normalized.bin"
DISPLAY_TASK = 0x9470
HOME_MESSAGE, MENU_MESSAGE, REDRAW_MESSAGE = 3, 2, 1
HOME_STATE, MENU_STATE = 3, 4
MENU_LABELS = ("Channel", "Signaling", "Radio Settings", "General Settings")
CLOCK_PHASES = ("home", "menu", "general-settings", "bluetooth-settings", "channel-switch", "observing")
NAVIGATION = {
    "down": (1, DownKeyContact, DownPioNotification, DOWN_BITMAP),
    "up": (-1, UpKeyContact, UpPioNotification, UP_BITMAP),
}
UART3 = 0x40004800
HOLD_MS = 75
CLOCK_SLICE_MS = 100
GUEST_ATTEMPT_LIMIT = 24_000_000
NATIVE_UART_GUEST_ATTEMPT_LIMIT = 30_000_000
MCU_INSTRUCTION_LIMIT = 100_000_000
QUEUE_ADMISSION_LIMIT = 180_000
HLE_CALL_LIMIT = 720_000
GUEST_RX_BYTE_LIMIT = 65_536  # VirtualUARTStream lifetime receive credit.
NATIVE_STREAM_TRACE_LIMIT = 512
NATIVE_STREAM_TRACE_WATERMARK = 384
NATIVE_STREAM_RECENT_ROWS = 32
ADC_FIXTURE_KEYS = ("vrefRaw", "sourceSixRaw", "sourceOneRaw", "sourceSevenRaw",
                    "vrefConstantMillivolts")


def _validated_adc_fixture(value):
    if value is None:
        return None
    if type(value) is not dict or set(value) != set(ADC_FIXTURE_KEYS):
        raise ValueError("panel ADC fixture requires all five explicit values")
    if any(type(value[key]) is not int or not 0 <= value[key] <= 1023
           for key in ADC_FIXTURE_KEYS[:4]):
        raise ValueError("panel ADC raw inputs must be 10-bit integers")
    if type(value[ADC_FIXTURE_KEYS[4]]) is not int or not 1 <= value[ADC_FIXTURE_KEYS[4]] <= 0xffff:
        raise ValueError("panel chip Vref constant must be a positive 16-bit millivolt value")
    return {key: value[key] for key in ADC_FIXTURE_KEYS}


def _make_guest(profile, send, resources, *, native_le_connection=False, native_guest_entry_replay=False,
                reference_native_uart=False, eeprom_image=None, vm_ps_input=None, monitor_storage=False):
    # Reuse the opt-in offline SDK/board fixture, even when the worker only
    # has Scripts on its import path. No fixture modules load on state/hello.
    fixture_dir = str(ROOT / "Tests/AnalysisToolsTests")
    sys.path.insert(0, fixture_dir)
    try:
        from probe_reset_display import configure_voice, make_session

        voice = profile == "stock-priorities"
        native, session = make_session(profile, stereo_board=True, captured_voice=voice, voice_ports=voice,
                                       queue_message_limit=QUEUE_ADMISSION_LIMIT, native_le_connection=native_le_connection,
                                       native_guest_entry_replay=native_guest_entry_replay,
                                       native_vm_loader_diagnostic=reference_native_uart,
                                       eeprom_image=eeprom_image, vm_ps_input=vm_ps_input,
                                       monitor_storage=monitor_storage)
        native.cpu.max_steps = native.clock_random_input.enable_extended_boot_trace()
        if voice:
            from native_dsp_envelope_delivery import captured_dsp_envelope_delivery
            configure_voice(native, session, captured_voice=True, voice_messages=True, postload_peer_send=send,
                            mic_latches=True, voice_rate=True, post_rate=True)
            resources.enter_context(captured_dsp_envelope_delivery(native, session.model))
        return native, session
    except unittest.SkipTest as error:
        raise RuntimeError(f"Run Scripts/setup.sh to prepare the v147 firmware and controller inputs: {error}") from error
    finally:
        sys.path.remove(fixture_dir)


def menu_highlight(png, *, bgr=False):
    """Identify the selected menu row in the logical panel's configured color order."""
    if (png[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR"
            or png[16:29] != struct.pack(">IIBBBBB", 160, 128, 8, 2, 0, 0, 0)
            or png[37:41] != b"IDAT"):
        raise ValueError("expected the v147 160x128 logical panel PNG")
    size, = struct.unpack_from(">I", png, 33)
    stride = 160 * 3 + 1
    pixels = zlib.decompress(png[41:41 + size])
    if len(pixels) != stride * 128 or any(pixels[::stride]):
        raise ValueError("expected unfiltered logical panel RGB scanlines")
    selected = []
    highlight = b"\x00\xff\xff" if bgr else b"\xff\xff\x00"
    for index, label in enumerate(MENU_LABELS):
        start = 35 + 18 * index
        counts = []
        for y in range(start, start + 18):
            row = pixels[y * stride + 1:(y + 1) * stride]
            counts.append(sum(row[x:x + 3] == highlight for x in range(0, len(row), 3)))
        if min(counts) >= 70 and sum(counts) >= 1600:
            selected.append(label)
        elif any(counts):
            raise ValueError("ambiguous stock menu highlight")
    if len(selected) != 1:
        raise ValueError("stock highlight does not select exactly one menu row")
    return selected[0]


def _ui_state(vm):
    return vm.read(0x663) >> 10 & 31


def _selection(vm):
    return vm.read(0x665) >> 5 & 31


def _key_bitmap(vm):
    return vm.read(0x767) << 16 | vm.read(0x768)


def _last_firmware_clock(calls):
    return next((c["returnedClockMilliseconds"] for c in reversed(calls)
                 if c["selector"] == 34 and c.get("nativeInstructionModel") is True
                 and c.get("nativeEntryWord") == 0x4ef43), None)


def _display_dispatch(calls, stop, first_call, opcodes, message):
    payload = stop["payload"]
    expected = DISPLAY_TASK, message, payload
    wait_at = next((i for i in range(len(calls) - 1, first_call - 1, -1)
                    if calls[i]["selector"] == 18), None)
    if (wait_at is None or (stop["task"], stop["messageID"], payload) != expected
            or (message == REDRAW_MESSAGE) != (payload == 0)):
        raise RuntimeError("missing stock display dispatch checkpoint")
    wait, free = calls[wait_at], calls[-1]
    delay = 0 if message == REDRAW_MESSAGE else 0xffffffff
    if ((wait.get("task"), wait.get("messageID"), wait.get("payload")) != expected
            or (free["selector"], free.get("messageID"), free.get("payload")) != (20, message, payload)
            or not any(c["selector"] == 16 and (c.get("task"), c.get("messageID"), c.get("payload"))
                       == expected and c.get("delayMilliseconds") == delay for c in calls[first_call:wait_at])):
        raise RuntimeError("display dispatch lacks a post-contact stock send/wait/free")

    def flush_count(rows):
        return sum(c["selector"] == 66 and bool(c.get("returnedBoolean")) for c in rows)

    first = flush_count(calls[:wait_at])
    last = first + flush_count(calls[wait_at:])
    draws = [i + 1 for i in range(first, last) if opcodes[i] == 0x0d]
    if not draws:
        raise RuntimeError("stock display dispatch emitted no drawing frames")
    return {"task": DISPLAY_TASK, "messageID": message, "payload": payload, "payloadFreed": True,
            "deliveredMilliseconds": wait["virtualMilliseconds"], "drawingFrames": draws}


def _compact_uart_queries(calls):
    """Bound duplicate native lookup observations without intercepting a call."""
    if len(calls) < NATIVE_STREAM_TRACE_WATERMARK:
        return 0
    retained, uart_queries = [], []
    for row in calls[:-NATIVE_STREAM_RECENT_ROWS]:
        if (row["selector"] == 104
                and row.get("arguments") in ([0, 1, 0], [0, 2, 0], [0, 3, 0], [0xd400, 0, 0])
                and row.get("nativeEntryWord") == 0x4f255 and row.get("returnedAL") == 0xba5f
                and row.get("originalFunctionReturned") is True):
            if row in uart_queries:
                continue
            uart_queries.append(row)
        retained.append(row)
    removed = len(calls) - len(retained) - NATIVE_STREAM_RECENT_ROWS
    if removed:
        # Preserve the first occurrence of each exact result and the recent
        # suffix used by other stream contracts. Guest HLE call history is intact.
        calls[:-NATIVE_STREAM_RECENT_ROWS] = retained
    return removed


class GuestExecutionStop(RuntimeError):
    """Preserve the guest stop for callers that recognize a specific hardware boundary."""

    def __init__(self, now, stop, trap):
        super().__init__(f"stock guest stopped at {now} ms: {stop}, trap={trap}")
        self.stop = stop
        self.trap = trap
        self.now = now


def _configure_xap(session, engine):
    if engine == "python":
        return
    if engine not in ("auto", "rust"):
        raise ValueError("UVPRO_XAP must be auto, python or rust")
    from xap_core import XAPUnavailable
    try:
        session.enable_rust_xap()
    except XAPUnavailable:
        if engine == "rust":
            raise


class _LivePanel:
    """Retain both processors, UART cursors and the synthetic time epoch."""

    def __init__(self, profile, send, resources, *, native_le_connection=False,
                 native_guest_entry_replay=False, reference_native_uart=False, mcu_candidate=None,
                 monitor_storage=False, eeprom_image=None, vm_ps_input=None, adc_fixture=None):
        self.stock_voice = profile == "stock-priorities"
        self.native, self.session = _make_guest(profile, send, resources,
            native_le_connection=native_le_connection, native_guest_entry_replay=native_guest_entry_replay,
            reference_native_uart=reference_native_uart, eeprom_image=eeprom_image, vm_ps_input=vm_ps_input,
            monitor_storage=monitor_storage)
        self.vm = self.session.model
        self.storage = None
        if monitor_storage:
            from stock_panel_storage import StorageMonitor
            self.storage = StorageMonitor(self.vm)
        self.vm.freeze_program_for_execution()
        _configure_xap(self.session, os.environ.get("UVPRO_XAP", "auto"))
        self.session.MAX_ATTEMPTS = (NATIVE_UART_GUEST_ATTEMPT_LIMIT
            if reference_native_uart else GUEST_ATTEMPT_LIMIT)
        self.vm.MAX_HLE_CALLS = HLE_CALL_LIMIT
        self.native.cpu.extended_name_trace = True
        self.vm.enable_native_ui_resources()
        self.vm.enable_uart_rx_diagnostic()
        self.adc_fixture = adc_fixture
        if adc_fixture is not None:
            from native_adc_panel_input import queued_vref
            self.vm.enable_vref_constant_input(adc_fixture["vrefConstantMillivolts"],
                "explicit synthetic panel input; not physical readback")
            self.vm.enable_native_guest_wait_timer_input(
                "explicit stock-panel VM timer expiry while native queues are exactly idle")
            self.adc_trace = resources.enter_context(queued_vref(self.session,
                raw_sample=adc_fixture["vrefRaw"], source_six_sample=adc_fixture["sourceSixRaw"],
                source_one_sample=adc_fixture["sourceOneRaw"],
                source_seven_sample=adc_fixture["sourceSevenRaw"],
                vref_constant_mv=adc_fixture["vrefConstantMillivolts"]))
        else:
            self.adc_trace = None
        self.rf = None
        if os.environ.get("UVPRO_PANEL_RF_PIO") == "1":
            from stock_panel_bk4819 import StockPanelBK4819
            self.rf = StockPanelBK4819()
            self.vm.pio.attach_rf(self.rf)
        self.uart_bridge = None
        if reference_native_uart:
            from native_uart_transfer_probe import NativeUARTFrameBridge
            self.uart_bridge = NativeUARTFrameBridge(self.native, self.vm.uart.sink(),
                source=self.vm.uart.rx_source)
        if self.session.initial_pc != 0:
            raise RuntimeError("stock panel requires the original guest reset entry")
        baseline = IMAGE.with_name("dis_firmware.arm.bin").read_bytes()
        mcu_options = {}
        image = baseline
        if mcu_candidate is not None:
            image, manifest = mcu_candidate
            mcu_options = {"baseline": baseline, "manifest_json": manifest, "experimental_code": True}
        self.mcu = RadioMCURunner(image, live_uart=True, instruction_limit=MCU_INSTRUCTION_LIMIT,
                                 seconds=180, **mcu_options)
        fast_gate = ROOT / ".local" / (
            "uvpro_native.so" if sys.platform == "linux" else "mcu_quiet_gate.dylib")
        if mcu_candidate is None and fast_gate.is_file() and os.environ.get("UVPRO_MCU_QUIET_GATE", "1") != "0":
            self.mcu.enable_quiet_gate(fast_gate)
        while not self.mcu.gui_initialized:
            self.report = self.mcu.advance_live(1_000_000, include_diagnostics=False)
            if (self.report["stop"]["reason"] != "instruction-budget"
                    or self.mcu.count >= self.mcu.live_total_limit):
                raise RuntimeError(f"MCU bootstrap stopped: {self.report['stop']}")
        self.mcu.enable_guest_elapsed_timing(experimental_candidate=mcu_candidate is not None)
        self.epoch = self.now
        self.frame_cursor = self.tx_cursor = self.queued_bytes = 0
        self.compacted_uart_queries = 0
        self.advertising_slot = None
        self.frames = ()
        self.key_packets = None
        self.decoder = LinkStreamDecoder(require_incoming=False)
        self._deliver()

    @property
    def now(self):
        return self.vm.messages.now_ms

    def menu_highlight(self, png):
        return menu_highlight(png, bgr=bool(self.report["panel"]["madctl"] & 8))

    def _deliver(self):
        tx = self.mcu.board.tx[UART3]
        if self.tx_cursor == GUEST_RX_BYTE_LIMIT and self.tx_cursor < len(tx):
            raise RuntimeError("guest UART receive lifetime budget exhausted")
        output = bytes(tx[self.tx_cursor:self.tx_cursor + self.vm.uart.rx_credit])
        if output:
            received = output if self.uart_bridge is None else self.uart_bridge.receive(output)
            if type(received) is not bytes or received != output:
                raise RuntimeError("native UART receive differs from stock MCU output")
            self.session.deliver_mcu_uart_bytes(received)
            if self.uart_bridge is not None:
                self.uart_bridge.compact_history()
            self.tx_cursor += len(output)
            for frame in self.decoder.feed(output):
                value = frame.payload
                if self.key_packets is not None and len(value) == 5 and value[0] == KEY_OPCODE:
                    self.key_packets.append({"payload": value.hex(),
                        "bitmap": int.from_bytes(value[1:], "big"), "guestMilliseconds": self.now})

    def tick(self, message=None, *, dispatch_complete=None):
        stream_calls = self.native.reference_stream_setup_calls
        self.compacted_uart_queries += _compact_uart_queries(stream_calls)
        stop = self.session.advance_boundary(10000, stop_before_service=None if self.stock_voice else 136,
            stop_after_dispatch=(DISPLAY_TASK, message) if message is not None else None,
            dispatch_complete=dispatch_complete)
        if stop["reason"] not in ("instruction-budget", "message-dispatch-checkpoint"):
            if len(stream_calls) >= NATIVE_STREAM_TRACE_LIMIT:
                raise RuntimeError(f"native stream history budget exhausted at {self.now} ms: {stop}")
            raise GuestExecutionStop(self.now, stop, self.vm.pending_trap)
        if self.native.native_le_connection and self.advertising_slot is None:
            cpu = self.native.cpu
            if (cpu.le_pending_store and cpu.read(0xeabd) and cpu.read(0xe101) == 1
                    and not cpu.read(0xe89b) and not cpu.read(0xe899)):
                from native_le_connection import schedule_advertising_slot
                self.advertising_slot = schedule_advertising_slot(self.native)
        self.frames = self.vm.uart.transmissions
        for frame in self.frames[self.frame_cursor:]:
            transferred = frame if self.uart_bridge is None else self.uart_bridge.transmit(frame)
            if type(transferred) is not bytes or transferred != frame:
                raise RuntimeError("native UART transfer differs from stock guest output")
            self.mcu.queue_live_uart_frame(transferred)
            if self.uart_bridge is not None:
                self.uart_bridge.compact_history()
            self.frame_cursor += 1
            self.queued_bytes += len(frame)
        self.report = self.mcu.advance_live(100000, guest_elapsed_ticks=self.now - self.epoch,
                                            include_diagnostics=False)
        if (self.report["stop"]["reason"] not in self.mcu.LIVE_RESUMABLE_STOPS
                or self.mcu.count >= self.mcu.live_total_limit):
            raise RuntimeError(f"stock MCU stopped at {self.now} ms: {self.report['stop']}")
        if stop["reason"] == "instruction-budget":
            self._deliver()
        return stop

    def ready(self, last_draw):
        panel, rx = self.report["panel"], self.report["uartReplay"]["nativeState"]
        if rx["parserErrors"] or rx["drawingSequenceGaps"] or panel["errorCount"]:
            raise RuntimeError("stock panel replay recorded an error")
        return (self.mcu.replay_accepted >= last_draw and rx["drawingBufferEmpty"]
                and panel["displayOn"] and panel["sleepOut"] and panel["validPixels"] == 128 * 160
                and panel["nonBlackPixels"] > 0)

    def wait_for_draw(self, last_draw):
        accepted = self.mcu.replay_accepted
        last_progress = 0
        for tick in range(750):
            if self.ready(last_draw):
                return self.mcu.panel.png(logical=True)
            if self.mcu.replay_accepted != accepted:
                accepted = self.mcu.replay_accepted
                last_progress = tick
            elif tick - last_progress >= 100:
                break
            self.tick()
        raise RuntimeError(f"live panel draw deadline: accepted {self.mcu.replay_accepted}, need {last_draw}")

    def tap(self, switch_type, notice_type, bitmap, message, index):
        if _key_bitmap(self.vm) != 0:
            raise RuntimeError("stock key latch is not released before contact")
        contact = switch_type(self.mcu)
        self.key_packets = []
        press, first_call = self.now, len(self.vm.hle_calls)
        notice = release = dispatch = None
        guest_keys = [0]
        try:
            notice = notice_type(self.vm, self.key_packets)
            contact.set_pressed(True)
            for _ in range(64):
                stop = self.tick(message if dispatch is None else None)
                current = _key_bitmap(self.vm)
                if current != guest_keys[-1]:
                    guest_keys.append(current)
                if (dispatch is None and stop["reason"] == "message-dispatch-checkpoint"
                        and _ui_state(self.vm) == MENU_STATE
                        and (_selection(self.vm) in range(len(MENU_LABELS)) if index is None
                             else _selection(self.vm) == index)):
                    dispatch = _display_dispatch(self.vm.hle_calls, stop, first_call,
                                                  self.mcu.replay_opcodes, message)
                if release is None and self.now >= press + HOLD_MS:
                    contact.set_pressed(False)
                    release = self.now
                if (dispatch and release is not None and guest_keys == [0, bitmap, 0]
                        and contact.scanner_reads["low"] and contact.scanner_reads["high"]
                        and [r["bitmap"] for r in self.key_packets] == [bitmap, 0]
                        and notice.sent == notice.freed == [bitmap, 0]):
                    return {"pressMilliseconds": press, "releaseMilliseconds": release,
                            "scannerReads": contact.scanner_reads, "wirePackets": self.key_packets,
                            "guestKeyBitmaps": guest_keys, "stockPioNoticesFreed": notice.freed,
                            "displayDispatch": dispatch}
            raise RuntimeError(f"stock contact did not complete: wire={self.key_packets}, "
                               f"guest={guest_keys}, PIO={notice.freed}, dispatch={dispatch}")
        finally:
            if notice is not None:
                notice.close()
            contact.close()
            self.key_packets = None

    def trace_budget(self):
        return {
            "guestAttempts": [self.session.attempts, self.session.MAX_ATTEMPTS],
            "guestMessageAdmissions": [self.vm.messages.accepted_messages, QUEUE_ADMISSION_LIMIT],
            "hleCalls": [len(self.vm.hle_calls), HLE_CALL_LIMIT],
            "mcuInstructions": [self.mcu.count, MCU_INSTRUCTION_LIMIT],
            "mcuReplayFrames": [self.frame_cursor, MAX_REPLAY_FRAMES],
            "mcuReplayWireBytes": [self.queued_bytes, MAX_REPLAY_WIRE_BYTES],
            "guestReceiveWireBytes": [self.tx_cursor, GUEST_RX_BYTE_LIMIT],
            "nativeStreamHistory": [len(self.native.reference_stream_setup_calls), NATIVE_STREAM_TRACE_LIMIT],
            "nativeLocalNameProducers": [len(self.native.cpu.local_name_producers),
                                         self.native.cpu.local_name_trace_limit],
        }


class StockPanelSession:
    """Synchronous worker API. Use a new instance to restart.

    Only boot(), advance_clock() and tap() execute firmware. Unsupported commands raise
    ValueError without advancing time; execution failures latch phase=fault.
    The MCU remains live between commands. Time is synthetic, not measured.
    """

    def __init__(self, audio_profile="auto-none", *, native_le_connection=False,
                 native_guest_entry_replay=False, reference_native_uart=False, mcu_candidate=None,
                 monitor_storage=False, eeprom_image=None, vm_ps_input=None, adc_fixture=None):
        if audio_profile not in ("auto-none", "stock-priorities"):
            raise ValueError("unknown stock panel audio profile")
        if type(native_guest_entry_replay) is not bool:
            raise ValueError("native guest entry replay must be boolean")
        if type(reference_native_uart) is not bool:
            raise ValueError("reference native UART must be boolean")
        if mcu_candidate is not None and (type(mcu_candidate) is not tuple or len(mcu_candidate) != 2
                or any(type(value) is not bytes for value in mcu_candidate)):
            raise ValueError("offline MCU candidate requires image and manifest bytes")
        self.audio_profile = audio_profile
        self.native_le_connection = native_le_connection
        self.native_guest_entry_replay = native_guest_entry_replay
        self.reference_native_uart = reference_native_uart
        self.adc_fixture = _validated_adc_fixture(adc_fixture)
        self._mcu_candidate = mcu_candidate
        self._storage_options = dict(monitor_storage=monitor_storage, eeprom_image=eeprom_image, vm_ps_input=vm_ps_input)
        self._resources = ExitStack()
        self._peer_lifetime = self._resources.enter_context(ExitStack())
        self._peer = None
        self._exchanges = 0
        self._live = None
        self._phase = "cold"
        self._index = self._error = None
        self._last_command = None
        self._bluetooth_frame = None
        self._pending_display_draw = None
        self._raw_draw_frame = None
        self._raw_draw_start = self._raw_draw_target = None
        self._virtual_le_peer_connected = False
        self._channel_slot = None
        self._channel_pngs = {}
        self._firmware_gatt = None

    def _keys(self):
        if self._phase == "home":
            return ["menu"]
        if self._phase == "channel-switch":
            if (self._live.vm.read(0x663) >> 5 & 31) != MENU_STATE:
                return []
            return ["return"] + (["next"] if self._channel_slot == 1 else
                                 ["previous"] if self._channel_slot == 2 else [])
        if self._phase == "general-settings":
            return ["select", "back"]
        if self._phase == "bluetooth-settings":
            return ["back"]
        if self._phase == "menu":
            keys = [key for key, (offset, *_) in NAVIGATION.items()
                    if 0 <= self._index + offset < len(MENU_LABELS)]
            if (self._live.vm.read(0x663) >> 5 & 31) == HOME_STATE:
                keys.append("back")
            if self._index in (0, MENU_LABELS.index("General Settings")):
                keys.append("select")
            return keys
        return []

    def _send(self, message, words):
        if self.audio_profile != "stock-priorities" or self._phase in ("closed", "fault"):
            raise ValueError("DSP exchange outside the active stock voice profile")
        if self._exchanges >= 4:
            raise ValueError("no live DSP beyond the four measured exchanges")
        if self._peer is None:
            from kalsim_voice_continuation_client import KalsimVoiceContinuationClient
            self._peer = self._peer_lifetime.enter_context(KalsimVoiceContinuationClient())
        result = self._peer.send(message, words)
        self._exchanges += 1
        if self._exchanges == 4:
            self._peer_lifetime.close()
            self._peer = None
        return result

    def close(self):
        self._resources.close()
        self._peer = None
        if self._phase != "fault":
            self._phase = "closed"

    def state(self):
        """Report the last verified checkpoint and read-only execution counters."""
        live = self._live
        rx = live.report["uartReplay"]["nativeState"] if live else {}
        return {"phase": self._phase, "audioProfile": self.audio_profile, "dspPeerExchanges": self._exchanges,
                "nativeUART": ({**live.uart_bridge.snapshot(),
                    "sharedGuestController": live.uart_bridge.native is live.native}
                    if live and live.uart_bridge else None),
                "canInspectGatt": self._phase == "home" and self._firmware_gatt is None,
                "firmwareGatt": deepcopy(self._firmware_gatt),
                "nativeGuestEntryReplay": self.native_guest_entry_replay,
                "canConnectVirtualPeer": (self.native_le_connection and self._phase == "home"
                    and not self._virtual_le_peer_connected),
                "virtualLEPeerConnected": self._virtual_le_peer_connected,
                "displayCatchingUp": (self._pending_display_draw is not None
                    or self._raw_draw_target is not None),
                "canAdvanceClock": self._phase in CLOCK_PHASES,
                "lastFirmwareClockMilliseconds": _last_firmware_clock(live.vm.hle_calls) if live else None,
                "guestMilliseconds": live.now if live else 0,
                "keys": self._keys(), "guestFramesQueued": live.frame_cursor if live else 0,
                "rawKeys": (list(RAW_KEY_BITS) if live and live.mcu.live_uart and self._phase in CLOCK_PHASES else []),
                "acceptedFrames": live.mcu.replay_accepted if live else 0,
                "parserErrors": rx.get("parserErrors", 0), "drawingSequenceGaps": rx.get("drawingSequenceGaps", 0),
                "panelErrors": live.report["panel"]["errorCount"] if live else 0,
                "menuSelection": ({"index": self._index, "label": MENU_LABELS[self._index]}
                    if self._phase == "menu" else {"index": 0, "label": "Bluetooth Settings"}
                    if self._phase == "general-settings" else None),
                "discoveryBoundary": (dict(self._last_command["discoveryBoundary"])
                    if self._phase == "bluetooth-boundary" else None),
                "compactedNativeUartQueries": live.compacted_uart_queries if live else 0,
                "lastAdvertisingSlot": dict(live.advertising_slot) if live and live.advertising_slot else None,
                "lastError": self._error, "traceBudget": live.trace_budget() if live else None,
                **({"storage": live.storage.snapshot()} if live and live.storage is not None else {}),
                "hasFirmwareRF": bool(live and live.rf is not None),
                "firmwareRF": live.rf.snapshot() if live and live.rf is not None else None,
                "adcFixture": ({**self.adc_fixture,
                    "provenance": "explicit synthetic panel input; not physical readback"}
                    if self.adc_fixture is not None else None),
                "adcTrace": deepcopy(live.adc_trace) if live and live.adc_trace is not None else None,
                "adcRequestHistory": ({"recorded": len(live.native.adc_requests.requests),
                    "compacted": live.native.adc_requests.compacted_requests,
                    "lifetime": (len(live.native.adc_requests.requests)
                        + live.native.adc_requests.compacted_requests),
                    "limit": live.native.adc_requests.request_limit,
                    "acceptedSource4": live.native.adc_requests.accepted_source4}
                    if live and live.native.adc_requests is not None else None),
                "syntheticTiming": True}

    def update_rf_input(self, active):
        """Feed a virtual carrier to the opted-in transceiver at a paused boundary."""
        if type(active) is not bool or self._live is None or self._live.rf is None:
            raise ValueError("virtual carrier requires the modeled transceiver")
        live = self._live
        frame = live.mcu.panel.png(logical=True)
        live.rf.set_signal(active, strength=220 if active else 0)
        if self._phase == "home":
            deadline = live.now + 3 * CLOCK_SLICE_MS
            for _ in range(32):
                live.tick()
                # The stock driver periodically reinitializes the chip. It
                # may be off when the carrier changes, then poll it later.
                strength = live.vm.read(0x87d) >> 8
                if (live.rf.receiving == active and bool(strength) == active) or live.now >= deadline:
                    break
            if _ui_state(live.vm) == HOME_STATE and live.ready(live.frame_cursor):
                return live.mcu.panel.png(logical=True)
        return frame

    def _fault(self, error):
        self._phase = "fault"
        self._error = str(error)[:512]
        self.close()

    def boot(self, on_startup_panel=None, *, on_progress=None):
        """Boot from original reset to the stock home panel and return RGB PNG bytes."""
        if self._phase != "cold":
            raise ValueError("boot requires a new cold stock panel session")
        try:
            self._live = live = _LivePanel(self.audio_profile, self._send, self._resources,
                native_le_connection=self.native_le_connection,
                native_guest_entry_replay=self.native_guest_entry_replay,
                reference_native_uart=self.reference_native_uart, mcu_candidate=self._mcu_candidate,
                adc_fixture=self.adc_fixture, **self._storage_options)
            home = HomeDispatch()
            next_progress_ms = 0
            for _ in range(420):
                live.tick(HOME_MESSAGE if home.completed is None else None)
                if on_progress is not None and live.now >= next_progress_ms:
                    on_progress(live.now, live.mcu.replay_accepted)
                    next_progress_ms = live.now + 500
                if home.completed is None:
                    home.observe(live.vm.hle_calls, live.mcu.replay_opcodes)
                if on_startup_panel is not None and _ui_state(live.vm) == 1:
                    draws = live.mcu.replay_opcodes
                    if 0x0d in draws and live.ready(draws.index(0x0d) + 1):
                        self._phase = "startup"
                        on_startup_panel(live.mcu.panel.png(logical=True), self.state())
                        on_startup_panel = None
                if home.completed and _ui_state(live.vm) == HOME_STATE and live.ready(home.completed["drawingFrames"][-1]):
                    if live.stock_voice and (self._exchanges != 4 or not live.vm._voice_rate_result
                                             or not live.vm._voice_rate_result["returnedNativeAL"]):
                        raise RuntimeError("home reached without the stock voice exchange")
                    png = live.mcu.panel.png(logical=True)
                    self._last_command = home.completed
                    self._phase = "home"
                    return png
            raise RuntimeError("original home drawing did not reach the live panel")
        except Exception as error:
            self._fault(error)
            raise

    def connect_virtual_le_peer(self):
        """Feed one synthetic LE peer through the retained reference controller."""
        if not self.state()["canConnectVirtualPeer"]:
            raise ValueError("virtual LE peer requires an unconnected, booted virtual BLE session")
        from native_le_connection import queue_advertising_enable, queue_lower_completion

        live = self._live
        native, vm = live.native, live.vm
        start = len(vm.hle_calls)
        try:
            queue_advertising_enable(native)
            for _ in range(40):
                live.tick()
                if live.advertising_slot is not None:
                    break
            else:
                raise RuntimeError("reference controller did not accept virtual advertising")
            queue_lower_completion(native)
            for _ in range(40):
                live.tick()
                if (any(row["selector"] == 20 and row.get("messageID") == 0x501a
                        for row in vm.hle_calls[start:])
                        and all(any(row.get("primitiveType") == kind and row["released"]
                                for row in native.vm_messages.transfers) for kind in (0x347, 0x35d))):
                    break
            else:
                raise RuntimeError("stock guest did not finish the virtual LE link-open messages")
            self._virtual_le_peer_connected = True
            return live.mcu.panel.png(logical=True)
        except Exception as error:
            self._fault(error)
            raise

    def inspect_firmware_gatt(self):
        """Discover/read the retained firmware database using its original local ATT bearer."""
        from native_att_local_client import NativeATTLocalClient
        if not self.state()["canInspectGatt"]:
            raise ValueError("firmware GATT inspection requires an uninspected home session")
        live = self._live
        try:
            client = NativeATTLocalClient(live.native)
            # Local discovery adds controller instructions after boot. Keep
            # the existing extended observation span available without
            # changing the clock rate or the UART transport profile.
            clock_budget = live.native.clock_random_input.enable_extended_boot_trace()
            live.native.cpu.max_steps = max(live.native.cpu.max_steps, clock_budget)
            services = client.discover_primary_services()
            for service in services:
                service["characteristics"] = client.discover_characteristics(
                    service["startHandle"], service["endHandle"])
                for characteristic in service["characteristics"]:
                    characteristic["declarationValue"] = client.read(
                        characteristic["declarationHandle"]).hex()
            self._firmware_gatt = {**client.snapshot(), "services": services}
            return live.mcu.panel.png(logical=True)
        except Exception as error:
            self._fault(error)
            raise

    def advance_clock(self):
        """Execute a bounded stretch without touching any keypad contact or posting a message."""
        from stock_panel_channel import CHANNEL_STATE
        if self._phase not in CLOCK_PHASES:
            raise ValueError("clock requires a booted stock panel")
        live = self._live
        try:
            start = live.now
            previous = live.mcu.panel.png(logical=True)
            first_frame = live.frame_cursor if self._raw_draw_start is None else self._raw_draw_start
            old_scene = _ui_state(live.vm)
            same_scene = True
            target_draw = self._pending_display_draw or self._raw_draw_target
            for _ in range(100):
                live.tick()
                scene = _ui_state(live.vm)
                same_scene = same_scene and scene == old_scene
                if live.now - start < CLOCK_SLICE_MS:
                    continue
                opcodes = live.mcu.replay_opcodes
                if target_draw is None:
                    target_draw = next((i + 1 for i in reversed(range(len(opcodes))) if opcodes[i] == 0x0d), None)
                # Repaints can arrive faster than the MCU finishes them. Wait for
                # this slice's draw, not a moving target from the next slice.
                if target_draw is None:
                    return previous
                if not live.ready(target_draw):
                    # The retained MCU can paint more slowly than the guest can
                    # enqueue periodic frames. Publish the last completed pixels
                    # after one clock slice and keep this exact target for the
                    # next slice instead of faulting or chasing a moving tail.
                    self._pending_display_draw = target_draw
                    if not same_scene:
                        self._phase, self._index = "observing", None
                    return previous
                last = min(len(opcodes), live.mcu.replay_accepted)
                png = live.mcu.panel.png(logical=True)
                draws = [live.frames[i] for i in range(first_frame, last) if opcodes[i] == 0x0d]
                phase, index = "observing", None
                if not _key_bitmap(live.vm):
                    if scene == HOME_STATE and ((same_scene and self._phase == "home")
                            or all(any(label in frame for frame in draws) for label in (b"Menu", b"Group"))):
                        phase = "home"
                    elif same_scene and self._phase == "general-settings" and general_panel(live.vm, png):
                        phase = "general-settings"
                    elif same_scene and self._phase == "bluetooth-settings" and bluetooth_panel(live.vm, png):
                        phase = "bluetooth-settings"
                    elif scene == MENU_STATE and menu_id(live.vm) == MAIN_MENU_ID and ((same_scene and self._phase == "menu")
                            or any(b"Main Menu" in frame for frame in draws)):
                        choice = _selection(live.vm)
                        try:
                            label = live.menu_highlight(png)
                        except ValueError:
                            label = None
                        if choice < len(MENU_LABELS) and label == MENU_LABELS[choice]:
                            phase, index = "menu", choice
                    elif scene == CHANNEL_STATE and ((same_scene and self._phase == "channel-switch")
                            or any(b"CH Switch" in frame for frame in draws)):
                        phase = "channel-switch"
                self._phase, self._index = phase, index
                self._pending_display_draw = None
                self._raw_draw_frame = None
                self._raw_draw_start = self._raw_draw_target = None
                self._bluetooth_frame = png if phase == "bluetooth-settings" else None
                return png
            if self._raw_draw_frame is not None and same_scene:
                return self._raw_draw_frame
            raise RuntimeError("no completed stock panel within the idle clock slice budget")
        except Exception as error:
            self._fault(error)
            raise

    def tap(self, key):
        """Drive one verified contact press/release and return the resulting RGB PNG."""
        if type(key) is not str or key not in self._keys():
            raise ValueError(f"unsupported key for stock panel phase {self._phase}: {key!r}")
        live = self._live
        try:
            if key in ("next", "previous"):
                from stock_panel_channel_step import tap_channel_step
                slot = 1 if key == "next" else 2
                if live.mcu.panel.png(logical=True) != self._channel_pngs.get(slot):
                    raise RuntimeError("channel screen changed outside the verified step state")
                action, png = tap_channel_step(live, key)
                target = 2 if key == "next" else 1
                if target in self._channel_pngs and png != self._channel_pngs[target]:
                    raise RuntimeError("channel step did not reproduce the known stock screen")
                self._channel_slot = target
                self._channel_pngs[target] = png
                self._last_command = action
                return png
            if key == "select" and self._phase == "general-settings":
                action, png = tap_bluetooth(live)
                self._phase = "bluetooth-boundary" if "discoveryBoundary" in action else "bluetooth-settings"
                self._last_command = action
                self._bluetooth_frame = png if self._phase == "bluetooth-settings" else None
                return png
            if key == "select" and self._index == MENU_LABELS.index("General Settings"):
                self._last_command, png = tap_general(live)
                self._phase, self._index = "general-settings", None
                return png
            if key in ("select", "return"):
                from stock_panel_channel import tap_channel_select, tap_channel_return
                if key == "select":
                    action, png = tap_channel_select(live)
                    self._phase, self._index = "channel-switch", None
                    self._channel_slot, self._channel_pngs = 1, {1: png}
                else:
                    action, png = tap_channel_return(live)
                    self._phase, self._index = "menu", 0
                    self._channel_slot, self._channel_pngs = None, {}
                self._last_command = action
                return png
            if key == "back":
                if self._phase in ("general-settings", "bluetooth-settings"):
                    bluetooth = self._phase == "bluetooth-settings"
                    self._last_command, png = tap_settings_back(live, bluetooth=bluetooth)
                    self._phase, self._index = ("general-settings", None) if bluetooth else ("menu", 3)
                    self._bluetooth_frame = self._pending_display_draw = None
                    return png
                if _selection(live.vm) != self._index:
                    raise RuntimeError("stock guest is no longer at the verified menu selection")
                action, png = tap_back(live)
                self._last_command = action
                self._phase, self._index = "home", None
                return png
            if key == "menu":
                if _ui_state(live.vm) != HOME_STATE:
                    raise RuntimeError("stock guest is no longer at home")
                action = live.tap(MenuKeyPin, MenuPioNotification, MENU_BITMAP, MENU_MESSAGE, None)
                index = _selection(live.vm)
                draws = action["displayDispatch"]["drawingFrames"]
                if not all(any(text in live.frames[i - 1] for i in draws)
                           for text in (b"Main Menu", *(label.encode("ascii") for label in MENU_LABELS))):
                    raise RuntimeError("stock menu drawing lacks its title or verified option labels")
            else:
                if _ui_state(live.vm) != MENU_STATE or _selection(live.vm) != self._index:
                    raise RuntimeError("stock guest is no longer at the verified menu selection")
                offset, contact, notice, bitmap = NAVIGATION[key]
                index = self._index + offset
                action = live.tap(contact, notice, bitmap, REDRAW_MESSAGE, index)
                draws = action["displayDispatch"]["drawingFrames"]
            png = live.wait_for_draw(draws[-1])
            if (_ui_state(live.vm) != MENU_STATE or _selection(live.vm) != index
                    or live.menu_highlight(png) != MENU_LABELS[index]):
                raise RuntimeError("stock menu selection and rendered highlight did not agree")
            self._last_command = action
            self._phase, self._index = "menu", index
            return png
        except Exception as error:
            self._fault(error)
            raise

    def press_raw(self, key):
        """Route a mapped contact regardless of the current stock screen."""
        if key not in self.state()["rawKeys"]:
            raise ValueError("unavailable physical key")
        action = stock_action(key, self._keys()) if self._raw_draw_frame is None else None
        if action is not None:
            return self.tap(action)
        live = self._live
        try:
            self._last_command, png = tap_raw_key(live, key)
            if self._last_command["drawPending"]:
                self._raw_draw_frame = png
                self._raw_draw_start = self._last_command["firstReplayFrame"]
                self._raw_draw_target = self._last_command["drawingFrame"]
            else:
                self._raw_draw_frame = None
                self._raw_draw_start = self._raw_draw_target = None
            scene = _ui_state(live.vm)
            if scene == HOME_STATE:
                self._phase, self._index = "home", None
            elif scene == MENU_STATE and general_panel(live.vm, png):
                self._phase, self._index = "general-settings", None
            elif bluetooth_panel(live.vm, png):
                self._phase, self._index = "bluetooth-settings", None
            elif scene == MENU_STATE and menu_id(live.vm) == MAIN_MENU_ID:
                index = _selection(live.vm)
                try:
                    label = live.menu_highlight(png)
                except ValueError:
                    label = None
                if index < len(MENU_LABELS) and label == MENU_LABELS[index]:
                    self._phase, self._index = "menu", index
                else:
                    self._phase, self._index = "observing", None
            elif scene != CHANNEL_STATE or self._phase != "channel-switch":
                self._phase, self._index = "observing", None
            self._bluetooth_frame = png if self._phase == "bluetooth-settings" else None
            self._pending_display_draw = None
            return png
        except Exception as error:
            self._fault(error)
            raise
