"""Worker API state, fail-closed behavior and retained v147 panel commands."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch

from emulate_native_boot import FLASH_BASE
from emulate_radio_mcu import RadioMCURunner
from mcu_down_key import COLUMN_MASK as DOWN_COLUMN, GPIOC, ROW_MASK
from mcu_menu_key import GPIOA
from mcu_up_key import COLUMN_MASK as UP_COLUMN, UP_BITMAP, UpKeyContact, UpPioNotification
from radio_mcu_devices import BoardModelError
from stock_panel_session import (
    IMAGE, MENU_LABELS, NATIVE_STREAM_RECENT_ROWS, NATIVE_STREAM_TRACE_WATERMARK,
    StockPanelSession, _compact_uart_queries, _last_firmware_clock, menu_highlight,
)
from test_firmware_panel import decode_png
from xap2_trace import load_vm, signed


class StockPanelAPIContractTests(unittest.TestCase):
    def test_adc_fixture_is_complete_explicit_and_reported_without_starting_firmware(self):
        with self.assertRaisesRegex(ValueError, "five explicit values"):
            StockPanelSession(adc_fixture={"vrefRaw": 0x1ab})
        with self.assertRaisesRegex(ValueError, "10-bit"):
            StockPanelSession(adc_fixture={"vrefRaw": 1024, "sourceSixRaw": 1,
                "sourceOneRaw": 2, "sourceSevenRaw": 3, "vrefConstantMillivolts": 1250})

        fixture = {"vrefRaw": 0x1ab, "sourceSixRaw": 0x2aa,
                   "sourceOneRaw": 0x123, "sourceSevenRaw": 0x155,
                   "vrefConstantMillivolts": 1250}
        session = StockPanelSession(adc_fixture=fixture)
        self.assertEqual(session.state()["adcFixture"], {
            **fixture, "provenance": "explicit synthetic panel input; not physical readback"})
        fixture["vrefRaw"] = 0
        self.assertEqual(session.state()["adcFixture"]["vrefRaw"], 0x1ab)

    def test_local_gatt_requires_home_and_does_not_boot_or_change_cold_state(self):
        session = StockPanelSession()
        before = session.state()
        self.assertFalse(before['canInspectGatt'])
        with self.assertRaises(ValueError):
            session.inspect_firmware_gatt()
        self.assertEqual(session.state(), before)

    def test_firmware_clock_is_the_latest_observed_native_result_not_scheduler_time(self):
        native = {"selector": 34, "nativeEntryWord": 0x4ef43, "nativeInstructionModel": True,
                  "returnedClockMilliseconds": 0, "virtualMilliseconds": 888}
        self.assertIsNone(_last_firmware_clock([{"selector": 18}]))
        self.assertEqual(_last_firmware_clock([native]), 0)
        self.assertEqual(_last_firmware_clock([native, {**native, "returnedClockMilliseconds": 904},
                                               {**native, "nativeInstructionModel": False}]), 904)

    def test_voice_peer_is_lazy_bounded_and_reaped_before_session_close(self):
        with self.assertRaises(ValueError):
            StockPanelSession("unknown")
        with patch("kalsim_voice_continuation_client.KalsimVoiceContinuationClient") as factory:
            session = StockPanelSession("stock-priorities")
            self.assertEqual(session.state()["dspPeerExchanges"], 0)
            factory.assert_not_called()
            context = factory.return_value
            peer = context.__enter__.return_value
            for message in (0x2001, 0x1026, 0x8001, 0x1070):
                self.assertIs(session._send(message, (0, 0, 0, 0)), peer.send.return_value)
            factory.assert_called_once()
            context.__exit__.assert_called_once()
            with self.assertRaisesRegex(ValueError, "four measured"):
                session._send(4, (0, 0, 0, 0))
            session.close()
            self.assertEqual(session.state()["phase"], "closed")
            context.__exit__.assert_called_once()

    def test_cold_state_and_unsupported_commands_do_not_start_firmware(self):
        with self.assertRaisesRegex(ValueError, "native guest entry replay must be boolean"):
            StockPanelSession(native_guest_entry_replay=1)
        with patch("stock_panel_session._LivePanel", side_effect=AssertionError("unexpected boot")):
            session = StockPanelSession()
            before = session.state()
            self.assertEqual(json.loads(json.dumps(before)), before)
            self.assertEqual((before["phase"], before["guestMilliseconds"], before["keys"]), ("cold", 0, []))
            self.assertEqual((before["acceptedFrames"], before["parserErrors"]), (0, 0))
            self.assertIsNone(before["menuSelection"])
            for key in ("menu", "down", "up", "restart", "DOWN", None):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    session.tap(key)
                self.assertEqual(session.state(), before)
            before["keys"].append("menu")
            self.assertEqual(session.state()["keys"], [])
            self.assertFalse(session.state()["nativeGuestEntryReplay"])
            measured = StockPanelSession(native_guest_entry_replay=True)
            self.assertTrue(measured.state()["nativeGuestEntryReplay"])
            measured.close()
            with self.assertRaisesRegex(ValueError, "unconnected, booted virtual BLE session"):
                StockPanelSession(native_le_connection=True).connect_virtual_le_peer()

    def test_execution_failure_latches_fault_without_restart(self):
        with patch("stock_panel_session._LivePanel", side_effect=RuntimeError("offline corpus unavailable")) as live:
            session = StockPanelSession()
            with self.assertRaisesRegex(RuntimeError, "offline corpus"):
                session.boot()
            before = session.state()
            self.assertEqual((before["phase"], before["keys"], before["lastError"]),
                             ("fault", [], "offline corpus unavailable"))
            for command in (session.boot, lambda: session.tap("menu")):
                with self.assertRaises(ValueError):
                    command()
                self.assertEqual(session.state(), before)
            live.assert_called_once()

    def test_stream_history_compacts_only_exact_stock_lookups_outside_the_tail(self):
        first = {"selector": 104, "arguments": [0, 1, 0], "nativeEntryWord": 0x4f255,
                 "returnedAL": 0xba5f, "originalFunctionReturned": True, "nativeInstructions": 11}
        changed = {**first, "nativeInstructions": 12}
        other = {**first, "selector": 81}
        other_tuple = {**first, "arguments": [0, 0, 0]}
        tail = [dict(first) for _ in range(NATIVE_STREAM_RECENT_ROWS)]
        head = [first, other, dict(other), changed, other_tuple, dict(other_tuple)]
        calls = (head[:2] + [dict(first) for _ in range(NATIVE_STREAM_TRACE_WATERMARK)]
                 + head[2:] + [dict(changed)] + tail)

        self.assertEqual(_compact_uart_queries(calls), NATIVE_STREAM_TRACE_WATERMARK + 1)
        self.assertEqual(calls, head + tail)
        self.assertIs(calls[0], first)
        self.assertIs(calls[-1], tail[-1])
        self.assertEqual(_compact_uart_queries(calls), 0)


MCU_IMAGE = IMAGE.with_name("dis_firmware.arm.bin")
PHYSICAL_BANK1 = IMAGE.parents[1] / "uvpro-physical-parity-20261213/uvpro-physical-bank1.eeprom.bin"
# Logical RGB from the independent cold-reset home capture, not a PNG encoder's output.
HOME_RGB_SHA256 = "f8b082a1a9d457adcaefe284eef29841cec5c89311a008a0931fa89fab83f487"


@unittest.skipUnless(IMAGE.is_file() and MCU_IMAGE.is_file()
                     and importlib.util.find_spec("unicorn"),
                     "requires the private stock VM, MCU and offline Unicorn")
class RetainedStockPanelTests(unittest.TestCase):
    def test_explicit_adc_fixture_completes_original_chain_and_boots_home(self):
        session = StockPanelSession(adc_fixture={"vrefRaw": 0x1ab, "sourceSixRaw": 0x2aa,
            "sourceOneRaw": 0x123, "sourceSevenRaw": 0x230, "vrefConstantMillivolts": 1250})
        self.addCleanup(session.close)
        session.boot()
        state = session.state()
        trace = state["adcTrace"]
        self.assertEqual(state["phase"], "home")
        self.assertEqual(trace["nativeConversions"], trace["nativeMessagesProduced"])
        self.assertEqual(trace["productionSources"][:3], [4, 6, 1])
        self.assertIn(7, trace["productionSources"])
        self.assertEqual(trace["releaseSources"], trace["productionSources"][:len(trace["releaseSources"])])
        self.assertTrue(trace["followup"]["released"])
        self.assertTrue(trace["sourceOne"]["released"])
        self.assertTrue(trace["sourceSeven"]["released"])
        self.assertGreater(len(trace["sourceOnePeriodic"]), 0)

    @unittest.skipUnless(PHYSICAL_BANK1.is_file(), "requires the read-only physical bank-1 fixture")
    def test_raw_channel_draw_recovers_home_phase_from_its_exact_frame(self):
        fixture = {"vrefRaw": 0x1ab, "sourceSixRaw": 0x2aa, "sourceOneRaw": 0x123,
                   "sourceSevenRaw": 0x230, "vrefConstantMillivolts": 1250}
        session = StockPanelSession(native_guest_entry_replay=True,
            eeprom_image=PHYSICAL_BANK1.read_bytes(), adc_fixture=fixture)
        self.addCleanup(session.close)
        session.boot()
        session.press_raw("right")
        action = session._last_command
        self.assertTrue(action["drawPending"])
        self.assertLess(action["firstReplayFrame"], action["drawingFrame"])
        self.assertTrue(session.state()["displayCatchingUp"])
        for _ in range(40):
            session.advance_clock()
            if not session.state()["displayCatchingUp"]:
                break
        else:
            self.fail("the exact raw-key drawing frame did not catch up")
        state = session.state()
        self.assertEqual(state["phase"], "home")
        self.assertFalse(state["displayCatchingUp"])
        self.assertGreater(state["adcRequestHistory"]["compacted"], 0)
        for _ in range(80):
            history = session.state()["adcRequestHistory"]
            if history["lifetime"] > history["limit"] + 8:
                break
            session.advance_clock()
        else:
            self.fail("periodic ADC traffic did not cross the former lifetime limit")
        state = session.state()
        self.assertEqual(state["phase"], "home")
        self.assertLess(state["adcRequestHistory"]["recorded"], state["adcRequestHistory"]["limit"])
        session.press_raw("menu")
        self.assertEqual(session.state()["phase"], "menu")

    @unittest.skipUnless(os.getenv("UVPRO_LIVE_KALSIM") == "1", "requires the offline Docker Kalsim peer")
    def test_stock_voice_boot_keeps_real_menu_and_reversible_contacts(self):
        session = StockPanelSession("stock-priorities")
        self.addCleanup(session.close)
        startup, progress = [], []
        png = session.boot(on_startup_panel=lambda png, state: startup.append(state["phase"]),
                           on_progress=lambda ms, frames: progress.append((ms, frames)))
        self.assertEqual(startup, ["startup"])
        self.assertEqual(sha256(decode_png(self, png)[2]).hexdigest(), HOME_RGB_SHA256)
        self.assertGreater(len(progress), 1)
        self.assertTrue(all(ms2 >= ms1 + 500 and f2 >= f1
                            for (ms1, f1), (ms2, f2) in zip(progress, progress[1:])))
        home = session.state()
        self.assertLessEqual(progress[-1][0], home["guestMilliseconds"])
        self.assertLessEqual(progress[-1][1], home["acceptedFrames"])
        self.assertEqual((home["phase"], home["audioProfile"], home["dspPeerExchanges"]),
                         ("home", "stock-priorities", 4))
        self.assertTrue(session._last_command["payloadFreed"])
        retained = session._live
        first = session.tap("menu")
        self.assertEqual(menu_highlight(first), "Channel")
        self.assertEqual(menu_highlight(session.tap("down")), "Signaling")
        self.assertEqual(session.tap("up"), first)
        state = session.state()
        self.assertIs(session._live, retained)
        self.assertEqual((state["parserErrors"], state["panelErrors"], state["drawingSequenceGaps"],
                          state["dspPeerExchanges"]), (0, 0, 0, 4))
        self.assertGreater(state["acceptedFrames"], home["acceptedFrames"])

    def test_stock_up_table_and_contact_leave_the_down_column_high(self):
        image = MCU_IMAGE.read_bytes()
        mcu_word = lambda address: int.from_bytes(image[address - FLASH_BASE:address - FLASH_BASE + 4], "little")
        self.assertEqual((mcu_word(0x08018f74), mcu_word(0x08018f84), mcu_word(0x08018fa4)),
                         (ROW_MASK, UP_COLUMN, GPIOC))
        key = image[0x08018fb4 - FLASH_BASE]
        self.assertEqual(1 << key, UP_BITMAP)
        self.assertEqual(UpPioNotification.EDGE_BITMAPS, (UP_BITMAP, 0))

        data = IMAGE.read_bytes()
        words, _ = load_vm(data)
        cell = 48 + 2 * (len(words) + 0x9599 - 0x7400 + key)
        target = 0x11a6d + signed(int.from_bytes(data[cell:cell + 2], "big"), 16)
        self.assertEqual(target, 0x11a71)  # Stock menu decrement; Down uses 0x11ab3.

        mcu = RadioMCURunner(image, live_uart=True)
        mcu.gui_initialized = True  # Isolated pin-level fixture.
        board = mcu.board
        original_read = board.read
        board.write(GPIOA + 4, 4, 0x44444424)  # PA9 output; PC13 and PC15 remain inputs.
        board.write(GPIOA + 16, 4, ROW_MASK)
        baseline = board.read(GPIOC + 8, 4)
        self.assertEqual(baseline & (UP_COLUMN | DOWN_COLUMN), UP_COLUMN | DOWN_COLUMN)
        contact = UpKeyContact(mcu)
        try:
            contact.set_pressed(True)
            board.write(GPIOA + 16, 4, 1 << (16 + 10))
            self.assertEqual(board.read(GPIOC + 8, 4), baseline)
            board.write(GPIOA + 16, 4, ROW_MASK << 16)
            self.assertEqual(board.read(GPIOC + 8, 4), baseline & ~UP_COLUMN)
            self.assertFalse(board.tx[0x40004800])
            self.assertFalse(mcu.core.pending)
            contact.set_pressed(False)
            self.assertEqual(board.read(GPIOC + 8, 4), baseline)
            board.write(GPIOC + 4, 4, 0x44344444)
            contact.set_pressed(True)
            with self.assertRaisesRegex(BoardModelError, "PC13 input"):
                board.read(GPIOC + 8, 4)
        finally:
            contact.close()
        self.assertEqual(board.read, original_read)

    def test_cold_boot_then_explicit_menu_and_repeated_down_up(self):
        session = StockPanelSession()
        startup_panels = []

        def record_startup(png, state):
            startup_panels.append((png, state))
            self.assertEqual(state, session.state())
            self.assertEqual((state["phase"], state["keys"], state["menuSelection"]), ("startup", [], None))
            self.assertEqual((state["parserErrors"], state["drawingSequenceGaps"], state["panelErrors"]), (0, 0, 0))
            self.assertGreater(state["guestMilliseconds"], 0)
            self.assertGreater(state["acceptedFrames"], 0)
            self.assertEqual(decode_png(self, png)[:2], (160, 128))

            live = session._live
            self.assertEqual(live.vm.read(0x663) >> 10 & 31, 1)
            self.assertTrue(live.mcu.live_uart)
            self.assertIn(0x0d, live.mcu.replay_opcodes[:state["acceptedFrames"]])
            self.assertTrue(live.report["uartReplay"]["nativeState"]["drawingBufferEmpty"])
            self.assertEqual(png, live.mcu.panel.png(logical=True))
            with self.assertRaises(ValueError):
                session.tap("menu")
            self.assertEqual(session.state(), state)

        home = session.boot(on_startup_panel=record_startup)
        self.assertEqual(decode_png(self, home)[:2], (160, 128))
        self.assertEqual(len(startup_panels), 1)
        startup_png, startup_state = startup_panels[0]
        self.assertNotEqual(startup_png, home)
        retained = session._live
        before = session.state()
        self.assertEqual((before["phase"], before["keys"]), ("home", ["menu"]))
        self.assertIsNone(before["menuSelection"])
        self.assertLess(startup_state["guestMilliseconds"], before["guestMilliseconds"])
        self.assertLess(startup_state["acceptedFrames"], session._last_command["drawingFrames"][0])
        for unavailable in ("down", "up", "back"):
            with self.assertRaises(ValueError):
                session.tap(unavailable)
            self.assertEqual(session.state(), before)

        steps = (("menu", 0, 0x20), ("down", 1, 2), ("down", 2, 2), ("down", 3, 2),
                 ("up", 2, UP_BITMAP), ("up", 1, UP_BITMAP), ("up", 0, UP_BITMAP))
        initial_channel = None
        for key, index, expected_bitmap in steps:
            label = MENU_LABELS[index]
            png = session.tap(key)
            self.assertEqual(decode_png(self, png)[:2], (160, 128))
            self.assertEqual(menu_highlight(png), label)
            after = session.state()
            self.assertIs(session._live, retained)
            self.assertTrue(retained.mcu.live_uart)
            self.assertGreater(after["guestMilliseconds"], before["guestMilliseconds"])
            self.assertGreater(after["acceptedFrames"], before["acceptedFrames"])
            self.assertEqual(after["phase"], "menu")
            self.assertEqual(after["menuSelection"], {"index": index, "label": label})
            self.assertEqual((after["parserErrors"], after["drawingSequenceGaps"], after["panelErrors"]), (0, 0, 0))
            expected_keys = (["down"] if index < len(MENU_LABELS) - 1 else []) + (["up"] if index else [])
            self.assertEqual(after["keys"], expected_keys + ["back"] +
                             (["select"] if label in ("Channel", "General Settings") else []))
            packets = session._last_command["wirePackets"]
            self.assertEqual([row["bitmap"] for row in packets], [expected_bitmap, 0])
            cycles = retained.mcu.core.cycles
            if key == "menu":
                initial_channel = png
            if index in (0, len(MENU_LABELS) - 1):
                with self.assertRaises(ValueError):
                    session.tap("up" if index == 0 else "down")
            time.sleep(0.01)
            self.assertEqual(session.state(), after)
            self.assertEqual(retained.mcu.core.cycles, cycles)
            before = after
        self.assertEqual(png, initial_channel)
        self.assertEqual(len(startup_panels), 1)

        for command in (session.boot, lambda: session.tap("up"), lambda: session.tap("menu")):
            with self.assertRaises(ValueError):
                command()
            self.assertEqual(session.state(), before)
        self.assertTrue(all(used < limit for used, limit in before["traceBudget"].values()))
        self.assertGreater(before["compactedNativeUartQueries"], 0)
