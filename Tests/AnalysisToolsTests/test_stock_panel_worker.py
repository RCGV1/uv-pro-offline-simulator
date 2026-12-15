import base64
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import signal
import struct
import unittest
from unittest.mock import patch

from stock_panel_worker import _adc_fixture_from_environment, main, serve


class WorkerProtocolTests(unittest.TestCase):
    def test_adc_environment_requires_all_explicit_values_and_parses_hex(self):
        self.assertIsNone(_adc_fixture_from_environment({}))
        with self.assertRaisesRegex(ValueError, "all five"):
            _adc_fixture_from_environment({"UVPRO_PANEL_ADC_VREF_RAW": "1"})
        self.assertEqual(_adc_fixture_from_environment({
            "UVPRO_PANEL_ADC_VREF_RAW": "0x1ab",
            "UVPRO_PANEL_ADC_SOURCE6_RAW": "0x2aa",
            "UVPRO_PANEL_ADC_SOURCE1_RAW": "0x123",
            "UVPRO_PANEL_ADC_SOURCE7_RAW": "0x155",
            "UVPRO_PANEL_VREF_CONSTANT_MV": "1250",
        }), {"vrefRaw": 0x1ab, "sourceSixRaw": 0x2aa,
             "sourceOneRaw": 0x123, "sourceSevenRaw": 0x155,
             "vrefConstantMillivolts": 1250})

    def setUp(self):
        self.frames = []
        self.calls = []
        self.closed = False
        self.png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">II", 160, 128) + bytes(9)

    def close(self):
        self.closed = True

    def state(self):
        return {"phase": self.calls[-1], "guestMilliseconds": 50 * len(self.calls),
                "acceptedFrames": len(self.calls), "parserErrors": 0,
                "keys": ["menu"] if len(self.calls) == 1 else ["down"]}

    def boot(self, on_startup_panel=None, *, on_progress=None):
        on_progress(1024, 20)
        on_startup_panel(self.png, {"phase": "startup", "guestMilliseconds": 10,
                                    "acceptedFrames": 1, "parserErrors": 0, "keys": []})
        self.calls.append("home")
        return self.png

    def tap(self, key):
        self.calls.append(key)
        return self.png

    def test_reject_unavailable_key_and_drive_retained_session_only_on_input(self):
        serve(BytesIO(b"down\nmenu\ndown\nquit\nmenu\n"), self.frames.append, lambda: self)
        self.assertEqual(self.calls, ["home", "menu", "down"])
        self.assertTrue(self.closed)
        self.assertEqual([r["type"] for r in self.frames], [
            "status", "status", "panel", "panel", "rejected", "status", "panel", "status", "panel"])
        self.assertIn("1,024 scheduler ms; 20 frames accepted", self.frames[1]["message"])
        self.assertEqual([r["state"]["phase"] for r in self.frames if r["type"] == "panel"], ["startup", *self.calls])
        self.assertEqual(base64.b64decode(self.frames[-1]["png"]), self.png)

    def test_end_of_pipe_does_not_press_a_key(self):
        serve(BytesIO(b""), self.frames.append, lambda: self)
        self.assertEqual(self.calls, ["home"])
        self.assertTrue(self.closed)

    def test_clock_control_is_opt_in_and_never_a_keypress(self):
        with patch.object(self, "advance_clock", create=True, return_value=self.png) as clock:
            serve(BytesIO(b"advance\nquit\n"), self.frames.append, lambda: self)
            clock.assert_not_called()
            self.assertEqual(self.frames[-1]["type"], "rejected")
            self.calls.clear()
            state = self.state
            with patch.object(self, "state", side_effect=lambda: {**state(), "canAdvanceClock": True}):
                serve(BytesIO(b"advance\nquit\n"), self.frames.append, lambda: self)
            clock.assert_called_once_with()
            self.assertEqual(self.calls, ["home"])
            self.assertEqual(self.frames[-1]["type"], "panel")

    def test_virtual_peer_control_requires_advertised_capability(self):
        with patch.object(self, "connect_virtual_le_peer", create=True, return_value=self.png) as connect:
            serve(BytesIO(b"connect-peer\nquit\n"), self.frames.append, lambda: self)
            connect.assert_not_called()
            self.assertEqual(self.frames[-1]["type"], "rejected")
            self.frames.clear()
            self.calls.clear()
            state = self.state
            with patch.object(self, "state", side_effect=lambda: {**state(), "canConnectVirtualPeer": True}):
                serve(BytesIO(b"connect-peer\nquit\n"), self.frames.append, lambda: self)
            connect.assert_called_once_with()
            self.assertEqual([event["type"] for event in self.frames[-2:]], ["status", "panel"])

    def test_gatt_inspection_is_a_capability_gated_control_without_a_keypress(self):
        with patch.object(self, "inspect_firmware_gatt", create=True, return_value=self.png) as inspect:
            serve(BytesIO(b"inspect-gatt\nquit\n"), self.frames.append, lambda: self)
            inspect.assert_not_called()
            self.assertEqual(self.frames[-1]["type"], "rejected")
            self.frames.clear()
            self.calls.clear()
            state = self.state
            with patch.object(self, "state", side_effect=lambda: {**state(), "canInspectGatt": True}):
                serve(BytesIO(b"inspect-gatt\nquit\n"), self.frames.append, lambda: self)
            inspect.assert_called_once_with()
            self.assertEqual(self.calls, ["home"])
            self.assertEqual([event["type"] for event in self.frames[-2:]], ["status", "panel"])

    def test_virtual_carrier_is_idle_until_keyed_and_releases_without_firmware_keypress(self):
        serve(BytesIO(b"rf-peer-on\nrf-peer-off\nrf-ptt-on\nrf-ptt-off\nquit\n"),
              self.frames.append, lambda: self)
        statuses = [event["state"]["virtualRF"] for event in self.frames
                    if event["type"] == "panel" and "virtualRF" in event["state"]]
        self.assertEqual([(state["handset"], state["peer"]) for state in statuses],
                         [("idle", "idle"), ("rx", "tx"), ("idle", "idle"),
                          ("tx", "rx"), ("idle", "idle")])
        self.assertEqual(self.calls, ["home"])

    def test_termination_during_boot_unwinds_owned_session(self):
        original = signal.getsignal(signal.SIGTERM)
        with patch("stock_panel_session.StockPanelSession") as maker, redirect_stdout(StringIO()):
            maker.return_value.boot.side_effect = lambda **_: signal.raise_signal(signal.SIGTERM)
            with self.assertRaises(SystemExit) as exit:
                main()
            self.assertEqual(exit.exception.code, 0)
            maker.return_value.close.assert_called_once()
        self.assertEqual(signal.getsignal(signal.SIGTERM), original)

    def test_truncated_input_and_invalid_panel_are_not_forwarded(self):
        with self.assertRaisesRegex(ValueError, "oversized"):
            serve(BytesIO(b"x" * 64 + b"\n"), self.frames.append, lambda: self)
        self.assertEqual(self.calls, ["home"])
        self.png = b"not a panel"
        with self.assertRaisesRegex(ValueError, "160x128"):
            serve(BytesIO(), self.frames.append, lambda: self)
