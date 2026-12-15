import os
import unittest

from contextlib import closing
from multiprocessing import Event
from unittest.mock import patch

from stock_panel_lookahead import LookaheadPanel


class RecordedSession:
    def __init__(self, prepared=None):
        self.keys = []
        self.prepared = prepared or {}

    def boot(self, on_startup_panel, *, on_progress):
        on_progress(0, 0)
        on_startup_panel(b"startup", self.state())
        return b"home"

    def tap(self, key):
        self.keys.append(key)
        if key == "fault":
            raise RuntimeError("firmware fault")
        prepared = self.prepared.get(tuple(self.keys))
        if prepared is not None:
            prepared.set()
        return ",".join(self.keys).encode()

    def state(self):
        return {"keys": ["menu", "down", "back", "select", "fault"], "history": self.keys}

    def inspect_firmware_gatt(self):
        self.keys.append("gatt")
        return self.tap("read")

    def advance_clock(self):
        return self.tap("clock")

    def close(self):
        pass


@unittest.skipUnless(hasattr(os, "fork"), "requires Unix process checkpoints")
class LookaheadPanelTests(unittest.TestCase):
    def test_only_selected_branch_survives_and_unprepared_actions_continue_from_it(self):
        prepared = {("down",): Event(), ("down", "select", "gatt", "read", "back"): Event()}
        with closing(LookaheadPanel(lambda: RecordedSession(prepared))) as panel:
            progress = []
            startup = []
            self.assertEqual(panel.boot(lambda frame, state: startup.append((frame, state)),
                                        on_progress=lambda *event: progress.append(event)), b"home")
            self.assertEqual(progress, [(0, 0)])
            self.assertEqual(startup[0][0], b"startup")
            self.assertTrue(prepared[("down",)].wait(5))
            self.assertEqual(panel.tap("down"), b"down")
            self.assertTrue(panel.last_key_used_lookahead)
            self.assertEqual(panel.tap("select"), b"down,select")
            self.assertFalse(panel.last_key_used_lookahead)
            self.assertEqual(panel.inspect_firmware_gatt(), b"down,select,gatt,read")
            self.assertTrue(prepared[("down", "select", "gatt", "read", "back")].wait(5))
            self.assertEqual(panel.tap("back"), b"down,select,gatt,read,back")
            self.assertTrue(panel.last_key_used_lookahead)

    def test_immediate_key_and_clock_step_do_not_start_speculation(self):
        with patch("stock_panel_lookahead.LOOKAHEAD_IDLE_SECONDS", 30):
            with patch("stock_panel_lookahead._prepare", side_effect=AssertionError("unexpected speculative work")):
                with closing(LookaheadPanel(RecordedSession)) as panel:
                    panel.boot()
                    self.assertEqual(panel.tap("menu"), b"menu")
                    self.assertFalse(panel.last_key_used_lookahead)
                    self.assertEqual(panel.advance_clock(), b"menu,clock")
                    self.assertFalse(panel.last_key_used_lookahead)

    def test_adopted_process_propagates_firmware_fault(self):
        with closing(LookaheadPanel(RecordedSession)) as panel:
            panel.boot()
            panel.tap("menu")
            with self.assertRaisesRegex(RuntimeError, "firmware fault"):
                panel.tap("fault")
            self.assertEqual(panel.state()["history"], ["menu"])
            self.assertEqual(panel.tap("back"), b"menu,back")
