import json
from pathlib import Path
import unittest

from vm_assisted_hle import PersistentInput
from vm_isa_model import UnsupportedInstruction
from vm_reference_board import BOARD_SOURCES, ReferenceBoard


class ReferenceBoardTests(unittest.TestCase):
    def board(self):
        evidence = Path(__file__).resolve().parents[2] / ".local/vm-board-io-evidence"
        if not all((evidence / name).is_file() for name in BOARD_SOURCES):
            self.skipTest("requires pinned private original reference-board evidence")
        return ReferenceBoard({name: (evidence / name).read_bytes() for name in BOARD_SOURCES})

    def test_wrong_source_hash_rejected(self):
        with self.assertRaisesRegex(ValueError, "evidence hash"):
            ReferenceBoard({name: b"not original" for name in BOARD_SOURCES})

    def test_generic_csr_identity_is_tagged_partial_input_not_radio_state(self):
        board = self.board()
        document = board.csr_document()
        source = PersistentInput(document, namespace="csr")
        self.assertEqual(source.record(1), (0, 0xa5a5, 0x5b, 2))
        self.assertFalse(source.complete)
        self.assertIn("not physical", source.provenance["label"])
        with self.assertRaises(UnsupportedInstruction):
            source.record(2)
        with self.assertRaises(ValueError):
            PersistentInput(document)
        self.assertEqual(json.loads(document)["provenance"]["kind"], "synthetic-fixture")

    def test_led_latches_valid_values_and_zero_nonzero_enables(self):
        board = self.board()
        for key, value in ((1, 4095), (0, 2), (3, 1), (7, 1), (8, 1), (9, 1)):
            self.assertTrue(board.configure_led(0, key, value))
        state = board.snapshot()["leds"][0]
        self.assertEqual(state["duty"], 4095)
        self.assertTrue(state["enabled"])
        self.assertTrue(state["flashEnabled"])
        self.assertTrue(board.configure_led(0, 0, 0))
        self.assertFalse(board.snapshot()["leds"][0]["enabled"])

    def test_period_normalizes_flash_rate_but_later_rate_can_override(self):
        board = self.board()
        board.configure_led(1, 2, 8)
        self.assertEqual(board.snapshot()["leds"][1]["flashRate"], 8)
        board.configure_led(1, 4, 2)
        self.assertEqual(board.snapshot()["leds"][1]["flashRate"], 2)

    def test_store_selection_is_stateful_and_overlay_absence_is_explicit(self):
        board = self.board()
        store = PersistentInput(board.csr_document(), namespace="csr")
        self.assertEqual(board.full_record(9702, store), (0,))
        for selected in (1, 8):
            board.set_store(selected)
            self.assertEqual(board.full_record(9702, store), ())
            self.assertEqual(board.snapshot()["selectedPSStore"], selected)
        board.set_store(0)
        self.assertEqual(board.full_record(9702, store), (0,))
        with self.assertRaises(UnsupportedInstruction):
            board.full_record(2, store)
        for invalid in (2, 4, 16, True, -1, 65536):
            with self.assertRaises(UnsupportedInstruction):
                board.set_store(invalid)
            self.assertEqual(board.ps_store, 0)

    def test_watchdog_kicks_have_real_deadlines_and_expiration_is_not_success(self):
        board = self.board()
        self.assertTrue(board.kick_watchdog(40, 0))
        self.assertEqual(board.watchdog_deadline, 40000)
        self.assertFalse(board.kick_watchdog(0, 1000))
        self.assertEqual(board.watchdog_deadline, 40000)
        self.assertTrue(board.kick_watchdog(1, 2000))
        with self.assertRaisesRegex(UnsupportedInstruction, "expired"):
            board.observe_time(3000)

    def test_watchdog_disable_requires_all_three_original_codes(self):
        board = self.board()
        board.kick_watchdog(40, 0)
        self.assertFalse(board.kick_watchdog(0xed09, 0))
        self.assertFalse(board.kick_watchdog(0, 0))
        self.assertEqual(board.watchdog_deadline, 40000)
        self.assertFalse(board.kick_watchdog(0xd021, 0))
        self.assertFalse(board.kick_watchdog(0xed09, 0))
        self.assertTrue(board.kick_watchdog(0, 0))
        self.assertIsNone(board.watchdog_deadline)
        board.observe_time(50000)

    def test_invalid_id_range_and_unknown_key_are_atomic_failures(self):
        board = self.board()
        for led, key, value in ((3, 0, 1), (65535, 0, 0), (0, 1, 4096), (0, 2, 16),
                                (0, 4, 16), (0, 10, 0)):
            before = board.snapshot()
            self.assertFalse(board.configure_led(led, key, value))
            self.assertEqual(board.snapshot(), before)

    def test_undocumented_hold_time_stops_without_latching_success(self):
        board = self.board()
        for key in (5, 6):
            before = board.snapshot()
            with self.assertRaises(UnsupportedInstruction):
                board.configure_led(0, key, 1)
            self.assertEqual(board.snapshot(), before)

    def test_snapshot_is_detached_and_no_messages_or_physical_state_are_claimed(self):
        board = self.board()
        snapshot = board.snapshot()
        snapshot["leds"][0]["enabled"] = True
        self.assertFalse(board.snapshot()["leds"][0]["enabled"])
        self.assertEqual(snapshot["hostOrControllerMessagesGenerated"], 0)
        self.assertFalse(snapshot["physicalStateCaptured"])


if __name__ == "__main__":
    unittest.main()
