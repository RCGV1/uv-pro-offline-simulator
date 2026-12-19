"""Differential checks for the optional assisted XAP backend, without firmware."""
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from benchmark_panel_controls import vm_checkpoint
from native_sdp_startup import NativeSDPStartup
from stock_panel_session import _configure_xap
from vm_assisted_hle import AssistedMemoryVM, HLESession
from xap_core import LIBRARY, XAPUnavailable


class EngineSelectionTests(unittest.TestCase):
    def test_auto_falls_back_before_guest_start_only(self):
        vm = AssistedMemoryVM([0], (), AssistedMemoryVM.IMPLEMENTED)
        vm.freeze_program_for_execution()
        session = HLESession(vm, {})
        with TemporaryDirectory() as directory, patch("xap_core.LIBRARY", Path(directory) / "missing"):
            _configure_xap(session, "auto")
            self.assertIsNone(session._xap)
            with self.assertRaises(XAPUnavailable):
                _configure_xap(session, "rust")
        with patch.object(session, "enable_rust_xap", side_effect=RuntimeError("unexpected")) as enable:
            _configure_xap(session, "python")
            enable.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                _configure_xap(session, "auto")
        with self.assertRaisesRegex(ValueError, "UVPRO_XAP"):
            _configure_xap(session, "unknown")
        self.assertEqual(session.attempts, 0)
        self.assertEqual(session.advance_boundary(1)["reason"], "instruction-budget")


@unittest.skipUnless(LIBRARY.exists(), "run bash Scripts/build-xap.sh to test Rust XAP")
class RustXAPTests(unittest.TestCase):
    def machines(self, code, *, setup=None, warmup=0):
        sessions = []
        for rust in (False, True):
            model = AssistedMemoryVM(code, [0xbeef], AssistedMemoryVM.IMPLEMENTED,
                                     logical_stack_contract=True)
            session = HLESession(model, {})
            if setup:
                setup(model)
            if warmup:
                session.advance_boundary(warmup)
            model.freeze_program_for_execution()
            if rust:
                session.enable_rust_xap()
            sessions.append(session)
        self.reference, self.native = sessions

    def compare(self, budget, **options):
        expected = self.reference.advance_boundary(budget, **options)
        self.assertEqual(self.native.advance_boundary(budget, **options), expected)
        self.assertEqual(self.native.attempts, self.reference.attempts)
        self.assertEqual(vm_checkpoint(self.native), vm_checkpoint(self.reference))
        self.assertEqual(self.native.model.frame_events, self.reference.model.frame_events)
        self.assertEqual(self.native.model.hle_calls, self.reference.model.hle_calls)
        return expected["reason"]

    def test_auto_selects_built_library(self):
        self.machines([0])
        _configure_xap(self.reference, "auto")
        self.assertIsNotNone(self.reference._xap)

    def test_prefixes_aliases_arithmetic_and_ring_wrap(self):
        # Load ROM, store AL to XH alias, exercise shift, multiply and carry,
        # then loop over a RAM store, load and increment.
        self.machines([0x7400, 0x0015, 0xe225, 0x0190, 9, 0x02a4, 0x0174,
                       0x2025, 0x2015, 0x0134, 0xfde0], warmup=1)
        for budget in (1, 2, 3, 63, 64, 65, 1000):
            self.assertEqual(self.compare(budget), "instruction-budget")
        self.assertEqual(self.native._xap.executed, self.native.attempts - 1)

    def test_mixed_arithmetic_with_signed_prefixes_and_carry(self):
        rng = Random(147)
        words = []
        for _ in range(2048):
            op = rng.choice((1, 3, 4, 5, 6, 7, 8, 11, 12, 13))
            if rng.randrange(2):
                words.append(rng.randrange(1, 256) << 8)
            words.append((rng.randrange(256) << 8) | (op << 4) | (rng.randrange(4) << 2))
        # Start past the reserved SDK service entry at word 0x289.
        self.machines([0] * 0x300 + words, setup=lambda vm: setattr(vm, "pc", 0x300))
        for _ in range(32):
            self.assertEqual(self.compare(64), "instruction-budget")
        self.assertEqual(self.native._xap.executed, 2048)

    def test_conditional_branches_use_opcode_pc_and_preserve_flags(self):
        # The first branch targets opcode word 1 + 130, skipping a trap.
        # Each taken conditional skips one NOP and keeps all flags intact.
        conditions = (0x20, 0x24, 0x28, 0x2c, 0xe4, 0xe8, 0xec, 0xf0, 0xf4, 0xf8, 0xfc)
        for mask in range(16):
            def setup(vm):
                vm.flags.update({name: bool(mask & 1 << bit) for bit, name in enumerate("ZNSC")})
            words = [0x0100, 0x82e0] + [4] * 129
            words += [word for op in conditions for word in (0x0200 | op, 0)]
            self.machines(words, setup=setup)
            self.assertEqual(self.compare(32), "outside-supplied-code")
            self.assertEqual(self.native._xap.executed, self.native.model.steps)

    def test_service_checkpoint_then_assisted_return(self):
        # Call the malloc wrapper. The HLE must see its original branch PC.
        code = [0x029c, 0, 0xfd0b, 0x0018, 0x0300, 0x84e0] + [0] * 0x289
        def setup(vm):
            vm.reg["AL"] = 14
            vm.frame_events = [{"word": i} for i in range(128)]
        self.machines(code, setup=setup)
        self.assertEqual(self.compare(12, stop_before_service=0), "service-checkpoint")
        self.assertEqual(self.native._xap.executed, 4)
        self.assertEqual(self.compare(1), "instruction-budget")
        self.assertEqual(self.native.model.reg["AL"], 0x1000)
        self.compare(4, stop_before_service=0)

    def test_frames_across_slices_and_invalid_epilogue(self):
        def setup(vm):
            vm.frame_events = [{"word": i} for i in range(128)]
        self.machines([0x039c, 0x04e0, 0, 0xfc0b, 0xfc0f, 0xfd0f], setup=setup)
        self.compare(2)
        self.compare(2)
        self.assertEqual(self.native._xap.executed, 4)
        self.assertEqual(self.compare(1), "unsupported-runtime-boundary")

    def test_faults_are_attempted_once_at_the_original_pc(self):
        for words in ([0x2015], [0x7400, 0x0025], [0x1000, 0x0015],
                      [0x0094], [0x02ac], [9, 9], [0x0100], [4]):
            with self.subTest(words=words):
                self.machines([0x0514, *words])
                self.assertEqual(self.compare(40), "unsupported-runtime-boundary")
                self.assertEqual(self.native._xap.executed, 1)
                self.compare(1)
                self.assertEqual(self.native.attempts, 2)

    def test_heap_access_and_initialization_cross_the_boundary(self):
        def setup(vm):
            vm.heap.allocate(1)
        self.machines([0x4214, 0x1000, 0x0025, 0x1000, 0x0011, 0x0130], setup=setup)
        self.compare(4)
        self.assertEqual(self.native.model.reg["AH"], 0x43)
        self.assertEqual(self.native._xap.executed, 4)

    def test_heap_frees_reuse_and_quarantine_interrupt_native_access(self):
        for event in ("free", "reuse", "quarantine"):
            for op in (0x0115, 0x0125):
                with self.subTest(event=event, op=op):
                    def setup(vm):
                        vm.native_controller = SimpleNamespace(vm_messages=None, sdp_startup=NativeSDPStartup(None))
                        vm.heap.allocate(2)
                    self.machines([0x4214, 0x1000, 0x0125, 0x1000, op], setup=setup)
                    self.compare(2)
                    self.assertEqual(self.native._xap.executed, 2)
                    for session in (self.reference, self.native):
                        vm = session.model
                        if event == "quarantine":
                            vm.native_controller.sdp_startup.exports.append({
                                "guestPointer": 0x1000, "guestGeneration": vm.heap.generations[0x1000],
                                "sourceReleased": False, "wordCount": 2})
                        else:
                            vm.heap.release(0x1000)
                            if event == "reuse":
                                self.assertEqual(vm.heap.allocate(1), 0x1000)
                    self.assertEqual(self.compare(1), "unsupported-runtime-boundary")
                    self.assertEqual(self.native._xap.executed, 2)

    def test_installing_heap_observer_between_slices_sees_live_store(self):
        self.machines([0x4214, 0x1000, 0x0025, 0x1000, 0x0015],
                      setup=lambda vm: vm.heap.allocate(1))
        self.compare(1)
        vm = self.native.model
        with patch.object(vm, "write", wraps=vm.write) as write:
            self.compare(1)
            write.assert_called_once_with(0x1000, 0x42)
        self.compare(1)
        self.assertEqual(self.native._xap.executed, 2)

    def test_uninitialized_heap_read_stops_before_load(self):
        self.machines([0x1000, 0x0015], setup=lambda vm: vm.heap.allocate(1))
        self.assertEqual(self.compare(1), "unsupported-runtime-boundary")
        self.assertEqual(self.native._xap.executed, 0)

    def test_scratch_words_wrap_to_globals_and_stay_initialized(self):
        self.machines([0x4214, 0xf825, 0xff25, 0xf811, 0xff15, 0x0025])
        self.compare(6)
        self.assertEqual(self.native._xap.executed, 6)
        self.assertEqual(self.native.model.read(0xffff), 0x42)

    def test_dispatch_predicate_even_on_final_budget_step(self):
        self.machines([0x0400, 0xd900, 0xf2e0] + [0] * 0x3d8f4)
        self.assertEqual(self.compare(1, dispatch_complete=lambda: True),
                         "message-dispatch-checkpoint")
        self.assertEqual(self.native.model.pc, 0x3d8f4)
        self.assertEqual(self.compare(1), "instruction-budget")

    def test_session_limit_and_out_of_code(self):
        self.machines([0])
        self.assertEqual(self.compare(5), "outside-supplied-code")
        self.machines([0x00e0])
        self.reference.MAX_ATTEMPTS = self.native.MAX_ATTEMPTS = 7
        self.assertEqual(self.compare(5), "instruction-budget")
        self.assertEqual(self.compare(5), "session-instruction-budget")
