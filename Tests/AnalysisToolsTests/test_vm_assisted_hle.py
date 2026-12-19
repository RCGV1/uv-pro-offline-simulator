import json
import unittest

from vm_assisted_hle import AssistedMemoryVM, PersistentInput, VMHeap
from vm_compiler_model import UninitializedVMRead
from vm_isa_model import UnsupportedInstruction
from vm_upgrade_flash import UpgradeStagingFlash


class WordHeapTests(unittest.TestCase):
    def test_word_sized_allocations_and_exhaustion(self):
        heap = VMHeap(0x1000, 0x1010)
        self.assertEqual(heap.allocate(14), 0x1000)
        self.assertEqual(heap.allocate(2), 0x100e)
        self.assertEqual(heap.allocate(1), 0)
        self.assertTrue(heap.contains(0x1002, 12))
        self.assertFalse(heap.contains(0x1002, 13))

    def test_free_coalesces_and_rejects_ownership_errors(self):
        heap = VMHeap(0x1000, 0x1020)
        a, b, c = heap.allocate(8), heap.allocate(8), heap.allocate(8)
        for pointer in (b + 1, 0x500):
            with self.assertRaises(UnsupportedInstruction):
                heap.release(pointer)
        heap.release(b)
        heap.release(a)
        heap.release(c)
        self.assertEqual(heap.free_spans, [(0x1000, 0x1020)])
        self.assertEqual(heap.release(0), 0)
        with self.assertRaises(UnsupportedInstruction):
            heap.release(a)

    def test_owner_lookup_tracks_holes_and_reused_allocations(self):
        heap = VMHeap(0x1000, 0x1020)
        first, middle, last = (heap.allocate(8) for _ in range(3))
        self.assertTrue(heap.contains(middle + 3, 5))
        self.assertFalse(heap.contains(first + 6, 3))
        heap.release(middle)
        self.assertFalse(heap.contains(middle + 3, 1))
        self.assertEqual(heap.allocate(4), middle)
        self.assertTrue(heap.contains(middle + 3, 1))
        self.assertFalse(heap.contains(middle + 4, 1))
        self.assertTrue(heap.contains(last, 8))

    def test_invalid_sizes_are_not_silently_rounded(self):
        heap = VMHeap()
        for size in (0, -1, True, 65536):
            with self.assertRaises(UnsupportedInstruction):
                heap.allocate(size)


class AssistedMemoryTests(unittest.TestCase):
    def fixture(self, selector):
        # Synthetic canonical wrapper branched from a fixture call at word0.
        words = [0x029c, 0, 0xfd0b, (selector << 8) | 0x18, 0x0300, 0x84e0]
        if selector > 127:
            words = [0x029c, 0, 0xfd0b, 0x0100, (selector << 8) | 0x18, 0x0300, 0x83e0]
        words += [0] * (0x28e - len(words))
        names = {**AssistedMemoryVM.IMPLEMENTED, **AssistedMemoryVM.QUEUE_APIS,
                 26: "PsFreeCount", 28: "BootGetMode", 60: "NativePauseForDebug", 84: "SinkClose", 206: "PartitionGetInfo", 220: "StreamPartitionResumeSink"}
        machine = AssistedMemoryVM(words, (), names)
        return machine

    def reach_hub(self, machine):
        for _ in range(32):
            if machine.pc == 0x289:
                return
            machine.step()
        self.fail("fixture did not reach the real assisted hub")

    def test_logical_return_matches_traced_expansion_and_faults(self):
        for missing in (None, 1, 2):
            results = []
            for traced in (True, False):
                vm = self.fixture(9)
                vm.logical_stack_contract = True
                vm.stack_lower_bound, vm.stack_upper_bound = 0, 0x500
                vm.reg["Y"] = 0x500
                self.reach_hub(vm)
                vm.write(0x4ff, 0xabcd)
                vm.write(0x4fe, 0xf123)
                vm.flag_control = 0x50
                vm.flags.update(dict.fromkeys(vm.flags, True))
                if not traced:
                    vm.frame_events = [{"word": n} for n in range(128)]
                if missing:
                    vm.initialized_data.remove(0x500 - missing)
                    with self.assertRaises(UninitializedVMRead):
                        vm.assisted_return()
                else:
                    vm.assisted_return()
                    self.assertEqual(vm.pc, 0xcdf123)
                results.append((vm.reg, vm.pc, vm.flags_word(), vm.frame_stack, vm.frame_entry_words,
                                vm.steps, vm.frames_lowered, vm.lowering_steps, vm.synthetic_returns))
            self.assertEqual(*results)

    def test_allocation_is_finite_uninitialized_memory_not_a_success_stub(self):
        machine = self.fixture(9)
        machine.reg["AL"] = 14
        self.reach_hub(machine)
        machine.step()
        self.assertEqual(machine.pc, 1)
        self.assertEqual(machine.reg["AL"], 0x1000)
        self.assertEqual(machine.heap.blocks, {0x1000: 14})
        self.assertEqual(machine.synthetic_returns, 1)
        with self.assertRaises(UninitializedVMRead):
            machine.read(0x1000)
        self.assertEqual(machine.memory[0x1000], 0xa5a5)

    def test_unknown_services_and_noncanonical_hub_entries_do_not_return(self):
        machine = self.fixture(16)
        self.reach_hub(machine)
        before = machine.reg.copy()
        with self.assertRaises(UnsupportedInstruction):
            machine.step()
        self.assertEqual(machine.pc, 0x289)
        self.assertEqual(machine.reg, before)
        self.assertEqual(machine.hle_calls, [])
        machine = self.fixture(9)
        machine.pc = 0x289
        with self.assertRaises(UnsupportedInstruction):
            machine.step()

    def test_panic_allocation_exhaustion_is_not_null_success(self):
        machine = self.fixture(9)
        machine.reg["AL"] = 0x4000
        self.reach_hub(machine)
        with self.assertRaisesRegex(UnsupportedInstruction, "exhausted"):
            machine.step()
        self.assertEqual(machine.pc, 0x289)
        self.assertEqual(machine.heap.blocks, {})
        self.assertEqual(machine.synthetic_returns, 0)

    def test_plain_malloc_exhaustion_returns_null_not_a_fabricated_block(self):
        machine = self.fixture(0)
        machine.reg["AL"] = 0x4000
        self.reach_hub(machine)
        machine.step()
        self.assertEqual(machine.reg["AL"], 0)
        self.assertEqual(machine.heap.blocks, {})

    def test_free_removes_ownership_and_initialization(self):
        machine = self.fixture(1)
        pointer = machine.heap.allocate(4)
        machine.write(pointer, 123)
        machine.reg["AL"] = pointer
        self.reach_hub(machine)
        machine.step()
        self.assertEqual(machine.heap.blocks, {})
        with self.assertRaises(UnsupportedInstruction):
            machine.read(pointer)

    def test_unowned_heap_is_not_ordinary_ram_or_reanimated_by_guest_writes(self):
        machine = self.fixture(9)
        for pointer in (0x1000, 0x3fff):
            with self.assertRaises(UnsupportedInstruction):
                machine.read(pointer)
            with self.assertRaises(UnsupportedInstruction):
                machine.write(pointer, 1)

    def test_memmove_uses_caller_stack_word_count_and_copies_overlap(self):
        machine = self.fixture(3)
        pointer = machine.heap.allocate(8)
        for offset in range(8):
            machine.write(pointer + offset, offset)
        machine.reg.update(AL=pointer + 2, AH=pointer)
        machine.write(0x7000, 5)
        self.reach_hub(machine)
        machine.step()
        self.assertEqual([machine.read(pointer + offset) for offset in range(8)], [0, 1, 0, 1, 2, 3, 4, 7])
        self.assertEqual(machine.pc, 1)
        self.assertEqual(machine.hle_calls[-1]["words"], 5)

    def test_memmove_invalid_bounds_or_uninitialized_source_writes_nothing(self):
        for unsafe_count in (False, True):
            machine = self.fixture(3)
            pointer = machine.heap.allocate(4)
            machine.reg.update(AL=pointer + 1, AH=pointer)
            machine.write(0x7000, 4 if unsafe_count else 2)
            self.reach_hub(machine)
            before = machine.memory.copy()
            with self.assertRaises(UnsupportedInstruction):
                machine.step()
            self.assertEqual(machine.memory, before)
            self.assertEqual(machine.synthetic_returns, 0)

    def test_pinned_boot_uses_real_allocation_then_stops_for_missing_storage(self):
        from pathlib import Path
        from recover_vm_boot_contracts import SOURCES, build_audit
        from vm_assisted_hle import run_hle
        root = Path(__file__).resolve().parents[2]
        vm = root / ".local/decoded-v147/vm.normalized.bin"
        evidence = root / ".local/vm-full-rom-research/evidence"
        if not vm.is_file() or not all((evidence / name).is_file() for name in SOURCES):
            self.skipTest("requires pinned local firmware and original SDK evidence")
        data = vm.read_bytes()
        audit = build_audit(data, {name: (evidence / name).read_bytes() for name in SOURCES})
        report = run_hle(data, audit)
        self.assertEqual(report["guestInstructionsModeled"], 4534)
        self.assertEqual(report["syntheticHLEReturns"], 1)
        self.assertEqual(report["heapBlocks"], [{"pointer": 0x1000, "words": 14}])
        self.assertEqual(report["pendingTrap"]["selector"], 24)
        self.assertEqual(report["pendingTrap"]["sdkAPIName"], "PsRetrieve")
        self.assertEqual(report["pendingTrap"]["AL"], 150)
        self.assertEqual(report["hleCalls"][0]["sdkAPIName"], "PanicUnlessMalloc")
        for key in ("completeBoot", "nativeROMExecuted", "v147CompatibilityVerified", "producedUARTDrawing"):
            self.assertFalse(report[key])

    def test_ps_retrieve_queries_and_copies_only_explicit_supplied_words(self):
        for capacity, null in ((0, True), (0, False), (3, False), (2, False)):
            machine = self.fixture(24)
            machine.persistent_input = persistent({"150": [123, 456, 65535]})
            pointer = machine.heap.allocate(4)
            for offset in range(4):
                machine.write(pointer + offset, 99)
            machine.reg.update(AL=150, AH=0 if null else pointer)
            machine.write(0x7000, capacity)
            self.reach_hub(machine)
            machine.step()
            self.assertEqual(machine.reg["AL"], 3 if null or capacity == 3 else 0)
            expected = [123, 456, 65535, 99] if capacity == 3 else [99] * 4
            self.assertEqual([machine.read(pointer + offset) for offset in range(4)], expected)

    def test_partition_info_writes_sdk_word_order_and_preserves_missing_output(self):
        machine = self.fixture(206)
        machine.upgrade_flash = UpgradeStagingFlash(0x123456)
        destination = machine.heap.allocate(2)

        def query(partition, output):
            machine.pc = 0
            machine.reg.update(AL=1, AH=partition)
            machine.write(0x7000, 1)
            machine.write(0x7001, output)
            self.reach_hub(machine)
            machine.step()

        query(0, destination)
        self.assertEqual(machine.reg["AL"], 1)
        self.assertEqual((machine.read(destination), machine.read(destination + 1)), (0x12, 0x3456))

        query(1, destination)
        self.assertEqual(machine.reg["AL"], 0)
        self.assertEqual((machine.read(destination), machine.read(destination + 1)), (0x12, 0x3456))

        with self.assertRaisesRegex(UnsupportedInstruction, "two-word destination"):
            query(0, destination + 1)
        self.assertEqual(machine.read(destination + 1), 0x3456)

    def test_partition_resume_retains_first_word_and_reuses_open_sink(self):
        machine = self.fixture(220)
        flash = machine.upgrade_flash = UpgradeStagingFlash(0x123456)

        for slot, first_word, expected in ((1, 0x1010, 0), (0, 0x4353, flash.SINK),
                                            (0, 0x2020, flash.SINK)):
            machine.pc = 0
            machine.reg.update(AL=1, AH=slot)
            machine.write(0x7000, first_word)
            self.reach_hub(machine)
            machine.step()
            self.assertEqual(machine.reg["AL"], expected)
            self.assertEqual(flash.first_word, 0x4353 if expected else None)

    def test_upgrade_flash_flushes_only_claimed_initialized_bytes(self):
        machine = self.fixture(65)
        flash = machine.upgrade_flash = UpgradeStagingFlash(2)
        sink = flash.resume_sink(1, 0, 0x4353)
        mapped = flash.map_sink()
        self.assertEqual(flash.claim(5), 0xffff)
        self.assertEqual(flash.claim(2), 0)
        self.assertFalse(flash.flush(2))

        machine.write(mapped, 0x52)
        machine.write(mapped + 1, 0x2d)
        self.assertEqual(machine.read(mapped), 0x52)
        self.assertTrue(flash.flush(2))
        self.assertEqual(flash.staged, b"R-")
        self.assertEqual(flash.position(sink), 2)
        self.assertFalse(machine.buffer_valid(mapped, 1, writing=True))
        self.assertEqual(flash.claim(3), 0xffff)

    def test_upgrade_flash_closes_only_after_exact_readback(self):
        for payload, first_word, expected in ((b"CS", 0x4353, 0), (b"CSTX", 0x4353, 0),
                                              (b"CSTK", 0x4352, 0), (b"CSTK", 0x4353, 1)):
            machine = self.fixture(84)
            flash = machine.upgrade_flash = UpgradeStagingFlash(2, expected_partition=b"CSTK")
            sink = flash.resume_sink(1, 0, first_word)
            mapped = flash.map_sink()
            self.assertEqual(flash.claim(len(payload)), 0)
            for offset, value in enumerate(payload):
                machine.write(mapped + offset, value)
            self.assertTrue(flash.flush(len(payload)))
            self.invoke(machine, 84, sink, 0)

            self.assertEqual(machine.reg["AL"], expected)
            self.assertEqual(flash.closed_verified, bool(expected))
            self.assertEqual(flash.owns_sink(sink), not expected)
            self.assertFalse(machine.hle_calls[-1]["bootSelected"])

    def test_csr_full_retrieve_never_aliases_vm_records_or_volatile_overlay(self):
        machine = self.fixture(27)
        machine.persistent_input = persistent({"1": [11, 22]})
        machine.ps_overlay[1] = (33, 44)
        with self.assertRaisesRegex(UnsupportedInstruction, "full CSR input"):
            self.invoke(machine, 27, 1, 0, (0,))
        machine = self.fixture(27)
        machine.persistent_input = persistent({"1": [11, 22]})
        machine.ps_overlay[1] = (33, 44)
        machine.csr_persistent_input = persistent({"1": [99, 88, 77, 66]}, namespace="csr")
        self.invoke(machine, 27, 1, 0, (0,))
        self.assertEqual(machine.reg["AL"], 4)
        self.assertEqual(machine.hle_calls[-1]["namespace"], "csr")
        self.invoke(machine, 27, 1, 0x510, (4,))
        self.assertEqual([machine.read(0x510 + index) for index in range(4)], [99, 88, 77, 66])
        self.invoke(machine, 24, 1, 0x520, (4,))
        self.assertEqual([machine.read(0x520 + index) for index in range(2)], [33, 44])

    def test_csr_missing_partial_record_is_unknown_not_missing_from_complete_vm_store(self):
        machine = self.fixture(27)
        machine.persistent_input = persistent({}, complete=True)
        machine.csr_persistent_input = persistent({}, namespace="csr")
        with self.assertRaisesRegex(UnsupportedInstruction, "record 1 is unknown"):
            self.invoke(machine, 27, 1, 0, (0,))
        self.assertEqual(machine.synthetic_returns, 0)

    def test_full_retrieve_length_failure_and_invalid_null_buffer_do_not_write(self):
        for capacity, destination, returned in ((0, 0, 3), (0, 0x510, 0), (2, 0x510, 0)):
            machine = self.fixture(27)
            machine.csr_persistent_input = persistent({"1": [1, 2, 3]}, namespace="csr")
            self.invoke(machine, 27, 1, destination, (capacity,))
            self.assertEqual(machine.reg["AL"], returned)
            self.assertNotIn(0x510, machine.initialized_data)
        for selector in (24, 27):
            machine = self.fixture(selector)
            machine.persistent_input = persistent({"1": [1, 2, 3]})
            machine.csr_persistent_input = persistent({"1": [1, 2, 3]}, namespace="csr")
            with self.assertRaisesRegex(UnsupportedInstruction, "destination"):
                self.invoke(machine, selector, 1, 0, (3,))
            self.assertEqual(machine.synthetic_returns, 0)

    def test_constructor_rejects_mixed_persistent_namespaces(self):
        for options in ({"persistent_input": persistent({}, namespace="csr")},
                        {"csr_persistent_input": persistent({})}, {"csr_persistent_input": True}):
            with self.assertRaisesRegex(ValueError, "namespace"):
                AssistedMemoryVM([0], (), AssistedMemoryVM.IMPLEMENTED, **options)

    def test_named_selector245_alone_never_enables_the_unproven_binding(self):
        machine = self.fixture(245)
        machine.api_names[245] = "MessageHostBccmdTask"
        machine.reg.update(AL=0x781b, AH=2)
        self.reach_hub(machine)
        with self.assertRaisesRegex(UnsupportedInstruction, "unimplemented assisted service 245"):
            machine.step()
        self.assertIsNone(machine.host_tasks)
        self.assertEqual(machine.synthetic_returns, 0)

    def test_ps_unknown_is_not_treated_as_absent_and_complete_empty_is_explicit(self):
        for complete in (False, True):
            machine = self.fixture(24)
            machine.persistent_input = persistent({}, complete=complete)
            machine.reg.update(AL=150, AH=0)
            machine.write(0x7000, 0)
            self.reach_hub(machine)
            if complete:
                machine.step()
                self.assertEqual(machine.reg["AL"], 0)
            else:
                with self.assertRaisesRegex(UnsupportedInstruction, "unknown"):
                    machine.step()
                self.assertEqual(machine.pc, 0x289)

    def test_ps_free_count_observes_the_same_budget_as_volatile_writes(self):
        machine = self.fixture(26)
        machine.persistent_input = persistent({"150": [1]})
        machine.volatile_ps_writes = True
        machine.PS_OVERLAY_WORDS = 8
        self.invoke(machine, 26, 3, 0)
        self.assertEqual(machine.reg["AL"], 2)

        for index in range(3):
            machine.write(0x510 + index, index)
        self.invoke(machine, 23, 150, 0x510, (3,))
        self.invoke(machine, 26, 3, 0)
        self.assertEqual(machine.reg["AL"], 1)
        self.assertEqual(machine.hle_calls[-1]["freeOverlayWords"], 5)

        self.invoke(machine, 26, 0, 0)
        self.assertEqual(machine.reg["AL"], 0)
        self.assertEqual(machine.ps_overlay, {150: (0, 1, 2)})

    def test_ps_store_is_opt_in_volatile_and_preserves_input_records(self):
        from collections import deque
        from stock_panel_storage import StorageMonitor

        machine = self.fixture(23)
        original = persistent({"150": [7]})
        machine.persistent_input = original
        pointer = machine.heap.allocate(2)
        machine.write(pointer, 123)
        machine.write(pointer + 1, 456)
        machine.reg.update(AL=150, AH=pointer)
        machine.write(0x7000, 2)
        self.reach_hub(machine)
        with self.assertRaisesRegex(UnsupportedInstruction, "volatile overlay"):
            machine.step()
        self.assertEqual(machine.ps_overlay, {})
        machine.volatile_ps_writes = True
        machine.storage_ps_events = deque(maxlen=64)
        monitor = StorageMonitor(machine)
        initial = monitor.snapshot()
        machine.step()
        self.assertEqual(machine.ps_overlay, {150: (123, 456)})
        self.assertEqual(original.record(150), (7,))
        self.assertEqual(machine.reg["AL"], 2)
        self.assertTrue(machine.hle_calls[-1]["volatileOnly"])
        after = monitor.snapshot()
        self.assertIs(after, monitor.snapshot())
        self.assertEqual(initial["vmPS"]["records"][0]["words"], (7,))
        self.assertEqual(after["vmPS"]["records"][0]["words"], (123, 456))
        event = after["recentAccesses"][-1]
        self.assertEqual((event["beforePreview"], event["afterPreview"]), ((7,), (123, 456)))

    def test_ps_store_does_not_serialize_uninitialized_allocation(self):
        machine = self.fixture(23)
        machine.persistent_input = persistent({})
        machine.volatile_ps_writes = True
        pointer = machine.heap.allocate(2)
        machine.write(pointer, 123)
        machine.reg.update(AL=150, AH=pointer)
        machine.write(0x7000, 2)
        self.reach_hub(machine)
        with self.assertRaises(UninitializedVMRead):
            machine.step()
        self.assertEqual(machine.ps_overlay, {})
        self.assertEqual(machine.synthetic_returns, 0)

    def invoke(self, machine, selector, al, ah, arguments=()):
        from recover_rom_services import find_wrappers
        machine.words[3] = (selector << 8) | 0x18
        machine.wrapper_branches = {row["branchWord"]: row for row in find_wrappers(machine.words)}
        machine.pc = 0
        machine.reg.update(AL=al, AH=ah)
        for offset, word in enumerate(arguments):
            machine.write(0x7000 + offset, word)
        self.reach_hub(machine)
        machine.step()

    def test_scheduler_delivers_only_real_enqueued_messages_through_guest_buffer(self):
        from vm_message_queue import VMMessageQueue
        machine = self.fixture(16)
        machine.messages = VMMessageQueue()
        pointer = machine.heap.allocate(4)
        self.invoke(machine, 16, 0x510, 7, (pointer, 0, 5))
        self.assertIn(pointer, machine.queued_payloads)
        self.invoke(machine, 18, 0x520, 0)
        self.assertEqual([machine.read(0x520 + offset) for offset in range(3)], [0x510, 7, pointer])
        self.assertEqual(machine.messages.now_ms, 5)
        self.assertEqual(machine.delivered_messages, [(7, pointer)])
        self.assertIn(pointer, machine.heap.blocks)
        self.invoke(machine, 20, 7, pointer)
        self.assertEqual(machine.heap.blocks, {})
        self.assertEqual(machine.delivered_messages, [])

    def test_empty_wait_never_writes_a_fake_delivery(self):
        from vm_message_queue import VMMessageQueue
        machine = self.fixture(18)
        machine.messages = VMMessageQueue()
        before = machine.memory[0x520:0x523]
        with self.assertRaisesRegex(UnsupportedInstruction, "blocked on empty"):
            self.invoke(machine, 18, 0x520, 0)
        self.assertEqual(machine.memory[0x520:0x523], before)
        self.assertEqual(machine.synthetic_returns, 0)

    def test_scheduler_rejects_unresolved_stack_payload_ownership(self):
        from vm_message_queue import VMMessageQueue
        machine = self.fixture(16)
        machine.messages = VMMessageQueue()
        with self.assertRaisesRegex(UnsupportedInstruction, "MESSAGE_MAKE"):
            self.invoke(machine, 16, 0x510, 7, (0x6ff0, 0xffff, 0xffff))
        self.assertEqual(machine.messages.pending, ())

    def test_boot_profile_is_explicit_and_uint16_not_inferred_from_host(self):
        machine = self.fixture(28)
        with self.assertRaisesRegex(UnsupportedInstruction, "boot-mode"):
            self.invoke(machine, 28, 0, 0)
        machine = self.fixture(28)
        machine.boot_mode = 2
        self.invoke(machine, 28, 0, 0)
        self.assertEqual(machine.reg["AL"], 2)

    def test_pio_trap_uses_register_and_stack_big_endian_uint32_arguments(self):
        from vm_pio import CSR8670BGAInputs
        machine = self.fixture(57)
        machine.pio = CSR8670BGAInputs()
        self.invoke(machine, 57, 0xa000, 0x015f, (0x015f, 0xa000))
        self.assertEqual(machine.pio.mapped, 0x015fa000)
        self.assertEqual((machine.reg["AH"], machine.reg["AL"]), (0, 0))
        self.invoke(machine, 57, 0, 0x8000, (0, 0))
        self.assertEqual((machine.reg["AH"], machine.reg["AL"]), (0x8000, 0))
        self.assertEqual(machine.pio.mapped, 0x015fa000)

    def test_pio_dispatch_keeps_direction_output_and_input_distinct(self):
        from vm_pio import CSR8670BGAInputs
        machine = self.fixture(53)
        machine.pio = CSR8670BGAInputs()
        self.invoke(machine, 53, 3, 0, (0, 1))
        self.invoke(machine, 51, 3, 0, (0, 2))
        self.invoke(machine, 50, 0, 0)
        self.assertEqual((machine.pio.direction, machine.pio.output), (1, 2))
        self.assertEqual(machine.reg["AL"] & 3, 2)
        self.invoke(machine, 51, 3, 0, (0, 1))
        self.invoke(machine, 50, 0, 0)
        self.assertEqual(machine.reg["AL"] & 3, 3)
        self.assertEqual([call["selector"] for call in machine.hle_calls], [53, 51, 50, 51, 50])
        self.assertEqual(machine.hle_calls[0]["bits"], 1)
        self.assertEqual(machine.hle_calls[1]["bits"], 2)

    def test_virtual_profile_stops_at_unbound245_instead_of_guessing_newer_sdk(self):
        from pathlib import Path
        from recover_vm_boot_contracts import SOURCES, build_audit
        from vm_assisted_hle import run_hle
        root = Path(__file__).resolve().parents[2]
        source = root / ".local/decoded-v147/vm.normalized.bin"
        evidence = root / ".local/vm-full-rom-research/evidence"
        if not source.is_file() or not all((evidence / name).is_file() for name in SOURCES):
            self.skipTest("requires pinned local firmware and original SDK evidence")
        data = source.read_bytes()
        audit = build_audit(data, {name: (evidence / name).read_bytes() for name in SOURCES})
        report = run_hle(data, audit, persistent_input=persistent({}, complete=True),
            volatile_ps_writes=True, pio_fixture=True, virtual_scheduler=True, boot_mode=0)
        self.assertEqual(report["guestInstructionsModeled"], 8364)
        self.assertEqual(report["pendingTrap"]["selector"], 245)
        self.assertIsNone(report["pendingTrap"]["sdkAPIName"])
        self.assertEqual(report["pendingTrap"]["AL"], 0x781b)
        self.assertEqual(report["pio"]["mapped"], 0x015fa000)
        self.assertEqual(report["volatilePSOverlay"]["records"], [{"key": 150, "words": 13}, {"key": 1, "words": 2}])
        self.assertEqual(report["messageQueue"]["admitted"], 0)
        self.assertFalse(report["completeBoot"])
        self.assertFalse(report["v147CompatibilityVerified"])
        tail = report["executionTail"]
        self.assertEqual(len(tail), 64)
        self.assertEqual(tail[-1]["word"], 0x289)
        self.assertEqual(tail[-1]["kind"], "assisted-HLE-boundary")
        self.assertEqual(tail[-1]["registers"]["X"], 245)
        self.assertEqual(report["activeCompilerFrames"][-1]["entryWord"], 0x27b)

    def host_boot_evidence(self):
        from pathlib import Path
        from recover_vm_boot_contracts import SOURCES, build_audit
        from recover_vm_host_contract import HOST_SOURCES
        root = Path(__file__).resolve().parents[2]
        image = root / ".local/decoded-v147/vm.normalized.bin"
        sdk = root / ".local/vm-full-rom-research/evidence"
        host = root / ".local/vm-245-research"
        if (not image.is_file() or not all((sdk / name).is_file() for name in SOURCES)
                or not all((host / name).is_file() for name in HOST_SOURCES)):
            self.skipTest("requires pinned firmware and original assisted/BCCMD source artifacts")
        data = image.read_bytes()
        audit = build_audit(data, {name: (sdk / name).read_bytes() for name in SOURCES})
        return root, data, audit, {name: (host / name).read_bytes() for name in HOST_SOURCES}

    def test_source_contract_passes245_but_stops_for_unknown_csr_input(self):
        from vm_assisted_hle import run_hle
        _, data, audit, host_sources = self.host_boot_evidence()
        report = run_hle(data, audit, persistent_input=persistent({}, complete=True),
            volatile_ps_writes=True, pio_fixture=True, virtual_scheduler=True, boot_mode=0,
            bccmd_sources=host_sources)
        self.assertEqual(report["guestInstructionsModeled"], 9870)
        self.assertEqual((report["pendingTrap"]["selector"], report["pendingTrap"]["AL"]), (27, 1))
        self.assertIn("full CSR input", report["stop"]["detail"])
        self.assertEqual(report["hostTasks"]["bccmdTask"], 0x781b)
        calls = [row for row in report["hleCalls"] if row["selector"] == 245]
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0]["task"], calls[0]["previousTask"]), (0x781b, 0))
        self.assertFalse(calls[0]["numericStubVerified"])
        self.assertEqual(report["messageQueue"]["admitted"], 0)
        self.assertIsNone(report["csrPersistentInput"])
        for key in ("completeBoot", "nativeROMExecuted", "v147CompatibilityVerified", "producedUARTDrawing"):
            self.assertFalse(report[key])
        self.assertEqual(json.loads(json.dumps(report))["hostTasks"]["bccmdTask"], 0x781b)

    def test_source_contract_cannot_replace_a_newer_sdk_numeric_binding(self):
        from vm_assisted_hle import run_hle
        _, data, audit, host_sources = self.host_boot_evidence()
        audit["sourceSupportedAssistedMappings"].append({"selector": 245, "sdkAPIName": "CsbEnableNewAfhMapEvent"})
        with self.assertRaisesRegex(ValueError, "cannot overwrite"):
            run_hle(data, audit, bccmd_sources=host_sources)

    def test_host_contract_cli_reports_diagnostic_not_successful_boot(self):
        from pathlib import Path
        import subprocess
        import sys
        import tempfile
        root, _, _, _ = self.host_boot_evidence()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "execution"
            result = subprocess.run([sys.executable, "-B", str(root / "Scripts/vm_assisted_hle.py"),
                str(root / ".local/decoded-v147/vm.normalized.bin"),
                str(root / ".local/vm-full-rom-research/evidence"), str(output),
                "--sdk-19-5-contract", "--persistent-input", str(root / ".local/virtual-blank-store-2026-11-22.json"),
                "--volatile-ps-writes", "--csr8670-bga-fixture", "--virtual-scheduler", "--virtual-boot-mode", "0",
                "--bccmd-source-contract", str(root / ".local/vm-245-research")],
                capture_output=True, text=True, timeout=10, cwd=root)
            self.assertEqual(result.returncode, 2, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["guestInstructionsModeled"], 9870)
            self.assertEqual(report, json.loads((output / "execution.json").read_text()))
            self.assertFalse(report["completeBoot"])


def persistent(records, *, complete=False, namespace="vm"):
    kind = "UVPRO_OFFLINE_PERSISTENT_INPUT" if namespace == "vm" else "UVPRO_OFFLINE_CSR_PERSISTENT_INPUT"
    return PersistentInput(json.dumps({"kind": kind, "schema": 1,
        "complete": complete, "records": records,
        "provenance": {"kind": "synthetic-fixture", "label": "Unit test only, not device state"}}).encode(), namespace=namespace)


class PersistentInputTests(unittest.TestCase):
    def test_namespace_tags_cannot_be_reused_across_inputs(self):
        for source, destination in (("vm", "csr"), ("csr", "vm")):
            kind = "UVPRO_OFFLINE_PERSISTENT_INPUT" if source == "vm" else "UVPRO_OFFLINE_CSR_PERSISTENT_INPUT"
            raw = json.dumps({"kind": kind, "schema": 1, "complete": False, "records": {},
                "provenance": {"kind": "synthetic-fixture", "label": "Namespace test"}}).encode()
            with self.assertRaises(ValueError):
                PersistentInput(raw, namespace=destination)
        with self.assertRaises(ValueError):
            PersistentInput(b"{}", namespace="unknown")

    def test_invalid_records_and_types_fail_closed(self):
        for records in ({"01": [1]}, {"-1": []}, {"65536": []}, {"1": [True]},
                        {"1": [-1]}, {"1": [65536]}, {"1": "bytes"}, {"1": [0] * 4097}):
            with self.assertRaises(ValueError):
                persistent(records)
        for complete in (0, "true", None):
            with self.assertRaises(ValueError):
                persistent({}, complete=complete)

    def test_malformed_duplicate_and_unbounded_inputs_are_rejected(self):
        for raw in (b"{}", b"not JSON", b"{" * 1024, b" " * ((1 << 20) + 1),
                    b'{"kind":1,"kind":2}', b"\xff"):
            with self.assertRaises(ValueError):
                PersistentInput(raw)


if __name__ == "__main__":
    unittest.main()
