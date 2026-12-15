"""Pinned native queue execution under cold fixtures, not physical boot evidence."""
from copy import deepcopy
from dataclasses import replace
import hashlib
from pathlib import Path
import unittest

from native_controller_runtime import NativeControllerRuntime
from native_banked_registers import NativeBankedRegisters
from native_copy_contract import CompilerBlockCopyContract
from native_vm_program_overlay import NativeVMProgramMemory
from native_xap_execution import NativeExecutionError, NativeXAPModel
from probe_native_dm import reference_tables


ROOT = Path(__file__).resolve().parents[2]
CORPUS = (
    ROOT / ".local/native-rom-followup/sdk199-gordon-stack.xpv",
    ROOT / ".local/native-rom-followup/sdk199-gordon-stack.xdv",
    ROOT / ".local/vm-full-frame-research/csr-gcc-3.3.3-xap-patch.tar.gz",
)
CORPUS_HASHES = (
    "a4be78a6e4c67fa24ced6a8c968fc1397db0881f86c3675a5e205eec191422d8",
    "7e16c69a5c008e93772ceb8caf1234d0d26aa766a945b1e26fbf72b11aa4ed65",
    "536afd448980e0b873302f9b7bfb303ec6d756d6cd686d20eaf5f6274d910492",
)
REQUEST = (0x0300, 0, 0x0400)


class NativeControllerRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(path.is_file() for path in CORPUS):
            raise unittest.SkipTest("requires optional pinned SDK19.9 code/data and original GCC archive")
        cls.raw_code, cls.raw_data, cls.archive = (path.read_bytes() for path in CORPUS)
        cls.code, cls.data = reference_tables(cls.raw_code, cls.raw_data)
        cls.copy_contract = CompilerBlockCopyContract(cls.archive)

    def setUp(self):
        self.runtime = NativeControllerRuntime(self.code, self.data,
            block_copy_contract=self.copy_contract)
        self.cpu = self.runtime.cpu

    def words(self, address, count):
        return tuple(self.cpu.read(address + offset) for offset in range(count))

    def descriptor(self, index):
        return self.words(0xa300 + 7 * index, 7)

    def queue(self):
        result, seen = [], set()
        pointer = self.cpu.read(0xe89a)
        while pointer:
            self.assertNotIn(pointer, seen, "native queue must not cycle")
            self.assertLess(len(seen), 24, "queue must remain inside the declared cold pools")
            seen.add(pointer)
            packet = self.words(pointer, 5)
            result.append((pointer, packet))
            pointer = packet[0]
        self.assertEqual(self.cpu.read(0xe27d), len(result))
        return result

    def free_list(self, index):
        size, base = ((4, 0xa000), (8, 0xa080), (16, 0xa100))[index]
        pointer, seen = self.descriptor(index)[3], set()
        while pointer:
            self.assertNotIn(pointer, seen)
            self.assertIn(pointer, range(base, base + size * 8, size))
            seen.add(pointer)
            pointer = self.cpu.read(pointer)
        self.assertEqual(len(seen) + self.descriptor(index)[4], 8)
        return seen

    def assert_no_ready_or_confirmation(self):
        snapshot = self.runtime.snapshot()
        for key in ("nativeResetExecuted", "physicalPoolLayoutVerified", "completeBoot", "peripheralReady"):
            self.assertIs(snapshot[key], False)
        self.assertEqual(snapshot["controllerCompletionsInvented"], 0)
        self.assertNotIn(0x32642, self.cpu.instruction_words)
        self.assertNotIn(0x323b8, self.cpu.instruction_words)
        for key in ("nativeOpcodeABIVerified", "fullCompatibilityVerified", "completeBoot",
                    "hardwareAccess", "hleServices", "constantMappingVerified"):
            self.assertIs(snapshot["cpu"][key], False)

    def test_corpus_hashes_and_original_instruction_bytes_are_independently_pinned(self):
        for raw, expected in zip((self.raw_code, self.raw_data, self.archive), CORPUS_HASHES):
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected)
        golden = {
            0x4f467: (0xfe0b,),
            0x4f46a: (0xfe00, 0x1300, 0x589c),
            0x1474b: (0xfe0b,),
            0x1be4e: (0xfd09,),
            0x1a042: (0xfb0b,),
            0x19f23: (0xf80b,),
            0x326a2: (0xfa0b,),
            0x327d4: (0xfe0b,),
            0x1480d: (0xfe0b,),
            0x41b78: (0xea00, 0x9d25),
            0x1b909: (0x8000, 0xffc4),
            0x31bbb: (0x0010, 0x0014),
        }
        for address, expected in golden.items():
            with self.subTest(address=hex(address)):
                self.assertEqual(tuple(self.code.read(address + i) for i in range(len(expected))), expected)

    def test_cold_storage_and_mapping_are_explicit_fixtures_not_reset_claims(self):
        self.assertIsInstance(self.cpu, NativeXAPModel)
        self.assertEqual(self.cpu.steps, 0)
        self.assertEqual(self.queue(), [])
        self.assertEqual(self.words(0xe27d, 3), (0, 0, 0))
        self.assertEqual(self.words(0xdd57, 3), (0xffff, 0, 1))
        self.assertEqual(self.cpu.read(0xffe7), 0xefe0)
        for index, (size, base) in enumerate(((4, 0xa000), (8, 0xa080), (16, 0xa100))):
            self.assertEqual(self.descriptor(index), (size, 8, base + size * 8 - 1, base, 0, 0, 0))
            self.assertEqual(self.free_list(index), set(range(base, base + size * 8, size)))
        snapshot = self.runtime.snapshot()
        self.assertIs(snapshot["coldPoolAndQueueFixture"], True)
        self.assertEqual(snapshot["scoConnectionListFixture"], "empty")
        self.assertEqual(snapshot["schedulerContextRegisterFixture"], {"word": 0xffe7, "value": 0xefe0})
        self.assertEqual(snapshot["queueSerialFixtureStartsAt"], 1)
        self.assertEqual(snapshot["dmSchedulerCurrentTaskFixture"], 6)
        self.assertEqual(snapshot["initialSCOStreamModeFixture"], 0)
        self.assertIn("not a physical reset capture", snapshot["cpu"]["fixture"]["provenance"])
        self.assert_no_ready_or_confirmation()

    def test_guest_scratch_uses_interrupt_y_without_aliasing_a_return(self):
        cpu = self.cpu
        cpu._ram_ranges += ((0xefd0, 0xefe0),)
        cpu.banked_registers = NativeBankedRegisters(cpu, 0xefe0)
        cpu.vm_program_memory = NativeVMProgramMemory(b"\0" * 50, 0x953de, 1)
        cpu.rom_defaults_only = True
        cpu.pc = 0x953de
        cpu._executing = True
        cpu._write_undo = {}
        cpu.write(0xffff, 0x4ac4)
        self.assertEqual((cpu.read(0xffff), cpu.read(0xefdf)), (0x4ac4, 0x4ac4))
        cpu.write(0xfffe, 0xc7d2)
        self.assertEqual((cpu.read(0xfffe), cpu.read(0xefde)), (0xc7d2, 0xc7d2))
        cpu.frame_stack.append((0xefe0, 12))
        with self.assertRaisesRegex(NativeExecutionError,
                "user-scratch-overlaps-active-return-frame"):
            cpu.write(0xffff, 0)
        with self.assertRaisesRegex(NativeExecutionError,
                "user-scratch-overlaps-active-return-frame"):
            cpu.write(0xfffe, 0)
        self.assertEqual(cpu.read(0xefde), 0xc7d2)
        cpu.frame_stack.pop()
        cpu.pc = 0x31a5e
        with self.assertRaisesRegex(NativeExecutionError, "unimplemented-register-or-MMIO"):
            cpu.read(0xffff)
        cpu.pc = 0x953de
        cpu.banked_registers.user_mode = False
        with self.assertRaisesRegex(NativeExecutionError, "unimplemented-register-or-MMIO"):
            cpu.write(0xffff, 0)

    def test_send_executes_original_wrapper_bc2_allocator_converter_and_native_queue(self):
        result = self.runtime.send_dm(0x4e7, REQUEST)
        self.assertEqual(self.queue(), [(0xa080, (0, 4, 0xa000, 0, 1))])
        self.assertEqual(self.words(0xa000, 3), (0x0300, 0x0010, 0x0400))
        self.assertEqual(self.words(0x93e6, 4), (3, 0x0300, 0, 0x0400))
        self.assertEqual(self.descriptor(0), (4, 8, 0xa01f, 0xa004, 1, 1, 0))
        self.assertEqual(self.descriptor(1), (8, 8, 0xa0bf, 0xa088, 1, 1, 0))
        self.assertEqual((self.cpu.reg["AH"], self.cpu.reg["AL"]), (0, 0))
        self.assertEqual(result["voidABIRegisters"], {"AH": 0, "AL": 0})
        self.assertEqual(result["nativeInstructions"], self.cpu.steps)
        expected = [0x4f467, 0x307c4, 0x1563e, 0x1be43, 0x1474b, 0x1be4e,
                    0x4e248, 0x1a086, 0x1a042, 0x1474b, 0x19f23, 0x31bbb, 0x31bbc]
        self.assertEqual([pc for pc in self.cpu.instruction_words if pc in expected], expected)
        event, = self.cpu.snapshot()["compilerCopyEvents"]
        self.assertEqual({key: event[key] for key in ("word", "sourceWord", "destinationWord", "words")},
            {"word": 0x1be4e, "sourceWord": 0x93e7, "destinationWord": 0xa000, "words": 3})
        self.assertEqual(self.cpu.frame_stack, [])
        self.assertIsNone(self.cpu.snapshot()["fault"])
        self.assert_no_ready_or_confirmation()

    def test_stream_mode_executes_original_sco_path_with_empty_connection_list(self):
        self.assertEqual(self.cpu.read(0xe5be), 0)
        result = self.runtime.configure_stream(1, 1)
        self.assertEqual(self.cpu.read(0xe99d), 1)
        self.assertEqual(self.cpu.read(0xe5be), 0)
        self.assertEqual(result["returnedBoolean"], 1)
        for pc in (0x1d241, 0x32262, 0x41b6e, 0x4e3d6, 0x41b78):
            self.assertIn(pc, self.cpu.instruction_words)
        self.assertNotIn(0xe99d, self.cpu.snapshot()["hostWriteFixtures"]["words"])
        self.assertEqual(self.queue(), [])
        self.assertEqual(self.cpu.read(0xe8f6), 0)
        self.assert_no_ready_or_confirmation()

    def test_stream_flag_uses_original_bit8000_set_and_clear_without_clobbering_other_bits(self):
        self.cpu.write(0xe2c7, 0x1555)
        for value, expected in ((1, 0x9555), (1, 0x9555), (0, 0x1555), (0, 0x1555)):
            with self.subTest(value=value, expected=hex(expected)):
                start = len(self.cpu.instruction_words)
                result = self.runtime.configure_stream(2, value)
                self.assertEqual(self.cpu.read(0xe2c7), expected)
                self.assertEqual(result["streamFlags"], expected)
                self.assertEqual(result["returnedBoolean"], 1)
                self.assertIn(0x1b905, self.cpu.instruction_words[start:])
                self.assertIn(0x1b90c, self.cpu.instruction_words[start:])

    def test_stream_configuration_and_live_dm_queue_coexist(self):
        self.runtime.send_dm(0x4e7, REQUEST)
        before = self.queue(), self.words(0xa000, 3), [self.descriptor(i) for i in range(3)]
        self.runtime.configure_stream(1, 1)
        self.runtime.configure_stream(2, 1)
        self.assertEqual((self.queue(), self.words(0xa000, 3), [self.descriptor(i) for i in range(3)]), before)
        self.runtime.dispatch_dm()
        self.assertEqual((self.cpu.read(0xe99d), self.cpu.read(0xe2c7)), (1, 0x8000))
        self.assertEqual(self.queue(), [])
        self.assertEqual(self.cpu.read(0xe8f6), 2)
        self.assert_no_ready_or_confirmation()

    def test_dispatch_executes_dequeue_registration_and_native_free_without_cfm_or_ready(self):
        self.runtime.send_dm(0x4e7, REQUEST)
        start, steps = len(self.cpu.instruction_words), self.cpu.steps
        result = self.runtime.dispatch_dm()
        trace = self.cpu.instruction_words[start:]
        path = (0x326a2, 0x1a03b, 0x19fdd, 0x326d4, 0x327d4, 0x330d0, 0x1480d)
        positions = [trace.index(pc) for pc in path]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(self.queue(), [])
        self.assertEqual(self.cpu.read(0xdd92), 0x10)
        self.assertEqual(self.cpu.read(0xe8f6), 2)
        self.assertEqual(self.descriptor(0), (4, 8, 0xa01f, 0xa000, 0, 1, 0))
        self.assertIn(0xa000, self.free_list(0))
        self.assertEqual(self.cpu.read(0xe258), 0xa080)
        self.assertNotIn(0xa080, self.free_list(1))
        self.assertEqual(self.descriptor(1), (8, 8, 0xa0bf, 0xa088, 1, 1, 0))
        self.assertEqual(self.words(0xa080, 5), (0, 4, 0xa000, 0, 1))
        self.assertIs(result["dispatched"], True)
        self.assertEqual(result["nativeInstructions"], self.cpu.steps - steps)
        self.assertEqual(result["initializationState"], 2)
        self.assertEqual(self.cpu.frame_stack, [])
        self.assert_no_ready_or_confirmation()

    def test_empty_dispatch_is_a_nonexecuting_noop_before_and_after_use(self):
        for used in (False, True):
            with self.subTest(used=used):
                if used:
                    self.runtime.send_dm(0x4e7, REQUEST)
                    self.runtime.dispatch_dm()
                before, trace = self.runtime.snapshot(), list(self.cpu.instruction_words)
                self.assertEqual(self.runtime.dispatch_dm(), {"dispatched": False, "nativeInstructions": 0})
                self.assertEqual(self.runtime.snapshot(), before)
                self.assertEqual(self.cpu.instruction_words, trace)

    def test_repeated_sends_are_fifo_with_separately_owned_immutable_native_copies(self):
        for index in range(3):
            self.runtime.send_dm(0x4e7, (0x0300, 0, 0x0400 + index))
        self.assertEqual(self.queue(), [
            (0xa080, (0xa088, 4, 0xa000, 0, 1)),
            (0xa088, (0xa090, 4, 0xa004, 0, 2)),
            (0xa090, (0, 4, 0xa008, 0, 3)),
        ])
        for index in range(3):
            self.assertEqual(self.words(0xa000 + index * 4, 3), (0x0300, 0x0010, 0x0400 + index))
            self.assertNotIn(0xa000 + index * 4, self.free_list(0))
            self.assertNotIn(0xa080 + index * 8, self.free_list(1))
        self.assertEqual(self.words(0x93e7, 3), (0x0300, 0, 0x0402))
        for index in range(3):
            self.runtime.dispatch_dm()
            self.assertEqual(self.cpu.read(0xe89a), (0xa088, 0xa090, 0)[index])
            self.assertEqual(self.descriptor(0)[4:7], (2 - index, 3, 0))
            self.assertEqual(self.descriptor(1)[4:7], (max(1, 3 - index), 3, 0))
            self.assertEqual(self.cpu.read(0xe258), 0xa080)
            self.assertIn(0xa000 + index * 4, self.free_list(0))
            self.assertEqual(len(self.queue()), 2 - index)
        self.assertEqual(self.free_list(0), set(range(0xa000, 0xa020, 4)))
        self.assertEqual(self.free_list(1), set(range(0xa088, 0xa0c0, 8)))
        self.assert_no_ready_or_confirmation()

    def test_cached_packet_and_freed_payload_reuse_preserve_new_bytes_and_serials(self):
        for serial in range(1, 13):
            with self.subTest(serial=serial):
                flags = 0x0400 + serial
                self.runtime.send_dm(0x4e7, (0x0300, 0, flags))
                self.assertEqual(self.queue(), [(0xa080, (0, 4, 0xa000, 0, serial))])
                self.assertEqual(self.words(0xa000, 3), (0x0300, 0x0010, flags))
                self.assertEqual(self.cpu.read(0xe258), 0)
                self.assertEqual(self.words(0xdd58, 2), (0, serial + 1))
                self.runtime.dispatch_dm()
                self.assertEqual(self.queue(), [])
                self.assertEqual(self.cpu.read(0xe258), 0xa080)
                self.assertEqual(self.descriptor(0)[3:7], (0xa000, 0, 1, 0))
                self.assertEqual(self.descriptor(1)[3:7], (0xa088, 1, 1, 0))
        self.assert_no_ready_or_confirmation()

    def test_cache_reuse_while_another_packet_is_queued_preserves_fifo_and_ownership(self):
        self.runtime.send_dm(0x4e7, REQUEST)
        self.runtime.send_dm(0x4e7, (0x0300, 0, 0x1234))
        self.runtime.dispatch_dm()
        self.runtime.send_dm(0x4e7, (0x0300, 0, 0xbeef))
        self.assertEqual(self.queue(), [
            (0xa088, (0xa080, 4, 0xa004, 0, 2)),
            (0xa080, (0, 4, 0xa000, 0, 3)),
        ])
        self.assertEqual(self.words(0xa004, 3), (0x0300, 0x0010, 0x1234))
        self.assertEqual(self.words(0xa000, 3), (0x0300, 0x0010, 0xbeef))
        self.assertEqual(self.descriptor(0)[4:7], (2, 2, 0))
        self.assertEqual(self.descriptor(1)[4:7], (2, 2, 0))
        self.runtime.dispatch_dm()
        self.assertEqual(self.queue(), [(0xa080, (0, 4, 0xa000, 0, 3))])
        self.assertEqual(self.cpu.read(0xe258), 0xa088)
        self.assertIn(0xa004, self.free_list(0))
        self.assertNotIn(0xa000, self.free_list(0))
        self.runtime.dispatch_dm()
        self.assertEqual(self.queue(), [])
        self.assertEqual(self.cpu.read(0xe258), 0xa088)
        self.assertIn(0xa080, self.free_list(1))
        self.assertNotIn(0xa088, self.free_list(1))

    def test_exhaustion_spills_to_larger_pools_then_stops_at_bounded_source_failure(self):
        expected = []
        for index in range(12):
            payload = 0xa000 + 4 * index if index < 8 else 0xa100 + 32 * (index - 8)
            packet = 0xa080 + 8 * index if index < 8 else payload + 16
            if expected:
                previous, words = expected[-1]
                expected[-1] = (previous, (packet, *words[1:]))
            expected.append((packet, (0, 4, payload, 0, index + 1)))
            self.runtime.send_dm(0x4e7, (0x0300, 0, 0x0400 + index))
            self.assertEqual(self.queue(), expected)
            self.assertEqual(self.words(payload, 3), (0x0300, 0x0010, 0x0400 + index))
        self.assertEqual([self.descriptor(i)[3:7] for i in range(3)],
                         [(0, 8, 8, 4), (0, 8, 8, 8), (0, 8, 8, 0)])
        before, steps = deepcopy(self.runtime.requests), self.cpu.steps
        with self.assertRaises(NativeExecutionError) as caught:
            self.runtime.send_dm(0x4e7, REQUEST)
        self.assertEqual((caught.exception.kind, caught.exception.address), ("uninitialized-data", 0xe196))
        self.assertEqual(self.cpu.pc, 0x155c4)
        self.assertLess(self.cpu.steps - steps, 20000)
        self.assertIn(0x155bb, self.cpu.instruction_words)
        self.assertEqual(self.queue(), expected)
        self.assertEqual(self.runtime.requests, before)
        self.assertEqual([self.descriptor(i)[3:7] for i in range(3)],
                         [(0, 8, 8, 5), (0, 8, 8, 9), (0, 8, 8, 1)])
        self.assertEqual(len(self.cpu.snapshot()["compilerCopyEvents"]), 12)
        self.assertEqual(self.cpu.read(0xe8f6), 0)
        self.assert_no_ready_or_confirmation()

    def test_logical_pointer_type_bounds_and_span_reject_before_any_mutation(self):
        class IntSubclass(int):
            pass

        before = self.runtime.snapshot()
        invalid = (None, True, False, 1.0, "1255", [], {}, IntSubclass(0x4e7),
                   -1, 0, 0x100, 0x500, 0xffff, 0x10000)
        for pointer in invalid:
            with self.subTest(pointer=pointer), self.assertRaises(ValueError):
                self.runtime.send_dm(pointer, REQUEST)
            self.assertEqual(self.runtime.snapshot(), before)
        for pointer in (0x4fe, 0x4ff):
            with self.subTest(span_pointer=pointer), self.assertRaises(ValueError):
                self.runtime.send_dm(pointer, REQUEST)
            self.assertEqual(self.runtime.snapshot(), before)
        self.assertEqual(self.cpu.instruction_words, [])

    def test_both_logical_stack_span_endpoints_execute_real_copy(self):
        for pointer, native in ((0x101, 0x9001), (0x4fd, 0x93fd)):
            with self.subTest(pointer=hex(pointer)):
                self.runtime.send_dm(pointer, REQUEST)
                self.assertEqual(self.words(native - 1, 4), (3, 0x0300, 0, 0x0400))
                self.assertEqual(self.words(0xa000, 3), (0x0300, 0x0010, 0x0400))
                self.assertEqual(self.cpu.snapshot()["compilerCopyEvents"][-1]["sourceWord"], native)
                self.runtime.dispatch_dm()

    def test_words_require_exact_immutable_tuple_and_exact_uint16_elements(self):
        class IntSubclass(int):
            pass

        class TupleSubclass(tuple):
            pass

        invalid = (None, True, 3, "abc", b"abc", bytearray(b"abc"), list(REQUEST), {},
                   iter(REQUEST), TupleSubclass(REQUEST), (), tuple(range(20)))
        invalid += tuple((0x0300, value, 0x0400) for value in
                         (None, True, False, -1, 65536, 1.0, "1", [], {}, IntSubclass(0)))
        before = self.runtime.snapshot()
        for words in invalid:
            with self.subTest(type=type(words).__name__, words=repr(words)), self.assertRaises(ValueError):
                self.runtime.send_dm(0x4e7, words)
            self.assertEqual(self.runtime.snapshot(), before)
        self.assertEqual(self.cpu.instruction_words, [])

    def test_stream_options_reject_bad_key_and_value_types_without_executing(self):
        class IntSubclass(int):
            pass

        before = self.runtime.snapshot()
        invalid = (None, True, False, -1, 65536, 1.0, "1", [], {}, IntSubclass(1))
        cases = [(key, 1) for key in (*invalid, 0, 4)] + [(1, value) for value in invalid]
        for key, value in cases:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.runtime.configure_stream(key, value)
            self.assertEqual(self.runtime.snapshot(), before)
        self.assertEqual(self.cpu.instruction_words, [])

    def test_constructor_refuses_missing_copy_contract_unvalidated_contracts_and_unknown_options(self):
        class UnvalidatedSubclass(CompilerBlockCopyContract):
            def __init__(self):
                pass

        with self.assertRaises(TypeError):
            NativeControllerRuntime(self.code, self.data)
        for contract in (None, True, False, {}, object(), CompilerBlockCopyContract, UnvalidatedSubclass()):
            with self.subTest(contract=type(contract).__name__), self.assertRaises(ValueError):
                NativeControllerRuntime(self.code, self.data, block_copy_contract=contract)
        with self.assertRaises(TypeError):
            NativeControllerRuntime(self.code, self.data, block_copy_contract=self.copy_contract,
                                    native_pool_fixture=True)

    def test_snapshot_and_returned_request_are_detached_at_every_nested_boundary(self):
        result = self.runtime.send_dm(0x4e7, REQUEST)
        before = self.runtime.snapshot()
        detached = self.runtime.snapshot()
        result["voidABIRegisters"]["AL"] = 99
        result["words"] = (0xffff,)
        detached["requests"][0]["voidABIRegisters"]["AH"] = 99
        detached["requests"].clear()
        detached["cpu"]["ramWords"][0xa080] = 0xffff
        detached["cpu"]["fixture"]["ramWords"][0xe89a] = 0xffff
        detached["cpu"]["fixture"]["ramRanges"].clear()
        detached["cpu"]["registers"]["AL"] = 99
        detached["cpu"]["compilerCopyEvents"][0]["words"] = 99
        detached["cpu"]["blockCopyContract"]["memberSHA256"].clear()
        detached["cpu"]["hostWriteFixtures"]["words"].clear()
        detached["cpu"]["constantAliases"].clear()
        self.assertEqual(self.runtime.snapshot(), before)
        self.assertEqual(self.queue(), [(0xa080, (0, 4, 0xa000, 0, 1))])
        self.assertEqual(self.words(0xa000, 3), (0x0300, 0x0010, 0x0400))

    def test_runtime_detaches_caller_word_maps_before_execution(self):
        code_words, data_words = dict(self.code.words), dict(self.data.words)
        runtime = NativeControllerRuntime(replace(self.code, words=code_words),
            replace(self.data, words=data_words), block_copy_contract=self.copy_contract)
        code_words[0x4f467] = 0
        data_words[0x5476] = 0
        runtime.send_dm(0x4e7, REQUEST)
        runtime.dispatch_dm()
        self.assertEqual(runtime.cpu.read(0xe8f6), 2)
        self.assertEqual(runtime.code.read(0x4f467), 0xfe0b)
        self.assertEqual(runtime.data.read(0x5476), 3)

    def test_source_artifact_files_and_decoded_tables_are_unchanged(self):
        files = [(path.read_bytes(), path.stat().st_mtime_ns) for path in CORPUS]
        code, data = dict(self.code.words), dict(self.data.words)
        self.runtime.configure_stream(1, 1)
        self.runtime.configure_stream(2, 1)
        self.runtime.send_dm(0x4e7, REQUEST)
        self.runtime.dispatch_dm()
        self.assertEqual(dict(self.code.words), code)
        self.assertEqual(dict(self.data.words), data)
        self.assertEqual([(path.read_bytes(), path.stat().st_mtime_ns) for path in CORPUS], files)


if __name__ == "__main__":
    unittest.main()
