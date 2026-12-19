"""Independent synthetic BC2 contract tests, not hardware or boot evidence."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

from inspect_native_stack import NativeTable
from native_copy_contract import CompilerBlockCopyContract
from native_controller_runtime import NativeControllerRuntime, _ControllerCPU
from native_xap_execution import ConstantAlias, NativeExecutionError, NativeXAPModel
from vm_isa_model import UnsupportedInstruction


ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / ".local/vm-full-frame-research/csr-gcc-3.3.3-xap-patch.tar.gz"
ARCHIVE_HASH = "536afd448980e0b873302f9b7bfb303ec6d756d6cd686d20eaf5f6274d910492"
MEMBER_HASHES = {
    "xap.c": "0738999a2704e0a30742e619469b06c5d1d5224519115e2d86dc3acc9c34d8ca",
    "xap.md": "b7a5f97998c046fe53ffd68244ded317dcc465724775bd22357fa23720a6ac09",
}
ENTRY = 0x123400
SOURCE = 0x1000
DESTINATION = 0x4000
PROVENANCE = "independent literal-opcode synthetic BC2 fixture; no hardware evidence"


def native_table(kind, words):
    records = b"".join(address.to_bytes(4, "big") + word.to_bytes(2, "big")
                       for address, word in sorted(words.items()))
    return NativeTable(kind, 0, dict(words), hashlib.sha256(records).hexdigest())


def model(words=(0xfd09,), *, entry=ENTRY, **kwargs):
    code = native_table("code", dict(enumerate(words, entry)))
    return NativeXAPModel(code, entry=entry, fixture_provenance=PROVENANCE, **kwargs)


def state(cpu):
    snapshot = cpu.snapshot()
    keys = ("pcWord", "modeledInstructions", "registers", "flags", "flagControl",
            "ramWords", "unknownRegisters", "unknownFlags", "compilerCopyEvents",
            "lastInstruction", "fixture", "hostWriteFixtures", "framesLowered")
    return {key: snapshot[key] for key in keys}, dict(cpu.reg), dict(cpu.flags)


class NativeInstructionSnapshotTests(unittest.TestCase):
    def test_local_steps_match_checked_execution_including_frames_and_faults(self):
        # Immediate arithmetic, stack store/load, call, frame and return, then
        # a divide by zero. Keep the unoptimized device path as the oracle.
        words = (0x4214, 0x0027, 0x0013, 0x0130, 0x029c, 0x03e0, 0xfd0b, 0xfd0f, 0x0094)
        code = native_table("code", dict(enumerate(words, ENTRY)))
        def make_cpu():
            cpu = _ControllerCPU(code, entry=ENTRY, fixture_provenance=PROVENANCE,
                ram_ranges=((0x8400, 0x8c00),), registers={"Y": 0x8800},
                compiler_frame_contract=True)
            cpu.stack_lower_bound, cpu.stack_upper_bound = 0x8400, 0x8c00
            return cpu
        checked, local = make_cpu(), make_cpu()
        with patch.object(checked, "_local_instruction", return_value=False):
            for _ in range(8):
                self.assertTrue(local._local_instruction())
                self.assertEqual(local.step(), checked.step())
                self.assertEqual(state(local), state(checked))
                self.assertEqual(local.frame_stack, checked.frame_stack)
                self.assertEqual(local.instruction_words, checked.instruction_words)
            self.assertEqual(local.read(0x8800), 0x42)
            for cpu in (checked, local):
                with self.assertRaisesRegex(UnsupportedInstruction, "division by zero"):
                    cpu.step()
                self.assertEqual(cpu.pc, ENTRY + 8)
                self.assertEqual(cpu.steps, 8)
            self.assertEqual(local.snapshot(), checked.snapshot())

    def test_device_stack_boundary_and_special_registers_use_checked_step(self):
        for word, y in ((0x0013, 0x83ff), (0x0027, 0x8c00), (0x0013, 0xf810),
                        (0x0005, 0x8800), (0x000e, 0x8800), (0xfd09, 0x8800)):
            with self.subTest(word=word, y=y):
                cpu = _ControllerCPU(native_table("code", {ENTRY: word}), entry=ENTRY,
                    fixture_provenance=PROVENANCE, registers={"Y": y})
                self.assertFalse(cpu._local_instruction())

    def test_idle_controller_sram_still_checks_bounds_and_reads_live_words(self):
        addresses = (0xabe0, 0xe17b, 0xe89a)
        cpu = _ControllerCPU(native_table("code", {ENTRY: 0}), entry=ENTRY,
                             fixture_provenance=PROVENANCE,
                             ram_ranges=tuple((a, a + 2) for a in addresses))
        for address in addresses:
            with self.assertRaisesRegex(NativeExecutionError, "uninitialized-data"):
                cpu.read(address)
            with self.assertRaisesRegex(NativeExecutionError, "undeclared-data"):
                cpu.read(address + 2)
            for value in (0x1234, 0xbeef):
                cpu.write(address, value)
                self.assertEqual(cpu.read(address), value)
                cpu._executing = True
                try:
                    self.assertEqual(cpu.read(address), value)
                finally:
                    cpu._executing = False

    def test_repeated_pool_preflight_rechecks_interior_links_and_ownership(self):
        descriptor, base = 0xabe0, 0xabe8
        words = (4, 4, base + 15, base + 4, 1)
        ram = {0xe17b: 1, 0xe17c: base, 0xe17d: descriptor,
               base + 4: base + 8, base + 8: base + 12, base + 12: 0}
        ram.update({descriptor + n: word for n, word in enumerate(words)})
        runtime = object.__new__(NativeControllerRuntime)
        runtime.cpu = _ControllerCPU(native_table("code", {ENTRY: 0}), entry=ENTRY,
            fixture_provenance=PROVENANCE, ram=ram,
            ram_ranges=((0xe17b, 0xe17e), (descriptor, base + 16)))
        runtime._pool_base, runtime._pool_descriptor_base = base, descriptor
        runtime._pool_layout, runtime._pool_counts = ((4, base),), (4,)
        runtime._pool_checks = {}
        check = runtime.live_pool_allocation_words
        self.assertEqual(check(base), 4)
        self.assertEqual(check(base), 4)
        with self.assertRaisesRegex(ValueError, "consistent live"):
            check(base + 8)
        for address, value, reason in ((base + 8, base + 4, "malformed"),
                                       (descriptor + 4, 0, "consistent live"),
                                       (descriptor + 2, base + 14, "descriptor differs")):
            runtime.cpu.write(address, value)
            with self.assertRaisesRegex(ValueError, reason):
                check(base)
            runtime.cpu.write(address, ram[address])
            self.assertEqual(check(base), 4)
        # A different valid chain of the same length changes which word is live.
        runtime.cpu.write(base + 4, base)
        runtime.cpu.write(base, base + 12)
        self.assertEqual(check(base + 8), 4)
        with self.assertRaisesRegex(ValueError, "consistent live"):
            check(base)
        del runtime.cpu._ram[base + 12]
        with self.assertRaisesRegex(NativeExecutionError, "uninitialized-data"):
            check(base + 8)

    def test_snapshot_retains_last_successful_instruction_after_fault(self):
        cpu = model((0,))  # NOP followed by unmapped code
        self.assertIsNone(cpu.snapshot()["lastInstruction"])
        with patch("native_xap_execution.asdict", side_effect=AssertionError):
            cpu.step()
        report = cpu.snapshot()["lastInstruction"]
        self.assertEqual((report["start"], report["mnemonic"], report["words"]), (ENTRY, "nop", (0,)))
        report["mnemonic"] = "changed"
        with self.assertRaisesRegex(ValueError, "outside code"):
            cpu.step()
        self.assertEqual(cpu.snapshot()["lastInstruction"]["mnemonic"], "nop")


class NativeBlockCopyValidationTests(unittest.TestCase):
    def test_source_hash_rejects_unpinned_input_without_local_archive(self):
        for raw in (b"", b"not a GCC archive", bytes(61238), b"\x1f\x8b\x08\x00",
                    b"x" * ((2 << 20) + 1)):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(ValueError, "pinned original GCC archive"):
                CompilerBlockCopyContract(raw)

    def test_source_archive_requires_exact_bytes_type(self):
        class BytesSubclass(bytes):
            pass

        for raw in (None, True, 1, "archive", [], {}, bytearray(b"archive"),
                    memoryview(b"archive"), BytesSubclass(b"archive")):
            with self.subTest(type=type(raw).__name__), self.assertRaises(ValueError):
                CompilerBlockCopyContract(raw)

    def test_synthetic_gzip_with_plausible_members_cannot_replace_pinned_source(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for filename in ("xap.c", "xap.md"):
                content = b"bc2 RAH RXL RAL\n"
                member = tarfile.TarInfo("csr-gcc-3.3.3-31-xap-patch/gcc/gcc/config/xap/" + filename)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        with self.assertRaisesRegex(ValueError, "pinned original GCC archive"):
            CompilerBlockCopyContract(output.getvalue())

    def test_bc2_remains_unsupported_without_explicit_contract(self):
        cpu = model(registers={"X": SOURCE, "AH": DESTINATION, "AL": 1},
                    ram_ranges=((SOURCE, SOURCE + 1), (DESTINATION, DESTINATION + 1)),
                    ram={SOURCE: 0xbeef, DESTINATION: 0xaaaa})
        before = state(cpu)
        with self.assertRaisesRegex(UnsupportedInstruction, "unsupported bc2"):
            cpu.step()
        self.assertEqual(state(cpu), before)
        self.assertIsNone(cpu.snapshot()["blockCopyContract"])

    def test_duck_typed_and_subclass_contracts_are_not_accepted(self):
        class UnvalidatedSubclass(CompilerBlockCopyContract):
            def __init__(self):
                pass

        for contract in (True, False, 1, {}, object(), CompilerBlockCopyContract,
                         UnvalidatedSubclass()):
            with self.subTest(type=type(contract).__name__), self.assertRaisesRegex(ValueError, "validated original"):
                model(block_copy_contract=contract)

    def test_register_fixtures_reject_negative_overflow_and_noninteger_values(self):
        for name in ("AL", "AH", "X"):
            for value in (-1, 65536, True, False, 1.0, "1", None, [], {}):
                with self.subTest(register=name, value=value), self.assertRaises(ValueError):
                    model(registers={name: value})


class NativeBlockCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.is_file():
            raise unittest.SkipTest("requires the optional local pinned original GCC archive")
        cls.raw_archive = ARCHIVE.read_bytes()
        cls.contract = CompilerBlockCopyContract(cls.raw_archive)

    def copy_model(self, count=3, *, source=SOURCE, destination=DESTINATION,
                   words=(0xfd09,), **kwargs):
        defaults = {
            "ram_ranges": ((SOURCE - 1, SOURCE + 8), (DESTINATION - 1, DESTINATION + 8)),
            "ram": {SOURCE - 1: 0x5555, SOURCE: 0, SOURCE + 1: 0xffff,
                    SOURCE + 2: 0x8001, SOURCE + 3: 0x1234,
                    DESTINATION - 1: 0xaaaa, DESTINATION + 1: 0x7777,
                    DESTINATION + 3: 0x8888},
            "registers": {"X": source, "AH": destination, "AL": count, "XH": 0x56, "Y": 0x7000},
            "block_copy_contract": self.contract,
        }
        defaults.update(kwargs)
        return model(words, **defaults)

    def assert_atomic_fault(self, cpu, pattern=None):
        before = state(cpu)
        with self.assertRaisesRegex(ValueError, pattern or "."):
            cpu.step()
        self.assertEqual(state(cpu), before)
        stopped = cpu.snapshot()
        self.assertEqual(stopped["stop"]["kind"], "fault")
        self.assertIsNotNone(stopped["fault"])
        self.assertFalse(stopped["canResume"])
        self.assertEqual(cpu.run(max_steps=10), stopped)
        with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
            cpu.step()
        self.assertEqual(state(cpu), before)

    def test_source_archive_and_members_match_independent_literal_hashes(self):
        self.assertEqual(hashlib.sha256(self.raw_archive).hexdigest(), ARCHIVE_HASH)
        with tarfile.open(fileobj=io.BytesIO(self.raw_archive), mode="r:gz") as archive:
            for filename, expected in MEMBER_HASHES.items():
                name = "csr-gcc-3.3.3-31-xap-patch/gcc/gcc/config/xap/" + filename
                with self.subTest(member=filename):
                    self.assertEqual(hashlib.sha256(archive.extractfile(name).read()).hexdigest(), expected)

    def test_single_byte_source_mutation_and_truncation_are_rejected(self):
        for offset in (0, len(self.raw_archive) // 2, len(self.raw_archive) - 1):
            mutated = bytearray(self.raw_archive)
            mutated[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "pinned original"):
                CompilerBlockCopyContract(bytes(mutated))
        for raw in (self.raw_archive[:-1], self.raw_archive + b"\0"):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                CompilerBlockCopyContract(raw)

    def test_report_states_compiler_data_effect_not_native_opcode_verification(self):
        report = self.contract.to_report()
        self.assertEqual(report["archiveSHA256"], ARCHIVE_HASH)
        self.assertEqual(report["memberSHA256"], MEMBER_HASHES)
        self.assertEqual((report["sourceRegister"], report["destinationRegister"], report["countRegister"]),
                         ("X", "AH", "AL"))
        self.assertEqual(report["definedALAfter"], 0)
        self.assertEqual(set(report["unknownRegistersAfter"]), {"AH", "X"})
        self.assertEqual(set(report["unknownFlagsAfter"]), {"C", "N", "S", "Z"})
        self.assertEqual(report["maximumWords"], 4096)
        for key in ("nativeOpcodeSemanticsVerified", "zeroCountSupported", "overlapSupported"):
            self.assertIs(report[key], False)
        self.assertIn("Compiler", report["scope"])
        report["memberSHA256"].clear()
        report["unknownRegistersAfter"].clear()
        self.assertEqual(self.contract.to_report()["memberSHA256"], MEMBER_HASHES)
        self.assertEqual(set(self.contract.to_report()["unknownRegistersAfter"]), {"AH", "X"})

    def test_literal_fd09_exact_effect_preserves_source_other_memory_and_known_registers(self):
        cpu = self.copy_model()
        initial = dict(cpu.memory)
        expected = dict(initial)
        expected.update({DESTINATION: 0, DESTINATION + 1: 0xffff, DESTINATION + 2: 0x8001})
        cpu.flag_control = 0xb0
        item = cpu.step()
        result = cpu.snapshot()
        self.assertEqual((item.mnemonic, item.words), ("bc2", (0xfd09,)))
        self.assertEqual((cpu.pc, cpu.steps), (ENTRY + 1, 1))
        self.assertEqual(dict(cpu.memory), expected)
        self.assertEqual([cpu.read(SOURCE + index) for index in range(3)], [0, 0xffff, 0x8001])
        self.assertEqual(result["registers"], {"AH": None, "AL": 0, "X": None, "XH": 0x56, "Y": 0x7000})
        self.assertEqual(result["flags"], {"C": None, "S": None, "N": None, "Z": None})
        self.assertEqual(result["unknownRegisters"], ["AH", "X"])
        self.assertEqual(set(result["unknownFlags"]), {"C", "S", "N", "Z"})
        self.assertEqual(result["flagControl"], 0xb0)
        self.assertEqual(result["fixture"]["ramWords"], initial)
        self.assertEqual(result["hostWriteFixtures"]["words"], {})
        event, = result["compilerCopyEvents"]
        self.assertEqual({key: event[key] for key in ("word", "sourceWord", "destinationWord", "words")},
                         {"word": ENTRY, "sourceWord": SOURCE, "destinationWord": DESTINATION, "words": 3})
        self.assertIn("not verified", event["scope"])
        for key in ("completeBoot", "hardwareAccess", "nativeOpcodeABIVerified", "fullCompatibilityVerified",
                    "constantMappingVerified", "hleServices"):
            self.assertIs(result[key], False)
        self.assertIs(result["code"]["sourceHashIndependentlyVerified"], False)
        self.assertIs(result["blockCopyContract"]["nativeOpcodeSemanticsVerified"], False)
        json.dumps(result, allow_nan=False)
        result["ramWords"][SOURCE] = 7
        result["compilerCopyEvents"][0]["words"] = 99
        result["unknownRegisters"].clear()
        result["blockCopyContract"]["unknownRegistersAfter"].clear()
        self.assertEqual(cpu.read(SOURCE), 0)
        self.assertEqual(cpu.snapshot()["compilerCopyEvents"][0]["words"], 3)
        self.assertEqual(cpu.snapshot()["unknownRegisters"], ["AH", "X"])
        self.assertEqual(set(cpu.snapshot()["blockCopyContract"]["unknownRegistersAfter"]), {"AH", "X"})

    def test_every_count_from_one_through_4096_has_exact_nonoverlapping_copy_effect(self):
        for count in range(1, 4097):
            with self.subTest(count=count):
                values = [(index * 4051 + count) & 0xffff for index in range(count)]
                initial = dict(enumerate(values, SOURCE))
                initial.update({SOURCE - 1: 0x1357, SOURCE + count: 0x2468,
                                DESTINATION - 1: 0xaaaa, DESTINATION + count: 0xbbbb})
                cpu = self.copy_model(count, ram=initial,
                    ram_ranges=((SOURCE - 1, SOURCE + count + 1),
                                (DESTINATION - 1, DESTINATION + count + 1)))
                cpu.step()
                expected = dict(initial)
                expected.update(dict(enumerate(values, DESTINATION)))
                self.assertEqual(dict(cpu.memory), expected)
                self.assertEqual(cpu.reg["AL"], 0)
                self.assertEqual((cpu.pc, cpu.steps), (ENTRY + 1, 1))

    def test_zero_and_oversized_counts_fail_without_mutation(self):
        for count in (0, 4097, 8192, 65535):
            with self.subTest(count=count):
                self.assert_atomic_fault(self.copy_model(count), "positive bounded count")

    def test_mutated_live_copy_inputs_still_require_exact_uint16_values(self):
        class IntSubclass(int):
            pass

        for register, label in (("AL", "count"), ("X", "source"), ("AH", "destination")):
            for invalid in (-1, 65536, True, False, 1.0, "1", None, [], {}, IntSubclass(1)):
                with self.subTest(register=register, value=invalid, type=type(invalid).__name__):
                    cpu = self.copy_model()
                    cpu.reg[register] = invalid
                    self.assert_atomic_fault(cpu, "BC2 " + label)

    def test_equal_and_partially_overlapping_spans_are_not_memmove(self):
        for source, destination in ((0x100, 0x100), (0x100, 0x101), (0x101, 0x100)):
            cpu = self.copy_model(3, source=source, destination=destination,
                ram_ranges=((0x100, 0x108),), ram={address: address for address in range(0x100, 0x108)})
            with self.subTest(source=source, destination=destination):
                self.assert_atomic_fault(cpu, "overlapping")

    def test_adjacent_spans_in_both_directions_are_nonoverlapping(self):
        for source, destination in ((0x100, 0x103), (0x103, 0x100)):
            with self.subTest(source=source):
                initial = {address: 0x9000 + address for address in range(0x100, 0x106)}
                cpu = self.copy_model(source=source, destination=destination,
                    ram_ranges=((0x100, 0x106),), ram=initial)
                cpu.step()
                expected = dict(initial)
                expected.update({destination + index: initial[source + index] for index in range(3)})
                self.assertEqual(dict(cpu.memory), expected)

    def test_uninitialized_source_at_each_offset_is_atomic(self):
        for missing in range(3):
            cpu = self.copy_model()
            ram = dict(cpu.memory)
            del ram[SOURCE + missing]
            cpu = self.copy_model(ram=ram)
            with self.subTest(offset=missing):
                self.assert_atomic_fault(cpu, "uninitialized-data")

    def test_source_declaration_holes_are_not_zero_filled(self):
        for missing in range(3):
            source_ranges = tuple((SOURCE + index, SOURCE + index + 1) for index in range(3) if index != missing)
            ram = {SOURCE + index: index for index in range(3) if index != missing}
            cpu = self.copy_model(ram_ranges=source_ranges + ((DESTINATION, DESTINATION + 3),), ram=ram)
            with self.subTest(offset=missing):
                self.assert_atomic_fault(cpu, "undeclared-data")

    def test_destination_declaration_holes_are_atomic_even_after_valid_prefix(self):
        for missing in range(3):
            destinations = tuple((DESTINATION + index, DESTINATION + index + 1)
                                 for index in range(3) if index != missing)
            cpu = self.copy_model(ram_ranges=((SOURCE, SOURCE + 3),) + destinations,
                ram={SOURCE: 7, SOURCE + 1: 8, SOURCE + 2: 9})
            with self.subTest(offset=missing):
                self.assert_atomic_fault(cpu, "complete writable declared RAM span")

    def test_adjacent_ram_declarations_cover_a_writable_span(self):
        cpu = self.copy_model(ram_ranges=((SOURCE, SOURCE + 3), (DESTINATION, DESTINATION + 1),
                                        (DESTINATION + 1, DESTINATION + 3)),
                              ram={SOURCE: 1, SOURCE + 1: 2, SOURCE + 2: 3})
        cpu.step()
        self.assertEqual([cpu.read(DESTINATION + offset) for offset in range(3)], [1, 2, 3])

    def test_readonly_constant_alias_is_a_valid_source_but_is_unchanged(self):
        original = {0x6000: 0, 0x6001: 0xffff, 0x6002: 0x8001}
        constants = native_table("constant", original)
        alias = ConstantAlias(0x6000, SOURCE, 3, PROVENANCE)
        cpu = self.copy_model(constants=constants, constant_aliases=(alias,),
            ram_ranges=((DESTINATION, DESTINATION + 3),), ram={DESTINATION + 1: 0xaaaa})
        cpu.step()
        self.assertEqual(dict(cpu.memory), {DESTINATION: 0, DESTINATION + 1: 0xffff, DESTINATION + 2: 0x8001})
        self.assertEqual(constants.words, original)
        self.assertEqual([cpu.read(SOURCE + index) for index in range(3)], [0, 0xffff, 0x8001])
        self.assertFalse(cpu.snapshot()["constantMappingVerified"])

    def test_sparse_constant_alias_source_faults_before_any_destination_write(self):
        cpu = self.copy_model(constants=native_table("constant", {0x6000: 1, 0x6002: 3}),
            constant_aliases=(ConstantAlias(0x6000, SOURCE, 3, PROVENANCE),),
            ram_ranges=((DESTINATION, DESTINATION + 3),), ram={DESTINATION: 0xaaaa})
        self.assert_atomic_fault(cpu, "missing-constant")

    def test_constant_alias_anywhere_in_destination_is_rejected_atomically(self):
        for offset in range(3):
            writable = tuple((DESTINATION + index, DESTINATION + index + 1) for index in range(3) if index != offset)
            cpu = self.copy_model(constants=native_table("constant", {0x6000: 0xbeef}),
                constant_aliases=(ConstantAlias(0x6000, DESTINATION + offset, 1, PROVENANCE),),
                ram_ranges=((SOURCE, SOURCE + 3),) + writable,
                ram={SOURCE: 1, SOURCE + 1: 2, SOURCE + 2: 3})
            with self.subTest(offset=offset):
                self.assert_atomic_fault(cpu, "complete writable declared RAM span")

    def test_unmapped_constant_artifact_is_not_implicitly_a_source(self):
        cpu = self.copy_model(source=0x6000, constants=native_table("constant", {0x6000: 7}),
            ram_ranges=((DESTINATION, DESTINATION + 3),), ram={})
        self.assert_atomic_fault(cpu, "undeclared-data")

    def test_reserved_register_mmio_and_wrapping_spans_are_rejected(self):
        for address, count in ((0xefff, 2), (0xf000, 1), (0xf9dd, 1), (0xffe0, 1),
                               (0xffe1, 1), (0xffe2, 1), (0xffe3, 1), (0xffe4, 1),
                               (0xffff, 1), (0xfffe, 3), (0xffff, 2)):
            for role in ("source", "destination"):
                with self.subTest(role=role, address=address, count=count):
                    self.assert_atomic_fault(self.copy_model(count, **{role: address}), "wrap or enter registers/MMIO")

    def test_zero_address_and_last_ordinary_ram_word_are_valid_boundaries(self):
        for source, destination in ((0, 0xefff), (0xefff, 0)):
            with self.subTest(source=source):
                cpu = self.copy_model(1, source=source, destination=destination,
                    ram_ranges=((0, 1), (0xefff, 0xf000)), ram={source: 0xcafe})
                cpu.step()
                self.assertEqual(dict(cpu.memory), {source: 0xcafe, destination: 0xcafe})

    def test_injected_midwrite_fault_restores_existing_words_and_removes_new_words(self):
        cpu = self.copy_model()
        original_write = cpu.write
        writes = []

        def fail_after_write(address, value):
            original_write(address, value)
            writes.append(address)
            if len(writes) == 3:
                raise NativeExecutionError("injected-copy-write", address)

        with patch.object(cpu, "write", side_effect=fail_after_write):
            self.assert_atomic_fault(cpu, "injected-copy-write")
        self.assertEqual(writes, [DESTINATION, DESTINATION + 1, DESTINATION + 2])
        self.assertNotIn(DESTINATION, cpu.memory)
        self.assertNotIn(DESTINATION + 2, cpu.memory)
        self.assertEqual(cpu.memory[DESTINATION + 1], 0x7777)

    def test_fault_after_copy_effect_rolls_back_clobbers_event_pc_and_al(self):
        cpu = self.copy_model()
        original_copy = cpu._compiler_block_copy

        def fail_after_effect(item):
            original_copy(item)
            raise NativeExecutionError("injected-after-copy-effect", item.start, "program")

        with patch.object(cpu, "_compiler_block_copy", side_effect=fail_after_effect):
            self.assert_atomic_fault(cpu, "injected-after-copy-effect")

    def test_existing_copy_event_and_partial_known_state_survive_later_fault(self):
        # BC2; LD X,#0x1000; LD AH,#0x4000; LD AL,#3; BC2.
        cpu = self.copy_model(words=(0xfd09, 0x1000, 0x0018, 0x4000, 0x0010, 0x0314, 0xfd09))
        for _ in range(4):
            cpu.step()
        self.assertEqual(len(cpu.snapshot()["compilerCopyEvents"]), 1)
        self.assertEqual(cpu.snapshot()["unknownRegisters"], [])
        self.assertEqual(set(cpu.snapshot()["unknownFlags"]), {"C", "S"})
        original_copy = cpu._compiler_block_copy

        def fail_after_effect(item):
            original_copy(item)
            raise UnsupportedInstruction("injected later copy failure")

        with patch.object(cpu, "_compiler_block_copy", side_effect=fail_after_effect):
            self.assert_atomic_fault(cpu, "injected later copy failure")

    def test_copy_event_budget_fault_preserves_all_prior_events_and_memory(self):
        # Each loop is BC2; LD X,#source; LD AH,#destination; LD AL,#1; BRA loop.
        cpu = self.copy_model(1, words=(0xfd09, 0x1000, 0x0018, 0x4000, 0x0010, 0x0114, 0xfae0),
                              max_steps=30000)
        initial = dict(cpu.memory)
        for _ in range(4096 * 5):
            cpu.step()
        self.assertEqual((cpu.pc, cpu.steps), (ENTRY, 4096 * 5))
        self.assertEqual(len(cpu.snapshot()["compilerCopyEvents"]), 4096)
        expected = dict(initial)
        expected[DESTINATION] = initial[SOURCE]
        self.assertEqual(dict(cpu.memory), expected)
        self.assert_atomic_fault(cpu, "event budget")

    def test_other_block_copy_opcode_and_unsigned_bc2_remain_unsupported(self):
        for words in ((0xff09,), (9, 0xfd09)):
            with self.subTest(words=words):
                self.assert_atomic_fault(self.copy_model(words=words), "unsupported|unverified")

    def test_unknown_register_alias_reads_never_expose_stale_register_contents(self):
        cpu = self.copy_model()
        cpu.step()
        before = state(cpu)
        for address in (0xffe0, 0xffe3):
            with self.subTest(address=address), self.assertRaisesRegex(NativeExecutionError, "undefined-register"):
                cpu.read(address)
        self.assertEqual(cpu.read(0xffe1), 0)
        self.assertEqual(cpu.read(0xffe2), 0x56)
        self.assertEqual(cpu.read(0xffe4), 0x7000)
        self.assertEqual(state(cpu), before)

    def test_all_five_register_aliases_as_instruction_sources_respect_taints(self):
        for word, value in ((0xe015, None), (0xe115, 0), (0xe215, 0x56),
                            (0xe315, None), (0xe415, 0x7000)):
            with self.subTest(word=word):
                cpu = self.copy_model(words=(0xfd09, word))
                cpu.step()
                if value is None:
                    self.assert_atomic_fault(cpu, "undefined-register")
                else:
                    cpu.step()
                    self.assertEqual(cpu.reg["AL"], value)
                    self.assertEqual(cpu.snapshot()["unknownRegisters"], ["AH", "X"])

    def test_all_ordinary_operand_consumers_reject_tainted_ah_and_x_alias_sources(self):
        consumers = {
            "LD AL": 0x15, "ADD AL": 0x35, "ADDC AL": 0x45,
            "SUB AL": 0x55, "SUBC AL": 0x65, "NADD AL": 0x75,
            "CMP AL": 0x85, "OR AL": 0xb5, "AND AL": 0xc5, "XOR AL": 0xd5,
            "SMULT": 0x91, "TST": 0x99, "BSR": 0x9d, "BRA": 0xe1,
            "taken BEQ": 0xf5, "taken BCC": 0xf9, "taken BPL": 0xe9,
        }
        for alias_byte in (0xe0, 0xe3):
            for label, low in consumers.items():
                with self.subTest(alias=alias_byte, instruction=label):
                    # CMP AL,#0 restores flags without restoring AH or X.
                    cpu = self.copy_model(words=(0xfd09, 0x0084, (alias_byte << 8) | low))
                    cpu.step()
                    cpu.step()
                    self.assert_atomic_fault(cpu, "undefined-register")

    def test_special_register_loads_reject_tainted_alias_sources_via_y(self):
        for alias in (0xffe0, 0xffe3):
            for word in (0x0005, 0x000e):
                with self.subTest(alias=alias, opcode=word):
                    cpu = self.copy_model(words=(0xfd09, word),
                        registers={"X": SOURCE, "AH": DESTINATION, "AL": 3, "XH": 0x56, "Y": alias})
                    cpu.step()
                    self.assert_atomic_fault(cpu, "undefined-register")

    def test_shift_and_divide_operands_cannot_read_tainted_x_through_an_alias(self):
        for tail in ((0xe395,), (9, 0xe395), (0xe3a1,), (9, 0xe3a1), (0xe3a9,), (0xe3ad,)):
            with self.subTest(tail=tail):
                # Restore AH and flags, leaving only X tainted.
                cpu = self.copy_model(words=(0xfd09, 0x0710, 0x0084) + tail)
                for _ in range(3):
                    cpu.step()
                self.assert_atomic_fault(cpu, "undefined-register")

    def test_untaken_branch_does_not_read_a_tainted_target_alias(self):
        cpu = self.copy_model(words=(0xfd09, 0x0084, 0xe0f1))
        for _ in range(3):
            cpu.step()
        self.assertEqual((cpu.pc, cpu.steps), (ENTRY + 3, 3))
        self.assertEqual(cpu.snapshot()["unknownRegisters"], ["AH", "X"])

    def test_flags_word_never_exports_stale_bits_while_any_flags_are_unknown(self):
        for tail in ((), (0x0098,)):
            with self.subTest(partial_nz_recovery=bool(tail)):
                cpu = self.copy_model(words=(0xfd09,) + tail)
                cpu.flags.update(C=True, S=True, N=True, Z=True)
                for _ in range(1 + len(tail)):
                    cpu.step()
                before = state(cpu)
                with self.assertRaises(ValueError):
                    cpu.flags_word()
                self.assertEqual(state(cpu), before)

    def test_instructions_that_read_unknown_registers_stop_atomically(self):
        tails = {
            "add AH": (0x0130,), "add X": (0x0138,),
            "cmp AH": (0x0080,), "cmp X": (0x0088,),
            "zero-mask AH": (0x00c0,), "zero-mask X": (0x00c8,),
            "store AH": (0x2021,), "store X": (0x2029,),
            "indexed load": (0x0016,), "indexed overwrite X": (0x001a,),
            "indexed store": (0x0026,), "AL from AH alias": (0xe015,),
            "AL from X alias": (0xe315,), "signed division": (0x0194,),
            "zero-count shift": (0x00a0,), "unsigned right shift": (9, 0x01a4),
            "relative X branch": (0xfe09,), "return": (0x00e2,),
            "indexed call": (0x029e,), "another BC2": (0xfd09,),
            "enter clobbered link": (0xfe0b,),
        }
        for label, tail in tails.items():
            with self.subTest(instruction=label):
                cpu = self.copy_model(words=(0xfd09,) + tail, compiler_frame_contract=True)
                cpu.step()
                self.assert_atomic_fault(cpu, "undefined BC2 register|undefined-register")

    def test_left_shift_low_word_is_known_independently_of_clobbered_high_word(self):
        for count in (1, 8, 13, 16):
            for modifier in ((), (9,)):
                with self.subTest(count=count, modifier=modifier):
                    cpu = self.copy_model(words=(0xfd09, 0x0314, *modifier, (count << 8) | 0xa0))
                    cpu.step()
                    cpu.step()
                    cpu.step()
                    report = cpu.snapshot()
                    self.assertEqual(report["registers"]["AL"], (3 << count) & 65535)
                    self.assertEqual(report["unknownRegisters"], ["X"] if count == 16 else ["AH", "X"])
                    self.assertIsNone(report["flags"]["C"])
                    if count == 16:
                        self.assertEqual(report["registers"]["AH"], 3)
                    else:
                        with self.assertRaisesRegex(ValueError, "undefined-register"):
                            cpu.read(0xffe0)

    def test_each_conditional_and_carry_consumer_stops_on_unknown_flags(self):
        tails = {
            "BEQ": 0x02f4, "BNE": 0x02f0, "BCC": 0x02f8, "BCS": 0x02fc,
            "BPL": 0x02e8, "BMI": 0x02ec, "BLT": 0x02e4, "BCZ": 0x022c,
            "BGT": 0x0220, "BGE": 0x0224, "BLE": 0x0228,
            "ADDC AL": 0x0144, "SUBC AL": 0x0164, "store FLAGS": 0x0001,
        }
        for stale_value in (False, True):
            for label, word in tails.items():
                with self.subTest(instruction=label, stale_flags=stale_value):
                    cpu = self.copy_model(words=(0xfd09, word))
                    cpu.flags.update({name: stale_value for name in ("C", "S", "N", "Z")})
                    cpu.step()
                    self.assert_atomic_fault(cpu, "undefined BC2 flags")

    def test_run_retains_successful_copy_but_never_runs_past_unknown_input(self):
        cpu = self.copy_model(words=(0xfd09, 0x0130, 0x0714))
        result = cpu.run(stop_pc=ENTRY + 3, max_steps=20)
        self.assertEqual((result["pcWord"], result["modeledInstructions"]), (ENTRY + 1, 1))
        self.assertEqual(result["stop"]["kind"], "fault")
        self.assertIn("undefined BC2 register", result["fault"]["message"])
        self.assertEqual(len(result["compilerCopyEvents"]), 1)
        self.assertEqual(result["registers"]["AL"], 0)
        self.assertEqual([cpu.read(DESTINATION + offset) for offset in range(3)], [0, 0xffff, 0x8001])
        self.assertEqual(cpu.run(max_steps=20), result)

    def test_literal_loads_restore_only_their_destination_and_nz(self):
        for word, destination in ((0x0710, "AH"), (0x0718, "X"), (0x0714, "AL")):
            with self.subTest(register=destination):
                cpu = self.copy_model(words=(0xfd09, word))
                cpu.step()
                cpu.step()
                result = cpu.snapshot()
                self.assertEqual(result["registers"][destination], 7)
                self.assertEqual(set(result["unknownRegisters"]), {"AH", "X"} - {destination})
                self.assertEqual(result["flags"], {"C": None, "S": None, "N": False, "Z": False})
                self.assertEqual(set(result["unknownFlags"]), {"C", "S"})

    def test_special_xh_load_does_not_define_other_registers_or_flags(self):
        cpu = self.copy_model(words=(0xfd09, 0x000e),
            ram_ranges=((SOURCE, SOURCE + 3), (DESTINATION, DESTINATION + 3), (0x7000, 0x7001)),
            ram={SOURCE: 1, SOURCE + 1: 2, SOURCE + 2: 3, 0x7000: 0xabcd})
        cpu.step()
        cpu.step()
        result = cpu.snapshot()
        self.assertEqual(result["registers"]["XH"], 0xcd)
        self.assertEqual(result["unknownRegisters"], ["AH", "X"])
        self.assertTrue(all(value is None for value in result["flags"].values()))

    def test_store_to_register_alias_defines_only_target_register_and_nz(self):
        for word, destination in ((0xe025, "AH"), (0xe325, "X")):
            with self.subTest(register=destination):
                cpu = self.copy_model(words=(0xfd09, word))
                cpu.step()
                cpu.step()
                result = cpu.snapshot()
                self.assertEqual(result["registers"][destination], 0)
                self.assertEqual(set(result["unknownRegisters"]), {"AH", "X"} - {destination})
                self.assertEqual(result["flags"], {"C": None, "S": None, "N": False, "Z": True})
                self.assertEqual(result["hostWriteFixtures"]["words"], {})

    def test_host_alias_overwrite_does_not_make_unrelated_clobbers_known(self):
        cpu = self.copy_model()
        cpu.step()
        cpu.write(0xffe3, 0x123456)
        result = cpu.snapshot()
        self.assertEqual(cpu.read(0xffe3), 0x3456)
        self.assertEqual(result["registers"]["X"], 0x3456)
        self.assertEqual(result["unknownRegisters"], ["AH"])
        self.assertTrue(all(value is None for value in result["flags"].values()))
        self.assertEqual(result["hostWriteFixtures"]["words"], {0xffe3: 0x3456})

    def test_test_and_logical_instructions_define_only_nz_not_carry_or_signed_flags(self):
        for word in (0x0098, 0x00c4, 0x00b4, 0x00d4):
            with self.subTest(word=word):
                cpu = self.copy_model(words=(0xfd09, word, 0x02f4))
                cpu.step()
                cpu.step()
                result = cpu.snapshot()
                self.assertEqual(result["flags"], {"C": None, "S": None, "N": False, "Z": True})
                self.assertEqual(result["unknownRegisters"], ["AH", "X"])
                cpu.step()
                self.assertEqual(cpu.pc, ENTRY + 4)

    def test_partial_flag_recovery_does_not_permit_carry_branch_or_rotate(self):
        for tail in ((0x0098, 0x02f8), (0x0710, 0x01a8)):
            with self.subTest(tail=tail):
                cpu = self.copy_model(words=(0xfd09,) + tail)
                cpu.step()
                cpu.step()
                self.assert_atomic_fault(cpu, "undefined BC2 flags: C")

    def test_arithmetic_on_defined_al_restores_flags_but_not_ah_or_x(self):
        for word, al, zero in ((0x0134, 1, False), (0x0084, 0, True)):
            with self.subTest(word=word):
                cpu = self.copy_model(words=(0xfd09, word))
                cpu.step()
                cpu.step()
                result = cpu.snapshot()
                self.assertEqual(result["registers"]["AL"], al)
                self.assertEqual(result["unknownRegisters"], ["AH", "X"])
                self.assertEqual(result["unknownFlags"], [])
                self.assertEqual(result["flags"], {"C": False, "S": False, "N": False, "Z": zero})

    def test_overwrite_then_arithmetic_restores_ah_and_flags_but_leaves_x_unknown(self):
        cpu = self.copy_model(words=(0xfd09, 0x0710, 0x0130))
        for _ in range(3):
            cpu.step()
        result = cpu.snapshot()
        self.assertEqual(result["registers"]["AH"], 8)
        self.assertEqual(result["unknownRegisters"], ["X"])
        self.assertEqual(result["unknownFlags"], [])

    def test_multiply_overwrites_ah_without_reading_its_clobbered_old_value(self):
        for tail in ((0x0190,), (9, 0x0190)):
            with self.subTest(tail=tail):
                cpu = self.copy_model(words=(0xfd09,) + tail)
                cpu.step()
                cpu.step()
                result = cpu.snapshot()
                self.assertEqual((result["registers"]["AH"], result["registers"]["AL"]), (0, 0))
                self.assertEqual(result["unknownRegisters"], ["X"])
                self.assertTrue(all(value is None for value in result["flags"].values()))

    def test_explicit_flags_load_defines_flags_without_defining_clobbered_registers(self):
        cpu = self.copy_model(words=(0xfd09, 0x0005),
            ram_ranges=((SOURCE, SOURCE + 3), (DESTINATION, DESTINATION + 3), (0x7000, 0x7001)),
            ram={SOURCE: 1, SOURCE + 1: 2, SOURCE + 2: 3, 0x7000: 0xa5})
        cpu.step()
        cpu.step()
        result = cpu.snapshot()
        self.assertEqual(result["flags"], {"C": False, "S": True, "N": False, "Z": True})
        self.assertEqual(result["flagControl"], 0xa0)
        self.assertEqual(result["unknownFlags"], [])
        self.assertEqual(result["unknownRegisters"], ["AH", "X"])
        self.assertEqual(cpu.flags_word(), 0xa5)

    def test_faulting_overwrite_does_not_accidentally_define_the_destination(self):
        cpu = self.copy_model(words=(0xfd09, 0x2011))
        cpu.step()
        self.assert_atomic_fault(cpu, "undeclared-data")
        self.assertIsNone(cpu.snapshot()["registers"]["AH"])

    def test_relative_bsr_overwrites_link_but_does_not_heal_ah_or_flags(self):
        cpu = self.copy_model(words=(0xfd09, 0x029c, 0, 0x00e2))
        cpu.step()
        cpu.step()
        result = cpu.snapshot()
        self.assertEqual((cpu.pc, cpu.reg["X"], cpu.reg["XH"]), (ENTRY + 3, 0x3402, 0x12))
        self.assertEqual(result["unknownRegisters"], ["AH"])
        self.assertTrue(all(value is None for value in result["flags"].values()))
        cpu.step()
        self.assertEqual((cpu.pc, cpu.steps), (ENTRY + 2, 3))

    def test_bsr_enter_copy_leave_uses_saved_link_without_healing_clobbered_x(self):
        # BSR body; RTS; ENTERL -2; LD X,#0x1000; BC2; LEAVEL -2.
        cpu = self.copy_model(words=(0x029c, 0x00e2, 0xfe0b, 0x1000, 0x0018, 0xfd09, 0xfe0f),
            ram_ranges=((SOURCE - 1, SOURCE + 8), (DESTINATION - 1, DESTINATION + 8), (0x6ffe, 0x7000)),
            compiler_frame_contract=True)
        cpu.step()
        self.assertEqual((cpu.pc, cpu.reg["X"], cpu.reg["XH"]), (ENTRY + 2, 0x3401, 0x12))
        cpu.step()
        self.assertEqual((cpu.read(0x6ffe), cpu.read(0x6fff)), (0x3401, 0x12))
        cpu.step()
        cpu.step()
        self.assertEqual(cpu.snapshot()["unknownRegisters"], ["AH", "X"])
        cpu.step()
        result = cpu.snapshot()
        self.assertEqual((cpu.pc, cpu.steps, cpu.reg["Y"]), (ENTRY + 1, 5, 0x7000))
        self.assertEqual(result["framesLowered"], 2)
        self.assertEqual(cpu.frame_stack, [])
        self.assertEqual(result["unknownRegisters"], ["AH", "X"])
        self.assertEqual(result["unknownFlags"], [])
        self.assertEqual((cpu.read(0x6ffe), cpu.read(0x6fff)), (0x3401, 0x12))
        self.assertEqual([cpu.read(DESTINATION + offset) for offset in range(3)], [0, 0xffff, 0x8001])
        self.assertFalse(result["nativeOpcodeABIVerified"])
        self.assertFalse(result["completeBoot"])
        self.assert_atomic_fault(cpu, "undefined BC2 register: X")

    def test_copy_contract_does_not_implicitly_enable_frame_lowering(self):
        cpu = self.copy_model(words=(0xfd09, 0xfe0f))
        cpu.step()
        self.assert_atomic_fault(cpu, "frame save/restore layout")
        self.assertIsNone(cpu.snapshot()["compilerFrameContract"])


if __name__ == "__main__":
    unittest.main()
