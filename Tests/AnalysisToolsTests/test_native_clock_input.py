"""Explicit synthetic clock/entropy contracts, not hardware or security evidence."""
import hashlib
import json
import unittest
from unittest.mock import patch

from native_clock_input import NativeClockRandomInput
from native_controller_runtime import NativeControllerRuntime
from native_copy_contract import CompilerBlockCopyContract
from native_xap_execution import NativeExecutionError
from test_native_controller_runtime import CORPUS, CORPUS_HASHES, reference_tables


def source_fixture(**changes):
    value = {
        "kind": "UVPRO_NATIVE_CLOCK_RANDOM_INPUT",
        "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "unit-test synthetic input"},
        "initialCounter": 0x1234fff0,
        "lcgSeed": 0x89abcdef,
        "instructionsPerQuantum": 64,
        "ticksPerQuantum": 1,
        "entropyWords": [0xa501, 0x8001],
    }
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value).encode("utf-8")


def clock_input(**changes):
    return NativeClockRandomInput(encoded(source_fixture(**changes)))


class NativeClockInputTests(unittest.TestCase):
    def test_requires_bounded_raw_json_bytes(self):
        for raw in (None, True, {}, "{}", bytearray(b"{}"), memoryview(b"{}"),
                    b"", b" " * 32769, b"{", b"null", b"[]", b"1", b"true"):
            with self.subTest(raw=repr(raw)[:80]), self.assertRaises(ValueError):
                NativeClockRandomInput(raw)
        raw = encoded(source_fixture())
        self.assertEqual(NativeClockRandomInput(raw + b" " * (32768 - len(raw))).cursor, 0)

    def test_exact_schema_and_all_required_keys_including_explicit_seed(self):
        for key in source_fixture():
            value = source_fixture()
            del value[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                NativeClockRandomInput(encoded(value))
        for changes in ({"extra": 0}, {"mixingStateWords": list(range(16))},
                        {"kind": "UVPRO_NATIVE_CLOCK_INPUT"},
                        {"kind": None}, {"schema": True}, {"schema": False},
                        {"schema": 1.0}, {"schema": "1"}, {"schema": 0}, {"schema": 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                clock_input(**changes)

    def test_duplicate_keys_rejected_at_top_level_and_in_provenance(self):
        raw = encoded(source_fixture())
        duplicates = (b'{"schema": 1,' + raw[1:],
                      raw.replace(b'"kind": "synthetic-fixture"',
                                  b'"kind": "synthetic-fixture", "kind": "synthetic-fixture"'),
                      raw.replace(b'"label":', b'"label": "duplicate", "label":'))
        for duplicate in duplicates:
            with self.subTest(raw=duplicate), self.assertRaises(ValueError):
                NativeClockRandomInput(duplicate)

    def test_requires_exact_explicit_synthetic_provenance_and_bounded_label(self):
        invalid = (None, [], "synthetic-fixture", {},
                   {"kind": "synthetic-fixture"}, {"label": "test"},
                   {"kind": "hardware-capture", "label": "test"},
                   {"kind": "synthetic-fixture", "label": "test", "verified": True})
        invalid += tuple({"kind": "synthetic-fixture", "label": label}
                         for label in (None, True, 1, [], "", " \t\n", "x" * 1025))
        for provenance in invalid:
            with self.subTest(provenance=provenance), self.assertRaises(ValueError):
                clock_input(provenance=provenance)
        self.assertEqual(clock_input(provenance={"kind": "synthetic-fixture",
                         "label": "x" * 1024}).label, "x" * 1024)

    def test_integer_bounds_reject_bools_coercion_and_out_of_range(self):
        bounds = (("initialCounter", 0, 0xffffffff), ("lcgSeed", 0, 0xffffffff),
                  ("instructionsPerQuantum", 8, 4096), ("ticksPerQuantum", 1, 4096))
        for key, low, high in bounds:
            for value in (low, high):
                with self.subTest(key=key, valid=value):
                    clock_input(**{key: value})
            for value in (low - 1, high + 1, True, False, float(low), str(low), None, [], {}):
                with self.subTest(key=key, invalid=value), self.assertRaises(ValueError):
                    clock_input(**{key: value})

    def test_entropy_word_shapes_lengths_and_uint16_bounds(self):
        for length in (1, 512):
            with self.subTest(length=length):
                clock_input(entropyWords=[65535] if length == 1 else [0, 65535] + [0] * (length - 2))
        invalid = (None, True, 1, "words", {}, [], [0] * 513)
        invalid += tuple([word] for word in (-1, 65536, True, False, 0.0, "0", None, [], {}))
        for value in invalid:
            with self.subTest(value=repr(value)[:80]), self.assertRaises(ValueError):
                clock_input(entropyWords=value)

    def test_configuration_is_slotted_immutable_and_cursor_is_bounded_mutable(self):
        value = clock_input()
        self.assertFalse(hasattr(value, "__dict__"))
        for name in ("initial_counter", "seed", "instructions_per_quantum", "ticks_per_quantum",
                     "entropy_words", "sha256", "label", "_raw"):
            with self.subTest(name=name), self.assertRaises(AttributeError):
                setattr(value, name, getattr(value, name))
            with self.subTest(deletion=name), self.assertRaises(AttributeError):
                delattr(value, name)
        with self.assertRaises(AttributeError):
            del value.cursor
        with self.assertRaises(AttributeError):
            value.implicit_seed = 1
        self.assertIsInstance(value.entropy_words, tuple)
        self.assertFalse(hasattr(value, "mixing_words"))
        with self.assertRaises(AttributeError):
            value.mixing_words = tuple(range(16))
        for cursor in (0, 32, 7, 0):
            value.cursor = cursor
            self.assertEqual(value.cursor, cursor)
        class IntSubclass(int):
            pass
        for cursor in (-1, 33, True, False, 1.0, "1", None, IntSubclass(1)):
            with self.subTest(cursor=cursor), self.assertRaises(ValueError):
                value.cursor = cursor
            self.assertEqual(value.cursor, 0)

    def test_entropy_is_finite_msb_first_and_cursor_allows_exact_rollback(self):
        value = clock_input()
        expected = [int(bit) for bit in "10100101000000011000000000000001"]
        self.assertEqual([value.sample_bit() for _ in range(32)], expected)
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "exhausted"):
                value.sample_bit()
            self.assertEqual(value.cursor, 32)
        value.cursor = 15
        self.assertEqual([value.sample_bit(), value.sample_bit()], expected[15:17])

    def test_fresh_copy_reparses_unused_input_and_has_independent_cursor(self):
        original = clock_input()
        first, second = original.fresh_copy(), original.fresh_copy()
        for copy in (first, second):
            self.assertIsNot(copy, original)
            self.assertEqual(copy.to_report(0), original.to_report(0))
        self.assertIsNot(first, second)
        first.sample_bit()
        self.assertEqual((original.cursor, first.cursor, second.cursor), (0, 1, 0))
        with self.assertRaisesRegex(ValueError, "unused"):
            first.fresh_copy()
        with patch("native_clock_input.json.loads", wraps=json.loads) as parse:
            original.fresh_copy()
        parse.assert_called_once()

    def test_memory_inputs_contain_only_declared_seed_and_empty_buffer(self):
        value = clock_input()
        expected = {0xe94d: 0x89ab, 0xe94e: 0xcdef, 0xe8c2: 0, 0xe8c3: 0,
                    0xdd8e: 0, 0xe8d0: 0, 0xe8d1: 0}
        self.assertNotIn(0xdd5a, value.memory_inputs())
        self.assertEqual(value.memory_inputs(), expected)
        detached = value.memory_inputs()
        detached[0xe94d] = 0
        detached.clear()
        self.assertEqual(value.memory_inputs(), expected)
        zero = clock_input(lcgSeed=0).memory_inputs()
        self.assertEqual((zero[0xe94d], zero[0xe94e]), (0, 0))

    def test_time_is_pure_quantized_unwrapped_and_raw_counter_wraps_uint32(self):
        value = clock_input(initialCounter=0xfffffffe, instructionsPerQuantum=8, ticksPerQuantum=3)
        for steps in (0, 7, 8, 15, 16, 1000000):
            expected = 0xfffffffe + steps // 8 * 3
            with self.subTest(steps=steps):
                for _ in range(3):
                    self.assertEqual(value.time_us(steps), expected)
                    self.assertEqual(value.raw_counter(steps), expected & 0xffffffff)
                self.assertEqual(value.cursor, 0)
        self.assertEqual(value.raw_counter(8), 1)
        class IntSubclass(int):
            pass
        for steps in (-1, 1000001, True, False, 0.0, "0", None, IntSubclass(0)):
            for method in (value.time_us, value.raw_counter):
                with self.subTest(steps=steps, method=method.__name__), self.assertRaises(ValueError):
                    method(steps)

    def test_long_boot_budget_keeps_epoch_rate_entropy_and_a_hard_limit(self):
        clock = clock_input()
        self.assertEqual(clock.enable_extended_boot_trace(), 4_000_000)
        self.assertEqual(clock.fresh_copy().step_limit, clock.step_limit)
        clock.sample_bit()
        before = clock.to_report(999999)
        clock.enable_extended_boot_trace()
        self.assertEqual(clock.to_report(999999), before)
        self.assertEqual(clock.time_us(clock.step_limit), clock.initial_counter
                         + 4_000_000 // clock.instructions_per_quantum * clock.ticks_per_quantum)
        with self.assertRaises(ValueError):
            clock.to_report(4_000_001)
        with self.assertRaises(AttributeError):
            clock.step_limit = 8_000_000

    def test_virtual_wait_acceleration_preserves_time_before_pivot(self):
        clock = clock_input(initialCounter=0, instructionsPerQuantum=8,
                            ticksPerQuantum=8)
        clock.enable_virtual_wait_acceleration(16, 4)
        self.assertEqual([clock.time_us(step) for step in (0, 8, 16, 24, 32)],
                         [0, 8, 16, 48, 80])
        self.assertEqual(clock.to_report(32)["virtualWaitAcceleration"], {
            "pivotStep": 16, "multiplier": 4, "physicalTimingVerified": False})
        for pivot, multiplier in ((-1, 4), (1_000_001, 4), (True, 4),
                                  (16, 1), (16, 65), (16, False)):
            with self.subTest(pivot=pivot, multiplier=multiplier), self.assertRaises(ValueError):
                clock_input().enable_virtual_wait_acceleration(pivot, multiplier)
        with self.assertRaises(ValueError):
            clock.enable_virtual_wait_acceleration(24, 4)
        with self.assertRaises(ValueError):
            clock.fresh_copy()

    def test_report_preserves_input_digest_and_disclaims_hardware_security_and_irqs(self):
        raw = encoded(source_fixture())
        value = NativeClockRandomInput(raw)
        value.sample_bit()
        report = value.to_report(64)
        self.assertEqual(report["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(report["label"], source_fixture()["provenance"]["label"])
        self.assertEqual(report["entropyBitsConsumed"], 1)
        for key in ("hardwareFrequencyVerified", "hardwareEntropyVerified",
                    "cryptographicallySecure", "interruptsGenerated"):
            self.assertIs(report[key], False)
        self.assertNotIn("initialMixingStateWords", report)
        self.assertFalse(any("mixing" in key.lower() for key in report))


class PinnedNativeClockInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(path.is_file() for path in CORPUS):
            raise unittest.SkipTest("requires optional pinned SDK19.9 code/data and original GCC archive")
        raw = tuple(path.read_bytes() for path in CORPUS)
        for content, expected in zip(raw, CORPUS_HASHES):
            if hashlib.sha256(content).hexdigest() != expected:
                raise AssertionError("optional native corpus hash mismatch")
        cls.code, cls.data = reference_tables(*raw[:2])
        cls.copy_contract = CompilerBlockCopyContract(raw[2])

    def runtime(self, source=None, **changes):
        options = dict(rom_defaults_only=True, onchip_hci_client=True, native_vm_messages=True,
                       experimental_rfcomm_tasks=True, native_version_messages=True,
                       clock_random_input=source)
        options.update(changes)
        return NativeControllerRuntime(self.code, self.data,
                                       block_copy_contract=self.copy_contract, **options)

    def test_runtime_clones_inputs_independently_and_installs_explicit_memory(self):
        source = clock_input()
        first, second = self.runtime(source), self.runtime(source)
        self.assertIsNot(first.clock_random_input, source)
        self.assertIsNot(first.clock_random_input, second.clock_random_input)
        self.assertIs(first.cpu.clock_random_input, first.clock_random_input)
        first.clock_random_input.sample_bit()
        self.assertEqual((source.cursor, first.clock_random_input.cursor, second.clock_random_input.cursor), (0, 1, 0))
        for address, word in source.memory_inputs().items():
            self.assertEqual(second.cpu.read(address), word)
        self.assertNotIn(0xdd5a, second.cpu.memory)
        with self.assertRaises(NativeExecutionError) as caught:
            second.cpu.read(0xdd5a)
        self.assertEqual((caught.exception.kind, caught.exception.address), ("uninitialized-data", 0xdd5a))

    def test_invalid_profile_type_and_consumed_input_are_rejected(self):
        source = clock_input()
        for flag in ("rom_defaults_only", "onchip_hci_client", "native_vm_messages",
                     "experimental_rfcomm_tasks", "native_version_messages"):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.runtime(source, **{flag: False})
        for invalid in (True, False, {}, b"{}", object()):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.runtime(invalid)
        source.sample_bit()
        with self.assertRaises(ValueError):
            self.runtime(source)

    def test_original_crt_initializes_pointer_and_state_before_startup_calls(self):
        runtime = self.runtime(clock_input())
        cpu = runtime.cpu
        self.assertNotIn(0xdd5a, runtime.clock_random_input.memory_inputs())
        with self.assertRaises(NativeExecutionError):
            cpu.read(0xdd5a)
        self.assertEqual([cpu.read(0x00aa + n) for n in range(71)],
                         [self.data.words[0x40aa + n] for n in range(71)])
        self.assertEqual([cpu.read(0x0403 + n) for n in range(65)],
                         [self.data.words[0x4403 + n] for n in range(65)])
        original_call = runtime._call
        calls = []

        def checked_call(entry, *args, **kwargs):
            if not calls:
                self.assertEqual((cpu.pc, cpu.steps), (0x100dd, 4))
                self.assertEqual([cpu.read(0xdd54 + n) for n in range(71)],
                                 [self.data.words[0x40aa + n] for n in range(71)])
            self.assertEqual(cpu.read(0xdd5a), 0x0403)
            self.assertEqual([cpu.read(0xdd5b + n) for n in range(16)], list(range(1, 17)))
            calls.append(entry)
            return original_call(entry, *args, **kwargs)

        with patch.object(runtime, "_call", side_effect=checked_call):
            result = runtime.initialize_reference_controller()
        self.assertEqual(calls, [0x2e700, 0x239ab, 0x1d3e1, 0x1e124, 0x606c7, 0x2928c])
        self.assertTrue(result["referenceStartupRoutinesReturned"])
        self.assertIs(result["nativeResetExecuted"], False)
        self.assertEqual(runtime.crt_startup, {
            "entryWord": 0x100d7, "stopWord": 0x100dd, "modeledSteps": 4,
            "wordsCopied": 71, "originalLoadInstructionsExecuted": True,
            "documentedBCDataEffect": True, "nativeResetExecuted": False,
        })
        self.assertEqual(runtime.snapshot()["referenceCRTDataInitialization"], runtime.crt_startup)
        self.assertEqual(cpu.read(0xdd5a), 0x0403)
        self.assertEqual([cpu.read(0xdd5b + n) for n in range(16)], list(range(1, 17)))
        self.assertIn(0x100d7, cpu.instruction_words)
        self.assertIn(0x100dc, cpu.instruction_words)
        report = cpu.snapshot()
        self.assertTrue(report["documentedBlockCopyEnabled"])
        self.assertEqual(len(report["documentedCopyEvents"]), 1)
        event = report["documentedCopyEvents"][0]
        self.assertEqual((event["word"], event["sourceWord"], event["destinationWord"], event["words"]),
                         (0x100dc, 0x00aa, 0xdd54, 71))
        self.assertFalse(any(row.get("contract") == "DOCUMENTED_XAP2_BC"
                             for row in report["compilerCopyEvents"]))
        self.assertIs(report["nativeOpcodeABIVerified"], False)

    def test_opt_in_original_crt_executes_banked_y_and_mode_transition(self):
        from test_native_retained_clock import retention_input
        runtime = self.runtime(clock_input(), retention_input=retention_input(),
            complete_crt_bank_startup=True)
        result = runtime.initialize_reference_controller()
        self.assertTrue(result["referenceStartupRoutinesReturned"])
        self.assertEqual(runtime.crt_startup["stopWord"], 0x100ef)
        self.assertEqual(runtime.crt_startup["modeledSteps"], 20)
        self.assertEqual(runtime.crt_startup["interruptY"], 0xefe0)
        self.assertEqual(runtime.crt_startup["userY"], 0xefcd)
        bank = runtime.cpu.banked_registers.snapshot()
        self.assertTrue(bank["initialInterruptYFromExecutedCRT"])
        self.assertFalse(bank["initialInterruptYHostSelectedFromPinnedCRT"])
        self.assertTrue(bank["userMode"])
        self.assertTrue(runtime.cpu.crt_control_registers.snapshot()["allOriginalStoresExecuted"])
        for pc in (0x100dd, 0x100e2, 0x100eb):
            self.assertIn(pc, runtime.cpu.instruction_words)


    def test_old_profiles_retain_frozen_counter_and_no_implicit_random_seed(self):
        for version in (False, True):
            runtime = self.runtime(native_version_messages=version)
            cpu = runtime.cpu
            before = cpu.snapshot()
            for steps in (0, 64, 1000000):
                cpu.steps = steps
                self.assertEqual((cpu.read(0x0f), cpu.read(0x10)), (0, 0))
            cpu.steps = 0
            self.assertEqual(cpu.snapshot(), before)
            self.assertIsNone(runtime.clock_random_input)
            self.assertIsNone(runtime.crt_startup)
            self.assertIs(cpu.snapshot()["documentedBlockCopyEnabled"], False)
            self.assertEqual(cpu.snapshot()["documentedCopyEvents"], [])
            for address in (0xdd5a, 0x00aa, 0x0403):
                with self.assertRaises(NativeExecutionError):
                    cpu.read(address)
            for address in (0xe94d, 0xe94e):
                with self.assertRaises(NativeExecutionError):
                    cpu.read(address)

    def test_counter_register_reads_are_pure_views_without_read_increment(self):
        runtime = self.runtime(clock_input(initialCounter=0xfffffffe, instructionsPerQuantum=8,
                                           ticksPerQuantum=3))
        cpu = runtime.cpu
        for steps in (0, 7, 8, 16, 1000000):
            cpu.steps = steps
            before = cpu.snapshot()
            expected = (0xfffffffe + steps // 8 * 3) & 0xffffffff
            for _ in range(10):
                self.assertEqual((cpu.read(0x0f) << 16) | cpu.read(0x10), expected)
            self.assertEqual(cpu.snapshot(), before)

    def test_original_time_entries_return_stable_sample_and_terminate_at_rollover(self):
        for entry in (0x14536, 0x73c81):
            for initial in (0x12345678, 0xffffffff):
                with self.subTest(entry=hex(entry), initial=hex(initial)):
                    runtime = self.runtime(clock_input(initialCounter=initial, instructionsPerQuantum=8))
                    cpu = runtime.cpu
                    cpu.steps = 6
                    reads = []
                    original_read = cpu.read
                    def record_read(address):
                        result = original_read(address)
                        if address in (0x0f, 0x10):
                            expected = (initial + cpu.steps // 8) & 0xffffffff
                            self.assertEqual(result, expected >> 16 if address == 0x0f else expected & 65535)
                            reads.append((address, result))
                        return result
                    with patch.object(cpu, "read", side_effect=record_read):
                        runtime._call(entry, 0, max_steps=2000)
                    returned = (cpu.reg["AH"] << 16) | cpu.reg["AL"]
                    last_high = [word for address, word in reads if address == 0x0f][-1]
                    last_low = [word for address, word in reads if address == 0x10][-1]
                    self.assertEqual(returned, (last_high << 16) | last_low)
                    if initial == 0xffffffff:
                        self.assertGreaterEqual(runtime.clock_random_input.time_us(cpu.steps), 0x100000000)
                        self.assertLess(returned, initial)
                    self.assertLess(cpu.steps, 2000)
                    self.assertIn(0x73c81, cpu.instruction_words)
                    self.assertEqual(runtime.clock_random_input.cursor, 0)
                    self.assertIsNone(cpu.snapshot()["fault"])

    def test_f810_rejects_reads_outside_executing_original_sampling_pcs(self):
        runtime = self.runtime(clock_input())
        cpu = runtime.cpu
        for pc, executing in ((0x2e882, False), (0x2e854, False), (0x2e883, True), (0, True)):
            cpu.pc, cpu._executing = pc, executing
            try:
                with self.subTest(pc=hex(pc), executing=executing), self.assertRaises(ValueError):
                    cpu.read(0xf810)
                self.assertEqual(runtime.clock_random_input.cursor, 0)
            finally:
                cpu._executing = False
        for pc in (0x2e882, 0x2e854):
            cpu.pc = pc
            cpu.step()
        self.assertEqual(runtime.clock_random_input.cursor, 2)

    def test_original_rng_fills_twelve_words_from_exactly_192_declared_bits(self):
        runtime = self.runtime(clock_input(initialCounter=0, ticksPerQuantum=64,
                                          entropyWords=[0xa5a5] * 12))
        for n in range(12):
            runtime.cpu.write(0x9500 + n, 0xdead)
        runtime._call(0x2e889, 0x9500, ah=12, max_steps=200000)
        self.assertEqual(runtime.cpu.reg["AL"], 12)
        self.assertEqual(runtime.clock_random_input.cursor, 192)
        self.assertLess(runtime.cpu.steps, 200000)
        self.assertEqual([runtime.cpu.read(0x9500 + n) for n in range(12)], [0xa5a5] * 12)
        self.assertIn(0x2e882, runtime.cpu.instruction_words)
        self.assertIsNone(runtime.cpu.snapshot()["fault"])

    def test_entropy_exhaustion_is_terminal_without_consuming_an_extra_bit(self):
        runtime = self.runtime(clock_input(initialCounter=0, ticksPerQuantum=64,
                                          entropyWords=[0xa5a5]))
        with self.assertRaisesRegex(ValueError, "exhausted"):
            runtime._call(0x2e889, 0x9500, ah=12, max_steps=200000)
        cpu = runtime.cpu
        self.assertEqual(runtime.clock_random_input.cursor, 16)
        before = (cpu.pc, cpu.steps, dict(cpu.reg), dict(cpu.memory))
        self.assertIsNotNone(cpu.snapshot()["fault"])
        with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
            cpu.step()
        self.assertEqual((cpu.pc, cpu.steps, dict(cpu.reg), dict(cpu.memory)), before)
        self.assertEqual(runtime.clock_random_input.cursor, 16)

    def test_step_fault_after_sampling_rolls_back_cursor_registers_and_steps(self):
        runtime = self.runtime(clock_input())
        cpu = runtime.cpu
        cpu.pc = 0x2e882
        before = (cpu.pc, cpu.steps, dict(cpu.reg), dict(cpu.memory))
        # Defined-register tracking can be skipped when every input is known.
        # Inject after the decoded load has changed both the cursor and CPU.
        execute = cpu._execute_decoded

        def fail_after_sample(item):
            execute(item)
            self.assertEqual(runtime.clock_random_input.cursor, 1)
            self.assertEqual(cpu.steps, before[1] + 1)
            raise ValueError("injected post-sample fault")

        with patch.object(cpu, "_execute_decoded", side_effect=fail_after_sample):
            with self.assertRaisesRegex(ValueError, "injected post-sample fault"):
                cpu.step()
        self.assertEqual(runtime.clock_random_input.cursor, 0)
        self.assertEqual((cpu.pc, cpu.steps, dict(cpu.reg), dict(cpu.memory)), before)
        with self.assertRaises(NativeExecutionError):
            cpu.step()
        self.assertEqual(runtime.clock_random_input.cursor, 0)


if __name__ == "__main__":
    unittest.main()
