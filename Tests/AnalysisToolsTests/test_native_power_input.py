"""Synthetic power words sampled by pinned original code, not hardware evidence."""
from copy import deepcopy
import hashlib
import json
import unittest

import test_native_controller_runtime as controller_tests
from native_controller_runtime import NativeControllerRuntime, _ControllerCPU
from native_power_input import NativePowerInput
from native_xap_execution import NativeExecutionError
from probe_native_dm import RETURN_FIXTURE


def document(**changes):
    value = {"kind": "UVPRO_NATIVE_POWER_INPUT", "schema": 1,
        "provenance": {"kind": "synthetic-fixture", "label": "offline power-register test"},
        "registerF3C5": 0}
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def power_input(**changes):
    return NativePowerInput(encoded(document(**changes)))


class NativePowerInputTests(unittest.TestCase):
    def test_exact_uint16_endpoints_and_synthetic_report(self):
        for word in (0, 4, 8, 12, 13, 14, 15, 65535):
            with self.subTest(word=word):
                raw = encoded(document(registerF3C5=word))
                source = NativePowerInput(raw)
                self.assertEqual(source.register_word, word)
                self.assertEqual(source.to_report(), {
                    "kind": "EXPLICIT_SYNTHETIC_NATIVE_POWER_INPUT",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "label": "offline power-register test", "registerF3C5": word,
                    "physicalStateCaptured": False, "hardwareRegisterVerified": False,
                    "powerTransitionsImplemented": False, "chargerEventsGenerated": 0})

    def test_requires_nonempty_exact_bytes_and_bounded_json(self):
        class BytesSubclass(bytes):
            pass

        raw = encoded(document())
        for invalid in (None, document(), raw.decode(), bytearray(raw), memoryview(raw),
                        BytesSubclass(raw), b"", b" ", b"{", b"\xff", b"null", b"[]", b"true"):
            with self.subTest(raw=repr(invalid)), self.assertRaises(ValueError):
                NativePowerInput(invalid)
        bounded = raw + b" " * (8192 - len(raw))
        self.assertEqual(NativePowerInput(bounded).register_word, 0)
        for oversized in (bounded + b" ", b" " * 8193):
            with self.subTest(size=len(oversized)), self.assertRaises(ValueError):
                NativePowerInput(oversized)

    def test_rejects_duplicate_top_level_and_provenance_keys(self):
        raw = encoded(document())
        duplicates = (
            raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
            raw.replace(b'"registerF3C5":0', b'"registerF3C5":0,"registerF3C5":4'),
            raw.replace(b'"kind":"synthetic-fixture"',
                        b'"kind":"synthetic-fixture","kind":"synthetic-fixture"'),
            raw.replace(b'"label":', b'"label":"duplicate","label":'),
        )
        for invalid in duplicates:
            with self.subTest(raw=invalid), self.assertRaisesRegex(ValueError, "duplicate"):
                NativePowerInput(invalid)

    def test_rejects_missing_and_unknown_schema_keys(self):
        for key in document():
            value = document()
            del value[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                NativePowerInput(encoded(value))
        with self.assertRaises(ValueError):
            power_input(extra=0)
        for changes in ({"kind": "other"}, {"kind": None}, {"schema": True},
                        {"schema": False}, {"schema": 1.0}, {"schema": "1"},
                        {"schema": 0}, {"schema": 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                power_input(**changes)

    def test_rejects_non_uint16_register_words_including_booleans(self):
        for word in (True, False, -1, 65536, 1.0, "1", None, [], {}, float("nan"), float("inf")):
            with self.subTest(word=word), self.assertRaisesRegex(ValueError, "exact uint16"):
                power_input(registerF3C5=word)

    def test_requires_exact_explicit_synthetic_provenance(self):
        valid = document()["provenance"]
        invalid = [None, [], "synthetic-fixture", {},
            {"kind": "synthetic-fixture"}, {"label": "test"},
            {**valid, "extra": 0}, {**valid, "kind": "physical-capture"}]
        invalid.extend({**valid, "label": label} for label in
                       (None, True, 1, [], "", " \t\n", "x" * 1025))
        for provenance in invalid:
            with self.subTest(provenance=provenance), self.assertRaises(ValueError):
                power_input(provenance=provenance)
        self.assertEqual(power_input(provenance={**valid, "label": "x" * 1024}).label, "x" * 1024)

    def test_attributes_cannot_be_reassigned_deleted_or_extended(self):
        source = power_input(registerF3C5=15)
        before = source.to_report()
        for name in ("register_word", "sha256", "label", "extra"):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    setattr(source, name, 0)
                with self.assertRaises(AttributeError):
                    delattr(source, name)
        with self.assertRaises(AttributeError):
            source.__init__(encoded(document(registerF3C5=4)))
        self.assertEqual(source.to_report(), before)

    def test_report_is_detached_and_hash_covers_exact_source_bytes(self):
        raw = encoded(document(registerF3C5=12))
        source = NativePowerInput(raw)
        padded = NativePowerInput(raw + b"\n")
        self.assertEqual(source.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(padded.sha256, hashlib.sha256(raw + b"\n").hexdigest())
        self.assertNotEqual(source.sha256, padded.sha256)
        self.assertEqual(source.register_word, padded.register_word)
        before = source.to_report()
        detached = source.to_report()
        detached.update(registerF3C5=65535, label="changed", sha256="changed", physicalStateCaptured=True)
        detached.clear()
        self.assertEqual(source.to_report(), before)


class PinnedNativePowerInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controller_tests.NativeControllerRuntimeTests.setUpClass.__func__(cls)

    def runtime(self, source=None):
        return NativeControllerRuntime(self.code, self.data,
            block_copy_contract=self.copy_contract, power_input=source)

    def test_primary_corpus_service_table_and_original_sampling_bytes_are_pinned(self):
        for raw, expected in zip((self.raw_code, self.raw_data, self.archive), controller_tests.CORPUS_HASHES):
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected)
        # Original service records, not a reconstructed dispatch table.
        for selector, entry in ((164, 0x4f72e), (167, 0x4f75e)):
            address = 0x5213 + 2 * selector
            record = tuple(self.data.read(address + offset) for offset in range(2))
            self.assertEqual(record, (0x0704, entry & 65535))
            self.assertEqual(((record[0] & 255) << 16) | record[1], entry)
        golden = {
            0x4f72e: (0xfe0b, 0xff00, 0x2800, 0x999c, 0xfe0f),
            0x4f75e: (0xfe0b, 0xfd00, 0x4700, 0xff9c, 0xfe0f),
            0x41eca: (0xf400, 0xc515, 0xe111, 0x0009, 0x03a4, 0xe015, 0x01c4, 0x00e2),
            0x23e60: (0xf400, 0xc515, 0x04c4, 0x03f0, 0x0414, 0x00e2,
                        0xf400, 0xc515, 0x03c4, 0x0184, 0x09f4, 0x0184,
                        0x05fc, 0x0384, 0x06f4, 0x0214, 0x00e2, 0x0014,
                        0x00e2, 0x0114, 0x00e2),
        }
        for address, expected in golden.items():
            with self.subTest(address=hex(address)):
                self.assertEqual(tuple(self.code.read(address + offset) for offset in range(len(expected))),
                                 expected)

    def test_original_functions_decode_each_word_without_native_initialization(self):
        for word, expected164, expected167 in (
                (0, 0, 4), (4, 0, 0), (8, 1, 4), (12, 1, 0),
                (13, 1, 1), (14, 1, 2), (15, 1, 3), (65535, 1, 3)):
            runtime = self.runtime(power_input(registerF3C5=word))
            cpu = runtime.cpu
            self.assertEqual(cpu.steps, 0)
            self.assertEqual(runtime.startup_calls, [])
            self.assertEqual(runtime.protocol_startup_calls, [])
            self.assertEqual(runtime.cpu.read(0xffe4), 0x7000)
            for selector, entry, sampling, expected in (
                    (164, 0x4f72e, [0x41eca], expected164),
                    (167, 0x4f75e, [0x23e60, 0x23e66] if word & 4 else [0x23e60], expected167)):
                with self.subTest(word=hex(word), selector=selector):
                    start, trace_start, read_start = cpu.steps, len(cpu.instruction_words), len(cpu.power_reads)
                    result = runtime.query_power(selector)
                    trace = cpu.instruction_words[trace_start:]
                    self.assertEqual(result, {"nativeEntryWord": entry, "selector": selector,
                        "returnedValue": expected, "nativeInstructions": cpu.steps - start,
                        "physicalPowerAccess": False, "powerTransitionsGenerated": 0})
                    self.assertGreater(result["nativeInstructions"], 0)
                    self.assertEqual(result["nativeInstructions"], len(trace))
                    self.assertEqual(trace[:2], [entry, entry + 1])
                    self.assertEqual(trace[-1], entry + 4)
                    for pc in sampling:
                        self.assertIn(pc, trace)
                    self.assertEqual(cpu.power_reads[read_start:],
                        [{"pcWord": pc, "value": word} for pc in sampling])
                    self.assertEqual(cpu.pc, RETURN_FIXTURE)
                    self.assertEqual(cpu.frame_stack, [])
                    self.assertEqual(cpu.read(0xffe4), 0x7000)
                    self.assertIsNone(cpu._fault)
            snapshot = runtime.snapshot()
            self.assertFalse(snapshot["nativeResetExecuted"])
            self.assertFalse(snapshot["completeBoot"])
            self.assertFalse(snapshot["peripheralReady"])
            self.assertFalse(snapshot["cpu"]["hardwareAccess"])
            self.assertFalse(snapshot["cpu"]["hleServices"])
            self.assertEqual(snapshot["cpu"]["nativeLibraryContracts"], [])

    def test_missing_input_and_invalid_selectors_fail_before_cpu_mutation(self):
        class IntSubclass(int):
            pass

        for source, selectors in ((None, (164, 167)), (power_input(),
                (True, False, 164.0, 167.0, "164", None, -1, 0, 163, 165, 166, 168,
                 65536, IntSubclass(164), [], {}))):
            runtime = self.runtime(source)
            before = runtime.cpu.snapshot()
            for selector in selectors:
                with self.subTest(source=source, selector=selector), self.assertRaises(ValueError):
                    runtime.query_power(selector)
                self.assertEqual(runtime.cpu.snapshot(), before)
                self.assertEqual(runtime.cpu.instruction_words, [])
                self.assertEqual(runtime.power_queries, [])

    def test_runtime_and_cpu_require_exact_validated_input_type(self):
        class InputSubclass(NativePowerInput):
            pass

        for invalid in (document(), encoded(document()), 0, True,
                        InputSubclass(encoded(document()))):
            with self.subTest(value=invalid):
                with self.assertRaisesRegex(ValueError, "must be validated"):
                    self.runtime(invalid)
                with self.assertRaisesRegex(ValueError, "must be validated"):
                    _ControllerCPU(self.code, power_input=invalid)

    def test_query_budget_allows_1024_calls_then_rejects_without_mutation(self):
        runtime = self.runtime(power_input(registerF3C5=15))
        for index in range(1024):
            runtime.query_power(164 if index % 2 == 0 else 167)
        self.assertEqual(len(runtime.power_queries), 1024)
        self.assertEqual(len(runtime.cpu.power_reads), 1536)
        before, trace = runtime.cpu.snapshot(), runtime.cpu.instruction_words[:]
        queries = deepcopy(runtime.power_queries)
        for selector in (164, 167):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                runtime.query_power(selector)
            self.assertEqual(runtime.cpu.snapshot(), before)
            self.assertEqual(runtime.cpu.instruction_words, trace)
            self.assertEqual(runtime.power_queries, queries)

    def test_f3c5_denies_reads_outside_executing_original_sampling_instructions(self):
        cpu = self.runtime(power_input()).cpu
        for pc, executing in ((0x41eca, False), (0x23e60, False), (0x23e66, False),
                              (0, True), (0x4f72e, True), (0x4f75e, True),
                              (0x41ecb, True), (0x23e61, True), (0x23e67, True)):
            cpu.pc, cpu._executing = pc, executing
            try:
                before = cpu.snapshot()
                with self.subTest(pc=hex(pc), executing=executing), self.assertRaises(NativeExecutionError) as error:
                    cpu.read(0xf3c5)
                self.assertEqual(error.exception.kind, "power-input-outside-original-sampling-instruction")
                self.assertEqual(error.exception.address, 0xf3c5)
                self.assertEqual(cpu.snapshot(), before)
                self.assertEqual(cpu.power_reads, [])
            finally:
                cpu._executing = False

    def test_f3c5_writes_stay_forbidden_even_at_original_sampling_pcs(self):
        source = power_input(registerF3C5=15)
        cpu = self.runtime(source).cpu
        for pc in (0, 0x4f72e, 0x4f75e, 0x41eca, 0x23e60, 0x23e66):
            for executing in (False, True):
                cpu.pc, cpu._executing = pc, executing
                try:
                    before = cpu.snapshot()
                    with self.subTest(pc=hex(pc), executing=executing), self.assertRaises(NativeExecutionError) as error:
                        cpu.write(0xf3c5, 0)
                    self.assertEqual(error.exception.kind, "unimplemented-register-or-MMIO")
                    self.assertEqual(error.exception.address, 0xf3c5)
                    self.assertEqual(cpu.snapshot(), before)
                    self.assertEqual(source.register_word, 15)
                finally:
                    cpu._executing = False

    def test_without_input_original_queries_still_fault_on_mmio(self):
        for entry in (0x4f72e, 0x4f75e):
            runtime = self.runtime()
            with self.subTest(entry=hex(entry)), self.assertRaises(NativeExecutionError) as error:
                runtime._call(entry, 0)
            self.assertEqual(error.exception.kind, "unimplemented-register-or-MMIO")
            self.assertEqual(error.exception.address, 0xf3c5)
            self.assertEqual(runtime.cpu.power_reads, [])
            self.assertEqual(runtime.power_queries, [])

    def test_query_results_and_snapshots_detach_input_reads_and_queries(self):
        source = power_input(registerF3C5=15)
        runtime = self.runtime(source)
        result = runtime.query_power(167)
        before, queries = runtime.cpu.snapshot(), deepcopy(runtime.power_queries)
        result["returnedValue"] = 99
        snapshot = runtime.snapshot()
        snapshot["powerQueries"][0]["returnedValue"] = 99
        snapshot["cpu"]["powerRegisterReads"][0]["value"] = 99
        snapshot["cpu"]["powerRegisterReads"].clear()
        snapshot["cpu"]["powerInput"]["registerF3C5"] = 99
        self.assertEqual(runtime.cpu.snapshot(), before)
        self.assertEqual(runtime.power_queries, queries)
        self.assertEqual(source.register_word, 15)


if __name__ == "__main__":
    unittest.main()
