"""Synthetic, site-scoped empty-copy inference tests; not hardware evidence."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from native_copy_contract import CompilerBlockCopyContract
from native_link_policy import LinkPolicyCPU
from native_rfcomm_tasks import ExperimentalRFCOMMCPU
from native_xap_execution import ConstantAlias, NativeExecutionError, NativeXAPModel
from test_native_block_copy import ARCHIVE, DESTINATION, PROVENANCE, SOURCE, native_table
from vm_isa_model import UnsupportedInstruction


SITE = 0x60c12


def model(*, cpu_type=LinkPolicyCPU, entry=SITE, count=0, source=SOURCE,
          destination=DESTINATION, **overrides):
    options = dict(entry=entry, fixture_provenance=PROVENANCE,
        registers={"X": source, "AH": destination, "AL": count, "XH": 0x56, "Y": 0x7000},
        ram_ranges=((SOURCE, SOURCE + 4), (DESTINATION, DESTINATION + 4)),
        ram={SOURCE: 0xbeef, SOURCE + 1: 0x8001, DESTINATION: 0xaaaa})
    options.update(overrides)
    return cpu_type(native_table("code", {entry: 0xfd09}), **options)


def state(cpu):
    report = cpu.snapshot()
    for key in ("stop", "fault", "canResume"):
        del report[key]
    return deepcopy((report, cpu.reg, cpu.flags, dict(cpu.memory),
                     cpu._unknown_registers, cpu._unknown_flags, cpu._copy_events))


class NativeLinkPolicyWithoutContractTests(unittest.TestCase):
    def test_no_contract_keeps_zero_and_positive_bc2_unsupported(self):
        for count in (0, 1):
            with self.subTest(count=count):
                cpu = model(count=count)
                before = state(cpu)
                with self.assertRaisesRegex(UnsupportedInstruction, "unsupported bc2"):
                    cpu.step()
                self.assertEqual(state(cpu), before)
                self.assertIsNone(cpu.snapshot()["blockCopyContract"])


class NativeLinkPolicyCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.is_file():
            raise unittest.SkipTest("requires the optional local pinned original GCC archive")
        cls.contract = CompilerBlockCopyContract(ARCHIVE.read_bytes())

    def make_cpu(self, **options):
        return model(block_copy_contract=self.contract, **options)

    def assert_atomic_fault(self, cpu, pattern):
        before = state(cpu)
        with self.assertRaisesRegex(ValueError, pattern):
            cpu.step()
        self.assertEqual(state(cpu), before)
        stopped = cpu.snapshot()
        self.assertEqual(stopped["stop"]["kind"], "fault")
        self.assertIsNotNone(stopped["fault"])
        self.assertFalse(stopped["canResume"])
        self.assertEqual(cpu.run(max_steps=2), stopped)
        with self.assertRaisesRegex(NativeExecutionError, "terminal-fault"):
            cpu.step()
        self.assertEqual(state(cpu), before)

    def assert_empty_effect(self, cpu):
        before = cpu.snapshot()
        source, destination = cpu.reg["X"], cpu.reg["AH"]
        with patch.object(cpu, "read", side_effect=AssertionError("empty copy read")) as read, \
                patch.object(cpu, "write", side_effect=AssertionError("empty copy write")) as write:
            item = cpu.step()
        read.assert_not_called()
        write.assert_not_called()
        report = cpu.snapshot()
        self.assertEqual((item.mnemonic, item.words), ("bc2", (0xfd09,)))
        self.assertEqual((cpu.pc, cpu.steps), (SITE + 1, 1))
        self.assertEqual(report["ramWords"], before["ramWords"])
        self.assertEqual(report["fixture"], before["fixture"])
        self.assertEqual(report["hostWriteFixtures"], before["hostWriteFixtures"])
        self.assertEqual(report["registers"],
            {"AH": None, "AL": 0, "X": None, "XH": 0x56, "Y": 0x7000})
        self.assertEqual(report["unknownRegisters"], ["AH", "X"])
        self.assertEqual(report["flags"], {name: None for name in ("C", "S", "N", "Z")})
        self.assertEqual(set(report["unknownFlags"]), {"C", "S", "N", "Z"})
        self.assertEqual(report["flagControl"], before["flagControl"])
        event, = report["compilerCopyEvents"]
        self.assertEqual((event["word"], event["sourceWord"], event["destinationWord"], event["words"]),
                         (SITE, source, destination, 0))
        self.assertIs(event["emptyCopyInference"], True)
        self.assertIs(event["memoryReadOrWritten"], False)
        self.assertIn("pinned GCC", event["scope"])
        self.assertIn("silicon unverified", event["scope"])
        inference = report["experimentalEmptyCompletionCopy"]
        self.assertIs(inference["enabled"], True)
        self.assertEqual(inference["word"], SITE)
        self.assertIn("zero words read or written", inference["compilerDataEffect"])
        self.assertIs(inference["otherZeroCountSitesSupported"], False)
        self.assertIs(inference["hardwareVerified"], False)
        self.assertIs(report["blockCopyContract"]["zeroCountSupported"], False)
        self.assertIs(report["blockCopyContract"]["nativeOpcodeSemanticsVerified"], False)
        for key in ("completeBoot", "hardwareAccess", "nativeOpcodeABIVerified",
                    "fullCompatibilityVerified", "constantMappingVerified", "hleServices"):
            self.assertIs(report[key], False)
        json.dumps(report, allow_nan=False)

    def test_ordinary_ram_zero_count_has_one_instruction_no_memory_effect(self):
        cpu = self.make_cpu()
        self.assertIsInstance(cpu, ExperimentalRFCOMMCPU)
        cpu.flags.update(C=True, S=True, N=True, Z=True)
        cpu.flag_control = 0xb0
        self.assert_empty_effect(cpu)

    def test_uninitialized_ordinary_pointers_and_equal_empty_extents_are_admitted(self):
        for source, destination in ((SOURCE, DESTINATION), (SOURCE, SOURCE)):
            with self.subTest(source=source, destination=destination):
                self.assert_empty_effect(self.make_cpu(source=source, destination=destination, ram={}))

    def test_null_source_at_native_destination_is_admitted_without_dereference(self):
        self.assert_empty_effect(self.make_cpu(source=0, destination=0xa01f,
            ram_ranges=((0xa01f, 0xa020),), ram={}))

    def test_null_destination_is_rejected_atomically(self):
        for source in (0, SOURCE):
            with self.subTest(source=source):
                self.assert_atomic_fault(self.make_cpu(source=source, destination=0), "ordinary RAM destination")

    def test_mmio_register_aliases_and_declaration_holes_reject_both_pointers(self):
        for pointer in (SOURCE + 4, 0x8000, 0xf000, 0xf810, 0xffe0, 0xffe3, 0xffff):
            for name in ("source", "destination"):
                with self.subTest(pointer=hex(pointer), operand=name):
                    cpu = self.make_cpu(**{name: pointer})
                    self.assert_atomic_fault(cpu, "ordinary RAM destination and null/RAM source")

    def test_constant_alias_source_and_destination_are_rejected_atomically(self):
        for name, pointer in (("source", SOURCE), ("destination", DESTINATION)):
            with self.subTest(operand=name):
                other = DESTINATION if name == "source" else SOURCE
                cpu = self.make_cpu(constants=native_table("constant", {0x6000: 0xbeef}),
                    constant_aliases=(ConstantAlias(0x6000, pointer, 1, PROVENANCE),),
                    ram_ranges=((other, other + 4),), ram={other: 0xaaaa})
                self.assert_atomic_fault(cpu, "ordinary RAM destination and null/RAM source")

    def test_event_budget_accepts_4096th_then_rejects_atomically(self):
        cpu = self.make_cpu()
        prior = {"word": SITE, "sourceWord": SOURCE, "destinationWord": DESTINATION,
                 "words": 0, "emptyCopyInference": True, "memoryReadOrWritten": False,
                 "scope": "synthetic prior empty-copy inference; silicon unverified"}
        cpu._copy_events.extend(deepcopy(prior) for _ in range(4095))
        cpu.step()
        self.assertEqual(len(cpu.snapshot()["compilerCopyEvents"]), 4096)
        self.assertEqual(cpu.snapshot()["compilerCopyEvents"][:-1], [prior] * 4095)
        cpu.pc = SITE
        cpu._unknown_registers.clear()
        self.assert_atomic_fault(cpu, "event capacity")

    def test_other_pcs_and_base_profiles_still_reject_zero(self):
        for entry in (SITE - 1, SITE + 1, 0x123400):
            with self.subTest(entry=hex(entry)):
                self.assert_atomic_fault(self.make_cpu(entry=entry), "positive bounded count")
        for cpu_type in (NativeXAPModel, ExperimentalRFCOMMCPU):
            with self.subTest(profile=cpu_type.__name__):
                self.assert_atomic_fault(self.make_cpu(cpu_type=cpu_type), "positive bounded count")

    def test_positive_counts_delegate_to_ordinary_super_copy(self):
        for count in (1, 2):
            with self.subTest(count=count):
                cpu = self.make_cpu(count=count)
                ordinary = self.make_cpu(cpu_type=ExperimentalRFCOMMCPU, count=count)
                with patch.object(ExperimentalRFCOMMCPU, "_compiler_block_copy",
                                  wraps=ExperimentalRFCOMMCPU._compiler_block_copy.__get__(cpu)) as copy:
                    cpu.step()
                copy.assert_called_once()
                ordinary.step()
                report = cpu.snapshot()
                self.assertEqual([cpu.read(DESTINATION + i) for i in range(count)],
                                 [0xbeef, 0x8001][:count])
                expected = ordinary.snapshot()
                self.assertEqual({key: report[key] for key in expected}, expected)
                self.assertNotIn("emptyCopyInference", report["compilerCopyEvents"][0])

    def test_positive_count_with_null_source_still_uses_ordinary_validation(self):
        self.assert_atomic_fault(self.make_cpu(count=1, source=0), "undeclared-data")

    def test_unknown_copy_register_inputs_are_denied_before_inference(self):
        for count in (0, 1):
            for register in ("AL", "AH", "X"):
                with self.subTest(count=count, register=register):
                    cpu = self.make_cpu(count=count)
                    cpu._unknown_registers.add(register)
                    with patch.object(cpu, "_compiler_block_copy",
                                      side_effect=AssertionError("guard bypassed")) as copy:
                        self.assert_atomic_fault(cpu, "undefined BC2 register: " + register)
                    copy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
