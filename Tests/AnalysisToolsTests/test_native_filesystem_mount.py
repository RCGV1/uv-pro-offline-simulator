"""Original native validation/mount paths under explicit virtual SQIF inputs."""
from copy import deepcopy
from pathlib import Path
import unittest

import test_native_clock_input as clock_tests
import test_native_filesystem_input as fs_tests
import test_native_security_input as security_tests
from firmware_filesystem import FirmwareFilesystem
from native_filesystem import NativeFilesystemInput


class NativeFilesystemMountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        clock_tests.PinnedNativeClockInputTests.setUpClass.__func__(cls)
        root = Path(__file__).resolve().parents[2]
        image = root / ".local/decoded-v147/stock-v147.bin"
        if not image.is_file():
            raise unittest.SkipTest("requires the pinned optional stock OTA")
        cls.filesystem = FirmwareFilesystem(image.read_bytes())

    runtime = clock_tests.PinnedNativeClockInputTests.runtime

    def initialized(self, **changes):
        source = NativeFilesystemInput(fs_tests.encoded(fs_tests.document(**changes)), self.filesystem)
        runtime = self.runtime(clock_tests.clock_input(initialCounter=0),
            security_heap_input=security_tests.security_input(), native_link_policy=True, filesystem_input=source)
        runtime.initialize_reference_controller()
        runtime.initialize_reference_protocols()
        return runtime

    def test_original_mount_reads_header_trailer_and_registers_real_resource_image(self):
        runtime = self.initialized()
        self.assertEqual(runtime.cpu.read(0xe851), 0x0e04)
        self.assertEqual(runtime.cpu.read(0xe7f6), 0)
        result = runtime.mount_filesystem(1, 1, 1)
        self.assertEqual(result["returnedBoolean"], 1)
        self.assertEqual(result["nativeMountCount"], 1)
        self.assertGreater(result["nativeInstructions"], 1000)
        self.assertEqual((runtime.cpu.read(0xe284), runtime.cpu.read(0xe285)), (0x80, 0x1000))
        self.assertEqual((runtime.cpu.read(0xe2a4), runtime.cpu.read(0xe2a5)), (8, 0x2a64))
        self.assertEqual(runtime.cpu.read(0xe7e4), 100)
        self.assertEqual(runtime.cpu.read(0xe7e3), 0)  # No fabricated full-filesystem readiness marker.
        self.assertEqual(runtime.cpu.flash_bank, 0x3000)
        self.assertEqual(runtime.cpu.frame_stack, [])
        self.assertIsNone(runtime.cpu._fault)
        for pc in (0x28478, 0x4fbcf, 0x23016, 0x47f4a, 0x28141, 0x1af42, 0x1af10, 0x22e44, 0x1b130):
            self.assertIn(pc, runtime.cpu.instruction_words)
        for entry, tail in ((0x1af43, 0x1afef), (0x22e45, 0x22ebd)):
            self.assertIn({"entryWord": entry, "returnWord": tail, "originalTailExecuted": True,
                "extraArgumentWords": 1}, runtime.cpu.manual_epilogues)
        self.assertTrue(any(row["bank"] != 0x3002 and row["value"] == 0x4669
            for row in runtime.cpu.flash_reads))
        self.assertFalse(result["physicalPartitionMappingVerified"])
        self.assertFalse(runtime.snapshot()["completeBoot"])

    def test_bad_partition_magic_and_format_are_rejected_by_original_code(self):
        for word, value in ((0, 0), (1, 0), (2, 1), (3, 256), (20, 0)):
            table = fs_tests.document()["partitionTableWords"]
            table[word] = value
            with self.subTest(word=word):
                runtime = self.initialized(partitionTableWords=table)
                result = runtime.mount_filesystem(1, 1, 1)
                self.assertEqual(result["returnedBoolean"], 0)
                self.assertEqual(runtime.cpu.read(0xe7f6), 0)
                self.assertEqual(runtime.cpu.flash_bank, 0x3000)
                self.assertIsNone(runtime.cpu._fault)
                self.assertEqual(runtime.cpu.frame_stack, [])

    def test_wrong_resource_pointer_preserves_original_partial_failure_state(self):
        table = fs_tests.document()["partitionTableWords"]
        table[17] += 1
        runtime = self.initialized(partitionTableWords=table)
        result = runtime.mount_filesystem(1, 1, 1)
        self.assertEqual(result["returnedBoolean"], 0)
        self.assertEqual(runtime.cpu.read(0xe7f6), 0)
        self.assertEqual((runtime.cpu.read(0xe284), runtime.cpu.read(0xe285)), (0x80, 0x1001))
        self.assertEqual((runtime.cpu.read(0xe2a4), runtime.cpu.read(0xe2a5)), (0xffff, 0xffff))
        self.assertEqual(runtime.cpu.flash_bank, 0x3000)

    def test_duplicate_mount_is_not_reported_as_a_second_success(self):
        runtime = self.initialized()
        self.assertEqual(runtime.mount_filesystem(1, 1, 1)["returnedBoolean"], 1)
        self.assertEqual(runtime.mount_filesystem(1, 1, 1)["returnedBoolean"], 0)
        self.assertEqual(runtime.cpu.read(0xe7f6), 1)
        self.assertIsNone(runtime.cpu._fault)

    def test_unsupported_arguments_get_original_false_without_fabricated_storage(self):
        for args in ((2, 1, 1), (1, 1, 0), (1, 1, 2), (1, 2, 1)):
            with self.subTest(args=args):
                runtime = self.initialized()
                self.assertEqual(runtime.mount_filesystem(*args)["returnedBoolean"], 0)
                self.assertEqual(runtime.cpu.read(0xe7f6), 0)

    def test_invalid_calls_fail_before_execution(self):
        runtime = self.initialized()
        before = runtime.cpu.snapshot()
        for args in ((True, 1, 1), (1, -1, 1), (1, 1, 65536), (1, 1, 1.0)):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "bounded uint16"):
                runtime.mount_filesystem(*args)
            self.assertEqual(runtime.cpu.snapshot(), before)
        self.assertEqual(runtime.filesystem_mounts, [])
        plain = self.runtime(clock_tests.clock_input())
        old = plain.cpu.snapshot()
        with self.assertRaises(ValueError):
            plain.mount_filesystem(1, 1, 1)
        self.assertEqual(plain.cpu.snapshot(), old)

    def test_reports_detach_mutable_mount_records(self):
        runtime = self.initialized()
        result = runtime.mount_filesystem(1, 1, 1)
        before = deepcopy(runtime.filesystem_mounts)
        result["arguments"][0] = 99
        report = runtime.snapshot()
        report["filesystemMounts"][0]["arguments"][1] = 99
        self.assertEqual(runtime.filesystem_mounts, before)


if __name__ == "__main__":
    unittest.main()
