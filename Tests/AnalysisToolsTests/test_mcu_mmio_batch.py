"""Ordering tests for the native LCD GPIO bridge."""

import ctypes as c
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from unicorn import UC_MEM_READ, UC_MEM_WRITE

import mcu_quiet_gate


ROOT = Path(__file__).resolve().parents[2]


class NativeMMIOBatchTests(unittest.TestCase):
    def test_lcd_writes_keep_bus_order_across_capacity_and_read_boundaries(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "gate.so"
            subprocess.run(["cc", "-O3", "-shared", "-fPIC", str(ROOT / "Scripts/mcu_quiet_gate.c"),
                            "-o", str(path)], check=True)
            library = c.CDLL(str(path))
            self.assertTrue(hasattr(mcu_quiet_gate, "LCDGPIOBatch"),
                            "the compiled hook needs a batch adapter")
            observed = []
            errors = []
            batch = mcu_quiet_gate.LCDGPIOBatch(library, UC_MEM_WRITE,
                lambda address, size, value: observed.append((UC_MEM_WRITE, address, size, value)),
                lambda kind, address, size, value: observed.append((kind, address, size, value)),
                errors.append)
            hook = library.uvpro_gate_mmio
            hook.argtypes = [c.c_void_p, c.c_int, c.c_uint64, c.c_int, c.c_int64, c.c_void_p]
            hook.restype = None
            for value in range(513):
                hook(None, UC_MEM_WRITE, 0x4001080C, 4, value, c.byref(batch.state))
            self.assertGreater(len(observed), 0, "the capacity boundary must drain the batch")
            self.assertLess(len(observed), 513, "writes should remain queued between boundaries")
            hook(None, UC_MEM_READ, 0x4001080C, 4, 0, c.byref(batch.state))
            hook(None, UC_MEM_WRITE, 0x4001080C, 2, 7, c.byref(batch.state))
            hook(None, UC_MEM_WRITE, 0x40010C10, 4, -1, c.byref(batch.state))
            hook(None, UC_MEM_WRITE, 0x4001100C, 4, 22, c.byref(batch.state))
            hook(None, UC_MEM_WRITE, 0x40010C14, 4, 2, c.byref(batch.state))
            self.assertEqual(observed[-1], (UC_MEM_WRITE, 0x4001100C, 4, 22))
            batch.flush()
            self.assertEqual(observed, [
                *((UC_MEM_WRITE, 0x4001080C, 4, value) for value in range(513)),
                (UC_MEM_READ, 0x4001080C, 4, 0), (UC_MEM_WRITE, 0x4001080C, 2, 7),
                (UC_MEM_WRITE, 0x40010C10, 4, 0xFFFFFFFF),
                (UC_MEM_WRITE, 0x4001100C, 4, 22), (UC_MEM_WRITE, 0x40010C14, 4, 2),
            ])
            batch.flush()
            self.assertEqual(len(observed), 518)
            self.assertEqual(errors, [])
