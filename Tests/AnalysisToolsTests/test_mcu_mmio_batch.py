"""Ordering tests for the native LCD GPIO bridge."""

import ctypes as c
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from unicorn import UC_MEM_READ, UC_MEM_WRITE

import mcu_quiet_gate
from firmware_panel import FirmwarePanel
from radio_mcu_devices import RadioMCUDevices
from test_firmware_panel import IMAGE, command, configure, window


ROOT = Path(__file__).resolve().parents[2]


class NativeMMIOBatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        path = Path(directory.name) / "gate.so"
        subprocess.run(["cc", "-O3", "-shared", "-fPIC", str(ROOT / "Scripts/mcu_quiet_gate.c"),
                        "-o", str(path)], check=True)
        cls.library = c.CDLL(str(path))
        hook = cls.library.uvpro_gate_mmio
        hook.argtypes = [c.c_void_p, c.c_int, c.c_uint64, c.c_int, c.c_int64, c.c_void_p]
        hook.restype = None

    @unittest.skipUnless(IMAGE.is_file(), "requires stock v147 MCU flash")
    def test_stock_slices_stop_at_same_instruction_as_unicorn_counter(self):
        from emulate_radio_mcu import RadioMCURunner
        image = IMAGE.read_bytes()
        reference, gated = (RadioMCURunner(image, live_uart=True) for _ in range(2))
        gated.enable_quiet_gate(self.library._name)
        total = 0
        for budget in (1, 1, 2, 3, 127, 255, 256, 257, 1024, 5057, 32000):
            total += budget
            for cpu in (reference, gated):
                cpu.advance_live(budget, include_diagnostics=False)
                self.assertEqual(cpu.stop["reason"], "instruction-budget")
                self.assertEqual(cpu.count, total)
            self.assertEqual(gated.stop, reference.stop)
            self.assertEqual(gated.recent, reference.recent)
            self.assertEqual(gated.contexts, reference.contexts)
            self.assertEqual(gated.core.snapshot(), reference.core.snapshot())
            self.assertEqual(gated.board.snapshot(), reference.board.snapshot())
            self.assertEqual(gated.mu.mem_read(0x20000000, 0x5000),
                             reference.mu.mem_read(0x20000000, 0x5000))

    def test_lcd_writes_keep_bus_order_across_capacity_and_read_boundaries(self):
        library = self.library
        self.assertTrue(hasattr(mcu_quiet_gate, "LCDGPIOBatch"),
                        "the compiled hook needs a batch adapter")
        observed = []
        errors = []
        batch = mcu_quiet_gate.LCDGPIOBatch(library, UC_MEM_WRITE,
            lambda address, size, value: observed.append((UC_MEM_WRITE, address, size, value)),
            lambda kind, address, size, value: observed.append((kind, address, size, value)),
            errors.append)
        hook = library.uvpro_gate_mmio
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

    def test_native_edges_match_scalar_output_across_modes_and_partial_pixels(self):
        a, b = 0x40010800, 0x40010c00
        slow, fast = (RadioMCUDevices(panel=FirmwarePanel(5, 3)) for _ in range(2))
        for board in (slow, fast):
            configure(board.panel)
            window(board.panel, 0, 4, 0, 2)
            command(board.panel, 0x2c)
            board.write(a, 4, 0x11111111)
            board.write(b, 4, 0x111)
        errors = []
        batch = mcu_quiet_gate.LCDGPIOBatch(self.library, UC_MEM_WRITE,
            fast.write_lcd_output, lambda _, addr, size, value: fast.write(addr, size, value),
            errors.append, board=fast)
        hook = self.library.uvpro_gate_mmio

        def send(addr, value):
            slow.write(addr, 4, value)
            hook(None, UC_MEM_WRITE, addr, 4, value, c.byref(batch.state))

        def check():
            batch.flush()
            self.assertFalse(errors)
            self.assertEqual(fast.gpio, slow.gpio)
            self.assertEqual(fast.snapshot(), slow.snapshot())
            self.assertEqual(fast.panel.snapshot(), slow.panel.snapshot())
            self.assertEqual(fast.panel._ram, slow.panel._ram)

        # Fill the event log, cross the native queue capacity, then split
        # pixel pairs over multiple flushes. A pin-mode change drains writes.
        for config in (0x111, 0, 0x111):
            send(b, config)
            for i in range(117):
                send(b + 12, 4)
                send(a + 12, 0x12340000 | i)
                send(a + 16, 0x00030002)
                send(a + 20, 8)
                send(b + 16, 0x00020002)
                send(b + 20, 2)
            check()
        self.assertGreater(fast.panel.pixel_writes, 0)
        self.assertGreater(batch._output[1], 0)
        for code in (0x28, 0x29) * 6:
            send(b + 12, 0)
            send(a + 12, code)
            send(b + 12, 2)
        check()
