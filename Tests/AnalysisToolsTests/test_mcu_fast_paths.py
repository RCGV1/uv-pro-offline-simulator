"""Compare stock MCU shortcuts with the public device interfaces."""
from unittest import TestCase
from unittest.mock import Mock

from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from cortex_m_exceptions import CortexMExceptions, ExceptionModelError
from firmware_panel import FirmwarePanel
from radio_mcu_devices import RadioMCUDevices
from test_firmware_panel import command, configure, ram_pixels, window


class MCUFastPathTests(TestCase):
    def test_memory_regions_refresh_between_slices_and_after_errors(self):
        mu = Mock()
        ram = (0x1000, 0x1fff, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_regions.return_value = [ram]
        mu.ctl_get_arch.return_value = UC_ARCH_ARM
        mu.ctl_get_mode.return_value = UC_MODE_MCLASS
        core = CortexMExceptions(mu, vector_base=lambda: 0, valid_code=lambda pc: True)
        with self.assertRaisesRegex(ExceptionModelError, "not mapped"):
            with core.fixed_memory_map():
                core._mapped(0x1000, 4, UC_PROT_READ, "vector")
                core._mapped(0x1ffc, 4, UC_PROT_WRITE, "stack")
                core._mapped(0x1000, 2, UC_PROT_EXEC, "handler")
        self.assertEqual(mu.mem_regions.call_count, 1)
        mu.mem_regions.return_value = [(0x1000, 0x1fff, UC_PROT_EXEC)]
        core._mapped(0x1000, 2, UC_PROT_EXEC, "handler")
        with core.fixed_memory_map():
            with self.assertRaises(ExceptionModelError):
                core._mapped(0x1000, 4, UC_PROT_WRITE, "stack")
        self.assertEqual(mu.mem_regions.call_count, 3)

    def test_ready_requires_complete_lit_frame(self):
        panel = FirmwarePanel(2, 1)
        configure(panel)
        window(panel, 0, 1, 0, 0)
        ram_pixels(panel, 0)
        self.assertFalse(panel.ready)
        ram_pixels(panel, 0, 0xffff)
        self.assertFalse(panel.ready)
        command(panel, 0x11)
        command(panel, 0x29)
        self.assertTrue(panel.ready)
        for code in (0x28, 0x29, 0x10, 0x11, 0x01):
            command(panel, code)
            state = panel.snapshot()
            self.assertEqual(panel.ready, state["validPixels"] == 2
                             and state["displayOn"] is True and state["sleepOut"] is True)

    def test_batched_output_matches_word_writes_including_strobes(self):
        a, b = 0x40010800, 0x40010c00
        checked, batched = (RadioMCUDevices(panel=FirmwarePanel()) for _ in range(2))
        for board in (checked, batched):
            board.write(a, 4, 0x11111111)
            board.write(b, 4, 0x111)
        for address, value in [(a+12, 0x11), (b+16, 2), (b+20, 2),
                               (a+16, 0xffff0029), (b+12, 2), (b+16, 0x20000),
                               (a+20, 1), (b+12, 2)] * 80:
            checked.write(address, 4, value)
            batched.write_lcd_output(address, 4, value)
        self.assertEqual(batched.gpio, checked.gpio)
        self.assertEqual(batched.snapshot(), checked.snapshot())
        self.assertEqual(batched.panel.snapshot(), checked.panel.snapshot())
        self.assertGreater(checked.panel_bytes, 0)
