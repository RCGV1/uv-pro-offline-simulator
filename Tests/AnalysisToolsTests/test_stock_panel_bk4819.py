import unittest
from pathlib import Path

from stock_panel_bk4819 import StockPanelBK4819
from vm_pio import CSR8670BGAInputs


_STOCK_VM = Path(__file__).resolve().parents[2] / ".local/decoded-v147/vm.normalized.bin"


class _StockBus:
    """Replay the actual VM's CS and open-drain clock and data sequence."""

    def __init__(self):
        self.pio = CSR8670BGAInputs()
        self.radio = StockPanelBK4819()
        self.pio.attach_rf(self.radio)

    def _begin(self):
        s, c, d = self.radio.SELECT, self.radio.CLOCK, self.radio.DATA
        self.pio.set_output(s | c | d, s)
        self.pio.set_direction(s | c | d, s)
        self.pio.set_direction(d, d)
        self.pio.set_output(s, 0)
        self.pio.set_direction(c, c)

    def _end(self):
        self.pio.set_direction(self.radio.DATA, 0)
        self.pio.set_direction(self.radio.CLOCK, 0)
        self.pio.set_output(self.radio.SELECT, self.radio.SELECT)

    def _send_byte(self, byte):
        c, d = self.radio.CLOCK, self.radio.DATA
        for shift in range(7, -1, -1):
            self.pio.set_direction(d, 0 if byte & 1 << shift else d)
            self.pio.set_direction(c, 0)
            self.pio.set_direction(c, c)

    def write(self, register, value):
        self._begin()
        self._send_byte(register)
        self._send_byte(value >> 8)
        self._send_byte(value & 0xFF)
        self._end()

    def read(self, register):
        self._begin()
        self._send_byte(register | 0x80)
        c, d = self.radio.CLOCK, self.radio.DATA
        self.pio.set_direction(d, 0)
        value = 0
        for _ in range(16):
            self.pio.set_direction(c, 0)
            value = value << 1 | int(bool(self.pio.get() & d))
            self.pio.set_direction(c, c)
        self._end()
        return value


class StockPanelBK4819Tests(unittest.TestCase):
    @unittest.skipUnless(_STOCK_VM.is_file(), "requires the normalized stock v147 VM")
    def test_stock_vm_uses_the_serial_bus_for_receive_and_transmit(self):
        from probe_vm_boot import pinned_sections
        from render_startup_scene import invoke_guest
        from vm_assisted_hle import AssistedMemoryVM

        words, _, constants = pinned_sections(_STOCK_VM.read_bytes())
        pio = CSR8670BGAInputs()
        radio = StockPanelBK4819()
        pio.attach_rf(radio)
        vm = AssistedMemoryVM(words, constants, AssistedMemoryVM.IMPLEMENTED,
                              pio=pio, logical_stack_contract=True)
        invoke_guest(vm, 0x16CD4)
        invoke_guest(vm, 0x169D3, 0x30)
        self.assertEqual(vm.reg["AL"], 0xBFF1)
        invoke_guest(vm, 0x16E2B)
        self.assertEqual(vm.reg["AL"], 0)
        radio.set_signal(True, 220)
        invoke_guest(vm, 0x16E2B)
        self.assertEqual(vm.reg["AL"], 220)
        invoke_guest(vm, 0x16CBF)
        self.assertTrue(radio.transmitting)
        self.assertEqual(radio.mode, 0xC1FE)
        invoke_guest(vm, 0x16CF5)
        self.assertFalse(radio.transmitting)

    def test_receive_returns_idle_samples_and_tracks_carrier(self):
        bus = _StockBus()
        self.assertIsNone(bus.radio.snapshot()["frequencyHz"])
        bus.write(0x38, 0xAE24)
        bus.write(0x39, 0x00DC)
        self.assertEqual(bus.radio.snapshot()["frequencyHz"], 144_625_000)
        bus.write(0x30, 0xBFF1)
        bus.write(0x3F, 0x000C)
        self.assertEqual(bus.read(0x30), 0xBFF1)
        self.assertEqual(bus.read(0x67), 0)
        self.assertEqual(bus.read(0x0C), 0)
        bus.radio.set_signal(True, 220)
        self.assertEqual(bus.read(0x67), 220)
        self.assertEqual(bus.read(0x0C), 3)
        self.assertEqual(bus.read(0x02), 8)
        bus.write(0x02, 0)
        self.assertEqual(bus.read(0x0C), 2)
        bus.radio.set_signal(False)
        self.assertEqual(bus.read(0x67), 0)
        self.assertEqual(bus.read(0x0C), 1)
        self.assertEqual(bus.read(0x02), 4)

    def test_transmitter_activity_depends_on_the_firmware_register(self):
        bus = _StockBus()
        bus.radio.set_signal(True, 220)
        bus.write(0x30, 0xBFF1)
        self.assertTrue(bus.radio.snapshot()["receiving"])
        bus.write(0x30, 0xC3FE)
        self.assertTrue(bus.radio.snapshot()["transmitting"])
        self.assertFalse(bus.radio.snapshot()["receiving"])
        self.assertEqual(bus.read(0x67), 0)
        bus.write(0x30, 0)
        self.assertFalse(bus.radio.snapshot()["transmitting"])
        self.assertFalse(bus.radio.snapshot()["receiving"])
        self.assertEqual(list(bus.radio.transactions)[-1], ("write", 0x30, 0))

    def test_serial_frame_can_start_with_clock_already_low(self):
        bus = _StockBus()
        s, c = bus.radio.SELECT, bus.radio.CLOCK
        bus.pio.set_output(s | c, s)
        bus.pio.set_direction(s | c, s | c)
        bus.pio.set_output(s, 0)
        for value in (0x30, 0xBF, 0xF1):
            bus._send_byte(value)
        bus.pio.set_output(s, s)
        self.assertEqual(bus.read(0x30), 0xBFF1)

    def test_reset_preserves_chip_id_and_clears_registers(self):
        bus = _StockBus()
        self.assertEqual(bus.read(0), 0x4819)
        bus.write(0x30, 0xBFF1)
        bus.write(0, 0x8000)
        bus.write(0, 0)
        self.assertEqual(bus.read(0), 0x4819)
        self.assertEqual(bus.read(0x30), 0)

    def test_incomplete_write_does_not_change_chip_state(self):
        bus = _StockBus()
        bus._begin()
        bus._send_byte(0x30)
        bus._send_byte(0xC3)
        bus._end()
        self.assertEqual(bus.read(0x30), 0)
        self.assertEqual(bus.radio.write_count, 0)
