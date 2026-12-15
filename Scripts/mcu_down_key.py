"""Pinned v147 Down contact: PA9 scan row to PC15 sense column."""

from emulate_radio_mcu import RadioMCURunner
from mcu_menu_key import GPIOA, SCANNER_READ
from radio_mcu_devices import BoardModelError, RadioMCUDevices
from vm_menu_pio import MenuPioNotification


GPIOC = 0x40011000
ROW_MASK = 1 << 9
COLUMN_MASK = 1 << 15
DOWN_BITMAP = 1 << 1
SCAN_RETURN = 0x08014e26


class DownPioNotification(MenuPioNotification):
    EDGE_BITMAPS = (DOWN_BITMAP, 0)


class DownKeyContact:
    """Close one matrix intersection; the stock MCU continues to drive the row."""

    def __init__(self, runner):
        if (type(runner) is not RadioMCURunner or not runner.supports_v147_keypad()
                or not runner.live_uart or not runner.gui_initialized
                or getattr(runner.board.read, "__func__", None) is not RadioMCUDevices.read):
            raise ValueError("Down contact requires an initialized stock live MCU and unbound board")
        self._runner = runner
        self._board = runner.board
        self._original_read = self._board.read
        self._closed = self._pressed = False
        self.scanner_reads = {"low": 0, "high": 0}
        self._board.read = self._read

    def set_pressed(self, pressed):
        if self._closed or type(pressed) is not bool:
            raise ValueError("Down switch requires a bound board and a boolean contact state")
        self._pressed = pressed

    def _read(self, address, size):
        value = self._original_read(address, size)
        if (address, size) != (GPIOC + 8, 4):
            return value
        row_mode = self._board.gpio[GPIOA][4] >> 4 & 0xf
        col_mode = self._board.gpio[GPIOC][4] >> 28 & 0xf
        if self._pressed and (not row_mode & 3 or row_mode & 8 or col_mode & 3):
            raise BoardModelError("Down requires GPIO PA9 output and PC15 input")
        if self._pressed and not self._board.gpio[GPIOA][12] & ROW_MASK:
            value &= ~COLUMN_MASK
        mu, regs = self._runner.mu, self._runner.r
        if (mu.reg_read(regs.UC_ARM_REG_PC) == SCANNER_READ
                and mu.reg_read(regs.UC_ARM_REG_LR) & ~1 == SCAN_RETURN
                and mu.reg_read(regs.UC_ARM_REG_R1) == COLUMN_MASK
                and not self._board.gpio[GPIOA][12] & ROW_MASK):
            self.scanner_reads["high" if value & COLUMN_MASK else "low"] += 1
        return value

    def close(self):
        if not self._closed:
            self._pressed = False
            self._board.read = self._original_read
            self._closed = True
