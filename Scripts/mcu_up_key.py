"""Pinned v147 Up contact: PA9 scan row to PC13 sense column."""

from mcu_down_key import GPIOC, ROW_MASK, SCAN_RETURN, DownKeyContact
from mcu_menu_key import GPIOA, SCANNER_READ
from radio_mcu_devices import BoardModelError
from vm_menu_pio import MenuPioNotification


COLUMN_MASK = 1 << 13
UP_BITMAP = 1 << 4


class UpPioNotification(MenuPioNotification):
    EDGE_BITMAPS = (UP_BITMAP, 0)


class UpKeyContact(DownKeyContact):
    """Reuse the PA9 contact lifecycle while selecting the stock PC13 column."""

    def _read(self, address, size):
        value = self._original_read(address, size)
        if (address, size) != (GPIOC + 8, 4):
            return value
        row_mode = self._board.gpio[GPIOA][4] >> 4 & 0xf
        col_mode = self._board.gpio[GPIOC][4] >> 20 & 0xf
        if self._pressed and (not row_mode & 3 or row_mode & 8 or col_mode & 3):
            raise BoardModelError("Up requires GPIO PA9 output and PC13 input")
        if self._board.gpio[GPIOA][12] & ROW_MASK:
            return value
        if self._pressed:
            value &= ~COLUMN_MASK
        mu, regs = self._runner.mu, self._runner.r
        if (mu.reg_read(regs.UC_ARM_REG_PC) == SCANNER_READ
                and mu.reg_read(regs.UC_ARM_REG_LR) & ~1 == SCAN_RETURN
                and mu.reg_read(regs.UC_ARM_REG_R1) == COLUMN_MASK):
            self.scanner_reads["high" if value & COLUMN_MASK else "low"] += 1
        return value
