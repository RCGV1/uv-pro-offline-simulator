"""Single active-low v147 PB15 contact used for Main Menu -> channel Home."""

from mcu_menu_key import MenuKeyPin, SCANNER_READ
from radio_mcu_devices import BoardModelError
from vm_menu_pio import MenuPioNotification


GPIOB = 0x40010c00
IDR = GPIOB + 8
PIN = 1 << 15
SCANNER_RETURN = 0x08014e60
BACK_BITMAP = 1 << 3


class BackKeyContact(MenuKeyPin):
    """Use the exclusive board binding; only PB15 changes, independent of scan row."""

    def _require_input(self):
        if self._board.gpio[GPIOB][4] >> 28 & 3:
            raise BoardModelError("cannot pull Back low while PB15 is an output")

    def _read(self, address, size):
        value = self._original_read(address, size)
        if (address, size) != (IDR, 4):
            return value
        if self._pressed:
            self._require_input()
            value &= ~PIN
        mu, regs = self._runner.mu, self._runner.r
        if (mu.reg_read(regs.UC_ARM_REG_PC) == SCANNER_READ
                and mu.reg_read(regs.UC_ARM_REG_LR) & ~1 == SCANNER_RETURN
                and mu.reg_read(regs.UC_ARM_REG_R1) == PIN):
            self.scanner_reads["high" if value & PIN else "low"] += 1
        return value


class BackPioNotification(MenuPioNotification):
    """Only admit the original UART-parser notices for PB15 alone, then release."""

    EDGE_BITMAPS = (BACK_BITMAP, 0)
