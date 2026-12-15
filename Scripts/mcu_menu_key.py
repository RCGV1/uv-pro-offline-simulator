"""Active-low MENU switch input for the pinned stock v147 display MCU."""

from emulate_radio_mcu import RadioMCURunner
from radio_mcu_devices import BoardModelError, RadioMCUDevices


GPIOA = 0x40010800
IDR = GPIOA + 8
PIN = 1 << 8
SCANNER_READ = 0x08008fa0
SCANNER_RETURN = 0x08014e70
KEY_OPCODE = 0x09
MENU_BITMAP = 1 << 5


class MenuKeyPin:
    """Drive one external contact, leaving the stock scanner and UART untouched."""

    def __init__(self, runner):
        if (type(runner) is not RadioMCURunner or not runner.supports_v147_keypad()
                or not runner.live_uart or not runner.gui_initialized
                or getattr(runner.board.read, "__func__", None) is not RadioMCUDevices.read):
            raise ValueError("MENU pin requires an initialized stock live MCU and unbound board")
        self._runner = runner
        self._board = runner.board
        self._original_read = self._board.read
        self._closed = False
        self._pressed = False
        self.scanner_reads = {"low": 0, "high": 0}
        self._board.read = self._read

    def set_pressed(self, pressed):
        if self._closed or type(pressed) is not bool:
            raise ValueError("MENU switch requires a bound board and a boolean contact state")
        if pressed:
            self._require_input()
        self._pressed = pressed

    def _require_input(self):
        # PA8 is the first CRH pin; MODE must be input, not an MCU-driven output.
        if self._board.gpio[GPIOA][4] & 3:
            raise BoardModelError("cannot pull MENU low while PA8 is an output")

    def _read(self, address, size):
        value = self._original_read(address, size)
        if address == IDR and size == 4:
            if self._pressed:
                self._require_input()
                value &= ~PIN
            mu, regs = self._runner.mu, self._runner.r
            if (mu.reg_read(regs.UC_ARM_REG_PC) == SCANNER_READ
                    and mu.reg_read(regs.UC_ARM_REG_LR) & ~1 == SCANNER_RETURN
                    and mu.reg_read(regs.UC_ARM_REG_R1) == PIN):
                self.scanner_reads["high" if value & PIN else "low"] += 1
        return value

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if not self._closed:
            self._pressed = False
            self._board.read = self._original_read
            self._closed = True
