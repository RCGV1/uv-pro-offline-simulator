"""Optional native hooks for stock MCU instruction accounting and device access."""
import ctypes as c
from struct import Struct


_Hook = c.CFUNCTYPE(None, c.c_void_p, c.c_uint64, c.c_uint32, c.c_void_p)
_MemoryHook = c.CFUNCTYPE(None, c.c_void_p, c.c_int, c.c_uint64, c.c_int, c.c_int64, c.c_void_p)


class _State(c.Structure):
    _fields_ = [("base", c.c_uint32), ("end", c.c_uint32), ("credit", c.c_uint32),
                ("count", c.c_uint32), ("recent", c.c_uint32 * 256),
                ("special", c.POINTER(c.c_uint8)), ("slow", _Hook)]


class _FlashGuard(c.Structure):
    _fields_ = [("base", c.c_uint32), ("end", c.c_uint32),
                ("invalid_flash", _MemoryHook), ("flash_write", c.c_int)]


class _GPIOState(c.Structure):
    _fields_ = [("count", c.c_uint32), ("writes", c.c_uint32 * 512),
                ("write_access", c.c_int), ("slow", _MemoryHook)]


class LCDGPIOBatch:
    """Queue LCD GPIO writes until a non-LCD access or firmware observation."""

    _write = Struct("=II")

    def __init__(self, library, write_access, write, fallback, on_error, *, board=None):
        library.uvpro_gate_gpio_size.restype = c.c_uint32
        if library.uvpro_gate_gpio_size() != c.sizeof(_GPIOState):
            raise ValueError("MCU GPIO filter has an incompatible ABI")
        self.write = write
        self.board = board
        self._decode = getattr(library, "uvpro_gate_lcd", None) if board is not None else None
        if self._decode is not None:
            self._decode.argtypes = [c.POINTER(_GPIOState), c.c_uint16, c.c_uint16, c.POINTER(c.c_uint16)]
            self._decode.restype = c.c_uint32
            self._output = (c.c_uint16 * 258)()

        @_MemoryHook
        def slow(_uc, access, address, size, value, _):
            try:
                self.flush()
                fallback(access, address, size, value)
            except BaseException as error:
                on_error(error)

        self.state = _GPIOState(write_access=write_access, slow=slow)
        self._words = memoryview(self.state.writes).cast("B")

    def _replay_lcd(self, count):
        board = self.board
        # Keep individual observations until the diagnostic log is full.
        if len(board.events) < 256 or board.panel is None:
            return False
        a, b = board.gpio[0x40010800], board.gpio[0x40010C00]
        if not (board._gpio_outputs(b[0], 0x110) and board._gpio_outputs(a[0], 0x11111111)):
            return False
        output = self._output
        n = self._decode(self.state, a[12], b[12], output)
        self.state.count = 0
        a[12], b[12] = output[0], output[1]
        board.gpio_writes += count
        write = board.panel.write
        for sample in output[2:2 + n]:
            write(sample >= 256, sample & 255)
        board.panel_bytes += n
        return True

    def flush(self):
        count = self.state.count
        if count:
            # Small batches cost less to replay directly than to cross ctypes.
            if count >= 16 and self._decode is not None and self._replay_lcd(count):
                return
            self.state.count = 0
            write = self.write
            for address, value in self._write.iter_unpack(self._words[:count * self._write.size]):
                write(address, 4, value)


class MCUQuietGate:
    def __init__(self, runner, library, base, special):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UcError
        from unicorn.unicorn_py3.unicorn import uclib, uc_hook_h
        self.runner = runner
        self.library = c.CDLL(str(library))
        self.library.uvpro_gate_size.restype = c.c_uint32
        if self.library.uvpro_gate_size() != c.sizeof(_State):
            raise ValueError("MCU instruction filter has an incompatible ABI")
        self.special = (c.c_uint8 * len(runner.image))()
        self.base = base
        for pc in special:
            self.watch(pc)
        self.callback = _Hook(self._slow)
        self.state = _State(base=base, end=runner.image_end, special=self.special, slow=self.callback)
        self.exception = None
        self._lcd = None
        native_flash = getattr(self.library, "uvpro_gate_flash", None)
        if native_flash is not None:
            self.flash_callback = _MemoryHook(self._invalid_flash)
            self.flash_guard = _FlashGuard(base=base, end=runner.image_end,
                invalid_flash=self.flash_callback, flash_write=UC_MEM_WRITE)
        code = uc_hook_h()
        status = uclib.uc_hook_add(runner.mu._uch, c.byref(code), UC_HOOK_CODE,
            self.library.uvpro_gate_code, c.byref(self.state), c.c_uint64(1), c.c_uint64(0))
        if status:
            raise UcError(status)
        if native_flash is not None:
            flash = uc_hook_h()
            status = uclib.uc_hook_add(runner.mu._uch, c.byref(flash), UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                native_flash, c.byref(self.flash_guard), c.c_uint64(base & ~0xfff),
                c.c_uint64((runner.image_end - 1) | 0xfff))
            if status:
                runner.mu.hook_del(code.value)
                raise UcError(status)
            runner.mu.hook_del(runner._flash_hook)
            runner._flash_hook = flash.value
        runner.mu.hook_del(runner._code_hook)
        runner._code_hook = code.value
        if hasattr(self.library, "uvpro_gate_mmio"):
            self._lcd = LCDGPIOBatch(self.library, UC_MEM_WRITE, runner.board.write_lcd_output,
                lambda access, address, size, value: runner.mmio(
                    runner.mu, access, address, size, value, None), self._abort, board=runner.board)
            peripheral = uc_hook_h()
            status = uclib.uc_hook_add(runner.mu._uch, c.byref(peripheral),
                UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.library.uvpro_gate_mmio,
                c.byref(self._lcd.state), c.c_uint64(0x40000000), c.c_uint64(0x40023FFF))
            if status:
                raise UcError(status)
            runner.mu.hook_del(runner._peripheral_hook)
            runner._peripheral_hook = peripheral.value

    def _abort(self, error):
        # ctypes callbacks must stop and return before Python can rethrow.
        self.exception = error
        self.runner.mu.emu_stop()

    def watch(self, pc):
        if self.base <= pc < self.runner.image_end:
            self.special[pc - self.base] = 1

    def flush(self):
        if self._lcd is not None:
            self._lcd.flush()
        state, run = self.state, self.runner
        count = state.count
        state.count = state.credit = 0
        if count:
            run.count += count
            run.recent.extend(state.recent[max(0, count - 96):count])
            run.contexts[run.exceptions.active_exception] += count
            cycles = count * run.cpi
            run.board._advance_validated(cycles)
            run.core._advance_validated(cycles)

    def _slow(self, _uc, address, size, _user):
        run = self.runner
        try:
            self.flush()
            run.code(run.mu, address, size, None)
            self._grant()
        except BaseException as error:
            self._abort(error)

    def _invalid_flash(self, _uc, access, address, size, value, _user):
        run = self.runner
        try:
            run.flash_access(run.mu, access, address, size, value, None)
        except BaseException as error:
            self._abort(error)

    def _grant(self):
        run = self.runner
        if run.stop or run.action or run.core.has_pending:
            return
        limit = min(run.limit - run.count, run._host_clock_check_at - run.count)
        if not run.exceptions.active_exception and run.needs_uart_admission():
            # Keep the original poll cadence when a byte could enter the UART.
            limit = min(limit, 255 - run.count % 256)
        clocks = [run.core.cycles_until_event()]
        if run.board._active_uart_rx:
            clocks.append(run.board.cycles_until_event())
        timer = run.board.timer
        if timer[0] & 1:
            clocks.append(((timer[0x2c] & 0xffff) + 1 - timer[0x24])
                * ((timer[0x28] & 0xffff) + 1) - run.board.timer_cycles)
        for cycles in clocks:
            if cycles is not None:
                limit = min(limit, (cycles - 1) // run.cpi)
        if run._guest_timing is not None:
            remaining = run._guest_timing.remaining_cycles(run.core.cycles)
            # Leave enough credit for the largest Thumb IT group. The checked
            # hook handles the actual timing boundary and event admission.
            limit = min(limit, remaining // run.cpi - 5)
        self.state.credit = max(0, min(limit, 255))
