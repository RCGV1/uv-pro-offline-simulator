"""Offline, hook-free Cortex-M basic exception entry and return for Unicorn.

SVCall (11), PendSV (14), SysTick (15), and 64 external IRQs (16..79) are
modeled. The caller owns
interrupt priority, pending state, PRIMASK/BASEPRI/FAULTMASK delivery decisions,
and Unicorn interrupt hooks. No instruction or firmware service is replaced.
The parent must stop emulation before calling either transition method.

CMSIS 5.5.1 RTOS2/RTX/Source/GCC/irq_cm3.S restores R4-R11 in firmware, writes
PSP, and changes EXC_RETURN when scheduling. Consequently an exception return
uses the *current* selected stack, not necessarily the frame entered here.
Floating-point frames, non-base Thread returns, and tail chaining are not
modeled. Stack addresses are bounded by [ram_start, ram_end).
"""

from contextlib import contextmanager
from dataclasses import dataclass
import struct
from typing import Callable

from unicorn import (
    UC_ARCH_ARM, UC_MODE_BIG_ENDIAN, UC_MODE_MCLASS, UC_PROT_EXEC,
    UC_PROT_READ, UC_PROT_WRITE, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CONTROL, UC_ARM_REG_FAULTMASK, UC_ARM_REG_IPSR,
    UC_ARM_REG_LR, UC_ARM_REG_MSP, UC_ARM_REG_PC, UC_ARM_REG_PSP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_XPSR,
)


class ExceptionModelError(ValueError):
    """Unsupported or invalid exception, stack, vector, or Unicorn CPU state."""


_SUPPORTED = frozenset((11, 14, 15, *range(16, 80)))
_BASIC_RETURNS = frozenset((0xFFFFFFF1, 0xFFFFFFF9, 0xFFFFFFFD))
_T = 1 << 24
_ALIGN = 1 << 9
_IPSR = 0x1FF
_IT_ICI = (3 << 25) | (0x3F << 10)
_FRAME_REGS = (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_XPSR,
)


@dataclass(frozen=True)
class _Activation:
    exception: int
    interrupted: int
    bank: int
    frame_sp: int
    msp: int
    handler_msp: int
    exc_return: int


class CortexMExceptions:
    """Synchronous basic-frame transitions on a stopped ARM M-class Unicorn.

    vector_base() supplies the current 128-byte-aligned VTOR address.
    valid_code(even_pc) must authorize each handler and stacked return PC;
    executable mapping permissions are checked independently. Both transition
    methods return the actual even PC read back from Unicorn.

    PRIMASK and BASEPRI are preserved. FAULTMASK is preserved on entry and
    cleared on return, as required for these non-NMI exceptions. The caller
    must decide whether a masked exception can be delivered before enter().
    PSP returns require a balanced handler MSP and leave that MSP unchanged,
    including any original MSP frame retained by an initial RTX PSP switch.
    """

    def __init__(self, mu, *, vector_base: Callable[[], int],
                 valid_code: Callable[[int], bool], ram_start=0x20000000,
                 ram_end=0x20005000, stack_align=True, max_depth=8):
        if not callable(vector_base) or not callable(valid_code):
            raise ExceptionModelError("vector_base and valid_code must be callable")
        if (type(ram_start) is not int or type(ram_end) is not int or
                not 0 <= ram_start < ram_end <= 0x100000000 or
                (ram_start | ram_end) & 3):
            raise ExceptionModelError("RAM bounds must be an ordered word-aligned range")
        if type(stack_align) is not bool:
            raise ExceptionModelError("stack_align must be a boolean")
        if type(max_depth) is not int or max_depth < 1:
            raise ExceptionModelError("max_depth must be a positive integer")
        self.mu = mu
        self._regions = None
        self.vector_base = vector_base
        self.valid_code = valid_code
        self.ram_start = ram_start
        self.ram_end = ram_end
        self.stack_align = stack_align
        self.max_depth = max_depth
        self._active = []
        self._events = []
        self._entries = 0
        self._returns = 0
        try:
            # The ARM mode query in Unicorn 2.1.4 leaks its native JIT guard.
            # Control inspection validates creation flags without that path.
            mode = mu.ctl_get_mode()
            if (mu.ctl_get_arch() != UC_ARCH_ARM or
                    not mode & UC_MODE_MCLASS or mode & UC_MODE_BIG_ENDIAN):
                raise ExceptionModelError("requires little-endian ARM M-class Unicorn")
        except (UcError, AttributeError, TypeError) as error:
            raise ExceptionModelError("cannot inspect Unicorn CPU mode") from error

    @property
    def active_exception(self) -> int:
        return self._active[-1].exception if self._active else 0

    @property
    def events(self) -> list:
        """Bounded diagnostic snapshots, never scheduler or CPU state inputs."""
        return [event.copy() for event in self._events]

    @property
    def entries(self) -> int:
        return self._entries

    @property
    def returns(self) -> int:
        return self._returns

    @staticmethod
    def _address(value, label):
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
            raise ExceptionModelError(f"{label} must be a 32-bit address")
        return value

    @contextmanager
    def fixed_memory_map(self):
        """Reuse only mapping metadata while the caller keeps mappings fixed."""
        previous = self._regions
        self._regions = sorted(self.mu.mem_regions())
        try:
            yield
        finally:
            self._regions = previous

    def _mapped(self, address, size, permissions, label):
        end = address + size
        if size <= 0 or address < 0 or end > 0x100000000:
            raise ExceptionModelError(f"invalid {label} range")
        cursor = address
        regions = self._regions if self._regions is not None else sorted(self.mu.mem_regions())
        for start, last, access in regions:
            if last < cursor:
                continue
            if start > cursor or access & permissions != permissions:
                break
            cursor = min(end, last + 1)
            if cursor == end:
                return
        raise ExceptionModelError(f"{label} is not mapped with required permissions")

    def _code(self, pc, label):
        self._address(pc, label)
        if pc & 1:
            raise ExceptionModelError(f"{label} must be an even stacked/instruction PC")
        try:
            allowed = self.valid_code(pc)
        except Exception as error:
            raise ExceptionModelError(f"{label} code validation failed") from error
        if not allowed:
            raise ExceptionModelError(f"{label} is outside authorized code")
        self._mapped(pc, 2, UC_PROT_EXEC, label)

    def _stack_pointer(self, sp, label):
        if sp & 3 or not self.ram_start <= sp <= self.ram_end:
            raise ExceptionModelError(f"{label} must be a word-aligned RAM stack pointer")

    def _stack_frame(self, sp, size, permissions):
        self._stack_pointer(sp, "frame SP")
        if sp + size > self.ram_end:
            raise ExceptionModelError("exception frame extends outside RAM")
        self._mapped(sp, size, permissions, "exception frame")

    def _cpu(self):
        mu = self.mu
        control = mu.reg_read(UC_ARM_REG_CONTROL)
        xpsr = mu.reg_read(UC_ARM_REG_XPSR)
        if control & ~3:
            raise ExceptionModelError("unsupported CONTROL or floating-point context")
        if not xpsr & _T:
            raise ExceptionModelError("CPU is not in Thumb state")
        if ((xpsr & _IPSR) != self.active_exception or
                mu.reg_read(UC_ARM_REG_IPSR) != self.active_exception):
            raise ExceptionModelError("Unicorn IPSR does not match active exception nesting")

        # Unicorn's banked-register API applies MRS privilege checks. Inspect
        # unprivileged Thread banks in a temporary Handler view, then restore
        # the entire CPU context; no instruction, memory, or mask is changed.
        context = None
        try:
            if control & 1 and not self.active_exception:
                context = mu.context_save()
                mu.reg_write(UC_ARM_REG_XPSR, (xpsr & ~_IPSR) | 11)
            msp = mu.reg_read(UC_ARM_REG_MSP)
            psp = mu.reg_read(UC_ARM_REG_PSP)
        finally:
            if context is not None:
                mu.context_restore(context)
        bank_sp = msp if self.active_exception or not control & 2 else psp
        if mu.reg_read(UC_ARM_REG_SP) != bank_sp:
            raise ExceptionModelError("Unicorn active SP disagrees with MSP/PSP selection")
        return control, xpsr, msp, psp

    def _record(self, event):
        self._events.append(event)
        del self._events[:-256]

    def _transition(self, action, memory=None):
        """Rollback CPU and the sole stacking write if a backend check fails."""
        context = self.mu.context_save()
        before = bytes(self.mu.mem_read(memory[0], len(memory[1]))) if memory else None
        try:
            if memory:
                self.mu.mem_write(*memory)
            action()
        except Exception as error:
            try:
                if memory:
                    self.mu.mem_write(memory[0], before)
            finally:
                self.mu.context_restore(context)
            raise ExceptionModelError("Unicorn exception transition failed and was rolled back") from error

    def enter(self, exception: int, return_pc: int | None = None) -> int:
        """Stack the interrupted context and enter the current real vector."""
        try:
            return self._enter(exception, return_pc)
        except UcError as error:
            raise ExceptionModelError("Unicorn state unavailable during exception entry") from error

    def _enter(self, exception, return_pc):
        if type(exception) is not int or exception not in _SUPPORTED:
            raise ExceptionModelError("only SVC 11, PendSV 14, SysTick 15, and external IRQs 16..79 are supported")
        if len(self._active) >= self.max_depth:
            raise ExceptionModelError("maximum exception nesting depth reached")
        if any(item.exception == exception for item in self._active):
            raise ExceptionModelError("an already active exception cannot nest itself")
        mu = self.mu
        control, xpsr, msp, psp = self._cpu()
        bank = UC_ARM_REG_PSP if not self.active_exception and control & 2 else UC_ARM_REG_MSP
        sp = psp if bank == UC_ARM_REG_PSP else msp
        self._stack_pointer(sp, "interrupted SP")
        self._stack_pointer(msp, "handler MSP")
        pad = 4 if self.stack_align and sp & 4 else 0
        frame_sp = sp - 32 - pad
        self._stack_frame(frame_sp, 32 + pad, UC_PROT_READ | UC_PROT_WRITE)
        if bank == UC_ARM_REG_PSP:
            # A handler must have usable MSP space even before its first push.
            self._stack_frame(msp - 4, 4, UC_PROT_READ | UC_PROT_WRITE)
        pc = mu.reg_read(UC_ARM_REG_PC) if return_pc is None else return_pc
        self._code(pc, "return PC")
        try:
            base = self.vector_base()
        except Exception as error:
            raise ExceptionModelError("vector_base callback failed") from error
        self._address(base, "vector base")
        if base & 0x7F:
            raise ExceptionModelError("vector base must be 128-byte aligned")
        vector_address = base + exception * 4
        self._mapped(vector_address, 4, UC_PROT_READ, "exception vector")
        vector = struct.unpack("<I", mu.mem_read(vector_address, 4))[0]
        if not vector & 1:
            raise ExceptionModelError("exception vector must have its Thumb bit set")
        self._code(vector & ~1, "handler PC")
        values = [mu.reg_read(reg) for reg in _FRAME_REGS]
        values[6] = pc
        values[7] = (xpsr & ~_ALIGN) | (_ALIGN if pad else 0)
        exc_return = (0xFFFFFFF1 if self.active_exception else
                      0xFFFFFFFD if bank == UC_ARM_REG_PSP else 0xFFFFFFF9)
        handler_msp = frame_sp if bank == UC_ARM_REG_MSP else msp
        active = _Activation(exception, self.active_exception, bank, frame_sp,
                             msp, handler_msp, exc_return)

        def apply():
            mu.reg_write(UC_ARM_REG_XPSR, (xpsr & ~(_IPSR | _ALIGN | _IT_ICI)) | exception)
            mu.reg_write(bank, frame_sp)
            mu.reg_write(UC_ARM_REG_LR, exc_return)
            mu.reg_write(UC_ARM_REG_PC, vector)
            if (mu.reg_read(UC_ARM_REG_IPSR) != exception or
                    mu.reg_read(UC_ARM_REG_SP) != handler_msp or
                    mu.reg_read(bank) != frame_sp or
                    mu.reg_read(UC_ARM_REG_PC) != vector & ~1):
                raise ExceptionModelError("Unicorn handler entry state mismatch")

        self._transition(apply, (frame_sp, struct.pack("<8I", *values)))
        self._active.append(active)
        self._entries += 1
        self._record(dict(event="enter", exception=exception,
                          interrupted_exception=active.interrupted, stack_bank="PSP" if bank == UC_ARM_REG_PSP else "MSP",
                          frame_sp=frame_sp, sp=sp, padding=pad, pc=vector & ~1,
                          stacked_pc=pc, exc_return=exc_return))
        return vector & ~1

    def return_from_exception(self, exc_return: int) -> int:
        """Unstack the current EXC_RETURN-selected MSP/PSP basic frame."""
        try:
            return self._return(exc_return)
        except UcError as error:
            raise ExceptionModelError("Unicorn state unavailable during exception return") from error

    def _return(self, exc_return):
        if type(exc_return) is not int or exc_return not in _BASIC_RETURNS:
            raise ExceptionModelError("invalid EXC_RETURN or unsupported floating-point frame")
        if not self._active:
            raise ExceptionModelError("exception return requires an active handler")
        mu = self.mu
        control, _, msp, psp = self._cpu()
        active = self._active[-1]
        handler_return = exc_return == 0xFFFFFFF1
        if handler_return != (len(self._active) > 1):
            raise ExceptionModelError("EXC_RETURN mode is inconsistent with exception nesting")
        bank = UC_ARM_REG_PSP if exc_return & 4 else UC_ARM_REG_MSP
        frame_sp = psp if bank == UC_ARM_REG_PSP else msp
        self._stack_frame(frame_sp, 32, UC_PROT_READ)
        if self.stack_align and frame_sp & 7:
            raise ExceptionModelError("STKALIGN requires an eight-byte-aligned frame SP")
        values = struct.unpack("<8I", mu.mem_read(frame_sp, 32))
        xpsr = values[7]
        if not xpsr & _T or xpsr & _IPSR != active.interrupted:
            raise ExceptionModelError("return frame has invalid Thumb state or IPSR")
        pad = 4 if xpsr & _ALIGN else 0
        if pad and (not self.stack_align or frame_sp & 7):
            raise ExceptionModelError("return frame has unsupported stack alignment padding")
        if pad:
            self._stack_frame(frame_sp, 32 + pad, UC_PROT_READ)
        restored_sp = frame_sp + 32 + pad
        # RTX initializes PC from a Thumb function pointer (rtx_thread.c,
        # ptr[14] = func). Exception return ignores PC[0]; xPSR.T above, not
        # the pointer tag, determines instruction state. Keep RAM unchanged.
        return_pc = values[6] & ~1
        self._code(return_pc, "stacked return PC")
        self._stack_pointer(msp, "handler MSP")
        if bank == UC_ARM_REG_PSP and msp != active.handler_msp:
            raise ExceptionModelError("handler MSP must be balanced before a PSP return")
        target_control = control if handler_return else (control & ~2) | (2 if bank == UC_ARM_REG_PSP else 0)

        def apply():
            for reg, value in zip(_FRAME_REGS[:6], values[:6]):
                mu.reg_write(reg, value)
            mu.reg_write(bank, restored_sp)
            mu.reg_write(UC_ARM_REG_FAULTMASK, 0)
            mu.reg_write(UC_ARM_REG_CONTROL, target_control)
            mu.reg_write(UC_ARM_REG_XPSR, xpsr & ~_ALIGN)
            mu.reg_write(UC_ARM_REG_PC, return_pc | 1)
            if (mu.reg_read(UC_ARM_REG_IPSR) != active.interrupted or
                    mu.reg_read(UC_ARM_REG_SP) != restored_sp or
                    mu.reg_read(UC_ARM_REG_CONTROL) != target_control or
                    mu.reg_read(UC_ARM_REG_PC) != return_pc):
                raise ExceptionModelError("Unicorn exception return state mismatch")

        self._transition(apply)
        self._active.pop()
        self._returns += 1
        self._record(dict(event="return", exception=active.exception,
                          resumed_exception=active.interrupted, stack_bank="PSP" if bank == UC_ARM_REG_PSP else "MSP",
                          frame_sp=frame_sp, sp=restored_sp, padding=pad,
                          pc=return_pc, stacked_pc=values[6], exc_return=exc_return,
                          context_switched=(bank != active.bank or frame_sp != active.frame_sp)))
        return return_pc
