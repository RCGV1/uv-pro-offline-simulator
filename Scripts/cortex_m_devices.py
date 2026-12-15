"""Offline, little-endian ARMv7-M SysTick/NVIC/SCB register model.

This is a device model for an unchanged-firmware execution engine, not an
instruction interpreter or hardware interface. The caller supplies an explicit
cycles-per-instruction assumption to advance(); this is NOT cycle accurate.
CLKSOURCE=0 assumes an external reference of core-clock/8. Its divider runs only
while ENABLE is set; VAL writes and CLKSOURCE changes reset the divider phase.
Unknown-reset SysTick LOAD/VAL are initialized to zero for reproducible runs.

Register layout/masks and priority grouping follow the local CMSIS 5.5.1
CMSIS/Core/Include/core_cm3.h. Architectural references:
https://documentation-service.arm.com/static/5ea823e69931941038df1af5
https://support.arm.com/documentation/ddi0403/d/System-Level-Architecture/System-Level-Programmers--Model/ARMv7-M-exception-model/Exception-priorities-and-preemption

Only the explicitly dispatched registers exist. Non-priority registers require
aligned word accesses; SHPR/IPR permit aligned byte, halfword and word accesses.
Unimplemented SHPR bytes read zero but reject nonzero writes. Unimplemented
external interrupt bits/addresses, read-only writes, reset requests and unknown
registers fail closed. CALIB, STIR, fault-status and debug registers are not
modeled. SHCSR provides fault enables, fault/SVC pending, and derived active
status, but cannot write active state. SCR/CCR are configuration state only:
sleep, fault escalation, traps, exception entry/return, stack alignment, and
CPU masks are the execution engine's responsibility. ICSR is an unmasked
snapshot (the engine's CPU mask registers are not owned by this model).
"""

from collections import deque


class DeviceModelError(ValueError):
    """Unsupported or invalid core-device operation."""


class CortexMDevices:
    """Bounded core-device state; exception numbers are architectural, not IRQn.

    next_pending() peeks, accept() consumes pending and pushes active, and
    complete() pops active in LIFO order. accept(11) additionally permits direct
    synchronous SVC entry without pending; the engine must check synchronous
    exception legality and implement any escalation. No method enters Unicorn
    handlers, modifies CPU registers, or reads/writes firmware.

    pending and active return snapshots. events is a deque of at most 512
    dictionaries, each with kind and cycle, suitable for list(events)/JSON.
    systick_wraps counts 1-to-0 transitions, including coalesced requests.
    """

    SYSTICK_CTRL = 0xE000E010
    SYSTICK_LOAD = 0xE000E014
    SYSTICK_VAL = 0xE000E018
    CPUID = 0xE000ED00
    ICSR = 0xE000ED04
    VTOR = 0xE000ED08
    AIRCR = 0xE000ED0C
    SCR = 0xE000ED10
    CCR = 0xE000ED14
    SHPR = 0xE000ED18
    SHCSR = 0xE000ED24
    NVIC_ISER = 0xE000E100
    NVIC_ICER = 0xE000E180
    NVIC_ISPR = 0xE000E200
    NVIC_ICPR = 0xE000E280
    NVIC_IABR = 0xE000E300
    NVIC_IPR = 0xE000E400

    # Cortex-M3 r2p1 is an explicit emulation fixture, NOT a silicon identity.
    CPUID_FIXTURE = 0x412FC231
    MAX_ADVANCE_CYCLES = 1_000_000_000
    EVENT_LIMIT = 512
    _CONFIGURABLE = frozenset((4, 5, 6, 11, 12, 14, 15))
    _SYSTEM = _CONFIGURABLE | {2, 3}
    _SHCSR_PENDING = {4: 13, 5: 14, 6: 12, 11: 15}
    _SHCSR_ACTIVE = {4: 0, 5: 1, 6: 3, 11: 7, 12: 8, 14: 10, 15: 11}
    _SHCSR_WRITABLE = 0x0007F000
    _WORD_REGISTERS = frozenset((SYSTICK_CTRL, SYSTICK_LOAD, SYSTICK_VAL,
                                 CPUID, ICSR, VTOR, AIRCR, SCR, CCR, SHCSR))

    def __init__(self, *, external_irqs=64, priority_bits=4):
        self._integer(external_irqs, 0, 240, "external_irqs")
        self._integer(priority_bits, 1, 8, "priority_bits")
        self.external_irqs = external_irqs
        self.priority_bits = priority_bits
        self._priority_mask = (0xFF << (8 - priority_bits)) & 0xFF
        self._enabled = set()
        self._pending = set()
        self._active = []
        self._priorities = {exc: 0 for exc in self._CONFIGURABLE}
        self._priorities.update((16 + irq, 0) for irq in range(external_irqs))
        self._vtor = 0
        self._prigroup = 0
        self._scr = 0
        self._ccr = 1 << 9
        self._fault_enables = 0
        self._systick_ctrl = 0
        self._systick_load = 0
        self._systick_val = 0
        self._countflag = False
        self._divider_phase = 0
        self.systick_wraps = 0
        self.cycles = 0
        self.events = deque(maxlen=self.EVENT_LIMIT)

    @property
    def vtor(self):
        return self._vtor

    @property
    def active_exception(self):
        return self._active[-1] if self._active else 0

    @property
    def pending(self):
        return self._pending.copy()

    @property
    def has_pending(self):
        return bool(self._pending)

    @property
    def active(self):
        return self._active.copy()

    @staticmethod
    def _integer(value, low, high, name):
        if type(value) is not int or not low <= value <= high:
            raise DeviceModelError(f"{name} must be an integer in {low}..{high}")

    def _exception(self, exception):
        self._integer(exception, 2, 255, "exception")
        if exception not in self._SYSTEM and not 16 <= exception < 16 + self.external_irqs:
            raise DeviceModelError(f"unsupported exception {exception}")

    def _event(self, kind, **fields):
        self.events.append({"kind": kind, "cycle": self.cycles, **fields})

    def _access(self, address, size):
        self._integer(address, 0, 0xFFFFFFFF, "address")
        if type(size) is not int or size not in (1, 2, 4) or address % size:
            raise DeviceModelError("access must be an aligned byte, halfword or word")
        if self.SHPR <= address and address + size <= self.SHPR + 12:
            return "shpr", address - self.SHPR
        if self.NVIC_IPR <= address and address + size <= self.NVIC_IPR + self.external_irqs:
            return "ipr", address - self.NVIC_IPR
        if size == 4:
            if address in self._WORD_REGISTERS:
                return "word", address
            words = (self.external_irqs + 31) // 32
            for kind, base in (("iser", self.NVIC_ISER), ("icer", self.NVIC_ICER),
                               ("ispr", self.NVIC_ISPR), ("icpr", self.NVIC_ICPR),
                               ("iabr", self.NVIC_IABR)):
                if base <= address < base + 4 * words:
                    return kind, (address - base) // 4
        raise DeviceModelError(f"unsupported core register/width 0x{address:08x}/{size}")

    def _priority_exception(self, kind, offset):
        return 4 + offset if kind == "shpr" else 16 + offset

    def _is_enabled(self, exception):
        if exception >= 16:
            return exception - 16 in self._enabled
        if exception in (4, 5, 6):
            return bool(self._fault_enables & (1 << (exception + 12)))
        return True

    def _priority(self, exception):
        if exception == 2:
            return -2
        if exception == 3:
            return -1
        return self._priorities[exception]

    def _group_priority(self, priority):
        if priority < 0:
            return priority
        return priority & (0xFF << (self._prigroup + 1))

    def _eligible_pending(self):
        return (exc for exc in self._pending if self._is_enabled(exc))

    def read(self, address, size):
        kind, index = self._access(address, size)
        if kind in ("shpr", "ipr"):
            value = sum(self._priorities.get(self._priority_exception(kind, index + i), 0)
                        << (8 * i) for i in range(size))
        elif kind != "word":
            if kind in ("iser", "icer"):
                irqs = self._enabled
            elif kind in ("ispr", "icpr"):
                irqs = {exc - 16 for exc in self._pending if exc >= 16}
            else:
                irqs = {exc - 16 for exc in self._active if exc >= 16}
            value = sum(1 << (irq % 32) for irq in irqs if irq // 32 == index)
        elif address == self.SYSTICK_CTRL:
            value = self._systick_ctrl | (int(self._countflag) << 16)
            self._countflag = False
        elif address == self.SYSTICK_LOAD:
            value = self._systick_load
        elif address == self.SYSTICK_VAL:
            value = self._systick_val
        elif address == self.CPUID:
            value = self.CPUID_FIXTURE
        elif address == self.ICSR:
            candidate = min(self._eligible_pending(),
                            key=lambda exc: (self._priority(exc), exc), default=0)
            value = self.active_exception | (int(len(self._active) <= 1) << 11)
            value |= candidate << 12
            value |= int(any(exc >= 16 for exc in self._pending)) << 22
            value |= (int(2 in self._pending) << 31) | (int(14 in self._pending) << 28)
            value |= int(15 in self._pending) << 26
        elif address == self.VTOR:
            value = self._vtor
        elif address == self.AIRCR:
            value = 0xFA050000 | (self._prigroup << 8)
        elif address == self.SCR:
            value = self._scr
        elif address == self.CCR:
            value = self._ccr
        else:  # SHCSR: active state is derived, never a writable mirror.
            value = self._fault_enables
            value |= sum(1 << bit for exc, bit in self._SHCSR_PENDING.items()
                         if exc in self._pending)
            value |= sum(1 << bit for exc, bit in self._SHCSR_ACTIVE.items()
                         if exc in self._active)
        self._event("read", address=address, size=size, value=value)
        return value

    def write(self, address, size, value):
        kind, index = self._access(address, size)
        self._integer(value, 0, (1 << (size * 8)) - 1, "value")
        if kind in ("shpr", "ipr"):
            updates = []
            for i in range(size):
                exc = self._priority_exception(kind, index + i)
                byte = (value >> (i * 8)) & 0xFF
                if exc not in self._priorities:
                    if byte:
                        raise DeviceModelError("nonzero write to reserved SHPR byte")
                else:
                    updates.append((exc, byte & self._priority_mask))
            self._priorities.update(updates)
        elif kind != "word":
            if kind == "iabr":
                raise DeviceModelError("NVIC IABR is read-only")
            count = min(32, self.external_irqs - index * 32)
            if value >> count:
                raise DeviceModelError("write selects unimplemented external IRQ")
            irqs = {index * 32 + bit for bit in range(count) if value & (1 << bit)}
            if kind == "iser":
                self._enabled.update(irqs)
            elif kind == "icer":
                self._enabled.difference_update(irqs)
            elif kind == "ispr":
                for irq in sorted(irqs):
                    self.pend(irq + 16)
            else:
                self._pending.difference_update(irq + 16 for irq in irqs)
        elif address == self.SYSTICK_CTRL:
            self._supported_bits(value, 0x10007, "SysTick CTRL")
            if (value ^ self._systick_ctrl) & 4:
                self._divider_phase = 0
            self._systick_ctrl = value & 7
        elif address == self.SYSTICK_LOAD:
            self._systick_load = value & 0xFFFFFF
        elif address == self.SYSTICK_VAL:
            self._systick_val = 0
            self._countflag = False
            self._divider_phase = 0
        elif address == self.CPUID:
            raise DeviceModelError("CPUID is read-only")
        elif address == self.ICSR:
            self._supported_bits(value, 0x9E000000, "ICSR")
            for set_bit, clear_bit in ((28, 27), (26, 25)):
                if value & (1 << set_bit) and value & (1 << clear_bit):
                    raise DeviceModelError("simultaneous ICSR set/clear is unpredictable")
            for exc, set_bit, clear_bit in ((14, 28, 27), (15, 26, 25)):
                if value & (1 << clear_bit):
                    self._pending.discard(exc)
                if value & (1 << set_bit):
                    self.pend(exc)
            if value & (1 << 31):
                self.pend(2)
        elif address == self.VTOR:
            self._vtor = value & 0xFFFFFF80
        elif address == self.AIRCR:
            # Even an incorrectly keyed reset attempt must not be silently hidden.
            if value & 7:
                raise DeviceModelError("AIRCR reset/clear-active requests are unsupported")
            self._supported_bits(value, 0xFFFF8700, "AIRCR")
            if value >> 16 == 0x05FA:
                self._prigroup = (value >> 8) & 7
            else:
                self._event("aircr_key_ignored", value=value)
        elif address == self.SCR:
            self._supported_bits(value, 0x16, "SCR")
            self._scr = value
        elif address == self.CCR:
            self._supported_bits(value, 0x31B, "CCR")
            self._ccr = value
        else:  # SHCSR writes are restricted to enable and pending controls.
            self._supported_bits(value, self._SHCSR_WRITABLE, "SHCSR")
            self._fault_enables = value & 0x70000
            for exc, bit in self._SHCSR_PENDING.items():
                if value & (1 << bit):
                    self.pend(exc)
                else:
                    self._pending.discard(exc)
        self._event("write", address=address, size=size, value=value)

    @staticmethod
    def _supported_bits(value, mask, register):
        if value & ~mask:
            raise DeviceModelError(f"unsupported {register} bits 0x{value & ~mask:08x}")

    def advance(self, cycles):
        """Advance 0..1e9 assumed core cycles in constant-time timer arithmetic."""
        self._integer(cycles, 0, self.MAX_ADVANCE_CYCLES, "cycles")
        self._advance_validated(cycles)

    def _advance_validated(self, cycles):
        self.cycles += cycles
        if not cycles or not self._systick_ctrl & 1:
            return
        if self._systick_ctrl & 4:
            ticks = cycles
        else:
            ticks, self._divider_phase = divmod(self._divider_phase + cycles, 8)
        if not ticks:
            return
        wraps = 0
        if self._systick_val:
            if ticks < self._systick_val:
                self._systick_val -= ticks
                return
            ticks -= self._systick_val
            self._systick_val = 0
            wraps = 1
        if self._systick_load:
            additional, remainder = divmod(ticks, self._systick_load + 1)
            wraps += additional
            self._systick_val = self._systick_load + 1 - remainder if remainder else 0
        if wraps:
            self.systick_wraps += wraps
            self._countflag = True
            self._event("systick_wrap", count=wraps, total=self.systick_wraps)
            if self._systick_ctrl & 2:
                self.pend(15)

    def cycles_until_event(self):
        """Assumed core cycles to next SysTick 1-to-0 transition, or None.

        This is a side-effect-free timer deadline, NOT a WFI wake decision.
        TICKINT=0 still permits COUNTFLAG events. Already-pending levels do not
        force a zero deadline; the caller must handle pending/masked wake rules.
        """
        if not self._systick_ctrl & 1:
            return None
        ticks = self._systick_val or (self._systick_load + 1 if self._systick_load else 0)
        if not ticks:
            return None
        return ticks if self._systick_ctrl & 4 else ticks * 8 - self._divider_phase

    def snapshot(self):
        """Bounded JSON-ready state summary; no clear-on-read or event effects.

        Only nonzero priorities are listed; all omitted implemented priorities
        are zero. No firmware memory or accumulated event history is included.
        """
        return {
            "cycles": self.cycles,
            "vtor": self._vtor,
            "external_irqs": self.external_irqs,
            "priority_bits": self.priority_bits,
            "prigroup": self._prigroup,
            "enabled_irqs": sorted(self._enabled),
            "pending": sorted(self._pending),
            "active": self._active.copy(),
            "active_exception": self.active_exception,
            "priorities": {str(exc): priority for exc, priority in self._priorities.items()
                           if priority},
            "default_priority": 0,
            "fixed_priorities": {"2": -2, "3": -1},
            "scr": self._scr,
            "ccr": self._ccr,
            "fault_enables": self._fault_enables,
            "systick": {
                "control": self._systick_ctrl,
                "reload": self._systick_load,
                "current": self._systick_val,
                "countflag": self._countflag,
                "wraps": self.systick_wraps,
                "divider_phase": self._divider_phase,
                "cycles_until_event": self.cycles_until_event(),
            },
            "cycle_assumptions": {
                "cycle_accurate": False,
                "cycles_per_instruction": "execution-engine supplied, not inferred",
                "external_systick_clock": "assumed core-clock/8; gated by ENABLE",
                "divider_phase_reset": "VAL write or CLKSOURCE change",
            },
            "cpuid_fixture": self.CPUID_FIXTURE,
            "events_retained": len(self.events),
            "event_limit": self.EVENT_LIMIT,
        }

    def pend(self, exception):
        """Latch one pending request, even if disabled, masked, or already active."""
        self._exception(exception)
        if exception not in self._pending:
            self._pending.add(exception)
            self._event("pend", exception=exception)

    def next_pending(self, *, primask=0, basepri=0, faultmask=0, active_exception=0):
        """Peek at the highest enabled request able to preempt current execution."""
        self._integer(primask, 0, 1, "primask")
        self._integer(basepri, 0, 255, "basepri")
        self._integer(faultmask, 0, 1, "faultmask")
        self._integer(active_exception, 0, 255, "active_exception")
        if active_exception:
            self._exception(active_exception)
        active = self._active + ([active_exception] if active_exception else [])
        threshold = min((self._group_priority(self._priority(exc)) for exc in active),
                        default=256)
        if primask:
            threshold = min(threshold, 0)
        if faultmask:
            threshold = min(threshold, -1)
        effective_basepri = basepri & self._priority_mask
        if effective_basepri:
            threshold = min(threshold, self._group_priority(effective_basepri))
        candidates = (exc for exc in self._eligible_pending() if exc not in active
                      and self._group_priority(self._priority(exc)) < threshold)
        return min(candidates, key=lambda exc: (self._priority(exc), exc), default=None)

    def can_activate(self, exception, *, primask=0, basepri=0, faultmask=0):
        """Check synchronous/asynchronous eligibility without changing state."""
        self._exception(exception)
        self._integer(primask, 0, 1, "primask")
        self._integer(basepri, 0, 255, "basepri")
        self._integer(faultmask, 0, 1, "faultmask")
        if exception in self._active or not self._is_enabled(exception):
            return False
        threshold = min((self._group_priority(self._priority(exc)) for exc in self._active), default=256)
        if primask:
            threshold = min(threshold, 0)
        if faultmask:
            threshold = min(threshold, -1)
        if basepri & self._priority_mask:
            threshold = min(threshold, self._group_priority(basepri & self._priority_mask))
        return self._group_priority(self._priority(exception)) < threshold

    def accept(self, exception):
        """Record entry; a synchronous SVC need not have been pended."""
        self._exception(exception)
        if exception in self._active:
            raise DeviceModelError("an already-active exception cannot reenter")
        if exception != 11 and exception not in self._pending:
            raise DeviceModelError("exception is not pending")
        if not self._is_enabled(exception):
            raise DeviceModelError("exception is disabled")
        threshold = min((self._group_priority(self._priority(exc)) for exc in self._active),
                        default=256)
        if self._group_priority(self._priority(exception)) >= threshold:
            raise DeviceModelError("exception cannot preempt active group priority")
        self._pending.discard(exception)
        self._active.append(exception)
        self._event("accept", exception=exception)

    def complete(self, exception):
        """Record exception return; completing a preempted handler is invalid."""
        self._exception(exception)
        if not self._active or self._active[-1] != exception:
            raise DeviceModelError("exception completion must match active stack top")
        self._active.pop()
        self._event("complete", exception=exception)
