"""Synthetic guest elapsed-time ceiling for the stock MCU live runner."""


class GuestElapsedTiming:
    CYCLES_PER_TICK = 72_000  # Stock v147 SysTick LOAD=71999, core clock selected.
    MAX_ELAPSED_TICKS = 600_000

    def __init__(self, origin_cycles, origin_rtx_entries):
        self.origin_cycles = origin_cycles
        self.origin_rtx_entries = origin_rtx_entries
        self.elapsed_ticks = 0

    def set_elapsed_ticks(self, ticks):
        if type(ticks) is not int or not self.elapsed_ticks <= ticks <= self.MAX_ELAPSED_TICKS:
            raise ValueError("guest elapsed ticks must be a nondecreasing integer in 0..600000")
        self.elapsed_ticks = ticks

    def remaining_cycles(self, cycles):
        return self.origin_cycles + self.elapsed_ticks * self.CYCLES_PER_TICK - cycles

    def admits_rtx_entry(self, entries):
        return entries - self.origin_rtx_entries < self.elapsed_ticks

    def report(self, cycles, entries, *, sleeping):
        return {"kind": "SYNTHETIC_GUEST_ELAPSED_MCU_TIMING",
                "guestElapsedTicks": self.elapsed_ticks,
                "modelCyclesPerGuestTick": self.CYCLES_PER_TICK,
                "modelCyclesAdvanced": cycles - self.origin_cycles,
                "stockRTXHandlerEntriesAdvanced": entries - self.origin_rtx_entries,
                "remainingModelCycles": self.remaining_cycles(cycles),
                "sleepingInWFI": sleeping, "hardwareTimingVerified": False}
