"""Declared CSR8670 BGA GPIO fixture, not a measured UV-Pro pinout.

Contracts: original SDK19.5 pio.h, PioSetMapPins32/PioSetDir32/PioSet32.
https://github.com/layne11/csr8670_adk4_1/blob/9cf63ef4d0c015a111793af25f615b7d1c4da67e/tools/include/firmware/pio.h
No host pins, UART, radio, debounce events or DSP signals are synthesized.
"""


class CSR8670BGAInputs:
    def __init__(self):
        self.present = 0x1fffffff
        self.remappable = self.present & ~0x1fff
        self.mapped = 0
        self.direction = 0
        self.output = 0
        self.external_inputs = self.present
        self.debounce = None
        self._rf = None

    def attach_rf(self, rf):
        if self._rf is not None:
            raise ValueError("PIO already has an RF peripheral")
        self._rf = rf
        rf.update_pins(self.direction, self.output)

    @staticmethod
    def check(value):
        if type(value) is not int or not 0 <= value <= 0xffffffff:
            raise ValueError("PIO value must be uint32")

    def available(self):
        return 0xffff | self.mapped

    def set_map(self, mask, bits):
        self.check(mask)
        self.check(bits)
        failed = mask & ~self.remappable & 0xffffffff
        if not failed:
            self.mapped = (self.mapped & ~mask) | (bits & mask)
        return failed

    def set_direction(self, mask, bits):
        self.check(mask)
        self.check(bits)
        failed = mask & ~self.available() & 0xffffffff
        if not failed:
            self.direction = (self.direction & ~mask) | (bits & mask)
            if self._rf is not None and mask & self._rf.PIN_MASK:
                self._rf.update_pins(self.direction, self.output)
        return failed

    def set_output(self, mask, bits):
        self.check(mask)
        self.check(bits)
        failed = mask & ~self.available() & 0xffffffff
        if not failed:
            self.output = (self.output & ~mask) | (bits & mask)
            if self._rf is not None and mask & self._rf.PIN_MASK:
                self._rf.update_pins(self.direction, self.output)
        return failed

    def get(self):
        levels = self.external_inputs
        if self._rf is not None:
            levels = self._rf.input_levels(self.direction, levels)
        return ((levels & ~self.direction) | (self.output & self.direction)) & self.available()

    def set_debounce(self, mask, count, period):
        self.check(mask)
        if any(type(value) is not int or not 0 <= value <= 65535 for value in (count, period)):
            raise ValueError("debounce count and period must be uint16")
        failed = mask & ~self.available() & 0xffffffff
        if not failed:
            self.debounce = {"mask": mask, "count": count, "periodMilliseconds": period}
        return failed

    def snapshot(self):
        snapshot = {"kind": "EXPLICIT_CSR8670_BGA_INPUT_FIXTURE", "physicalCompatibilityVerified": False,
            "present": self.present, "remappable": self.remappable, "mapped": self.mapped,
            "direction": self.direction, "output": self.output, "externalInputs": self.external_inputs,
            "debounce": self.debounce, "eventsGenerated": 0,
            "assumptions": ["CSR8670 BGA SDK pin availability, not an identified radio silicon/package.",
                "All externally sampled inputs are high; no physical button/sensor values.",
                "Pin configuration is latched; no external circuits or debounce transition events modeled."]}
        if self._rf is not None:
            snapshot["rfPeripheral"] = self._rf.snapshot()
            snapshot["assumptions"][1] = "Unbound input pins are high; the RF fixture drives its serial data pin."
            snapshot["assumptions"][2] = "Pin configuration is latched; debounce transition events are not modeled."
        return snapshot
