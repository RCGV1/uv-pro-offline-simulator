"""Register-level BK4819 fixture for the pinned v147 VM's three-wire PIO bus.

The stock serializer at VM word 0x16856 controls PIO6 and PIO7 as open-drain
clock and data pins. PIO5 is the active-low chip select. Register definitions
follow Beken's BK4819 V3 register list dated 2020-12-18. Bus activity remains
inside the emulator.
"""

from collections import deque


class StockPanelBK4819:
    SELECT, CLOCK, DATA = 0x20, 0x40, 0x80
    PIN_MASK = SELECT | CLOCK | DATA
    CHIP_ID, RESET = 0x4819, 0x00
    IRQ_FLAGS, STATUS, ENABLES, IRQ_MASK, RSSI = 0x02, 0x0C, 0x30, 0x3F, 0x67
    RX_ENABLE, TX_ENABLE = 0x3CF1, 0x00FA
    SQUELCH_FOUND, SQUELCH_LOST = 0x08, 0x04

    def __init__(self):
        self.registers = {}
        self._carrier = False
        self._strength = 0
        self._interrupts = 0
        self._selected = False
        self._clock = False
        self._started_clock = False
        self._bits = 0
        self._shift = 0
        self._read_access = None
        self._response = 0
        self.transactions = deque(maxlen=64)
        self.read_count = 0
        self.write_count = 0

    @property
    def mode(self):
        return self.registers.get(self.ENABLES, 0)

    @property
    def transmitting(self):
        return self.mode & self.TX_ENABLE == self.TX_ENABLE

    @property
    def receiving(self):
        return self._carrier and not self.transmitting and self.mode & self.RX_ENABLE == self.RX_ENABLE

    @property
    def frequency_hz(self):
        if 0x38 not in self.registers or 0x39 not in self.registers:
            return None
        return (self.registers[0x39] << 16 | self.registers[0x38]) * 10

    def _update_squelch(self, previous):
        received = self.receiving
        if previous != received:
            self._interrupts |= self.SQUELCH_FOUND if received else self.SQUELCH_LOST

    def set_signal(self, active, strength=0):
        """Set carrier presence and raw nine-bit BK4819 RSSI for the tuned channel."""
        if type(active) is not bool or type(strength) is not int or not 0 <= strength <= 0x1FF:
            raise ValueError("BK4819 signal requires a boolean carrier and nine-bit RSSI")
        previous = self.receiving
        self._carrier, self._strength = active, strength if active else 0
        self._update_squelch(previous)

    def _read(self, register):
        if register == self.RESET:
            return self.CHIP_ID
        if register == self.IRQ_FLAGS:
            return self._interrupts
        if register == self.STATUS:
            return (int(self.receiving) << 1) | int(bool(self._interrupts & self.registers.get(self.IRQ_MASK, 0)))
        if register == self.RSSI:
            return self._strength if self.receiving else 0
        if register in (0x63, 0x65):
            return 0 if self.receiving else (0xFF if register == 0x63 else 0x7F)
        return self.registers.get(register, 0)

    def _write(self, register, value):
        previous = self.receiving
        if register == self.RESET:
            if value & 0x8000:
                self.registers.clear()
                self._interrupts = 0
            return
        elif register == self.IRQ_FLAGS:
            self._interrupts = 0
        elif register not in (self.STATUS, self.RSSI, 0x63, 0x65):
            self.registers[register] = value
        self._update_squelch(previous)

    def update_pins(self, direction, output):
        selected = bool(direction & self.SELECT and not output & self.SELECT)
        # Clock and data latches are low. The VM toggles their direction:
        # output pulls low and input lets the bus pull up.
        released = ~direction | output
        clock = bool(released & self.CLOCK)
        if selected and not self._selected:
            # With clock idle low, the first rising edge is already a data edge.
            self._started_clock = not clock
            self._bits = 0
            self._shift = 0
            self._read_access = None
        elif selected and self._clock and not clock:
            self._started_clock = True
        elif selected and clock and not self._clock and self._started_clock and self._bits < 24:
            self._bits += 1
            if not self._read_access:
                self._shift = self._shift << 1 | int(bool(released & self.DATA))
                if self._bits == 8:
                    self._read_access = bool(self._shift & 0x80)
                    if self._read_access:
                        self._response = self._read(self._shift & 0x7F)
        elif self._selected and not selected and self._bits == 24:
            if self._read_access:
                self.read_count += 1
                self.transactions.append(("read", self._shift & 0x7F, self._response))
            else:
                register, value = (self._shift >> 16) & 0x7F, self._shift & 0xFFFF
                self._write(register, value)
                self.write_count += 1
                self.transactions.append(("write", register, value))
        self._selected, self._clock = selected, clock

    def input_levels(self, direction, levels):
        if (self._selected and not direction & self.DATA and 8 < self._bits <= 24
                and self._read_access):
            bit = self._response >> (24 - self._bits) & 1
            return levels & ~self.DATA | (self.DATA if bit else 0)
        return levels

    def snapshot(self):
        return {"receiving": self.receiving, "transmitting": self.transmitting,
                "signalStrength": self._read(self.RSSI), "carrier": self._carrier,
                "registerReads": self.read_count, "registerWrites": self.write_count,
                "modeRegister": self.mode, "frequencyHz": self.frequency_hz, "physicalRF": False}
