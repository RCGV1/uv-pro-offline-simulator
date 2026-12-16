"""Scoped STM32F1-compatible board fixtures; no physical device access.

Chip identity, input levels, instant clock readiness and UART transmit timing
are explicit emulation assumptions, not hardware observations. Unknown devices
are rejected rather than mapped as zero-filled memory.
"""

from collections import deque


class BoardModelError(ValueError):
    pass


class RadioMCUDevices:
    GPIO_BASES = (0x40010800, 0x40010C00, 0x40011000, 0x40011400, 0x40011800)
    UART_BASES = (0x40013800, 0x40004400, 0x40004800)
    RCC = 0x40021000

    def __init__(self, *, panel=None, clock_ready=True, pend=None, memory_read=None, memory_write=None,
                 uart_rx_cycles_per_byte=6000):
        self.panel = panel
        self.clock_ready = clock_ready
        self.pend = pend
        self.memory_read = memory_read
        self.memory_write = memory_write
        if type(uart_rx_cycles_per_byte) is not int or not 1 <= uart_rx_cycles_per_byte <= 1_000_000:
            raise BoardModelError("invalid abstract UART byte period")
        self.uart_rx_cycles_per_byte = uart_rx_cycles_per_byte
        self.registers = {self.RCC + offset: 0 for offset in range(0, 0x28, 4)}
        self.registers[self.RCC] = 0x83
        self.registers[0x40022000] = 0
        self.registers.update({0x40010000: 0, 0x40010004: 0, 0x40010008: 0,
                               0x4001000C: 0, 0x40010010: 0, 0x40010014: 0,
                               0x4001001C: 0})
        self.gpio = {base: {0: 0x44444444, 4: 0x44444444, 12: 0, 24: 0}
                     for base in self.GPIO_BASES}
        self.uart = {base: {offset: 0 for offset in range(0, 0x1C, 4)} for base in self.UART_BASES}
        for registers in self.uart.values():
            registers[0] = 0xC0
        self.tx = {base: bytearray() for base in self.UART_BASES}
        self.rx = {base: deque() for base in self.UART_BASES}
        self.rx_phase = {base: 0 for base in self.UART_BASES}
        self.rx_idle = {base: None for base in self.UART_BASES}
        self._active_uart_rx = ()
        self.sr_read = {base: False for base in self.UART_BASES}
        self.rx_received = {base: 0 for base in self.UART_BASES}
        self.rx_dropped = {base: 0 for base in self.UART_BASES}
        self.rx_overruns = {base: 0 for base in self.UART_BASES}
        self.dma = [{offset: 0 for offset in (0, 4, 8, 12)} for _ in range(7)]
        self.dma_status = 0
        self.dma_reload = [0] * 7
        self.dma_rx_bytes = 0
        self.dma_transfers = 0
        self.timer = {offset: 0 for offset in range(0, 0x50, 4)}
        self.timer[0x2C] = 0xFFFF
        self.timer_cycles = 0
        self.watchdog = {0: 0, 4: 0, 8: 0xFFF, 12: 0}
        self.watchdog_started = False
        self.i2c = {offset: 0 for offset in range(0, 0x24, 4)}
        self.i2c_address_expected = False
        self.i2c_nacks = 0
        self.events = []
        self.gpio_writes = 0
        self.panel_bytes = 0

    def _event(self, operation, address, value, size):
        if len(self.events) < 256:
            self.events.append({"operation": operation, "address": f"0x{address:08x}",
                                "value": f"0x{value:08x}", "bytes": size})

    def _settle(self):
        if not self.clock_ready:
            return
        cr = self.registers[self.RCC] & ~0x02020002
        if cr & 1:
            cr |= 2
        if cr & 0x10000:
            cr |= 0x20000
        source = 0x20000 if self.registers[self.RCC + 4] & 0x10000 else 2
        if cr & 0x01000000 and cr & source:
            cr |= 0x02000000
        self.registers[self.RCC] = cr
        cfgr = self.registers[self.RCC + 4]
        selected = cfgr & 3
        if selected < 3 and cr & (2, 0x20000, 0x02000000)[selected]:
            self.registers[self.RCC + 4] = (cfgr & ~0xC) | selected << 2

    def _alias(self, address, size):
        if 0x42000000 <= address < 0x44000000:
            if size != 4 or address & 3:
                raise BoardModelError("bit-band aliases require aligned word access")
            byte = 0x40000000 + (address - 0x42000000) // 32
            word = byte & ~3
            bit = ((byte & 3) * 8) + ((address - 0x42000000) % 32) // 4
            if word not in self.registers:
                raise BoardModelError(f"unmodeled bit-band target 0x{word:08x}")
            return word, bit
        return None

    @staticmethod
    def _check(address, size, value=None):
        if type(address) is not int or type(size) is not int or size not in (1, 2, 4) or address < 0 or address % size:
            raise BoardModelError("invalid board register access")
        if value is not None and (type(value) is not int or not 0 <= value < 1 << (8 * size)):
            raise BoardModelError("invalid board register value")

    def read(self, address, size):
        self._check(address, size)
        alias = self._alias(address, size)
        if alias:
            word, bit = alias
            return (self.read(word, 4) >> bit) & 1
        self._settle()
        if size == 4 and address in self.registers:
            return self.registers[address]
        if size == 4 and address == 0x40020000:
            return self.dma_status
        channel = self._dma_address(address, size)
        if channel:
            index, offset = channel
            return self.dma[index][offset]
        for base, registers in self.gpio.items():
            offset = address - base
            if size == 4 and offset in registers:
                return registers[offset]
            if size == 4 and offset == 8:
                # External inputs are an explicit all-high fixture; outputs follow ODR.
                value = 0xFFFF
                for pin in range(16):
                    config = (registers[0 if pin < 8 else 4] >> (4 * (pin % 8))) & 15
                    if config & 3:
                        value = (value & ~(1 << pin)) | (registers[12] & (1 << pin))
                return value
        for base, registers in self.uart.items():
            offset = address - base
            if size in (2, 4) and offset == 0:
                self.sr_read[base] = True
                return registers[0]
            if size in (1, 2, 4) and offset in registers:
                if offset == 4:
                    return self._uart_read_dr(base)
                return registers[offset]
        if size == 4 and address - 0x40000000 in self.timer:
            return self.timer[address - 0x40000000]
        if size in (2, 4) and address - 0x40003000 in self.watchdog:
            return self.watchdog[address - 0x40003000]
        if size in (2, 4) and address - 0x40005400 in self.i2c:
            return self.i2c[address - 0x40005400]
        raise BoardModelError(f"unmodeled board read {size} at 0x{address:08x}")

    def write(self, address, size, value):
        self._check(address, size, value)
        alias = self._alias(address, size)
        if alias:
            if value not in (0, 1):
                raise BoardModelError("bit-band values must be zero or one")
            word, bit = alias
            updated = (self.read(word, 4) & ~(1 << bit)) | value << bit
            self.write(word, 4, updated)
            return
        self._event("write", address, value, size)
        base, offset = address & ~0x3ff, address & 0x3ff
        registers = self.gpio.get(base)
        if registers is not None and size == 4 and offset in (0, 4, 12, 16, 20, 24):
            self._write_gpio(base, offset, registers, value)
            return
        if size == 4 and address == 0x40020004:
            for index in range(7):
                mask = (value >> (index * 4)) & 15
                flags = (self.dma_status >> (index * 4)) & 15
                flags = 0 if mask & 1 else flags & ~mask
                flags = (flags & 14) | bool(flags & 14)
                self.dma_status = (self.dma_status & ~(15 << (index * 4))) | flags << (index * 4)
            return
        channel = self._dma_address(address, size)
        if channel:
            index, offset = channel
            if offset == 4 and value > 0xFFFF:
                raise BoardModelError("DMA count exceeds the modeled 16-bit register")
            self.dma[index][offset] = value
            if offset == 4:
                self.dma_reload[index] = value
            if offset == 0:
                self._dma_irq(index)
                self._try_dma(index)
            return
        if size == 4 and address in self.registers:
            if address == self.RCC:
                self.registers[address] = (value & ~0x02020002) | (self.registers[address] & 0x02020002)
            elif address == self.RCC + 4:
                self.registers[address] = (value & ~0xC) | (self.registers[address] & 0xC)
            elif address == self.RCC + 8:
                self.registers[address] = 0
            else:
                self.registers[address] = value
            return
        for base, registers in self.uart.items():
            offset = address - base
            if size in (1, 2, 4) and offset in registers:
                if offset == 0:
                    registers[0] = (registers[0] & ~0x40) | (registers[0] & value & 0x40)
                elif offset != 4:
                    registers[offset] = value
                if offset == 4:
                    # DR reads and writes alias separate receive/transmit latches.
                    if len(self.tx[base]) >= 65536:
                        raise BoardModelError("UART capture budget exceeded")
                    self.tx[base].append(value & 0xFF)
                    registers[0] |= 0xC0
                elif offset in (12, 20):
                    for index in range(7):
                        self._try_dma(index)
                self._uart_irq(base)
                return
        offset = address - 0x40000000
        if size == 4 and offset in self.timer:
            if offset == 0x10:
                self.timer[offset] &= value
            elif offset == 0x14:
                if value & 1:
                    self.timer[0x24] = 0
                    self.timer[0x10] |= 1
            else:
                self.timer[offset] = value
            return
        offset = address - 0x40003000
        if size in (2, 4) and offset in self.watchdog:
            if offset == 0:
                if value not in (0x5555, 0xAAAA, 0xCCCC):
                    raise BoardModelError("unsupported watchdog key")
                self.watchdog_started |= value == 0xCCCC
            elif offset in (4, 8):
                self.watchdog[offset] = value
            else:
                raise BoardModelError("watchdog status is read-only")
            return
        offset = address - 0x40005400
        if size in (2, 4) and offset in self.i2c:
            value &= 0xFFFF
            if offset == 0:
                self.i2c[offset] = value & ~0x8300
                if value & 0x8000:
                    self.i2c = {key: 0 for key in self.i2c}
                    self.i2c_address_expected = False
                elif value & 0x200 or not value & 1:
                    self.i2c[0x14] &= ~1
                    self.i2c[0x18] = 0
                    self.i2c_address_expected = False
                elif value & 0x100:
                    self.i2c[0x14] |= 1
                    self.i2c[0x18] = 3
                    self.i2c_address_expected = True
            elif offset == 0x10:
                if not self.i2c_address_expected:
                    raise BoardModelError("I2C data requested without a modeled acknowledged peer")
                self.i2c[offset] = value & 255
                self.i2c[0x14] = (self.i2c[0x14] & ~1) | 0x400
                self.i2c_address_expected = False
                self.i2c_nacks += 1
                if self.i2c[4] & 0x100 and self.pend:
                    self.pend(48)
            elif offset == 0x14:
                self.i2c[offset] = (self.i2c[offset] & 0xFF) | (self.i2c[offset] & value & 0xFF00)
            elif offset == 0x18:
                raise BoardModelError("I2C status2 is read-only")
            else:
                self.i2c[offset] = value
            return
        raise BoardModelError(f"unmodeled board write {size} at 0x{address:08x}")

    def write_lcd_output(self, address, size, value):
        """Replay a validated 32-bit GPIO output from the native LCD batch."""
        if len(self.events) < 256:
            self._event("write", address, value, size)
        base = address & ~0x3ff
        self._write_gpio(base, address & 0x3ff, self.gpio[base], value)

    def _write_gpio(self, base, offset, registers, value):
        old = registers[12]
        if offset in (0, 4, 24):
            registers[offset] = value
        elif offset == 12:
            registers[12] = value & 0xFFFF
        elif offset == 16:
            registers[12] = ((old & ~(value >> 16)) | (value & 0xFFFF)) & 0xFFFF
        else:
            registers[12] = old & ~(value & 0xFFFF)
        self.gpio_writes += 1
        # Stock GPIOB.1 WR rising edge captures GPIOA data; GPIOB.2 selects data.
        if (base == 0x40010C00 and not old & 2 and registers[12] & 2 and self.panel is not None
                and self._gpio_outputs(registers[0], 0x110)
                and self._gpio_outputs(self.gpio[0x40010800][0], 0x11111111)):
            self.panel.write(bool(registers[12] & 4), self.gpio[0x40010800][12] & 0xFF)
            self.panel_bytes += 1

    @staticmethod
    def _gpio_outputs(config, pins):
        # Each pin has a four-bit configuration. MODE must be nonzero and
        # CNF[1] clear for every selected pin to be a general-purpose output.
        return (config | config >> 1) & pins == pins and not config & (pins << 3)

    def _uart_irq(self, base):
        registers = self.uart[base]
        if (self.pend and registers[12] & 0x2000 and
                ((registers[0] & registers[12] & 0xF0)
                 or registers[0] & 8 and registers[12] & 0x20
                 or registers[0] & 0xE and registers[20] & 1
                 or registers[0] & 1 and registers[12] & 0x100)):
            self.pend({0x40013800: 53, 0x40004400: 54, 0x40004800: 55}[base])

    def _uart_read_dr(self, base):
        registers = self.uart[base]
        value = registers[4]
        registers[0] &= ~0x20
        if self.sr_read[base]:
            registers[0] &= ~0x1F
        self.sr_read[base] = False
        return value

    def uart_receiver_ready(self, base):
        if base not in self.uart:
            raise BoardModelError("unknown UART receiver")
        return self.uart[base][12] & 0x2004 == 0x2004

    def feed_uart(self, base, data):
        """Queue external wire bytes only; native firmware owns all RX callbacks."""
        if base not in self.uart or type(data) is not bytes or not data or len(data) > 65536:
            raise BoardModelError("expected bounded bytes for a modeled UART")
        if len(self.rx[base]) + len(data) > 65536:
            raise BoardModelError("UART wire queue exceeds policy")
        self.rx[base].extend(data)
        self.rx_idle[base] = None
        if base not in self._active_uart_rx:
            self._active_uart_rx = tuple(port for port in self.UART_BASES
                                        if port == base or port in self._active_uart_rx)

    def _uart_receive_byte(self, base, value):
        registers = self.uart[base]
        if not self.uart_receiver_ready(base):
            self.rx_dropped[base] += 1
            return
        if registers[0] & 0x20:
            registers[0] |= 8
            self.rx_overruns[base] += 1
            self._uart_irq(base)
            return
        registers[4] = value
        registers[0] |= 0x20
        self.rx_received[base] += 1
        if registers[20] & 0x40:
            for index in range(7):
                self._try_rx_dma(index, base)
                if not registers[0] & 0x20:
                    break
        self._uart_irq(base)

    def _dma_irq(self, index):
        flags = (self.dma_status >> (index * 4)) & 14
        if self.pend and flags & self.dma[index][0]:
            self.pend(27 + index)

    def _try_rx_dma(self, index, base):
        channel = self.dma[index]
        control, count, peripheral, memory = (channel[offset] for offset in (0, 4, 8, 12))
        uart = self.uart[base]
        if (not control & 1 or control & 16 or not count or peripheral != base + 4
                or not self.uart_receiver_ready(base) or not uart[20] & 0x40 or not uart[0] & 0x20):
            return
        pcode, mcode = (control >> 8) & 3, (control >> 10) & 3
        if pcode == 3 or mcode == 3 or control & 0x4040 or self.memory_write is None:
            raise BoardModelError("unsupported RX DMA configuration or missing memory provider")
        msize = 1 << mcode
        used = self.dma_reload[index] - count
        address = memory + (used * msize if control & 0x80 else 0)
        if used < 0 or not 0x20000000 <= address <= 0x20005000 - msize:
            raise BoardModelError("RX DMA destination outside modeled SRAM")
        self.memory_write(address, self._uart_read_dr(base).to_bytes(msize, "little"))
        self.dma_rx_bytes += 1
        channel[4] -= 1
        flags = 0
        if self.dma_reload[index] > 1 and channel[4] == self.dma_reload[index] // 2:
            flags |= 4
        if channel[4] == 0:
            flags |= 2
            if control & 0x20:
                channel[4] = self.dma_reload[index]
        if flags:
            self.dma_status |= (flags | 1) << (index * 4)
            self._dma_irq(index)

    @staticmethod
    def _dma_address(address, size):
        relative = address - 0x40020008
        if size == 4 and 0 <= relative < 7 * 20:
            index, offset = divmod(relative, 20)
            if offset in (0, 4, 8, 12):
                return index, offset
        return None

    def _try_dma(self, index):
        channel = self.dma[index]
        control, count, peripheral, memory = (channel[offset] for offset in (0, 4, 8, 12))
        if not control & 1 or not count:
            return
        base = peripheral - 4
        if not control & 16:
            if base in self.uart:
                self._try_rx_dma(index, base)
            return
        if base not in self.uart:
            raise BoardModelError(f"unmodeled DMA TX endpoint 0x{peripheral:08x}")
        uart = self.uart[base]
        if not uart[20] & 0x80 or uart[12] & 0x2008 != 0x2008:
            return
        if control & (0x20 | 0x4000) or self.memory_read is None:
            raise BoardModelError("circular/MEM2MEM TX DMA or missing memory provider is unsupported")
        peripheral_code, memory_code = (control >> 8) & 3, (control >> 10) & 3
        if peripheral_code == 3 or memory_code == 3 or control & 0x40:
            raise BoardModelError("unsupported DMA element size or incrementing UART endpoint")
        psize, msize = 1 << peripheral_code, 1 << memory_code
        for item in range(count):
            address = memory + (item * msize if control & 0x80 else 0)
            raw = bytes(self.memory_read(address, msize))
            if len(raw) != msize:
                raise BoardModelError("incomplete DMA memory read")
            self.write(peripheral, psize, int.from_bytes(raw, "little") & ((1 << (8 * psize)) - 1))
        channel[4] = 0
        flags = 3 | (4 if count > 1 else 0)
        self.dma_status |= flags << (index * 4)
        self.dma_transfers += 1
        self._dma_irq(index)

    def advance(self, cycles):
        if type(cycles) is not int or not 0 <= cycles <= 1_000_000_000:
            raise BoardModelError("invalid abstract board-cycle advance")
        self._advance_validated(cycles)

    def _advance_validated(self, cycles):
        # Most MCU instructions run with no serial activity. Keep inactive
        # UARTs off this path, including the idle interval after the last byte.
        for base in self._active_uart_rx:
            queue = self.rx[base]
            if queue:
                self.rx_phase[base] += cycles
                while queue and self.rx_phase[base] >= self.uart_rx_cycles_per_byte:
                    self.rx_phase[base] -= self.uart_rx_cycles_per_byte
                    self._uart_receive_byte(base, queue.popleft())
                if not queue:
                    self.rx_idle[base] = self.uart_rx_cycles_per_byte - self.rx_phase[base]
                    self.rx_phase[base] = 0
            elif self.rx_idle[base] is not None:
                self.rx_idle[base] -= cycles
            if self.rx_idle[base] is not None and self.rx_idle[base] <= 0:
                self.rx_idle[base] = None
                if self.uart_receiver_ready(base):
                    self.uart[base][0] |= 0x10
                    self._uart_irq(base)
            if not queue and self.rx_idle[base] is None:
                self._active_uart_rx = tuple(port for port in self._active_uart_rx if port != base)
        if self.timer[0] & 1:
            self.timer_cycles += cycles
            steps, self.timer_cycles = divmod(self.timer_cycles, (self.timer[0x28] & 0xFFFF) + 1)
            value = self.timer[0x24] + steps
            wraps, self.timer[0x24] = divmod(value, (self.timer[0x2C] & 0xFFFF) + 1)
            if wraps:
                self.timer[0x10] |= 1
                if self.timer[0xC] & 1 and self.pend:
                    self.pend(44)  # STM32-compatible TIM2 IRQ28 + core exception offset.

    def cycles_until_event(self):
        deadlines = []
        if self.timer[0] & 1 and self.timer[0xC] & 1:
            remaining = (self.timer[0x2C] & 0xFFFF) + 1 - self.timer[0x24]
            deadlines.append(max(1, remaining * ((self.timer[0x28] & 0xFFFF) + 1) - self.timer_cycles))
        for base, queue in self.rx.items():
            if queue:
                deadlines.append(self.uart_rx_cycles_per_byte - self.rx_phase[base])
            elif self.rx_idle[base] is not None:
                deadlines.append(max(1, self.rx_idle[base]))
        return min(deadlines, default=None)

    def snapshot(self):
        return {"hardwareAccess": False, "gpioWrites": self.gpio_writes, "panelBusBytes": self.panel_bytes,
                "uartTransmitBytes": {f"0x{base:08x}": len(data) for base, data in self.tx.items()},
                "watchdogStarted": self.watchdog_started,
                "dmaCompletedTXTransfers": self.dma_transfers,
                "dmaRXBytes": self.dma_rx_bytes,
                "uartReceive": {f"0x{base:08x}": {"queued": len(self.rx[base]), "received": self.rx_received[base],
                    "droppedDisabled": self.rx_dropped[base], "overruns": self.rx_overruns[base]} for base in self.UART_BASES},
                "i2cUnacknowledgedAddresses": self.i2c_nacks,
                "assumptions": ["STM32F1-compatible register model; exact MCU identity unverified.",
                    "Clock readiness is immediate and source-dependent when enabled, not physical oscillator timing.",
                    "External GPIO inputs use a declared all-high fixture; no physical button or sensor state.",
                    "UART TX completes immediately; RX bytes only come from explicitly queued external input fixtures.",
                    f"UART RX uses a declared abstract {self.uart_rx_cycles_per_byte}-cycle byte period, not measured baud timing.",
                    "Enabled UART TX DMA drains immediately; RX DMA writes only supplied bytes into bounded emulated SRAM.",
                    "TIM2 uses the abstract core-cycle timebase; APB prescaling/timing is not physical proof.",
                    "I2C1 has no sensor peer: address attempts NACK; no compass data or successful reads are invented.",
                    "Watchdog configuration is recorded; oscillator/expiry/reset is not modeled."],
                "events": self.events}
