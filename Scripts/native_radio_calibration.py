"""SDK19.9 offline radio configuration and optional virtual LO sweep measurements."""
from native_xap_execution import ConstantAlias, NativeExecutionError
from native_lo_frequency_counter import NativeLOFrequencyCounter
from native_rx_calibration import NativeRXCalibration


def calibration_aliases(data):
    indices = (0x4c, 0x44, 0x43, 0x45, 0x26, 0x25, 0x5d)
    pairs = ((0x1ed, 0x276), (0x1d0, 0x317), (0x1cf, 0x317), (0x1d1, 0x2af),
             (0x19e, 0x27a), (0x19d, 0x3ee), (0x2e9, 0x2ae))
    if tuple(data.read(0x4604 + n) for n in range(7)) != indices or any(
            tuple(data.read(0x4978 + 2*i + n) for n in (0, 1)) != pair
            for i, pair in zip(indices, pairs)):
        raise ValueError("unexpected original radio PS index or descriptor")
    # The pairs themselves already belong to the default alias starting at 071b.
    return (ConstantAlias(0x4604, 0x0604, 7, "Original 20fd9 radio PS key index list"),)


_SAVE = {0x1fdfc: 0xf032, 0x1fdfe: 0xf031, 0x1fe02: 0xf034, 0x1fe04: 0xf033,
         0x1fe0e: 0xf112, 0x1fe11: 0xf111}
_RESTORE = {0x1fe19: 0xf032, 0x1fe1b: 0xf031, 0x1fe1f: 0xf034, 0x1fe21: 0xf033,
            0x1fe24: 0xf112, 0x1fe27: 0xf111}
_READ = {**_SAVE, 0x21011: 0xf00f, 0x2101d: 0xf00f, 0x21037: 0xf09c, 0x2103b: 0xf09c,
         0x20f39: 0xf129, 0x24774: 0xfff4, 0x20c8f: 0xf998, 0x20cb1: 0xf025,
         0x20cb9: 0xf995, 0x20cc2: 0xf023, 0x20cc7: 0xf023, 0x20cd5: 0xf013,
         0x20ea8: 0xf995, 0x20eae: 0xf023}
_WRITE = {**_RESTORE, 0x21020: 0xf00f, 0x2103e: 0xf09c, 0x24770: 0xfff4,
          0x1fe09: 0xf034, 0x1fe0c: 0xf033, 0x20c92: 0xf998, 0x20cb7: 0xf025,
          0x20cbd: 0xf995, 0x20cc5: 0xf023, 0x20ccb: 0xf023, 0x20cde: 0xf013,
          0x20eac: 0xf995, 0x20eb2: 0xf023}
_LO_READ = {0x20ce0: 0xf014, 0x20ce6: 0xf017, 0x20cec: 0xf00f, 0x20cf9: 0xf011,
            0x20cff: 0xf012, 0x20d05: 0xf00f, 0x20d07: 0xf00f, 0x20d0f: 0xf010,
            0x20d18: 0xf010, 0x20d1f: 0xf014, 0x1fe6b: 0xf032, 0x1fe76: 0xf032,
            0x21155: 0xf02a, 0x2115c: 0xf02a, 0x20d37: 0xf032, 0x20d3c: 0xf02a,
            0x3fd4e: 0xf010, 0x201fd: 0xf015, 0x21221: 0xf02a, 0x20218: 0xf014,
            0x20245: 0xf014, 0x20131: 0xf00f, 0x20133: 0xf00f, 0x20172: 0xf012,
            0x20186: 0xf014, 0x201a3: 0xf014, 0x201c1: 0xf012, 0x201de: 0xf012,
            0x201f0: 0xf00f, 0x201f2: 0xf00f, 0x20e0a: 0xf00f, 0x20e0d: 0xf032,
            0x20e10: 0xf00f, 0x211ff: 0xf02a, 0x20e20: 0xf032, 0x20e3c: 0xf014,
            0x20e83: 0xf00f, 0x20e8b: 0xf032, 0x20e9e: 0xf032}
_LO_WRITE = {0x20ce4: 0xf014, 0x20cea: 0xf017, 0x20cf7: 0xf00f, 0x20cfd: 0xf011,
             0x20d03: 0xf012, 0x20d0d: 0xf00f, 0x20d13: 0xf010, 0x20d16: 0xf015,
             0x20d1d: 0xf010, 0x20d25: 0xf014, 0x1fe6f: 0xf032, 0x1fe7c: 0xf032,
             0x20d3a: 0xf032, 0x20d3f: 0xf02a, 0x3fd53: 0xf010, 0x3fd55: 0xf015,
             0x211e9: 0xf02a, 0x21224: 0xf02a, 0x2021f: 0xf014, 0x2024c: 0xf014,
             0x21166: 0xf02a, 0x20139: 0xf00f, 0x20178: 0xf012, 0x2018d: 0xf014,
             0x201ab: 0xf014, 0x201c8: 0xf012, 0x201e6: 0xf012, 0x201f7: 0xf00f,
             0x20e14: 0xf00f, 0x211fb: 0xf02b, 0x21201: 0xf02a, 0x20e24: 0xf032,
             0x20e42: 0xf014, 0x20e89: 0xf00f, 0x20e96: 0xf032, 0x20ea2: 0xf032}
_READ.update(_LO_READ)
_WRITE.update(_LO_WRITE)
_LOCAL = frozenset((0xf00f, 0xf09c, 0xf031, 0xf034, 0xf112, 0xf023, 0xf013,
                    0xf014, 0xf017, 0xf011, 0xf012, 0xf010, 0xf02a))
_BASEBAND = frozenset((0xf033, 0xf111, 0xf998, 0xf025))


class NativeRadioCalibration:
    """Unowned latches need explicit uint16 samples; existing banks stay authoritative."""

    def __init__(self, cpu, *, samples=None, cold_reset=False):
        if samples is None:
            samples = {}
        if type(samples) is not dict or any(type(a) is not int or a not in _LOCAL or
                type(v) is not int or not 0 <= v <= 0xffff for a, v in samples.items()):
            raise ValueError("radio samples require unowned configuration addresses and uint16 values")
        self.cpu = cpu
        if (type(cold_reset) is not bool or cold_reset and (cpu.boot_prelude_input is None
                or cpu.startup_mmio_input is None or cpu.reference_oscillator is not None
                or set(samples).intersection((0xf031, 0xf034)))):
            raise ValueError("cold RF must use the reset CPU's existing clock and control latches")
        self.cold_reset = cold_reset
        self.words = dict(samples)
        self._saved = {}
        self._scratch = None
        self._curve = self._tap_step = self._sample = None
        self.measured_taps = []
        self.selected_taps = []
        self._fine_curves = self._fine_conversion = None
        self.fine_measurements = []
        self.frequency_counter = NativeLOFrequencyCounter(self, cold_reset=cold_reset)
        self.rx_calibration = None
        self.driver_adc = None
        self.driver_trim_updates = []
        self._trim_read = None

    def set_rx_responses(self, samples, selector3, selector4):
        """Bind board inputs; the original receiver routine computes its own trim."""
        if self.rx_calibration is not None or self._saved:
            raise ValueError("configure RX observations before radio calibration")
        rx = NativeRXCalibration(self, samples=samples)
        rx.bind(selector3, selector4)
        self.rx_calibration = rx

    def driver_frames(self):
        frames = self.cpu.frame_entry_words
        if self.cold_reset:
            return frames[1:] if frames[:2] == [0x13158, 0x239c4] else []
        return frames

    def _is_rx_access(self, cpu, address):
        frames = self.driver_frames()
        return (self.rx_calibration is not None and len(frames) >= 4
                and frames[3] == 0x2033e and self.rx_calibration.handles(cpu, address))

    def set_lo_response(self, readings):
        """Bind offline 10-bit ADC measurements indexed by the programmed seven-bit LO trim."""
        if (self._curve is not None or self._saved or self._tap_step is not None
                or type(readings) is not tuple or len(readings) != 128
                or any(type(v) is not int or not 0 <= v < 1024 for v in readings)):
            raise ValueError("provide one 128-entry 10-bit LO response before calibration")
        self._curve = readings

    def set_fine_responses(self, first, second):
        """Virtual 10-bit measurement at each nibble, for ADC selectors 1 and 2."""
        if (self._fine_curves is not None or self._saved or self._tap_step is not None or
                any(type(curve) is not tuple or len(curve) != 16
                    or any(type(v) is not int or not 0 <= v < 1024 for v in curve)
                    for curve in (first, second))):
            raise ValueError("provide two 16-entry 10-bit responses before radio calibration")
        self._fine_curves = {0xb9: first, 0xba: second}

    def handles(self, cpu, address):
        if cpu is not self.cpu or type(address) is not int or not cpu._executing:
            return False
        pc = cpu.pc
        if self.cold_reset and address == 0x22 and pc in (0x23cc2, 0x23cc5):
            return self.driver_frames() == [0x239c4]
        if address == 0xf107 and pc in (0x4a848, 0x4a859):
            return self.driver_frames() == [0x239c4, 0x2cf4c, 0x4a836]
        if self.driver_adc is not None and self.driver_adc.handles(address):
            return True
        if self.cold_reset and (pc, address) == (0x417af, 0xf034):
            return self.driver_frames() == [0x239c4, 0x417a7]
        if self._is_rx_access(cpu, address):
            return True
        if 0xfa10 <= address <= 0xfa15 and self.frequency_counter.handles(cpu, address):
            return True
        if (pc, address) in ((0x20224, 0xf1ca), (0x21317, 0xf02c), (0x21323, 0xf02c)):
            frames = self.driver_frames()
            if frames[-2:] == [0x20127, 0x21314] and address == 0xf02c:
                return self._fine_curves is not None and frames[:1] == [0x239c4] and 0x20c8a in frames
            return (self._curve is not None and frames[:1] == [0x239c4]
                    and 0x20c8a in frames and 0x201fa in frames)
        if address not in (_READ.get(pc), _WRITE.get(pc)) or type(address) is not int:
            return False
        frames = self.driver_frames()
        if not frames or frames[0] != 0x239c4:
            return False
        if pc in _LO_READ or pc in _LO_WRITE:
            return 0x20c8a in frames
        if address == 0xfff4:
            return frames[-2:] == [0x20eb6, 0x1394c]
        if pc in _SAVE or pc in (0x1fe09, 0x1fe0c):
            return frames[-2:] == [0x20c8a, 0x1fdfa]
        if pc in _RESTORE:
            return frames[-2:] == [0x20c8a, 0x1fe15]
        if address == 0xf129:
            return frames[-1] == 0x20eb6
        return frames[-1] == (0x20fd9 if 0x21011 <= pc <= 0x2103e else 0x20c8a)

    def _bank(self, address):
        if self.cold_reset:
            if address in (0xf031, 0xf034):
                return self.cpu.boot_prelude_input._words
            if address == 0xf032:
                return self.cpu.startup_mmio_input.words
        if address in _LOCAL or address in (0xf015, 0xf02b):
            return self.words
        if address in _BASEBAND:
            bb = self.cpu.baseband_registers
            return bb._words if bb is not None else {}
        if address == 0xf995:
            audio = self.cpu.audio_control_registers
            if audio is not None and audio.handles(address):
                return audio.words
        oscillator = self.cpu.reference_oscillator
        return oscillator.words if oscillator is not None else {}

    def cold_clock_value(self, address):
        field = {0xf992: "f992_word", 0xf993: "f993_word", 0xf994: "f994_word", 0xf995: "f995_word"}[address]
        return getattr(self.cpu.boot_prelude_input, field)

    def write_cold_clock(self, pc, value):
        boot = self.cpu.boot_prelude_input
        expected = {0x20cbd: boot.f995_word | 0x0200, 0x203b2: boot.f995_word | 0x0200,
                    0x20eac: boot.f995_word & ~0x0200, 0x20a9a: boot.f995_word & ~0x0200}
        if expected.get(pc) != value:
            raise NativeExecutionError("radio-clock-control-unexpected-bits", 0xf995)
        boot.f995_word = value
        boot.f995_writes.append((pc, 0xf995, value))

    def read(self, pc, address):
        if (pc, address) == (0x23cc2, 0x22) and self.cold_reset and pc == self.cpu.pc and self.handles(self.cpu, address):
            bb = self.cpu.baseband_registers
            if not self.cpu.pio_snapshot_input or (0x44076, address, bb._words[address]) not in self.cpu.pio_snapshot_input.reads:
                raise NativeExecutionError("radio-pin-snapshot-disagrees", address)
            return bb.read(address, pc, self.cpu._executing)
        if (pc, address) == (0x4a848, 0xf107) and pc == self.cpu.pc and self.handles(self.cpu, address):
            row = next((r for r in reversed(self.cpu.baseband_registers.outputs) if r["address"] == address), None)
            if (row is None or row["pc"] != 0x2397c or self._trim_read is not None or
                    self.cpu.reg["X"] != address or self.cpu.read(self.cpu.reg["Y"] + 2) != address):
                raise NativeExecutionError("missing-radio-trim-producer", address)
            self._trim_read = row["value"]
            return self._trim_read
        if self.driver_adc is not None and self.driver_adc.handles(address):
            return self.driver_adc.access("read", pc, address)
        if self._is_rx_access(self.cpu, address):
            return self.rx_calibration.read(pc, address)
        if pc == self.cpu.pc and type(address) is int and 0xfa10 <= address <= 0xfa15 and self.frequency_counter.handles(self.cpu, address):
            return self.frequency_counter.read(pc, address)
        if pc == self.cpu.pc and address in (0xf1ca, 0xf02c) and self.handles(self.cpu, address):
            if self.cpu.frame_entry_words[-2:] == [0x20127, 0x21314]:
                conversion = self._fine_conversion
                if (not conversion or conversion[0] != self.words.get(0xf02a)
                        or conversion[2] >= self.cpu.steps or conversion[3] != pc):
                    raise NativeExecutionError("fine-LO-sample-out-of-order", address)
                selector, tap, step, _ = conversion
                raw = self._fine_curves[selector][tap]
                if pc == 0x21317:
                    self._fine_conversion = (selector, tap, step, 0x21323)
                else:
                    if len(self.fine_measurements) >= 256:
                        raise NativeExecutionError("fine-LO-sample-budget", address)
                    self.fine_measurements.append((selector & 7, tap, raw))
                    self._fine_conversion = None
                return (raw << 6) | 0x20
            if self.words.get(0xf02a) != 0xbf or self._tap_step is None or self.cpu.steps <= self._tap_step:
                raise NativeExecutionError("LO-sample-before-start", address)
            tap = self.words[0xf014] >> 8 & 127
            if pc == 0x20224 and self._sample is None:
                self._sample = (tap, 0x21317)
                return 0  # Virtual measurement available; the ROM takes its ordinary sample branch.
            if self._sample != (tap, pc):
                raise NativeExecutionError("LO-sample-out-of-order", address)
            self._sample = (tap, 0x21323) if pc == 0x21317 else None
            if pc == 0x21323:
                if len(self.measured_taps) >= 1024:
                    raise NativeExecutionError("LO-sample-limit", address)
                self.measured_taps.append(tap)
                self._tap_step = None
            return self._curve[tap] << 6 | 0x20
        if pc != self.cpu.pc or _READ.get(pc) != address or not self.handles(self.cpu, address):
            raise NativeExecutionError("unsupported-radio-calibration-read", address)
        if address == 0xf129:
            bb = self.cpu.baseband_registers
            if bb is not None:
                for row in reversed(bb.outputs):
                    if row["address"] == address:
                        if row["pc"] == 0x20b76:
                            return row["value"]
                        break
            raise NativeExecutionError("radio-read-before-original-f129-output", address)
        if address == 0xfff4:
            if self._scratch is None:
                raise NativeExecutionError("radio-math-read-before-store", address)
            value, self._scratch = self._scratch, None
            return value
        value = (self.cold_clock_value(address) if self.cold_reset and address == 0xf995
                 else self._bank(address).get(address))
        if value is None:
            raise NativeExecutionError("missing-radio-configuration-sample", address)
        if pc in _SAVE:
            self._saved[address] = value
        return value

    def write(self, pc, address, value):
        if (pc, address) == (0x23cc5, 0x22) and self.cold_reset and pc == self.cpu.pc and self.handles(self.cpu, address):
            bb = self.cpu.baseband_registers
            if (bb.accesses[-1:] != [(address, 0x23cc2, "read", bb._words[address])]
                    or value != (bb._words[address] | self.cpu.read(0xe4a4))):
                raise NativeExecutionError("unexpected-radio-pin-mask", address)
            return bb.write(address, value, pc, self.cpu._executing)
        if (pc, address) == (0x4a859, 0xf107) and pc == self.cpu.pc and self.handles(self.cpu, address):
            if (self._trim_read is None or self.cpu.reg["X"] != address or value != self.cpu.reg["AL"]
                    or (value ^ self._trim_read) & 0xf000 or
                    len(self.cpu.baseband_registers.outputs) >= self.cpu.baseband_registers.MAX_OUTPUTS):
                raise NativeExecutionError("invalid-radio-trim-update", address)
            self.driver_trim_updates.append((self._trim_read, value))
            self.cpu.baseband_registers.outputs.append({"pc": pc, "address": address, "value": value,
                                                        "readbackImplemented": False})
            self._trim_read = None
            return
        if self.driver_adc is not None and self.driver_adc.handles(address):
            return self.driver_adc.access("write", pc, address, value)
        if self.cold_reset and (pc, address) == (0x417af, 0xf034):
            if pc != self.cpu.pc or not self.handles(self.cpu, address) or value != 0xffff:
                raise NativeExecutionError("unexpected-radio-driver-output", address)
            self.cpu.baseband_registers.write(address, value, pc, self.cpu._executing)
            self._bank(address)[address] = value
            return
        if self._is_rx_access(self.cpu, address):
            return self.rx_calibration.write(pc, address, value)
        if pc == self.cpu.pc and type(address) is int and 0xfa10 <= address <= 0xfa15 and self.frequency_counter.handles(self.cpu, address):
            return self.frequency_counter.write(pc, address, value)
        if (pc != self.cpu.pc or _WRITE.get(pc) != address or not self.handles(self.cpu, address)
                or type(value) is not int or not 0 <= value <= 0xffff):
            raise NativeExecutionError("unsupported-radio-calibration-write", address)
        if address == 0xfff4:
            if self._scratch is not None:
                raise NativeExecutionError("radio-math-store-before-consume", address)
            self._scratch = value
            return
        if self.cold_reset and address == 0xf995:
            return self.write_cold_clock(pc, value)
        bank = self._bank(address)
        if bank.get(address) is None and (pc, address) not in ((0x20d16, 0xf015), (0x211fb, 0xf02b)):
            raise NativeExecutionError("missing-radio-configuration-sample", address)
        if pc in _RESTORE:
            if self._saved.get(address) != value:
                raise NativeExecutionError("radio-restore-without-matching-save", address)
            del self._saved[address]
        if pc in (0x1fe09, 0x1fe0c) and (value or address not in self._saved):
            raise NativeExecutionError("radio-clear-without-matching-save", address)
        if pc == 0x2021f:
            self._tap_step = self.cpu.steps
        if pc == 0x2024c:
            self.selected_taps.append((value >> 8) & 127)
        if pc in (0x2018d, 0x201c8) and self._fine_curves is not None:
            selector, shift = (0xb9, 4) if pc == 0x2018d else (0xba, 8)
            if self._fine_conversion is not None or self.words.get(0xf02a) != selector:
                raise NativeExecutionError("fine-LO-control-before-conversion", address)
            self._fine_conversion = (selector, (value >> shift) & 15, self.cpu.steps, 0x21317)
        bank[address] = value
