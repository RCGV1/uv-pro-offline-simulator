"""Explicit virtual ADC conversion responses for the original 0x2127A poller."""

from native_xap_execution import NativeExecutionError


_ACCESSES = (
    ("read", 0x21295, 0xfa20),
    ("read", 0x212b6, 0xfa1e),
    ("write", 0x212b9, 0xfa1e),
    ("read", 0x212bb, 0xfa20),
    ("read", 0x212e1, 0xfa1e),
    ("write", 0x212e4, 0xfa1e),
    ("read", 0x212e8, 0xfa20),
    ("read", 0x212ff, 0xfa20),
    ("read", 0x2130b, 0xfa20),
    ("write", 0x2130d, 0xfa1e),
)


class NativeADCConversionInput:
    def __init__(self, raw_sample, label, *, second_raw_sample=None):
        if (type(raw_sample) is not int or not 0 <= raw_sample <= 1023
                or second_raw_sample is not None and
                    (type(second_raw_sample) is not int
                     or not 0 <= second_raw_sample <= 1023)
                or type(label) is not str or not label.strip() or len(label) > 256):
            raise ValueError("virtual ADC requires an explicit 10-bit raw sample and label")
        self.raw_samples = ((raw_sample,) if second_raw_sample is None else
            (raw_sample, second_raw_sample))
        self.label = label
        self.accesses = []

    def handles(self, address):
        return type(address) is int and address in (0xfa1e, 0xfa20)

    @property
    def completed(self):
        return len(self.accesses) // len(_ACCESSES)

    def _check(self, kind, address, pc, frames, executing):
        index = len(self.accesses)
        cycle, phase = divmod(index, len(_ACCESSES))
        if (executing is not True or cycle >= len(self.raw_samples)
                or (kind, pc, address) != _ACCESSES[phase]
                or tuple(frames[-1:]) != (0x2127a,)):
            raise NativeExecutionError("unsupported-virtual-adc-" + kind, address)
        return cycle, phase

    def read(self, address, pc, frames, executing, control):
        cycle, phase = self._check("read", address, pc, frames, executing)
        expected_control = (0x0039 if phase in (0, 1, 6, 7, 8)
                            else 0x00b9)
        if control != expected_control:
            raise NativeExecutionError("virtual-adc-control-mismatch", address)
        value = (control if address == 0xfa1e else
                 0x0010 if phase == 3 else
                 ((self.raw_samples[cycle] << 6) | 0x0020) if phase >= 6 else 0)
        self.accesses.append(("read", pc, address, value))
        return value

    def write(self, address, value, pc, frames, executing, control):
        _, index = self._check("write", address, pc, frames, executing)
        expected = {2: (0x0039, 0x00b9), 5: (0x00b9, 0x0039),
                    9: (0x0039, 0)}[index]
        if (type(value) is not int or (control, value) != expected):
            raise NativeExecutionError("virtual-adc-control-write-mismatch", address)
        self.accesses.append(("write", pc, address, value))
        return value

    def checkpoint(self):
        return len(self.accesses)

    def restore(self, checkpoint):
        del self.accesses[checkpoint:]

    def to_report(self):
        completed = self.completed
        return {"kind": "EXPLICIT_SYNTHETIC_ADC_CONVERSION_INPUT",
            "label": self.label, "rawSample": self.raw_samples[0],
            "rawSamples": list(self.raw_samples),
            "accesses": list(self.accesses),
            "conversionComplete": completed >= 1,
            "conversionsCompleted": completed,
            "allConversionsComplete": completed == len(self.raw_samples),
            "physicalADCVerified": False, "timingVerified": False,
            "analogCalibrationVerified": False}


class NativeDriverADC:
    """Second invocation of 210e0, sharing reset latches but not previous samples."""
    ROOT = (0x13158, 0x239c4, 0x210e0)
    # Intervening conversions are validated by NativeADCConversionInput.
    SETUP = (
        ("read", 0x21155, 0xfa1e, (0x1fc70, 0x21151)), ("read", 0x2115c, 0xfa1e, (0x1fc70, 0x21158)),
        ("read", 0x210eb, 0xf99a, ()), ("write", 0x210ef, 0xf99a, ()),
        ("write", 0x211e9, 0xfa1e, (0x2127a, 0x211c3)),
        ("read", 0x210f6, 0xf99a, ()), ("write", 0x210fa, 0xf99a, ()),
        ("write", 0x211e9, 0xfa1e, (0x2127a, 0x211c3)),
        ("write", 0x21166, 0xfa1e, (0x2115f,)),
        ("read", 0x21155, 0xfa1e, (0x1fc5d, 0x21151)), ("read", 0x2115c, 0xfa1e, (0x1fc5d, 0x21158)),
    )

    def __init__(self, cpu, first, second):
        self.cpu = cpu
        self.converter = NativeADCConversionInput(first, "reference driver ADC pair", second_raw_sample=second)
        self.index = 0

    def handles(self, addr):
        return (addr in (0xfa1e, 0xfa20, 0xf99a) and self.cpu._executing
                and tuple(self.cpu.frame_entry_words[:3]) == self.ROOT)

    @property
    def completed(self):
        return self.index == len(self.SETUP) and self.converter.completed == 2

    def access(self, kind, pc, addr, value=None):
        cpu = self.cpu
        boot = cpu.boot_prelude_input
        frames = tuple(cpu.frame_entry_words[3:])
        if (not self.handles(addr) or cpu.pc != pc or boot is None or not boot.adc_conversion_input
                or boot.adc_conversion_input.completed != 2):
            raise NativeExecutionError("driver-ADC-outside-reset-conversion", addr)
        adc = self.converter
        if frames == (0x2127a,) and addr in (0xfa1e, 0xfa20):
            if adc.completed >= 2 or self.index != (5, 8)[adc.completed]:
                raise NativeExecutionError("driver-ADC-before-selection", addr)
            if kind == "read":
                return adc.read(addr, pc, frames, True, boot.fa1e_word)
            boot.fa1e_word = adc.write(addr, value, pc, frames, True, boot.fa1e_word)
            return
        if self.index >= len(self.SETUP) or self.SETUP[self.index] != (kind, pc, addr, frames):
            raise NativeExecutionError("out-of-order-driver-ADC-control", addr)
        if addr == 0xf99a:
            if adc.completed != int(pc >= 0x210f6):
                raise NativeExecutionError("driver-ADC-incomplete-before-gate", addr)
            if kind == "write":
                expected = boot.f99a_word | 0x200 if pc == 0x210ef else boot.f99a_word & ~0x200
                if value != expected:
                    raise NativeExecutionError("unexpected-driver-ADC-gate", addr)
                boot.f99a_word = value
            result = boot.f99a_word
        else:
            if boot.fa1e_word != 0 or adc.completed != (0 if self.index < 5 else 1 if self.index == 7 else 2):
                raise NativeExecutionError("driver-ADC-channel-busy", addr)
            if kind == "write":
                expected = 0x39 if pc == 0x211e9 else 0
                if (value != expected or self.index == 4 and not boot.f99a_word & 0x200
                        or self.index == 7 and not cpu.psu_registers._words[0xf99e] & 0x2000):
                    raise NativeExecutionError("unexpected-driver-ADC-channel", addr)
                boot.fa1e_word = value
            result = boot.fa1e_word
        self.index += 1
        return result if kind == "read" else None
