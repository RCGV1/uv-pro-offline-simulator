"""One-shot shadow of the original boot prelude's unmapped registers."""

from native_adc_conversion_input import NativeADCConversionInput
from native_xap_execution import NativeExecutionError


_STARTING_WORDS = {0xf9a1: 0, 0xf3a1: 0}
_LATE_CLOCK_FACTOR = (0x13158, 0x1363f, 0x13f55, 0x13ee4, 0x13823)
_SEQUENCE = (
    ("read", 0x22599, 0xf9a1, 0x0000),
    ("write", 0x2259d, 0xf9a1, 0x1000),
    ("read", 0x225b9, 0xf3a1, 0x0000),
    ("write", 0x225bc, 0xf3a1, 0x0001),
    ("write", 0x225d7, 0xf3c2, 0x0000),
    ("write", 0x2269b, 0xf1f8, 0x0000),
    ("write", 0x226b8, 0xf031, 0x0000),
    ("write", 0x226bb, 0xf034, 0x0000),
    ("write", 0x226c5, 0xf0a1, 0x0000),
)
_F8B1_SEQUENCE = (
    ("read", 0x13204, 0), ("write", 0x13207, 0x0040),
    ("read", 0x13209, 0), ("write", 0x13212, 0x0080),
    ("read", 0x13214, 0), ("write", 0x13220, 0x0100),
    ("read", 0x13222, 0), ("write", 0x1322e, 0x0200),
)
_BOOT_CONTROL_SEQUENCE = (
    ("read", 0x232a1, 0xfa1a, 0), ("write", 0x232a7, 0xfa1a, 0x0004),
    ("read", 0x232a9, 0xfa1a, 0), ("write", 0x232b3, 0xfa1a, 0x0008),
    ("read", 0x232b5, 0xfa1a, 0), ("write", 0x232be, 0xfa1a, 0x0001),
    ("read", 0x232c0, 0xfa1a, 0), ("write", 0x232ca, 0xfa1a, 0x0002),
    ("read", 0x232cc, 0xfa18, 0), ("write", 0x232d7, 0xfa18, 0x0100),
    ("read", 0x232d9, 0xfa18, 0), ("write", 0x232e5, 0xfa18, 0x0200),
    ("read", 0x232e7, 0xfa1a, 0), ("write", 0x232f4, 0xfa1a, 0x0200),
)
_CLOCK_OUTPUT_SEQUENCE = (
    ("write", 0x248c7, 0xfa13),
    ("write", 0x248c9, 0xfa12),
    ("write", 0x248d7, 0xfa15),
    ("read", 0x248e3, 0xfa15),
)
_CLOCK_READBACK_SEQUENCE = (
    (0x24842, 0xfa11), (0x24844, 0xfa10), (0x2484b, 0xfa15),
)
_CLOCK_COMMIT_READS = ((0x13a0b, 0xf991), (0x13a0e, 0xf992),
                       (0x13a11, 0xf994))
_CLOCK_COMMIT_WRITES = ((0x24784, 0xf992), (0x24785, 0xf994),
                        (0x24786, 0xf993), (0x24787, 0xf991))
_LATE_CLOCK_FRAMES = (0x13158, 0x236d6, 0x236ac, 0x1385b)


class NativeBootPreludeInput:
    def __init__(self, initial_words, label, *, fa1b_sample=None,
                 fce1_sample=None, f8b1_sample=None, f8bf_sample=None,
                 fa1a_sample=None, fa18_sample=None, f99b_sample=None,
                 clock_scratch=False, f995_sample=None, clock_outputs=False,
                 fa14_samples=None, clock_readback_samples=None,
                 f992_sample=None, f994_sample=None, f991_sample=None,
                 f999_sample=None, fa26_sample=None, fb85_sample=None,
                 fa1e_sample=None, f99a_sample=None, adc_raw_sample=None,
                 adc_second_raw_sample=None, low_status_005a_sample=None, clock_trim_window=None):
        if (type(initial_words) is not dict or initial_words != _STARTING_WORDS
                or any(type(address) is not int or type(word) is not int
                    for address, word in initial_words.items())
                or type(label) is not str or not label.strip() or len(label) > 256
                or (fa1b_sample is not None and
                    (type(fa1b_sample) is not int or not 0 <= fa1b_sample <= 0xffff))
                or (fce1_sample is not None and
                    (type(fce1_sample) is not int or not 0 <= fce1_sample <= 0xffff))
                or (f8b1_sample is not None and
                    (type(f8b1_sample) is not int or not 0 <= f8b1_sample <= 0xffff))
                or (f8bf_sample is not None and
                    (type(f8bf_sample) is not int or not 0 <= f8bf_sample <= 0xffff))
                or (fa1a_sample is not None and
                    (type(fa1a_sample) is not int or not 0 <= fa1a_sample <= 0xffff))
                or (fa18_sample is not None and
                    (type(fa18_sample) is not int or not 0 <= fa18_sample <= 0xffff))
                or (f99b_sample is not None and
                    (type(f99b_sample) is not int or not 0 <= f99b_sample <= 0xffff))
                or type(clock_scratch) is not bool
                or clock_scratch and f99b_sample is None
                or (f995_sample is not None and
                    (type(f995_sample) is not int or not 0 <= f995_sample <= 0xffff))
                or f995_sample is not None and not clock_scratch
                or type(clock_outputs) is not bool
                or clock_outputs and f995_sample is None
                or (fa14_samples is not None and (
                    type(fa14_samples) is not tuple or len(fa14_samples) not in (1, 2)
                    or any(type(word) is not int or not 0 <= word <= 0xffff
                        for word in fa14_samples)
                    or len(fa14_samples) == 2 and fa14_samples[0] == 0))
                or fa14_samples is not None and not clock_outputs
                or (clock_readback_samples is not None and (
                    type(clock_readback_samples) is not tuple
                    or len(clock_readback_samples) != 2
                    or any(type(word) is not int or not 0 <= word <= 0xffff
                        for word in clock_readback_samples)
                    or fa14_samples is None or fa14_samples[0] != 0))
                or (f992_sample is not None and
                    (type(f992_sample) is not int or not 0 <= f992_sample <= 0xffff))
                or f992_sample is not None and clock_readback_samples is None
                or (f994_sample is not None and
                    (type(f994_sample) is not int or not 0 <= f994_sample <= 0xffff))
                or f994_sample is not None and f992_sample is None and not any(clock_readback_samples or ())
                or f991_sample is not None and
                    (type(f991_sample) is not int or f991_sample != 0
                     or f994_sample is None or f992_sample is None)
                or f999_sample is not None and
                    (type(f999_sample) is not int or f999_sample != 0
                     or f991_sample is None)
                or fa26_sample is not None and
                    (type(fa26_sample) is not int or fa26_sample != 1
                     or f999_sample is None)
                or fb85_sample is not None and
                    (type(fb85_sample) is not int or fb85_sample != 4
                     or fa26_sample is None)
                or fa1e_sample is not None and
                    (type(fa1e_sample) is not int or fa1e_sample != 0
                     or fb85_sample is None)
                or f99a_sample is not None and
                    (type(f99a_sample) is not int or f99a_sample != 0
                     or fa1e_sample is None)
                or adc_raw_sample is not None and
                    (type(adc_raw_sample) is not int
                     or not 0 <= adc_raw_sample <= 1023
                     or f99a_sample is None)
                or adc_second_raw_sample is not None and
                    (type(adc_second_raw_sample) is not int
                     or not 0 <= adc_second_raw_sample <= 1023
                     or adc_raw_sample is None)
                or low_status_005a_sample is not None and
                    (type(low_status_005a_sample) is not int
                     or low_status_005a_sample != 0
                     or adc_second_raw_sample is None)
                or (fa1a_sample is None) != (fa18_sample is None)):
            raise ValueError("boot prelude requires exact initial words and paired uint16 samples")
        self.label = label
        self._words = dict(initial_words)
        self.fa1b_sample = fa1b_sample
        self.fa1b_reads = []
        self.fce1_sample = fce1_sample
        self.fce1_word = fce1_sample
        self.fce1_reads, self.fce1_writes = [], []
        self.f8b1_sample = f8b1_sample
        self.f8b1_word = f8b1_sample
        self.f8b1_reads, self.f8b1_writes = [], []
        self.f8bf_sample = f8bf_sample
        self.f8bf_word = f8bf_sample
        self.f8bf_reads, self.f8bf_writes = [], []
        self.boot_control_samples = None if fa1a_sample is None else {
            0xfa1a: fa1a_sample, 0xfa18: fa18_sample}
        self.boot_control_words = None if fa1a_sample is None else dict(self.boot_control_samples)
        self.boot_control_accesses = []
        self.f99b_sample = f99b_sample
        self.f99b_word = f99b_sample
        self.f99b_reads, self.f99b_writes = [], []
        self.clock_scratch = clock_scratch
        self.clock_scratch_word = None
        self.clock_scratch_writes, self.clock_scratch_reads = [], []
        self.f995_sample = f995_sample
        self.f995_word = f995_sample
        self.f995_reads, self.f995_writes = [], []
        self.pio_clock_gate_reads, self.pio_clock_gate_writes = [], []
        if clock_trim_window is not None and (
                type(clock_trim_window) is not tuple or len(clock_trim_window) != 2
                or any(type(k) is not int for k in clock_trim_window)
                or not 0 <= clock_trim_window[0] <= clock_trim_window[1] <= 15
                or not any(clock_readback_samples or ()) or f991_sample is None):
            raise ValueError("clock trim requires two ordered virtual 4-bit thresholds and explicit clock samples")
        self.clock_trim_window = clock_trim_window
        self.trim_reads = []
        self.clock_outputs = clock_outputs
        self.clock_output_words = {}
        self.clock_output_accesses = []
        self.fa14_samples = fa14_samples
        self.fa14_reads = []
        self.clock_readback_samples = clock_readback_samples
        self.clock_readback_accesses = []
        self.f992_sample = f992_sample
        self.f992_word = f992_sample
        self.f992_reads, self.f992_writes = [], []
        self.f994_sample = f994_sample
        self.f994_word = f994_sample
        self.f994_reads, self.f994_writes = [], []
        self.f991_sample = f991_sample
        self.f991_word = f991_sample
        self.f993_word = None
        self.f993_reads = []
        self.clock_commit_accesses = []
        self.f999_sample = f999_sample
        self.f999_word = f999_sample
        self.f999_accesses = []
        self.fa26_sample = fa26_sample
        self.fa26_reads = []
        self.fb85_sample = fb85_sample
        self.fb85_word = fb85_sample
        self.boot_patch_accesses = []
        self.fa1e_sample = fa1e_sample
        self.fa1e_word = fa1e_sample
        self.fa1e_reads = []
        self.fa1e_writes = []
        self.f99a_sample = f99a_sample
        self.f99a_word = f99a_sample
        self.f99a_accesses = []
        self.adc_conversion_input = (None if adc_raw_sample is None else
            NativeADCConversionInput(adc_raw_sample, label,
                second_raw_sample=adc_second_raw_sample))
        self.low_status_005a_sample = low_status_005a_sample
        self.low_status_005a_reads = []
        self.low_status_control_writes = []
        self.reads, self.writes = [], []

    def handles(self, address):
        return (address == 0xfa27 and self.clock_trim_window is not None) or type(address) is int and address in (
            0xf9a1, 0xf3a1, 0xf3c2, 0xf1f8, 0xf031, 0xf034, 0xf0a1) or (
                address == 0xfa1b and self.fa1b_sample is not None) or (
                address == 0xfce1 and self.fce1_sample is not None) or (
                address == 0xf8b1 and self.f8b1_sample is not None) or (
                address == 0xf8bf and self.f8bf_sample is not None) or (
                self.boot_control_words is not None
                and address in self.boot_control_words) or (
                address == 0xf99b and self.f99b_sample is not None) or (
                address == 0xfff4 and self.clock_scratch) or (
                address == 0xf995 and self.f995_sample is not None) or (
                self.clock_outputs and address in (0xfa13, 0xfa12, 0xfa15)) or (
                address == 0xfa14 and self.fa14_samples is not None) or (
                self.clock_readback_samples is not None
                and address in (0xfa11, 0xfa10)) or (
                address == 0xf992 and self.f992_sample is not None) or (
                address == 0xf994 and self.f994_sample is not None) or (
                self.f991_sample is not None and address in (0xf991, 0xf993)) or (
                address == 0xf999 and self.f999_sample is not None) or (
                address == 0xfa26 and self.fa26_sample is not None) or (
                address in (0xfb85, 0xfb84) and self.fb85_sample is not None) or (
                address == 0xfa1e and self.fa1e_sample is not None) or (
                address == 0xf99a and self.f99a_sample is not None) or (
                address == 0xfa20 and self.adc_conversion_input is not None) or (
                address == 0x005a and self.low_status_005a_sample is not None)

    def handles_write(self, address):
        return self.handles(address) or (
            type(address) is int and address in (0x0053, 0x0054, 0x0056)
            and self.low_status_005a_reads == [(0x146b8, 0x005a, 0)])

    def _check(self, kind, address, value, pc, frames, executing):
        index = len(self.reads) + len(self.writes)
        if (executing is not True or tuple(frames[-1:]) != (0x13158,)
                or index >= len(_SEQUENCE) or type(value) is not int
                or (kind, pc, address, value) != _SEQUENCE[index]):
            raise NativeExecutionError(f"unsupported-boot-prelude-{kind}", address)

    def _clock_trim_applied(self):
        return (self.clock_trim_window is not None
                and bool(self.trim_reads) and self.trim_reads[-1][0] == 0x13aff
                and self.f992_writes[-1:] == [(0x137be, 0xf992, self.f992_word)])

    def _post_clock_divider(self):
        if self.clock_trim_window is None:
            return 0xf235
        return 0xb235 if self._clock_trim_applied() else None

    def _late_f992_source_ready(self):
        if self.clock_trim_window is not None:
            return (self._clock_trim_applied() and bool(self.f992_reads)
                    and self.f992_reads[-1][:2] == (0x137ba, 0xf992))
        return (self.clock_readback_samples == (0, 0)
                and self.f992_reads[-1:] == [(0x13a88, 0xf992, self.f992_sample)]
                and self.f992_writes[-1:] == [
                    (0x13a8c, 0xf992, (self.f992_sample & 0xfff0) | 0x000a)]
                and self.clock_commit_accesses[-4:-3] == [
                    ("write", 0x24784, 0xf992, self.f992_word)])

    def read(self, address, pc, frames, executing):
        if ((address, pc) == (0xf995, 0x13814)
                and tuple(frames[-3:]) == (0x24582, 0x24505, 0x13808)):
            if (executing is not True or self.f995_word is None
                    or len(self.pio_clock_gate_reads) != len(self.pio_clock_gate_writes)
                    or len(self.pio_clock_gate_reads) >= 32):
                raise NativeExecutionError("unsupported-pio-clock-gate-read", address)
            self.pio_clock_gate_reads.append((pc, address, self.f995_word))
            self.f995_reads.append((pc, address, self.f995_word))
            return self.f995_word
        if (address, pc) == (0xf995, 0x13814) and tuple(frames) in (
                (0x13158, 0x11c09, 0x13808), (0x13158, 0x11c09, 0x11a32, 0x13808)):
            if executing is not True or not any(p == 0x20a9a for p, _, _ in self.f995_writes):
                raise NativeExecutionError("post-radio-clock-before-restore", address)
            self.f995_reads.append((pc, address, self.f995_word))
            return self.f995_word
        if address == 0xf995 and pc in (0x4b727, 0x4b837):
            if (executing is not True or not self.f995_writes
                    or tuple(frames) != (0x13158, 0x237f9, 0x415fd, 0x412d8, 0x4b70a)):
                raise NativeExecutionError("unsupported-audio-trim-clock-read", address)
            self.f995_reads.append((pc, address, self.f995_word))
            return self.f995_word
        if address == 0x005a and self.low_status_005a_sample is not None:
            if (executing is not True or pc != 0x146b8
                    or tuple(frames) != (0x13158, 0x1427e, 0x146ad)
                    or self.low_status_005a_reads
                    or self.adc_conversion_input.to_report()["conversionsCompleted"] != 2
                    or len(self.fa1e_reads) != 4):
                raise NativeExecutionError("unsupported-boot-low-status-read", address)
            self.low_status_005a_reads.append((pc, address, 0))
            return 0
        if (self.adc_conversion_input is not None
                and (address == 0xfa20 or address == 0xfa1e
                     and pc in (0x212b6, 0x212e1))):
            return self.adc_conversion_input.read(
                address, pc, frames, executing, self.fa1e_word)
        if address == 0xf99a and self.f99a_sample is not None:
            first = (pc == 0x210eb and not self.f99a_accesses
                and self.fa1e_reads ==
                    [(0x21155, 0xfa1e, 0), (0x2115c, 0xfa1e, 0)])
            second = (pc == 0x210f6 and self.f99a_accesses ==
                [("read", 0x210eb, 0xf99a, 0),
                 ("write", 0x210ef, 0xf99a, 0x0200)]
                and self.adc_conversion_input is not None
                and self.adc_conversion_input.to_report()["conversionComplete"])
            if (executing is not True or tuple(frames[-3:]) !=
                    (0x13158, 0x2339f, 0x210e0) or not (first or second)):
                raise NativeExecutionError("unsupported-boot-f99a-read", address)
            self.f99a_accesses.append(("read", pc, address, self.f99a_word))
            return self.f99a_word
        if address == 0xfa1e and self.fa1e_sample is not None:
            index = len(self.fa1e_reads)
            expected = ((0x21155, 0x21151), (0x2115c, 0x21158),
                        (0x21155, 0x21151), (0x2115c, 0x21158))
            expected_frames = ((0x13158, 0x2339f, 0x210e0, 0x1fc70)
                if index < 2 else (0x13158, 0x2339f, 0x210e0, 0x1fc5d))
            if (executing is not True or index >= len(expected)
                    or (pc, frames[-1] if frames else None) != expected[index]
                    or tuple(frames[-5:-1]) != expected_frames
                    or len(self.boot_patch_accesses) != 3
                    or index >= 2 and (self.adc_conversion_input is None
                        or self.adc_conversion_input.to_report()["conversionsCompleted"] != 2
                        or self.fa1e_writes[-1:] != [(0x21166, 0xfa1e, 0)]
                        or self.fa1e_word != 0)):
                raise NativeExecutionError("unsupported-boot-fa1e-read", address)
            self.fa1e_reads.append((pc, address, self.fa1e_sample))
            return self.fa1e_sample
        if address == 0xfb85 and self.fb85_sample is not None:
            if (executing is not True or pc not in (0xc0361e, 0xc03678)
                    or tuple(frames) != (0x13158,)
                    or self.f993_reads != [(0x23391, 0xf993, 0x1d8a)]
                    or self.boot_patch_accesses):
                raise NativeExecutionError("unsupported-boot-patch-read", address)
            self.boot_patch_accesses.append(("read", pc, address, self.fb85_word))
            return self.fb85_word
        if address == 0xf993 and self.f991_sample is not None:
            first = (pc == 0x23391 and tuple(frames[-2:]) ==
                (0x13158, 0x23293) and not self.f993_reads
                and self.fa26_reads == [(0x13722, 0xfa26, 1)])
            second = (pc == 0x1387d and tuple(frames) == _LATE_CLOCK_FRAMES
                and self.f993_reads == [(0x23391, 0xf993, self.f993_word)]
                and self.f992_reads[-1:] == [(0x13876, 0xf992, self.f992_word)])
            if (executing is not True or self.f993_word is None
                    or not (first or second)):
                raise NativeExecutionError("unsupported-boot-f993-read", address)
            self.f993_reads.append((pc, address, self.f993_word))
            return self.f993_word
        if address == 0xfa26 and self.fa26_sample is not None:
            if (executing is not True or pc != 0x13722
                    or tuple(frames[-4:]) !=
                        (0x13158, 0x23293, 0x13748, 0x13721)
                    or self.f999_accesses != [
                        ("read", 0x23377, 0xf999, 0),
                        ("write", 0x2337e, 0xf999, 0x000a)]
                    or self.fa26_reads):
                raise NativeExecutionError("unsupported-boot-fa26-read", address)
            self.fa26_reads.append((pc, address, self.fa26_sample))
            return self.fa26_sample
        if address == 0xf999 and self.f999_sample is not None:
            if (executing is not True or pc != 0x23377
                    or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.clock_commit_accesses) != 7
                    or self.f999_accesses):
                raise NativeExecutionError("unsupported-boot-f999-read", address)
            self.f999_accesses.append(("read", pc, address, self.f999_word))
            return self.f999_word
        if (self.f991_sample is not None
                and address in (0xf991, 0xf992, 0xf994)
                and pc in (0x13a0b, 0x13a0e, 0x13a11)):
            index = len(self.clock_commit_accesses)
            if (executing is not True or index >= len(_CLOCK_COMMIT_READS)
                    or _CLOCK_COMMIT_READS[index] != (pc, address)
                    or tuple(frames[-6:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x13a47, 0x139d3)
                    or len(self.f994_writes) != 1):
                raise NativeExecutionError("unsupported-boot-clock-commit-read", address)
            value = {0xf991: self.f991_word, 0xf992: self.f992_word,
                0xf994: self.f994_word}[address]
            self.clock_commit_accesses.append(("read", pc, address, value))
            return value
        if address == 0xf992 and pc == 0x137ba and self.f992_sample is not None:
            writes = len(self.f992_writes)
            if (executing is not True or tuple(frames) != (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or len(self.clock_commit_accesses) != 7 or len(self.f992_reads) != writes
                    or writes > 16 or writes and self.clock_trim_window is None
                    or not any(self.clock_readback_samples)):
                raise NativeExecutionError("unsupported-boot-trim-read", address)
            self.f992_reads.append((pc, address, self.f992_word))
            return self.f992_word
        if address == 0xfa27 and self.clock_trim_window is not None:
            if (executing is not True or tuple(frames) != (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or pc not in (0x13aea, 0x13aff) or not self.f992_writes or len(self.trim_reads) >= 32
                    or self.f992_writes[-1] != (0x137be, 0xf992, self.f992_word)):
                raise NativeExecutionError("unsupported-clock-trim-feedback", address)
            setting = self.f992_word & 15
            lo, hi = self.clock_trim_window
            value = (8 if setting < lo else 0) | (4 if setting >= hi else 0)
            self.trim_reads.append((pc, setting, value))
            return value
        if address == 0xf994 and self.f994_sample is not None:
            first = (pc == 0x136f5 and tuple(frames[-4:]) ==
                (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                and (len(self.f992_writes) == 1 or self.f995_writes[-1:] ==
                     [(0x13aab, 0xf995, self.f995_word)]) and not self.f994_reads)
            second = (pc == 0x13714 and tuple(frames[-3:]) ==
                (0x13158, 0x23293, 0x13701)
                and len(self.f994_reads) == 1 and len(self.f994_writes) == 1
                and self.f994_word == 0x0235
                and self.fa26_reads == [(0x13722, 0xfa26, 1)])
            third = (pc == 0x1386f and tuple(frames) == _LATE_CLOCK_FRAMES
                and self.f994_reads[-1:] == [(0x13714, 0xf994, 0x0235)]
                and self.f994_writes[-1:] == [(0x1371e, 0xf994, self.f994_word)]
                and self.f994_word == self._post_clock_divider()
                and self.adc_conversion_input is not None
                and self.adc_conversion_input.to_report()["conversionsCompleted"] == 2)
            fourth = (pc == 0x13891 and tuple(frames) == _LATE_CLOCK_FRAMES
                and self.f994_reads[-1:] == [(0x1386f, 0xf994, self.f994_word)]
                and self.f993_reads[-1:] == [(0x1387d, 0xf993, self.f993_word)])
            if executing is not True or not (first or second or third or fourth):
                raise NativeExecutionError("unsupported-boot-f994-read", address)
            self.f994_reads.append((pc, address, self.f994_word))
            return self.f994_word
        if address == 0xf992 and self.f992_sample is not None:
            first = (pc == 0x13a88 and tuple(frames[-4:]) ==
                (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                and len(self.clock_readback_accesses) == 3
                and len(self.f995_writes) == 2 and not self.f992_reads)
            second = (pc == 0x13876 and tuple(frames) == _LATE_CLOCK_FRAMES
                and self._late_f992_source_ready()
                and self.f994_reads[-1:] == [(0x1386f, 0xf994, self.f994_word)])
            if executing is not True or not (first or second):
                raise NativeExecutionError("unsupported-boot-f992-read", address)
            self.f992_reads.append((pc, address, self.f992_word))
            return self.f992_word
        if (self.clock_readback_samples is not None
                and address in (0xfa11, 0xfa10, 0xfa15)
                and pc in (0x24842, 0x24844, 0x2484b)):
            index = len(self.clock_readback_accesses)
            if (executing is not True or index >= len(_CLOCK_READBACK_SEQUENCE)
                    or _CLOCK_READBACK_SEQUENCE[index] != (pc, address)
                    or tuple(frames[-6:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x24920, 0x2483d)
                    or self.fa14_reads != [(0x2483f, 0xfa14, 0)]):
                raise NativeExecutionError("unsupported-boot-clock-readback", address)
            value = (self.clock_readback_samples[index] if index < 2
                else self.clock_output_words[0xfa15])
            self.clock_readback_accesses.append((pc, address, value))
            return value
        if address == 0xfa14 and self.fa14_samples is not None:
            index = len(self.fa14_reads)
            expected_pc = (0x2483f, 0x24866)
            if (executing is not True or index >= len(self.fa14_samples)
                    or pc != expected_pc[index]
                    or tuple(frames[-6:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x24920, 0x2483d)
                    or len(self.clock_output_accesses) != len(_CLOCK_OUTPUT_SEQUENCE)):
                raise NativeExecutionError("unsupported-boot-fa14-read", address)
            value = self.fa14_samples[index]
            self.fa14_reads.append((pc, address, value))
            return value
        if self.clock_outputs and address in (0xfa13, 0xfa12, 0xfa15):
            index = len(self.clock_output_accesses)
            if (executing is not True or index >= len(_CLOCK_OUTPUT_SEQUENCE)
                    or _CLOCK_OUTPUT_SEQUENCE[index] != ("read", pc, address)
                    or tuple(frames[-6:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x24920, 0x248a0)
                    or address not in self.clock_output_words):
                raise NativeExecutionError("unsupported-boot-clock-output-read", address)
            value = self.clock_output_words[address]
            self.clock_output_accesses.append(("read", pc, address, value))
            return value
        if address == 0xf995 and self.f995_sample is not None:
            index = len(self.f995_reads)
            if (pc == 0x137a6 and executing is True and tuple(frames) == (0x13158, 0x1364c, 0x10156)
                    and self.f995_writes[-1:] == [(0x13aab, address, self.f995_word)]
                    and index == len(self.f995_writes) and self.f992_reads
                    and self.f992_reads[-1][0] == 0x13876):
                self.f995_reads.append((pc, address, self.f995_word))
                return self.f995_word
            if (pc == 0x13aa7 and executing is True and index == len(self.f995_writes) == 2
                    and tuple(frames) == (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    and len(self.clock_readback_accesses) == 3 and any(self.clock_readback_samples)):
                self.f995_reads.append((pc, address, self.f995_word))
                return self.f995_word
            if (executing is not True or pc != 0x13814
                    or tuple(frames[-5:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x13808)
                    or len(self.clock_scratch_reads) != 1
                    or index >= 2 or len(self.f995_writes) != index
                    or index == 1 and len(self.clock_readback_accesses) != 3):
                raise NativeExecutionError("unsupported-boot-f995-read", address)
            self.f995_reads.append((pc, address, self.f995_word))
            return self.f995_word
        if address == 0xfff4 and self.clock_scratch:
            late = tuple(frames) == _LATE_CLOCK_FACTOR
            if (executing is not True or pc != 0x24774
                    or not late and tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.clock_scratch_writes) != 1 + int(late)
                    or len(self.clock_scratch_reads) != int(late)):
                raise NativeExecutionError("unsupported-boot-clock-scratch-read", address)
            self.clock_scratch_reads.append((pc, address, self.clock_scratch_word))
            return self.clock_scratch_word
        if address == 0xf99b and self.f99b_sample is not None:
            if (executing is not True or pc != 0x232f6
                    or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.boot_control_accesses) != len(_BOOT_CONTROL_SEQUENCE)
                    or self.f99b_reads):
                raise NativeExecutionError("unsupported-boot-f99b-read", address)
            self.f99b_reads.append((pc, address, self.f99b_word))
            return self.f99b_word
        if self.boot_control_words is not None and address in self.boot_control_words:
            index = len(self.boot_control_accesses)
            if (executing is not True or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.f8bf_writes) != 1
                    or index >= len(_BOOT_CONTROL_SEQUENCE)
                    or _BOOT_CONTROL_SEQUENCE[index][:3] != ("read", pc, address)):
                raise NativeExecutionError("unsupported-boot-control-read", address)
            value = self.boot_control_words[address]
            self.boot_control_accesses.append(("read", pc, address, value))
            return value
        if address == 0xf8bf and self.f8bf_sample is not None:
            first = (tuple(frames[-3:]) == (0x13158, 0x2328f, 0x23272)
                and not self.f8bf_reads and not self.f8bf_writes)
            second = (tuple(frames) == (0x13158, 0x1364c, 0x10156,
                    0x13c33, 0x13c2c, 0x23272)
                and len(self.f8bf_reads) == 1 and len(self.f8bf_writes) == 1)
            trimmed = second and any(row[0] == 0x137aa for row in self.f995_writes)
            if (executing is not True or pc != (0x23281 if trimmed else 0x2327d)
                    or len(self.f8b1_writes) != 4 or not (first or second)):
                raise NativeExecutionError("unsupported-boot-f8bf-read", address)
            self.f8bf_reads.append((pc, address, self.f8bf_word))
            return self.f8bf_word
        if address == 0xf8b1 and self.f8b1_sample is not None:
            index = len(self.f8b1_reads) + len(self.f8b1_writes)
            if (executing is not True or tuple(frames) != (0x13158,)
                    or len(self.fce1_writes) != 2
                    or index >= len(_F8B1_SEQUENCE)
                    or _F8B1_SEQUENCE[index][:2] != ("read", pc)):
                raise NativeExecutionError("unsupported-boot-f8b1-read", address)
            self.f8b1_reads.append((pc, address, self.f8b1_word))
            return self.f8b1_word
        if address == 0xfce1 and self.fce1_sample is not None:
            index = len(self.fce1_reads)
            expected = ((0x227d0, (0x13158, 0x227cf)),
                        (0x131a7, (0x13158,)) )
            if (executing is not True or index >= len(expected)
                    or len(self.fce1_writes) != index
                    or not self.fa1b_reads
                    or (pc, tuple(frames[-len(expected[index][1]):])) != expected[index]):
                raise NativeExecutionError("unsupported-boot-fce1-read", address)
            self.fce1_reads.append((pc, address, self.fce1_word))
            return self.fce1_word
        if address == 0xfa1b and self.fa1b_sample is not None:
            early = (pc == 0x2275d and tuple(frames[-2:]) == (0x13158, 0x22768) and not self.fa1b_reads)
            late = (pc == 0x10ae7 and tuple(frames) == (0x13158, 0x10ab8)
                    and self.fa1b_reads == [(0x2275d, address, self.fa1b_sample)]
                    and len(self.f8bf_writes) == 2)
            if (executing is not True or not (early or late)
                    or len(self.reads) + len(self.writes) != len(_SEQUENCE)):
                raise NativeExecutionError("unsupported-boot-fa1b-read", address)
            self.fa1b_reads.append((pc, address, self.fa1b_sample))
            return self.fa1b_sample
        value = self._words.get(address)
        self._check("read", address, value, pc, frames, executing)
        self.reads.append((pc, address, value))
        return value

    def write(self, address, value, pc, frames, executing, *, clock_requests=None):
        if ((address, pc) == (0xf995, 0x13820)
                and tuple(frames[-3:]) == (0x24582, 0x24505, 0x13808)):
            if (self.f995_word is None or executing is not True
                    or type(clock_requests) is not int
                    or not 0 <= clock_requests <= 0xffff or type(value) is not int
                    or value != ((self.f995_word & 0x7fff) |
                        (0x8000 if clock_requests else 0))
                    or self.pio_clock_gate_reads !=
                        self.pio_clock_gate_reads[:-1] +
                        [(0x13814, address, self.f995_word)]
                    or len(self.pio_clock_gate_reads) != len(self.pio_clock_gate_writes) + 1
                    or len(self.pio_clock_gate_reads) > 32):
                raise NativeExecutionError("unsupported-pio-clock-gate-write", address)
            self.f995_word = value
            self.pio_clock_gate_writes.append((pc, address, value))
            self.f995_writes.append((pc, address, value))
            return
        if (address, pc) == (0xf995, 0x13820) and tuple(frames) in (
                (0x13158, 0x11c09, 0x13808), (0x13158, 0x11c09, 0x11a32, 0x13808)):
            if (executing is not True or type(clock_requests) is not int or not 0 <= clock_requests <= 65535
                    or type(value) is not int or self.f995_reads[-1:] != [(0x13814, address, self.f995_word)]
                    or value != ((self.f995_word & 0x7fff) | (0x8000 if clock_requests else 0))):
                raise NativeExecutionError("unexpected-post-radio-clock-gate", address)
            self.f995_word = value
            self.f995_writes.append((pc, address, value))
            return
        if address == 0xf995 and pc in (0x4b72b, 0x4b83b):
            if (executing is not True or tuple(frames) != (0x13158, 0x237f9, 0x415fd, 0x412d8, 0x4b70a)
                    or self.f995_reads[-1:] != [(pc - 4, address, self.f995_word)]
                    or type(value) is not int or value != (self.f995_word | 0x100 if pc == 0x4b72b
                                                            else self.f995_word & 0xfeff)):
                raise NativeExecutionError("unsupported-audio-trim-clock-write", address)
            self.f995_word = value
            self.f995_writes.append((pc, address, value))
            return
        if address in (0x0053, 0x0054, 0x0056) and self.low_status_005a_sample is not None:
            expected = ((0x146bd, 0x0054, None),
                        (0x146be, 0x0053, None),
                        (0x146c3, 0x0056, 1))
            index = len(self.low_status_control_writes)
            if (executing is not True or tuple(frames) !=
                    (0x13158, 0x1427e, 0x146ad)
                    or self.low_status_005a_reads != [(0x146b8, 0x005a, 0)]
                    or index >= len(expected)
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or (pc, address) != expected[index][:2]
                    or expected[index][2] is not None
                        and value != expected[index][2]):
                raise NativeExecutionError("unsupported-boot-low-control-write", address)
            self.low_status_control_writes.append((pc, address, value))
            return
        if (self.adc_conversion_input is not None and address == 0xfa1e
                and pc in (0x212b9, 0x212e4, 0x2130d)):
            self.fa1e_word = self.adc_conversion_input.write(
                address, value, pc, frames, executing, self.fa1e_word)
            return
        if address == 0xfa1e and self.fa1e_sample is not None:
            if pc == 0x21166:
                if (executing is not True or tuple(frames[-4:]) !=
                        (0x13158, 0x2339f, 0x210e0, 0x2115f)
                        or self.adc_conversion_input is None
                        or self.adc_conversion_input.to_report()["conversionsCompleted"] != 2
                        or self.fa1e_writes !=
                            [(0x211e9, 0xfa1e, 0x0039)] * 2
                        or self.fa1e_word != 0 or type(value) is not int
                        or value != 0):
                    raise NativeExecutionError("unsupported-boot-fa1e-write", address)
                self.fa1e_writes.append((pc, address, value))
                return
            first = (not self.fa1e_writes and self.f99a_accesses ==
                [("read", 0x210eb, 0xf99a, 0),
                 ("write", 0x210ef, 0xf99a, 0x0200)])
            second = (self.fa1e_writes == [(0x211e9, 0xfa1e, 0x0039)]
                and self.f99a_accesses ==
                    [("read", 0x210eb, 0xf99a, 0),
                     ("write", 0x210ef, 0xf99a, 0x0200),
                     ("read", 0x210f6, 0xf99a, 0x0200),
                     ("write", 0x210fa, 0xf99a, 0)]
                and self.adc_conversion_input is not None
                and self.adc_conversion_input.to_report()["conversionsCompleted"] == 1
                and self.fa1e_word == 0)
            if (executing is not True or pc != 0x211e9
                    or tuple(frames[-5:]) !=
                        (0x13158, 0x2339f, 0x210e0, 0x2127a, 0x211c3)
                    or len(self.fa1e_reads) != 2 or not (first or second)
                    or type(value) is not int or value != 0x0039):
                raise NativeExecutionError("unsupported-boot-fa1e-write", address)
            self.fa1e_word = value
            self.fa1e_writes.append((pc, address, value))
            return
        if address == 0xf99a and self.f99a_sample is not None:
            first = (pc == 0x210ef and self.f99a_accesses ==
                [("read", 0x210eb, 0xf99a, 0)] and value == 0x0200)
            second = (pc == 0x210fa and self.f99a_accesses ==
                [("read", 0x210eb, 0xf99a, 0),
                 ("write", 0x210ef, 0xf99a, 0x0200),
                 ("read", 0x210f6, 0xf99a, 0x0200)] and value == 0)
            if (executing is not True or tuple(frames[-3:]) !=
                    (0x13158, 0x2339f, 0x210e0)
                    or type(value) is not int or not (first or second)):
                raise NativeExecutionError("unsupported-boot-f99a-write", address)
            self.f99a_word = value
            self.f99a_accesses.append(("write", pc, address, value))
            return
        if address in (0xfb85, 0xfb84) and self.fb85_sample is not None:
            patch_base = self.boot_patch_accesses[0][1] if self.boot_patch_accesses else None
            expected = (("read", patch_base, 0xfb85, 4),
                        ("write", patch_base + 3, 0xfb85, 0)) if patch_base is not None else ()
            index = len(self.boot_patch_accesses)
            if (executing is not True or tuple(frames) != (0x13158,)
                    or not 1 <= index <= 2
                    or tuple(self.boot_patch_accesses) != expected[:index]
                    or (pc, address, value) !=
                        ((patch_base + 3, 0xfb85, 0) if index == 1
                         else (patch_base + 6, 0xfb84, 0))
                    or type(value) is not int):
                raise NativeExecutionError("unsupported-boot-patch-write", address)
            if address == 0xfb85:
                self.fb85_word = value
            self.boot_patch_accesses.append(("write", pc, address, value))
            return
        if address == 0xf999 and self.f999_sample is not None:
            if (executing is not True or pc != 0x2337e
                    or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or self.f999_accesses != [("read", 0x23377, 0xf999, 0)]
                    or type(value) is not int or value != 0x000a):
                raise NativeExecutionError("unsupported-boot-f999-write", address)
            self.f999_word = value
            self.f999_accesses.append(("write", pc, address, value))
            return
        if (self.f991_sample is not None
                and address in (0xf991, 0xf992, 0xf993, 0xf994)
                and pc in (0x24784, 0x24785, 0x24786, 0x24787)):
            index = len(self.clock_commit_accesses) - len(_CLOCK_COMMIT_READS)
            expected = {0xf992: (self.f992_word & 0x87ff) | 0x4800,
                0xf994: (self.f994_word & 0xfe08) | 0x0035,
                0xf991: 0x000b}
            if (executing is not True or not 0 <= index < len(_CLOCK_COMMIT_WRITES)
                    or _CLOCK_COMMIT_WRITES[index] != (pc, address)
                    or tuple(frames[-7:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e,
                         0x13a47, 0x13902, 0x2477e)
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or address in expected and value != expected[address]):
                raise NativeExecutionError("unsupported-boot-clock-commit-write", address)
            if address == 0xf991:
                self.f991_word = value
            elif address == 0xf992:
                self.f992_word = value
            elif address == 0xf993:
                self.f993_word = value
            else:
                self.f994_word = value
            self.clock_commit_accesses.append(("write", pc, address, value))
            return
        if address == 0xf994 and self.f994_sample is not None:
            first = (pc == 0x136fe and tuple(frames[-4:]) ==
                (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                and len(self.f994_reads) == 1 and not self.f994_writes
                and value == (self.f994_word | 0x0200))
            second = (pc == 0x1371e and tuple(frames[-3:]) ==
                (0x13158, 0x23293, 0x13701)
                and len(self.f994_reads) == 2 and len(self.f994_writes) == 1
                and self.f994_word == 0x0235 and value == self._post_clock_divider())
            if (executing is not True or type(value) is not int
                    or not (first or second)):
                raise NativeExecutionError("unsupported-boot-f994-write", address)
            self.f994_word = value
            self.f994_writes.append((pc, address, value))
            return
        if address == 0xf992 and pc == 0x137be and self.f992_sample is not None:
            if (executing is not True or tuple(frames) != (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or len(self.f992_reads) != len(self.f992_writes) + 1
                    or self.f992_reads[-1:] != [(0x137ba, address, self.f992_word)]
                    or type(value) is not int or not 0 <= value <= 65535
                    or (value ^ self.f992_word) & 0xfff0 or (not self.f992_writes and value & 15)):
                raise NativeExecutionError("unsupported-boot-trim-write", address)
            self.f992_word = value
            self.f992_writes.append((pc, address, value))
            return
        if address == 0xf992 and self.f992_sample is not None:
            if (executing is not True or pc != 0x13a8c
                    or tuple(frames[-4:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    or len(self.f992_reads) != 1 or self.f992_writes
                    or type(value) is not int
                    or value != ((self.f992_word & 0xfff0) | 0x000a)):
                raise NativeExecutionError("unsupported-boot-f992-write", address)
            self.f992_word = value
            self.f992_writes.append((pc, address, value))
            return
        if self.clock_outputs and address in (0xfa13, 0xfa12, 0xfa15):
            index = len(self.clock_output_accesses)
            if (executing is not True or index >= len(_CLOCK_OUTPUT_SEQUENCE)
                    or _CLOCK_OUTPUT_SEQUENCE[index] != ("write", pc, address)
                    or tuple(frames[-6:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x24920, 0x248a0)
                    or len(self.f995_writes) != 1
                    or type(value) is not int or not 0 <= value <= 0xffff):
                raise NativeExecutionError("unsupported-boot-clock-output-write", address)
            self.clock_output_words[address] = value
            self.clock_output_accesses.append(("write", pc, address, value))
            return
        if address == 0xf995 and self.f995_sample is not None:
            index = len(self.f995_writes)
            if (pc == 0x137aa and executing is True and tuple(frames) == (0x13158, 0x1364c, 0x10156)
                    and self.f995_reads[-1:] == [(0x137a6, address, self.f995_word)]
                    and len(self.f995_reads) == index + 1 and type(value) is int
                    and value == (self.f995_word | 0x2000)):
                self.f995_word = value
                self.f995_writes.append((pc, address, value))
                return
            if (pc == 0x13aab and executing is True and index == 2
                    and tuple(frames) == (0x13158, 0x23293, 0x1ffa2, 0x13a5e)
                    and self.f995_reads[-1:] == [(0x13aa7, address, self.f995_word)]
                    and type(value) is int and value == (self.f995_word & 0xbfff)):
                self.f995_word = value
                self.f995_writes.append((pc, address, value))
                return
            if (executing is not True or pc != 0x13820
                    or tuple(frames[-5:]) !=
                        (0x13158, 0x23293, 0x1ffa2, 0x13a5e, 0x13808)
                    or index >= 2 or len(self.f995_reads) != index + 1
                    or type(value) is not int
                    or value != ((self.f995_word | 0x8000) if index == 0
                        else (self.f995_word & 0x7fff))):
                raise NativeExecutionError("unsupported-boot-f995-write", address)
            self.f995_word = value
            self.f995_writes.append((pc, address, value))
            return
        if address == 0xfff4 and self.clock_scratch:
            late = tuple(frames) == _LATE_CLOCK_FACTOR
            if (executing is not True or pc != 0x24770
                    or not late and tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.f99b_writes) != 1
                    or (len(self.clock_scratch_writes), len(self.clock_scratch_reads)) != (int(late), int(late))
                    or type(value) is not int or not 0 <= value <= 0xffff):
                raise NativeExecutionError("unsupported-boot-clock-scratch-write", address)
            self.clock_scratch_word = value
            self.clock_scratch_writes.append((pc, address, value))
            return
        if address == 0xf99b and self.f99b_sample is not None:
            if (executing is not True or pc != 0x23301
                    or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or len(self.f99b_reads) != 1 or self.f99b_writes
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or (self.f99b_word ^ value) & ~0x0200):
                raise NativeExecutionError("unsupported-boot-f99b-write", address)
            self.f99b_word = value
            self.f99b_writes.append((pc, address, value))
            return
        if self.boot_control_words is not None and address in self.boot_control_words:
            index = len(self.boot_control_accesses)
            if (executing is not True or tuple(frames[-2:]) != (0x13158, 0x23293)
                    or index >= len(_BOOT_CONTROL_SEQUENCE)
                    or _BOOT_CONTROL_SEQUENCE[index][:3] != ("write", pc, address)
                    or type(value) is not int or not 0 <= value <= 0xffff
                    or (self.boot_control_words[address] ^ value)
                        & ~_BOOT_CONTROL_SEQUENCE[index][3]):
                raise NativeExecutionError("unsupported-boot-control-write", address)
            self.boot_control_words[address] = value
            self.boot_control_accesses.append(("write", pc, address, value))
            return
        if address == 0xf8bf and self.f8bf_sample is not None:
            first = (tuple(frames[-3:]) == (0x13158, 0x2328f, 0x23272)
                and len(self.f8bf_reads) == 1 and not self.f8bf_writes)
            second = (tuple(frames) == (0x13158, 0x1364c, 0x10156,
                    0x13c33, 0x13c2c, 0x23272)
                and len(self.f8bf_reads) == 2 and len(self.f8bf_writes) == 1)
            if (executing is not True or pc != 0x23284
                    or not (first or second)
                    or type(value) is not int
                    or value != (self.f8bf_word | 3 if self.f8bf_reads[-1][0] == 0x23281
                                 else self.f8bf_word & 0xfffe)):
                raise NativeExecutionError("unsupported-boot-f8bf-write", address)
            self.f8bf_word = value
            self.f8bf_writes.append((pc, address, value))
            return
        if address == 0xf8b1 and self.f8b1_sample is not None:
            index = len(self.f8b1_reads) + len(self.f8b1_writes)
            if (executing is not True or tuple(frames) != (0x13158,)
                    or index >= len(_F8B1_SEQUENCE)
                    or _F8B1_SEQUENCE[index][:2] != ("write", pc)
                    or type(value) is not int or not 0 <= value <= 0xffff):
                raise NativeExecutionError("unsupported-boot-f8b1-write", address)
            mask = _F8B1_SEQUENCE[index][2]
            if ((self.f8b1_word ^ value) & ~mask
                    or index == 1 and value != (self.f8b1_word | mask)):
                raise NativeExecutionError("boot-f8b1-bit-preservation-violation", address)
            self.f8b1_word = value
            self.f8b1_writes.append((pc, address, value))
            return
        if address == 0xfce1 and self.fce1_sample is not None:
            index = len(self.fce1_writes)
            expected = ((0x227d5, 0x0002, (0x13158, 0x227cf)),
                        (0x131ab, 0x0100, (0x13158,)))
            if (executing is not True or index >= len(expected)
                    or len(self.fce1_reads) != index + 1
                    or type(value) is not int
                    or (pc, tuple(frames[-len(expected[index][2]):])) !=
                        (expected[index][0], expected[index][2])
                    or value != (self.fce1_word | expected[index][1])):
                raise NativeExecutionError("unsupported-boot-fce1-write", address)
            self.fce1_word = value
            self.fce1_writes.append((pc, address, value))
            return
        self._check("write", address, value, pc, frames, executing)
        self._words[address] = value
        self.writes.append((pc, address, value))

    def checkpoint(self):
        return (dict(self._words), len(self.reads), len(self.writes),
                len(self.fa1b_reads), self.fce1_word,
                len(self.fce1_reads), len(self.fce1_writes), self.f8b1_word,
                len(self.f8b1_reads), len(self.f8b1_writes), self.f8bf_word,
                len(self.f8bf_reads), len(self.f8bf_writes),
                None if self.boot_control_words is None else dict(self.boot_control_words),
                len(self.boot_control_accesses), self.f99b_word,
                len(self.f99b_reads), len(self.f99b_writes),
                self.clock_scratch_word, len(self.clock_scratch_writes),
                len(self.clock_scratch_reads), self.f995_word,
                len(self.f995_reads), len(self.f995_writes),
                dict(self.clock_output_words), len(self.clock_output_accesses),
                len(self.fa14_reads), len(self.clock_readback_accesses),
                self.f992_word, len(self.f992_reads), len(self.f992_writes),
                self.f994_word, len(self.f994_reads), len(self.f994_writes),
                self.f991_word, self.f993_word, len(self.f993_reads),
                len(self.clock_commit_accesses), len(self.trim_reads),
                self.f999_word, len(self.f999_accesses), len(self.fa26_reads),
                self.fb85_word, len(self.boot_patch_accesses),
                self.fa1e_word, len(self.fa1e_reads), len(self.fa1e_writes),
                self.f99a_word,
                len(self.f99a_accesses),
                len(self.low_status_005a_reads),
                len(self.low_status_control_writes),
                None if self.adc_conversion_input is None else
                    self.adc_conversion_input.checkpoint(),
                len(self.pio_clock_gate_reads), len(self.pio_clock_gate_writes))

    def restore(self, checkpoint):
        (words, reads, writes, fa1b_reads, fce1_word, fce1_reads,
         fce1_writes, f8b1_word, f8b1_reads, f8b1_writes,
         f8bf_word, f8bf_reads, f8bf_writes,
         boot_control_words, boot_control_accesses, f99b_word,
         f99b_reads, f99b_writes, clock_scratch_word,
         clock_scratch_writes, clock_scratch_reads,
         f995_word, f995_reads, f995_writes,
         clock_output_words, clock_output_accesses, fa14_reads,
         clock_readback_accesses, f992_word, f992_reads, f992_writes,
         f994_word, f994_reads, f994_writes, f991_word, f993_word, f993_reads,
         clock_commit_accesses, trim_reads, f999_word, f999_accesses, fa26_reads,
         fb85_word, boot_patch_accesses, fa1e_word, fa1e_reads, fa1e_writes,
         f99a_word, f99a_accesses, low_status_005a_reads,
         low_status_control_writes,
         adc_conversion_checkpoint, pio_clock_gate_reads,
         pio_clock_gate_writes) = checkpoint
        self._words = dict(words)
        del self.trim_reads[trim_reads:]
        del self.reads[reads:]
        del self.writes[writes:]
        del self.fa1b_reads[fa1b_reads:]
        self.fce1_word = fce1_word
        del self.fce1_reads[fce1_reads:]
        del self.fce1_writes[fce1_writes:]
        self.f8b1_word = f8b1_word
        del self.f8b1_reads[f8b1_reads:]
        del self.f8b1_writes[f8b1_writes:]
        self.f8bf_word = f8bf_word
        del self.f8bf_reads[f8bf_reads:]
        del self.f8bf_writes[f8bf_writes:]
        self.boot_control_words = (None if boot_control_words is None
            else dict(boot_control_words))
        del self.boot_control_accesses[boot_control_accesses:]
        self.f99b_word = f99b_word
        del self.f99b_reads[f99b_reads:]
        del self.f99b_writes[f99b_writes:]
        self.clock_scratch_word = clock_scratch_word
        del self.clock_scratch_writes[clock_scratch_writes:]
        del self.clock_scratch_reads[clock_scratch_reads:]
        self.f995_word = f995_word
        del self.f995_reads[f995_reads:]
        del self.f995_writes[f995_writes:]
        del self.pio_clock_gate_reads[pio_clock_gate_reads:]
        del self.pio_clock_gate_writes[pio_clock_gate_writes:]
        self.clock_output_words = dict(clock_output_words)
        del self.clock_output_accesses[clock_output_accesses:]
        del self.fa14_reads[fa14_reads:]
        del self.clock_readback_accesses[clock_readback_accesses:]
        self.f992_word = f992_word
        del self.f992_reads[f992_reads:]
        del self.f992_writes[f992_writes:]
        self.f994_word = f994_word
        del self.f994_reads[f994_reads:]
        del self.f994_writes[f994_writes:]
        self.f991_word = f991_word
        self.f993_word = f993_word
        del self.f993_reads[f993_reads:]
        del self.clock_commit_accesses[clock_commit_accesses:]
        self.f999_word = f999_word
        del self.f999_accesses[f999_accesses:]
        del self.fa26_reads[fa26_reads:]
        self.fb85_word = fb85_word
        del self.boot_patch_accesses[boot_patch_accesses:]
        self.fa1e_word = fa1e_word
        del self.fa1e_reads[fa1e_reads:]
        del self.fa1e_writes[fa1e_writes:]
        self.f99a_word = f99a_word
        del self.f99a_accesses[f99a_accesses:]
        del self.low_status_005a_reads[low_status_005a_reads:]
        del self.low_status_control_writes[low_status_control_writes:]
        if self.adc_conversion_input is not None:
            self.adc_conversion_input.restore(adc_conversion_checkpoint)

    def to_report(self):
        return {"kind": "SYNTHETIC_BOOT_PRELUDE_SHADOW", "label": self.label,
            "initialWords": {f"{address:04x}": word
                for address, word in sorted(_STARTING_WORDS.items())},
            "currentWords": {f"{address:04x}": word
                for address, word in sorted(self._words.items())},
            "reads": list(self.reads), "writes": list(self.writes),
            "fa1bSample": self.fa1b_sample,
            "fa1bReads": list(self.fa1b_reads),
            "fce1Sample": self.fce1_sample, "fce1Word": self.fce1_word,
            "fce1Reads": list(self.fce1_reads),
            "fce1Writes": list(self.fce1_writes),
            "f8b1Sample": self.f8b1_sample, "f8b1Word": self.f8b1_word,
            "f8b1Reads": list(self.f8b1_reads),
            "f8b1Writes": list(self.f8b1_writes),
            "f8bfSample": self.f8bf_sample, "f8bfWord": self.f8bf_word,
            "f8bfReads": list(self.f8bf_reads),
            "f8bfWrites": list(self.f8bf_writes),
            "bootControlSamples": self.boot_control_samples,
            "bootControlWords": self.boot_control_words,
            "bootControlAccesses": list(self.boot_control_accesses),
            "f99bSample": self.f99b_sample, "f99bWord": self.f99b_word,
            "f99bReads": list(self.f99b_reads),
            "f99bWrites": list(self.f99b_writes),
            "clockScratchEnabled": self.clock_scratch,
            "clockScratchWord": self.clock_scratch_word,
            "clockScratchWrites": list(self.clock_scratch_writes),
            "clockScratchReads": list(self.clock_scratch_reads),
            "f995Sample": self.f995_sample, "f995Word": self.f995_word,
            "f995Reads": list(self.f995_reads),
            "f995Writes": list(self.f995_writes),
            "pioClockGateReads": list(self.pio_clock_gate_reads),
            "pioClockGateWrites": list(self.pio_clock_gate_writes),
            "clockOutputsEnabled": self.clock_outputs,
            "clockOutputWords": dict(self.clock_output_words),
            "clockOutputAccesses": list(self.clock_output_accesses),
            "fa14Samples": self.fa14_samples,
            "fa14Reads": list(self.fa14_reads),
            "clockReadbackSamples": self.clock_readback_samples,
            "clockReadbackAccesses": list(self.clock_readback_accesses),
            "syntheticTrimWindow": self.clock_trim_window, "trimFeedbackReads": list(self.trim_reads),
            "f992Sample": self.f992_sample, "f992Word": self.f992_word,
            "f992Reads": list(self.f992_reads),
            "f992Writes": list(self.f992_writes),
            "f994Sample": self.f994_sample, "f994Word": self.f994_word,
            "f994Reads": list(self.f994_reads),
            "f994Writes": list(self.f994_writes),
            "f991Sample": self.f991_sample, "f991Word": self.f991_word,
            "f993Word": self.f993_word, "f993Reads": list(self.f993_reads),
            "clockCommitAccesses": list(self.clock_commit_accesses),
            "f999Sample": self.f999_sample, "f999Word": self.f999_word,
            "f999Accesses": list(self.f999_accesses),
            "fa26Sample": self.fa26_sample, "fa26Reads": list(self.fa26_reads),
            "fb85Sample": self.fb85_sample, "fb85Word": self.fb85_word,
            "bootPatchAccesses": list(self.boot_patch_accesses),
            "fa1eSample": self.fa1e_sample, "fa1eWord": self.fa1e_word,
            "fa1eReads": list(self.fa1e_reads),
            "fa1eWrites": list(self.fa1e_writes),
            "f99aSample": self.f99a_sample, "f99aWord": self.f99a_word,
            "f99aAccesses": list(self.f99a_accesses),
            "lowStatus005aSample": self.low_status_005a_sample,
            "lowStatus005aReads": list(self.low_status_005a_reads),
            "lowStatusControlWrites": list(self.low_status_control_writes),
            "adcConversionInput": None if self.adc_conversion_input is None else
                self.adc_conversion_input.to_report(),
            "sequenceComplete": len(self.reads) + len(self.writes) == len(_SEQUENCE),
            "hardwareEffects": False}
