"""One explicit synthetic low-clock sample for the original post-PS path."""

from native_xap_execution import NativeExecutionError


class NativeLowClockInput:
    def __init__(self, sample, label, *, second_sample=None, timer_mode=None):
        if (type(sample) is not int or not 0 <= sample <= 0xffffffff
                or second_sample is not None and
                    (type(second_sample) is not int
                     or not 0 <= second_sample <= 0xffffffff)
                or timer_mode is not None and
                    (type(timer_mode) is not int or not 0 <= timer_mode <= 0xffff)
                or type(label) is not str or not label.strip() or len(label) > 256):
            raise ValueError("low clock input requires a uint32 sample and synthetic label")
        self.sample, self.label, self.reads = sample, label, []
        self.samples = (sample,) if second_sample is None else (sample, second_sample)
        self.timer_mode, self.timer_mode_reads = timer_mode, []
        self.timer_state_words = (None if timer_mode is None else {
            0x0053: sample >> 16, 0x0054: sample & 0xffff,
            0x0055: 0, 0x0056: 0, 0x0057: 0, 0x0058: 0,
            0x0059: timer_mode, 0x005a: 0})

    def handles(self, address):
        return address in (0x0053, 0x0054) or address == 0x0059 and self.timer_mode is not None

    def read(self, address, pc, executing):
        if address == 0x0059:
            if (self.timer_mode is None or executing is not True or pc != 0x14547
                    or len(self.reads) != 2 or self.timer_mode_reads):
                raise NativeExecutionError("unsupported-low-clock-mode-read", address)
            self.timer_mode_reads.append((pc, address, self.timer_mode))
            return self.timer_mode
        cycle, phase = divmod(len(self.reads), 2)
        if cycle >= len(self.samples):
            raise NativeExecutionError("unsupported-low-clock-read", address)
        sample = self.samples[cycle]
        sequence = ((0x1468f, 0x0054, sample & 0xffff),
            (0x14691, 0x0053, sample >> 16))
        if executing is not True or (pc, address) != sequence[phase][:2]:
            raise NativeExecutionError("unsupported-low-clock-read", address)
        value = sequence[phase][2]
        self.reads.append((pc, address, value))
        return value

    def checkpoint(self):
        return len(self.reads), len(self.timer_mode_reads)

    def restore(self, checkpoint):
        reads, modes = checkpoint
        del self.reads[reads:]
        del self.timer_mode_reads[modes:]

    def memory_inputs(self):
        if self.timer_state_words is None:
            raise ValueError("low clock timer state was not explicitly supplied")
        return dict(self.timer_state_words)

    def to_report(self):
        return {"kind": "SYNTHETIC_LOW_CLOCK_SAMPLE", "label": self.label,
            "sample": self.sample, "samples": list(self.samples),
            "reads": list(self.reads),
            "timerModeWord": self.timer_mode, "timerModeReads": list(self.timer_mode_reads),
            "timerStateInitialWords": (None if self.timer_state_words is None else
                {f"{address:04x}": word for address, word in self.timer_state_words.items()}),
            "hardwareRegisterMappingVerified": False, "clockRateVerified": False}
