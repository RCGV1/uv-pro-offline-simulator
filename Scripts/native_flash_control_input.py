"""Instruction-scoped synthetic FB86 shadow and optional dry-run driver clock."""

from native_xap_execution import NativeExecutionError


_DRIVER_WRITES = ((0xc00017, 0x0400), (0xc0001e, 0x0402),
    (0xc00023, 0x040a), (0xc0002d, 0x041a), (0xc00037, 0x041b),
    (0xc00041, 0x041a), (0xc00046, 0x0412), (0xc00050, 0x0410),
    (0xc00055, 0x0400), (0xc0005b, 0x0000))
_DRIVER_READS = (0xc00013, 0xc0001b, 0xc00020, 0xc0002a, 0xc00034,
    0xc0003e, 0xc00043, 0xc0004d, 0xc00052, 0xc00057)


def _driver_pc(pc):
    return 0xc00004 + pc - 0xc053d4 if 0xc053d4 <= pc < 0xc05442 else pc


class NativeFlashControlInput:
    def __init__(self, initial_word, label, *, dry_run_sequence=False, max_cycles=1):
        if (type(initial_word) is not int or not 0 <= initial_word <= 0xffff
                or type(label) is not str or not label.strip() or len(label) > 256
                or type(dry_run_sequence) is not bool
                or (dry_run_sequence and initial_word != 0)
                or type(max_cycles) is not int or not 1 <= max_cycles <= 64
                or (max_cycles != 1 and not dry_run_sequence)):
            raise ValueError("flash control input requires a uint16 sample and synthetic label")
        self.initial_word, self.word, self.label = initial_word, initial_word, label
        self.dry_run_sequence, self.max_cycles = dry_run_sequence, max_cycles
        self.reads, self.writes = [], []
        self.staged, self.completed_cycles = False, 0

    def handles(self, address):
        return address == 0xfb86

    def read(self, address, pc, executing):
        count = len(self.reads)
        index = count % len(_DRIVER_READS) if self.dry_run_sequence else count
        permitted = (count < (len(_DRIVER_READS) * self.max_cycles if self.dry_run_sequence else 2)
            and _driver_pc(pc) == _DRIVER_READS[index] and len(self.writes) == count
            and (index == 0 or self.staged))
        if address != 0xfb86 or executing is not True or not permitted:
            raise NativeExecutionError("unsupported-flash-control-read", address)
        self.reads.append((pc, self.word))
        return self.word

    def write(self, address, value, pc, executing):
        count = len(self.writes)
        index = count % len(_DRIVER_WRITES) if self.dry_run_sequence else count
        if (address != 0xfb86 or executing is not True
                or count >= (len(_DRIVER_WRITES) * self.max_cycles if self.dry_run_sequence else 1)
                or _driver_pc(pc) != _DRIVER_WRITES[index][0] or len(self.reads) != count + 1
                or (index > 0 and not self.staged) or type(value) is not int
                or value != (_DRIVER_WRITES[index][1] if self.dry_run_sequence
                    else self.initial_word | 0x0400)):
            raise NativeExecutionError("unsupported-flash-control-write", address)
        self.word = value
        self.writes.append((pc, value))
        if self.dry_run_sequence and index == len(_DRIVER_WRITES) - 1:
            self.staged = False
            self.completed_cycles += 1

    def mark_staged(self):
        if (self.staged or len(self.reads) < 1 or len(self.writes) < 1
                or (_driver_pc(self.reads[-1][0]), self.reads[-1][1])
                    != (0xc00013, self.initial_word)
                or (_driver_pc(self.writes[-1][0]), self.writes[-1][1])
                    != (0xc00017, self.initial_word | 0x0400)
                or len(self.reads) != len(self.writes)
                or len(self.writes) != self.completed_cycles * len(_DRIVER_WRITES) + 1):
            raise NativeExecutionError("flash-driver-stage-out-of-sequence", 0x4002, "sqif")
        self.staged = True

    def checkpoint(self):
        return self.word, len(self.reads), len(self.writes), self.staged, self.completed_cycles

    def restore(self, checkpoint):
        self.word, self.staged, self.completed_cycles = checkpoint[0], checkpoint[3], checkpoint[4]
        del self.reads[checkpoint[1]:]
        del self.writes[checkpoint[2]:]

    def to_report(self):
        return {"kind": "SYNTHETIC_FB86_DRIVER_SHADOW", "label": self.label,
            "initialWord": self.initial_word, "currentWord": self.word,
            "reads": list(self.reads), "writes": list(self.writes),
            "stagedWindowWrite": self.staged, "dryRunSequence": self.dry_run_sequence,
            "maxCycles": self.max_cycles, "completedCycles": self.completed_cycles,
            "hardwareEffects": False, "flashWritesImplemented": False}
