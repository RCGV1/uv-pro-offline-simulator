"""Bounded shadow of the copied erase driver; no physical or virtual erase."""

from native_xap_execution import NativeExecutionError


_READS = (0xc00006, 0xc00011, 0xc00016, 0xc00021,
    0xc0002c, 0xc00037, 0xc0003c, 0xc00041)
_WRITES = ((0xc0000a, 0x0400), (0xc00014, 0x0402),
    (0xc0001a, 0x0482), (0xc00024, 0x0492),
    (0xc00030, 0x0412), (0xc0003a, 0x0410),
    (0xc0003f, 0x0400), (0xc00045, 0x0000))


class NativeFlashEraseInput:
    def __init__(self, label):
        if type(label) is not str or not label.strip() or len(label) > 256:
            raise ValueError("erase input requires a bounded synthetic label")
        self.label, self.word = label, 0
        self.reads, self.writes, self.staged_windows = [], [], []

    def active(self, pc, frames):
        return (0xc00004 <= pc < 0xc0004e
            and (frames[-2:] == [0x642c7, 0x1c691]
                or frames[-3:] == [0x642c7, 0x1c691, 0xc00004]))

    def read(self, address, pc, frames, executing):
        index = len(self.reads)
        if (address != 0xfb86 or executing is not True or not self.active(pc, frames)
                or index >= len(_READS) or pc != _READS[index]
                or len(self.writes) != index
                or (index > 0 and not self.staged_windows)):
            raise NativeExecutionError("unsupported-flash-erase-read", address)
        self.reads.append((pc, self.word))
        return self.word

    def write(self, address, value, pc, frames, executing):
        index = len(self.writes)
        if (address != 0xfb86 or executing is not True or not self.active(pc, frames)
                or index >= len(_WRITES) or len(self.reads) != index + 1
                or type(value) is not int or (pc, value) != _WRITES[index]
                or (index > 0 and not self.staged_windows)):
            raise NativeExecutionError("unsupported-flash-erase-write", address)
        self.word = value
        self.writes.append((pc, value))

    def stage_window(self, pc, frames, bank, address, value, executing):
        if (executing is not True or not self.active(pc, frames)
                or pc != 0xc00010 or bank != 0x2006 or address != 0x4000
                or type(value) is not int or value != 0xffff
                or self.reads != [(0xc00006, 0)]
                or self.writes != [(0xc0000a, 0x0400)]
                or self.staged_windows):
            raise NativeExecutionError("unsupported-flash-erase-stage", address, "sqif")
        self.staged_windows.append((pc, bank, address, value))

    def checkpoint(self):
        return self.word, len(self.reads), len(self.writes), len(self.staged_windows)

    def restore(self, checkpoint):
        self.word = checkpoint[0]
        del self.reads[checkpoint[1]:]
        del self.writes[checkpoint[2]:]
        del self.staged_windows[checkpoint[3]:]

    def to_report(self):
        return {"kind": "SYNTHETIC_FLASH_ERASE_SHADOW", "label": self.label,
            "currentWord": self.word, "reads": list(self.reads),
            "writes": list(self.writes), "stagedWindows": list(self.staged_windows),
            "sequenceComplete": len(self.writes) == len(_WRITES),
            "hardwareEffects": False, "virtualMediaErases": 0}
