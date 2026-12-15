"""Bounded synthetic controller setup along the original flash-probe path."""

from native_xap_execution import NativeExecutionError


_SETUP = (
    (0xfa8e, 0x234ca, 0x234cd, 0x0001),
    (0xfd68, 0x2349b, 0x234b3, 0x539d),
    (0xfd69, 0x234b5, 0x234c0, 0x078f),
    (0xfd67, 0x234c2, 0x234c5, 0x0000),
)
_SECOND_WRITES = (0x0001, 0x5398, 0x070f, 0x0000)
_ID_SELECTED_SETUP = (
    (0xfd68, 0x2349b, 0x234b3, 0x5318),
    (0xfd69, 0x234b5, 0x234c0, 0x010f),
    (0xfd67, 0x234c2, 0x234c5, 0x000b),
)
_ID_SELECTED_FRAMES = (0x22af8, 0x22a95, 0x40c8e, 0x2343f)
_BOOT_PROLOGUE = (
    (0x2255d, 0x22560, 0x0010),
    (0x22562, 0x22565, 0x0004),
)


class NativeSerialSetupInput:
    def __init__(self, initial_words, label, *, max_passes=1,
                 boot_prologue=False):
        if (type(initial_words) is not dict
                or set(initial_words) != {row[0] for row in _SETUP}
                or any(type(value) is not int or value != 0
                    for value in initial_words.values())
                or type(label) is not str or not label.strip() or len(label) > 256
                or type(max_passes) is not int or max_passes not in (1, 2, 3)
                or type(boot_prologue) is not bool):
            raise ValueError("serial setup requires four explicit synthetic zero samples")
        self.label, self.words, self.max_passes = label, dict(initial_words), max_passes
        self.boot_prologue = boot_prologue
        self.boot_reads, self.boot_writes = [], []
        self.reads, self.writes = [], []
        self.post_radio = []

    def handles(self, address):
        return address in self.words

    @staticmethod
    def _frames(index, frames):
        prefix = (0x22af8, 0x22a95, 0x40abf, 0x234c8)
        suffix = prefix if index == 0 else prefix + (0x2343f,)
        return tuple(frames[-len(suffix):]) == suffix

    def _phase_row(self, count):
        if count < min(self.max_passes, 2) * len(_SETUP):
            index = count % len(_SETUP)
            return _SETUP[index], index, False
        if self.max_passes == 3 and 2 * len(_SETUP) <= count < (
                2 * len(_SETUP) + len(_ID_SELECTED_SETUP)):
            index = count - 2 * len(_SETUP)
            return _ID_SELECTED_SETUP[index], index, True
        return None, None, False

    def _matches_frames(self, index, id_selected, frames):
        if id_selected:
            return tuple(frames[-len(_ID_SELECTED_FRAMES):]) == _ID_SELECTED_FRAMES
        return self._frames(index, frames)

    def read(self, address, pc, frames, executing):
        if (address, pc, tuple(frames)) == (0xfa8e, 0x11b1a, (0x13158, 0x11c09, 0x11a32)):
            if executing is not True or len(self.post_radio) != 4:
                raise NativeExecutionError("unexpected-cap-sense-clock-release", address)
            self.post_radio.append((pc, self.words[address]))
            return self.words[address]
        if address == 0xfa8e and tuple(frames) == (0x13158, 0x11c09):
            if (executing is not True or not self.boot_prologue or not self.writes
                    or (pc, len(self.post_radio)) not in ((0x11c31, 0), (0x11c37, 2))):
                raise NativeExecutionError("unexpected-post-radio-setup-read", address)
            self.post_radio.append((pc, self.words[address]))
            return self.words[address]
        if self.boot_prologue and len(self.boot_reads) < len(_BOOT_PROLOGUE):
            count = len(self.boot_reads)
            if (executing is not True or len(self.boot_writes) != count
                    or (address, pc) != (0xfa8e, _BOOT_PROLOGUE[count][0])):
                raise NativeExecutionError("unsupported-boot-serial-read", address)
            value = self.words[address]
            self.boot_reads.append((pc, address, value))
            return value
        if self.boot_prologue and len(self.boot_writes) != len(_BOOT_PROLOGUE):
            raise NativeExecutionError("unsupported-boot-serial-read", address)
        count = len(self.reads)
        row, index, id_selected = self._phase_row(count)
        if (executing is not True or row is None or len(self.writes) != count
                or not self._matches_frames(index, id_selected, frames)
                or (address, pc) != row[:2]):
            raise NativeExecutionError("unsupported-serial-setup-read", address)
        value = self.words[address]
        self.reads.append((pc, address, value))
        return value

    def write(self, address, value, pc, frames, executing):
        if (address, pc, tuple(frames)) == (0xfa8e, 0x11b1d, (0x13158, 0x11c09, 0x11a32)):
            old = self.words[address]
            if (executing is not True or len(self.post_radio) != 5 or self.post_radio[-1] != (0x11b1a, old)
                    or type(value) is not int or value != old & ~0x20):
                raise NativeExecutionError("invalid-cap-sense-clock-release", address)
            self.words[address] = value
            self.post_radio.append((pc, value))
            return
        if address == 0xfa8e and tuple(frames) == (0x13158, 0x11c09):
            old = self.words[address]
            if (executing is not True or type(value) is not int or
                    (pc, len(self.post_radio), value) not in ((0x11c35, 1, old & ~0x80), (0x11c3a, 3, old | 0x20))
                    or self.post_radio[-1:] != [(0x11c31 if pc == 0x11c35 else 0x11c37, old)]):
                raise NativeExecutionError("unexpected-post-radio-setup-write", address)
            self.words[address] = value
            self.post_radio.append((pc, value))
            return
        if self.boot_prologue and len(self.boot_writes) < len(_BOOT_PROLOGUE):
            count = len(self.boot_writes)
            expected = self.words[0xfa8e] | _BOOT_PROLOGUE[count][2]
            if (executing is not True or len(self.boot_reads) != count + 1
                    or type(value) is not int
                    or (address, pc, value) != (0xfa8e, _BOOT_PROLOGUE[count][1], expected)):
                raise NativeExecutionError("unsupported-boot-serial-write", address)
            self.words[address] = value
            self.boot_writes.append((pc, address, value))
            return
        count = len(self.writes)
        row, index, id_selected = self._phase_row(count)
        expected = (row[3] if id_selected and row is not None else
            _SETUP[index][3] if row is not None and count < len(_SETUP) else
            _SECOND_WRITES[index] if row is not None else None)
        if self.boot_prologue and row is not None and row[0] == 0xfa8e:
            expected = self.words[address] | 0x0001
        if (executing is not True or row is None or len(self.reads) != count + 1
                or not self._matches_frames(index, id_selected, frames)
                or type(value) is not int
                or (address, pc, value) != (row[0], row[2], expected)):
            raise NativeExecutionError("unsupported-serial-setup-write", address)
        self.words[address] = value
        self.writes.append((pc, address, value))

    def checkpoint(self):
        return (dict(self.words), len(self.reads), len(self.writes),
                len(self.boot_reads), len(self.boot_writes), len(self.post_radio))

    def restore(self, checkpoint):
        self.words = dict(checkpoint[0])
        del self.reads[checkpoint[1]:]
        del self.writes[checkpoint[2]:]
        del self.boot_reads[checkpoint[3]:]
        del self.boot_writes[checkpoint[4]:]
        del self.post_radio[checkpoint[5]:]

    def to_report(self):
        return {"kind": "SYNTHETIC_SERIAL_CONTROLLER_SETUP_SHADOW",
            "label": self.label, "reads": list(self.reads),
            "writes": list(self.writes), "currentWords": {f"{key:04x}": value
                for key, value in sorted(self.words.items())},
            "bootPrologue": self.boot_prologue,
            "bootReads": list(self.boot_reads), "bootWrites": list(self.boot_writes),
            "maxPasses": self.max_passes,
            "completedPasses": (len(self.writes) // len(_SETUP)
                if len(self.writes) <= 2 * len(_SETUP) else
                2 + int(len(self.writes) == 2 * len(_SETUP) + len(_ID_SELECTED_SETUP))),
            "externalFlashCommandsSubmitted": 0, "hardwareEffects": False}
