"""Bounded synthetic PIO snapshots and cold-boot configuration writes."""

from native_xap_execution import NativeExecutionError


_COMMON_FRAMES = (0x22af8, 0x22a95)
_SNAPSHOT_READS = (
    (0x2320e, 0xfa16, (0x40a9b, 0x2320d)),
    (0x23210, 0xfa65, (0x40a9b, 0x2320d)),
    (0x440af, 0xf858, (0x40a9b, 0x440ae)),
    (0x440b1, 0xfa63, (0x40a9b, 0x440ae)),
    (0x6438c, 0xf859, (0x40a9b, 0x6438b)),
    (0x6438e, 0xfa64, (0x40a9b, 0x6438b)),
    (0x440a5, 0x0021, (0x40a9b, 0x440a4)),
    (0x440a6, 0xfa6c, (0x40a9b, 0x440a4)),
    (0x23242, 0xfa17, (0x40a9b, 0x23241)),
    (0x23244, 0xfa66, (0x40a9b, 0x23241)),
    (0x44076, 0x0022, (0x40a9b, 0x44075)),
    (0x44077, 0xfa6d, (0x40a9b, 0x44075)),
    (0x24269, 0xfa72, (0x24268,)),
)
_EXTENDED_ADDRESSES = frozenset(row[1] for row in _SNAPSHOT_READS[2:])
_CONFIG_WORDS = {
    0xfd42: (0x242a9, 0x242ae, 0x244ba, 0x244c1),
    0xfd44: (0x242b1, 0x242b6, 0x244c4, 0x244cb),
}


class NativePIOSnapshotInput:
    def __init__(self, fa16, fa65, label, *, extended_samples=None, fd42_sample=None,
                 fd43_sample=None, fd90_sample=None, fd44_sample=None,
                 fd45_sample=None):
        if (type(fa16) is not int or not 0 <= fa16 <= 0xffff
                or type(fa65) is not int or not 0 <= fa65 <= 0xffff
                or type(label) is not str or not label.strip() or len(label) > 256
                or (extended_samples is not None and
                    (type(extended_samples) is not dict
                    or set(extended_samples) != _EXTENDED_ADDRESSES
                    or any(type(value) is not int or not 0 <= value <= 0xffff
                        for value in extended_samples.values())))
                or fd42_sample is not None and (type(fd42_sample) is not int
                    or fd42_sample != 0 or extended_samples is None)
                or fd43_sample is not None and (type(fd43_sample) is not int
                    or fd43_sample != 0 or fd42_sample is None)
                or fd90_sample is not None and (type(fd90_sample) is not int
                    or fd90_sample != 0 or fd43_sample is None)
                or fd44_sample is not None and (type(fd44_sample) is not int
                    or fd44_sample != 0 or fd90_sample is None)
                or fd45_sample is not None and (type(fd45_sample) is not int
                    or fd45_sample != 0 or fd44_sample is None)):
            raise ValueError("PIO snapshot requires two uint16 samples and synthetic label")
        self.fa16, self.fa65, self.label = fa16, fa65, label
        self.extended_samples = None if extended_samples is None else dict(extended_samples)
        self.reads = []
        self.guest_writes = []
        self.fa72_word = None if extended_samples is None else extended_samples[0xfa72]
        self.fd42_word = fd42_sample
        self.fd42_reads = []
        self.fd42_writes = []
        self.fd43_word = fd43_sample
        self.fd43_reads = []
        self.fd90_word = fd90_sample
        self.fd90_reads = []
        self.fd90_writes = []
        self.fa61_writes = []
        self.fa62_writes = []
        self.fd44_word = fd44_sample
        self.fd44_reads = []
        self.fd44_writes = []
        self.fd45_word = fd45_sample
        self.fd45_reads = []
        self._config_pending = None

    def handles(self, address):
        return address in (0xfa16, 0xfa65) or (self.extended_samples is not None
            and address in _EXTENDED_ADDRESSES) or (address == 0xfd42
            and self.fd42_word is not None) or (address == 0xfd43
            and self.fd43_word is not None) or (address == 0xfd90
            and self.fd90_word is not None) or (address == 0xfd44
            and self.fd44_word is not None) or (address == 0xfd45
            and self.fd45_word is not None)

    def read(self, address, pc, frames, executing):
        if address in _CONFIG_WORDS and (self.fd42_word if address == 0xfd42
                else self.fd44_word) is not None:
            helper_read, helper_write, direct_read, direct_write = _CONFIG_WORDS[address]
            helper = (pc == helper_read and tuple(frames[-3:]) in (
                (0x24582, 0x244e5, 0x24274), (0x24582, 0x24505, 0x24274)))
            direct = (pc == direct_read and tuple(frames[-2:]) ==
                (0x24582, 0x244a7))
            reads = self.fd42_reads if address == 0xfd42 else self.fd44_reads
            writes = self.fd42_writes if address == 0xfd42 else self.fd44_writes
            word = self.fd42_word if address == 0xfd42 else self.fd44_word
            if (executing is not True or not (helper or direct)
                    or self._config_pending is not None or len(reads) != len(writes)
                    or len(reads) >= 64 or len(self.reads) < len(_SNAPSHOT_READS)
                    or address == 0xfd44 and not self.fa61_writes):
                raise NativeExecutionError(f"unsupported-pio-{address:04x}-read", address)
            self._config_pending = (address, pc,
                helper_write if helper else direct_write, tuple(frames), word)
            reads.append((pc, address, word))
            return word
        if address == 0xfd45 and self.fd45_word is not None:
            direct_writes = sum(pc == 0x244cb for pc, _, _ in self.fd44_writes)
            if (executing is not True or pc != 0x2443d
                    or tuple(frames[-3:]) != (0x24582, 0x244a7, 0x24417)
                    or len(self.fd45_reads) >= direct_writes
                    or len(self.fd45_reads) >= 32):
                raise NativeExecutionError("unsupported-pio-fd45-read", address)
            self.fd45_reads.append((pc, address, self.fd45_word))
            return self.fd45_word
        if address == 0xfd90 and self.fd90_word is not None:
            first = (self.fd42_writes[-1:] == [(0x242ae, 0xfd42, 0x0fff)]
                and len(self.fd42_writes) == 3 and not self.fd90_reads)
            second = (self.fd44_writes[-1:] == [(0x242b6, 0xfd44, 0x0fff)]
                and len(self.fd44_writes) == 3
                and self.fd90_reads == [(0x24526, 0xfd90, 0)]
                and self.fd90_writes == [(0x2452c, 0xfd90, 0)])
            third = (pc == 0x24540 and self.fd43_reads ==
                [(0x2442c, 0xfd43, 0)] * 2
                and self.fd90_reads == [(0x24526, 0xfd90, 0)] * 2
                and self.fd90_writes == [(0x2452c, 0xfd90, 0)] * 2)
            fourth = (pc == 0x24540 and self.fd90_word == 1
                and self.fa61_writes[-1:] == [(0x2454f, 0xfa61, 0x001c)]
                and self.fd90_reads == [(0x24526, 0xfd90, 0)] * 2 +
                    [(0x24540, 0xfd90, 0)]
                and self.fd90_writes == [(0x2452c, 0xfd90, 0)] * 2 +
                    [(0x24545, 0xfd90, 1)])
            if (executing is not True
                    or tuple(frames[-2:]) != (0x24582, 0x24505)
                    or not ((pc == 0x24526 and (first or second))
                        or third or fourth)):
                raise NativeExecutionError("unsupported-pio-fd90-read", address)
            self.fd90_reads.append((pc, address, self.fd90_word))
            return self.fd90_word
        if address == 0xfd43 and self.fd43_word is not None:
            direct_writes = sum(pc == 0x244c1 for pc, _, _ in self.fd42_writes)
            if (executing is not True or pc != 0x2442c
                    or tuple(frames[-3:]) != (0x24582, 0x244a7, 0x24417)
                    or len(self.fd43_reads) >= direct_writes
                    or len(self.fd43_reads) >= 32):
                raise NativeExecutionError("unsupported-pio-fd43-read", address)
            self.fd43_reads.append((pc, address, self.fd43_word))
            return self.fd43_word
        index = len(self.reads)
        limit = len(_SNAPSHOT_READS) if self.extended_samples is not None else 2
        if (self.extended_samples is not None and limit <= index < limit + 64
                and executing is True and (pc, address) == (0x24269, 0xfa72)
                and tuple(frames[-2:]) == (0x440b9, 0x24268)):
            value = self.fa72_word
            self.reads.append((pc, address, value))
            return value
        if (executing is not True or index >= limit
                or (pc, address) != _SNAPSHOT_READS[index][:2]
                or tuple(frames[-len(_COMMON_FRAMES + _SNAPSHOT_READS[index][2]):])
                    != _COMMON_FRAMES + _SNAPSHOT_READS[index][2]):
            raise NativeExecutionError("unsupported-pio-snapshot-read", address)
        value = (self.fa16 if index == 0 else self.fa65 if index == 1
            else self.extended_samples[address])
        self.reads.append((pc, address, value))
        return value

    def write_guest_fa72(self, address, value, pc, frames, executing):
        if (self.extended_samples is None or executing is not True
                or (address, pc, value) != (0xfa72, 0x24271, 0x0afd)
                or tuple(frames[-2:]) != (0x4106a, 0x2426e)
                or len(self.reads) < len(_SNAPSHOT_READS)
                or self.guest_writes):
            raise NativeExecutionError("unsupported-pio-guest-write", address)
        self.fa72_word = value
        self.guest_writes.append((pc, address, value))

    def write_guest_fd42(self, address, value, pc, frames, executing):
        self._write_config_word(address, value, pc, frames, executing)

    def write_guest_fd44(self, address, value, pc, frames, executing):
        self._write_config_word(address, value, pc, frames, executing)

    def _write_config_word(self, address, value, pc, frames, executing):
        if address not in _CONFIG_WORDS:
            raise NativeExecutionError("unsupported-pio-config-write", address)
        reads = self.fd42_reads if address == 0xfd42 else self.fd44_reads
        writes = self.fd42_writes if address == 0xfd42 else self.fd44_writes
        word = self.fd42_word if address == 0xfd42 else self.fd44_word
        pending = self._config_pending
        cleared_after_enable = (value == 0 and word == 0x0fff
            and tuple(frames[-3:]) == (0x24582, 0x24505, 0x24274)
            and ((address == 0xfd42 and pc == 0x242ae
                and self.fd90_word == 1
                and self.fd90_writes[-1:] == [(0x24545, 0xfd90, 1)])
                or (address == 0xfd44 and pc == 0x242b6
                and self.fd90_word == 3
                and self.fd90_writes[-1:] == [(0x24545, 0xfd90, 3)])))
        if (executing is not True or pending is None
                or pending[:1] != (address,) or pending[2] != pc
                or pending[3] != tuple(frames) or pending[4] != word
                or reads[-1:] != [(pending[1], address, word)]
                or len(reads) != len(writes) + 1
                or type(value) is not int
                or not (value == 0x0fff or cleared_after_enable)):
            raise NativeExecutionError(f"unsupported-pio-{address:04x}-write", address)
        if address == 0xfd42:
            self.fd42_word = value
        else:
            self.fd44_word = value
        writes.append((pc, address, value))
        self._config_pending = None

    def write_guest_fd90(self, address, value, pc, frames, executing):
        clear = ((address, pc, value) == (0xfd90, 0x2452c, 0)
            and (self.fd90_reads == [(0x24526, 0xfd90, 0)]
                    and not self.fd90_writes
                    or self.fd90_reads == [(0x24526, 0xfd90, 0)] * 2
                    and self.fd90_writes == [(0x2452c, 0xfd90, 0)]))
        set_bit = ((address, pc, value) == (0xfd90, 0x24545, 1)
            and self.fd90_reads == [(0x24526, 0xfd90, 0)] * 2 +
                [(0x24540, 0xfd90, 0)]
            and self.fd90_writes == [(0x2452c, 0xfd90, 0)] * 2)
        set_second_bit = ((address, pc, value) == (0xfd90, 0x24545, 3)
            and self.fd90_word == 1
            and self.fd90_reads == [(0x24526, 0xfd90, 0)] * 2 +
                [(0x24540, 0xfd90, 0), (0x24540, 0xfd90, 1)]
            and self.fd90_writes == [(0x2452c, 0xfd90, 0)] * 2 +
                [(0x24545, 0xfd90, 1)]
            and self.fa61_writes[-1:] == [(0x2454f, 0xfa61, 0x001c)])
        if (self.fd90_word is None or executing is not True
                or tuple(frames[-2:]) != (0x24582, 0x24505)
                or not (clear or set_bit or set_second_bit)):
            raise NativeExecutionError("unsupported-pio-fd90-write", address)
        self.fd90_word = value
        self.fd90_writes.append((pc, address, value))

    def write_guest_fa61(self, address, value, pc, frames, executing):
        initial = ((address, pc, value) == (0xfa61, 0x24533, 2)
            and self.fd90_writes == [(0x2452c, 0xfd90, 0)]
            and not self.fa61_writes)
        enabled = ((address, pc, value) == (0xfa61, 0x2454f, 0x001c)
            and self.fd90_word == 1 and self.fd42_word == 0
            and self.fd90_writes[-1:] == [(0x24545, 0xfd90, 1)]
            and self.fa61_writes == [(0x24533, 0xfa61, 2)])
        if (self.fd90_word is None or executing is not True
                or tuple(frames[-2:]) != (0x24582, 0x24505)
                or not (initial or enabled)):
            raise NativeExecutionError("unsupported-pio-fa61-write", address)
        self.fa61_writes.append((pc, address, value))

    def write_guest_fa62(self, address, value, pc, frames, executing):
        initial = ((address, pc, value) == (0xfa62, 0x24533, 2)
            and self.fd90_writes == [(0x2452c, 0xfd90, 0)] * 2
            and self.fa61_writes == [(0x24533, 0xfa61, 2)]
            and not self.fa62_writes)
        enabled = ((address, pc, value) == (0xfa62, 0x2454f, 0x001c)
            and self.fd90_word == 3 and self.fd44_word == 0
            and self.fd90_writes[-1:] == [(0x24545, 0xfd90, 3)]
            and self.fa62_writes == [(0x24533, 0xfa62, 2)])
        if (self.fd90_word is None or executing is not True
                or tuple(frames[-2:]) != (0x24582, 0x24505)
                or not (initial or enabled)):
            raise NativeExecutionError("unsupported-pio-fa62-write", address)
        self.fa62_writes.append((pc, address, value))

    def checkpoint(self):
        return (len(self.reads), len(self.guest_writes), self.fa72_word,
                len(self.fd42_reads), len(self.fd42_writes), self.fd42_word,
                len(self.fd43_reads), len(self.fd90_reads), len(self.fd90_writes),
                self.fd90_word, len(self.fa61_writes), self.fd44_word,
                len(self.fd44_reads), len(self.fd44_writes), len(self.fd45_reads),
                len(self.fa62_writes), self._config_pending)

    def restore(self, checkpoint):
        del self.reads[checkpoint[0]:]
        del self.guest_writes[checkpoint[1]:]
        self.fa72_word = checkpoint[2]
        del self.fd42_reads[checkpoint[3]:]
        del self.fd42_writes[checkpoint[4]:]
        self.fd42_word = checkpoint[5]
        del self.fd43_reads[checkpoint[6]:]
        del self.fd90_reads[checkpoint[7]:]
        del self.fd90_writes[checkpoint[8]:]
        self.fd90_word = checkpoint[9]
        del self.fa61_writes[checkpoint[10]:]
        self.fd44_word = checkpoint[11]
        del self.fd44_reads[checkpoint[12]:]
        del self.fd44_writes[checkpoint[13]:]
        del self.fd45_reads[checkpoint[14]:]
        del self.fa62_writes[checkpoint[15]:]
        self._config_pending = checkpoint[16]

    def to_report(self):
        return {"kind": "SYNTHETIC_PIO_CONFIG_SNAPSHOT", "label": self.label,
            "samples": {"fa16": self.fa16, "fa65": self.fa65},
            "extendedSamples": None if self.extended_samples is None
                else {f"{address:04x}": value for address, value in sorted(self.extended_samples.items())},
            "reads": list(self.reads), "hardwareResetValuesVerified": False,
            "guestFA72Writes": list(self.guest_writes),
            "syntheticFD42Reads": list(self.fd42_reads),
            "syntheticFD42Writes": list(self.fd42_writes),
            "syntheticFD43Reads": list(self.fd43_reads),
            "syntheticFD90Reads": list(self.fd90_reads),
            "syntheticFD90Writes": list(self.fd90_writes),
            "syntheticFA61Writes": list(self.fa61_writes),
            "syntheticFA62Writes": list(self.fa62_writes),
            "syntheticFD44Reads": list(self.fd44_reads),
            "syntheticFD44Writes": list(self.fd44_writes),
            "syntheticFD45Reads": list(self.fd45_reads),
            "electricalEffects": False}
