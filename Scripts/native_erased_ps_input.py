"""Two-word headers in two synthetic erased PS slots, not installed NVM."""

from native_xap_execution import NativeExecutionError
from native_flash_control_input import _driver_pc


_HEADER_READS = ((0x4071b, 0x4000, 0xffff), (0x4071c, 0x4002, 0xffff))
_PS_BANKS = (0x2004, 0x2006)
_INITIALIZER_WRITES = ((0x4002, 1), (0x4003, 1), (0x4001, 2), (0x4000, 0))
_ONCHIP_HCI_KEY = 0x23cc
_ONCHIP_HCI_RECORD = (0x4004, (_ONCHIP_HCI_KEY, _ONCHIP_HCI_KEY + 2, 1, 1))
_STOCK_PMALLOC_KEY = 0x015f


class NativeErasedPSInput:
    def __init__(self, label, *, stage_first_word=False, readback_words=None,
            virtual_flash=False, coherent_sector=False):
        if (type(label) is not str or not label.strip() or len(label) > 256
                or type(stage_first_word) is not bool
                or type(virtual_flash) is not bool
                or type(coherent_sector) is not bool
                or (coherent_sector and not virtual_flash)
                or (virtual_flash and (not stage_first_word or readback_words is not None))
                or (readback_words is not None and (not stage_first_word
                    or type(readback_words) is not tuple or len(readback_words) != 2
                    or any(type(word) is not int or not 0 <= word <= 0xffff
                        for word in readback_words)))):
            raise ValueError("erased PS input requires a bounded synthetic label")
        self.label, self.stage_first_word = label, stage_first_word
        self.readback_words, self.virtual_flash = readback_words, virtual_flash
        self.coherent_sector = coherent_sector
        self.reads, self.staged_writes, self.virtual_media = [], [], {}
        self._persistent_hci = False
        self._stock_pmalloc = None
        self._preformatted_stock = False

    def bind_persistent_hci_client(self):
        if not self.coherent_sector or self.reads or self.virtual_media or self.staged_writes or self._persistent_hci:
            raise ValueError("persistent HCI policy requires an unused coherent virtual PS sector")
        self._persistent_hci = True

    def bind_stock_pmalloc(self, record, *, preformatted=False):
        from native_ota_pmalloc_input import NativeOTAPmallocInput
        if (type(record) is not NativeOTAPmallocInput or not self.coherent_sector
                or self.reads or self.virtual_media or self.staged_writes
                or self._stock_pmalloc is not None or type(preformatted) is not bool):
            raise ValueError("stock pmalloc requires a pinned record and unused coherent virtual PS sector")
        self._stock_pmalloc = record
        self._preformatted_stock = preformatted
        if preformatted:
            self.virtual_media.update({address: value for address, value in _INITIALIZER_WRITES})

    def _mounted_records(self):
        records = []
        if self._persistent_hci:
            records.append(_ONCHIP_HCI_RECORD[1])
        if self._stock_pmalloc is not None:
            payload = self._stock_pmalloc.words
            checksum = (_STOCK_PMALLOC_KEY + len(payload) + sum(payload)) & 0xffff
            records.append((_STOCK_PMALLOC_KEY, checksum, len(payload), *payload))
        return records

    def _header_ready(self):
        return all(self.virtual_media.get(address) == value
                   for address, value in _INITIALIZER_WRITES)

    def _guest_write_ready(self, address):
        mounted_end = 0x4004 + sum(len(words) for words in self._mounted_records())
        return (self._preformatted_stock and self._header_ready()
                and mounted_end <= address < 0x4100
                and address not in self.virtual_media
                and len(self.staged_writes) < 128)

    def has_persistent_key(self, key):
        return (self._header_ready()
                and any(record[0] == key for record in self._mounted_records()))

    def _mounted_word(self, bank, address):
        if bank != 0x2004:
            return 0xffff
        start = 0x4004
        if self._header_ready():
            for words in self._mounted_records():
                if start <= address < start + len(words):
                    return words[address - start]
                start += len(words)
        return self.virtual_media.get(address, 0xffff)

    def handles_bank(self, bank):
        return bank in _PS_BANKS or (bank == 0x2000
            and (self.readback_words is not None or self.virtual_flash))

    def read_word(self, pc, bank, address, executing):
        if executing is not True or not self.handles_bank(bank) or len(self.reads) >= 8192:
            raise NativeExecutionError("unsupported-erased-ps-read", address, "sqif")
        driver_pc = _driver_pc(pc)
        if (self.virtual_flash and driver_pc == 0xc00066 and bank == 0x2000
                and address == 0x4000 and (len(self.virtual_media) == len(self.staged_writes)
                    or self._preformatted_stock and self._header_ready()
                    and len(self.staged_writes) == len(self.virtual_media) - len(_INITIALIZER_WRITES))):
            value = 0
        elif (self.virtual_flash and driver_pc == 0xc0006b and bank == 0x2004
                and self.staged_writes and address == self.staged_writes[-1][2]
                and address in self.virtual_media):
            value = self.virtual_media[address]
        elif (self.virtual_flash and driver_pc == 0xc0000c and bank == 0x2004
                and len(self.staged_writes) < len(_INITIALIZER_WRITES)
                and address == _INITIALIZER_WRITES[len(self.staged_writes)][0]):
            value = self.virtual_media.get(address, 0xffff)
        elif (self.readback_words is not None and self.staged_writes
                and pc == 0xc00066 and bank == 0x2000 and address == 0x4000):
            value = self.readback_words[0]
        elif (self.readback_words is not None and self.staged_writes
                and pc == 0xc0006b and bank == 0x2004 and address == 0x4002
                and any(row[0] == 0xc00066 for row in self.reads)):
            value = self.readback_words[1]
        elif driver_pc == 0xc0000c and bank == 0x2004 and address == 0x4002:
            value = 0xffff
        elif pc == 0x4096b and type(address) is int and 0x4000 <= address < 0x5000:
            value = self._mounted_word(bank, address) if self.virtual_flash else 0xffff
        elif (self.virtual_flash and pc == 0x407c5 and bank == 0x2004
                and address == 0x4000 and address in self.virtual_media):
            value = self.virtual_media[address]
        elif (self.coherent_sector and self._header_ready()
                and bank in _PS_BANKS and type(address) is int
                and 0x4000 <= address < 0x5000):
            value = self._mounted_word(bank, address)
        else:
            headers = [row for row in self.reads if row[0] in (0x4071b, 0x4071c)]
            index = len(headers) % 2
            if ((pc, address) != _HEADER_READS[index][:2]
                    or (index and bank != headers[-1][1])):
                raise NativeExecutionError("unsupported-erased-ps-read", address, "sqif")
            value = (self.virtual_media.get(address, 0xffff)
                if self.virtual_flash and bank == 0x2004 else _HEADER_READS[index][2])
        self.reads.append((pc, bank, address, value))
        return value

    def checkpoint(self):
        return len(self.reads), len(self.staged_writes), dict(self.virtual_media)

    def restore(self, checkpoint):
        del self.reads[checkpoint[0]:]
        del self.staged_writes[checkpoint[1]:]
        self.virtual_media = dict(checkpoint[2])

    def stage_word(self, pc, bank, address, value, executing, control):
        index = len(self.staged_writes)
        if self._guest_write_ready(address):
            if (executing is not True or _driver_pc(pc) != 0xc0001a
                    or bank != 0x2004 or type(value) is not int
                    or not 0 <= value <= 0xffff or control is None
                    or control.word != 0x0400 or control.staged
                    or control.completed_cycles != index
                    or len(control.writes) != index * 10 + 1):
                raise NativeExecutionError("unsupported-staged-ps-write", address, "sqif")
            control.mark_staged()
            self.staged_writes.append((pc, bank, address, value))
            return
        expected = (_INITIALIZER_WRITES[index] if self.virtual_flash
            and index < len(_INITIALIZER_WRITES) else (0x4002, 1))
        if (not self.stage_first_word or executing is not True or pc != 0xc0001a
                or bank != 0x2004 or (address, value) != expected
                or (not self.virtual_flash and self.staged_writes)
                or index >= len(_INITIALIZER_WRITES) or control is None
                or control.word != 0x0400
                or len(control.writes) != control.completed_cycles * 10 + 1
                or control.completed_cycles != index):
            raise NativeExecutionError("unsupported-staged-ps-write", address, "sqif")
        control.mark_staged()
        self.staged_writes.append((pc, bank, address, value))

    def commit_virtual_word(self, pc, control):
        if not self.virtual_flash:
            return
        if self._preformatted_stock and self.staged_writes:
            _, bank, address, value = self.staged_writes[-1]
            if (bank == 0x2004 and _driver_pc(pc) == 0xc0005b
                    and address not in self.virtual_media and self._guest_write_ready(address)
                    and control.completed_cycles == len(self.staged_writes)
                    and control.word == 0 and not control.staged):
                self.virtual_media[address] = value
                return
        index = len(self.virtual_media)
        if (pc != 0xc0005b or index >= len(_INITIALIZER_WRITES)
                or len(self.staged_writes) != index + 1
                or control.completed_cycles != index + 1
                or control.word != 0 or control.staged):
            raise NativeExecutionError("virtual-ps-commit-out-of-sequence", pc, "program")
        address, value = _INITIALIZER_WRITES[index]
        if self.staged_writes[-1] != (0xc0001a, 0x2004, address, value):
            raise NativeExecutionError("virtual-ps-commit-mismatch", address, "sqif")
        self.virtual_media[address] = value

    def to_report(self):
        return {"kind": "SYNTHETIC_ERASED_PS_SLOTS",
            "label": self.label, "banks": list(_PS_BANKS),
            "headerReads": [row for row in self.reads if row[0] in (0x4071b, 0x4071c)],
            "scanReadCount": sum(row[0] == 0x4096b for row in self.reads),
            "recordKeyReads": [row for row in self.reads if row[0] == 0x407c5],
            "driverReadCount": sum(row[0] == 0xc0000c for row in self.reads),
            "readbackWords": None if self.readback_words is None else list(self.readback_words),
            "readbackReads": [row for row in self.reads if row[0] in (0xc00066, 0xc0006b)],
            "stagedWrites": list(self.staged_writes),
            "virtualMediaWords": sorted(self.virtual_media.items()),
            "mediaWordChanges": len(self.virtual_media),
            "installedRadioNVM": False, "erasedMedia": not self.virtual_media,
            "virtualFlashImplemented": self.virtual_flash,
            "persistentHCIClientFixture": self._persistent_hci,
            "stockPmallocFixture": None if self._stock_pmalloc is None else self._stock_pmalloc.to_report(),
            "preformattedStockSector": self._preformatted_stock,
            "coherentSector": self.coherent_sector,
            "flashWritesImplemented": False}
