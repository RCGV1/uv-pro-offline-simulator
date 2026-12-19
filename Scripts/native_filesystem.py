"""Explicit read-only reference SQIF backing, not a physical partition capture."""
from copy import deepcopy
import hashlib
import json

from native_link_policy import LinkPolicyCPU
from native_flash_control_input import _driver_pc
from native_xap_execution import NativeExecutionError


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native filesystem-input key")
        result[key] = value
    return result


class NativeFilesystemInput:
    __slots__ = ("filesystem", "initial_bank", "jedec_words", "resource_start", "table_words", "sha256", "label")

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("native filesystem-input configuration is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("native filesystem-input attributes cannot be deleted")

    def __init__(self, raw, filesystem):
        from firmware_filesystem import FirmwareFilesystem
        if type(filesystem) is not FirmwareFilesystem:
            raise ValueError("native filesystem input requires a validated stock filesystem")
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native filesystem input requires bounded JSON bytes")
        value = json.loads(raw, object_pairs_hook=_object)
        keys = {"kind", "schema", "provenance", "initialBank", "jedecIdWords", "resourceStartWord", "partitionTableWords"}
        if (type(value) is not dict or set(value) != keys or value["kind"] != "UVPRO_NATIVE_FILESYSTEM_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native filesystem input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or len(provenance["label"]) > 1024):
            raise ValueError("native filesystem layout requires explicit synthetic-fixture provenance")
        bank, start = value["initialBank"], value["resourceStartWord"]
        if type(bank) is not int or not 0 <= bank <= 65535:
            raise ValueError("native filesystem initial bank must be uint16")
        if (type(start) is not int or not 0x1000 <= start < 0x400000 or start % 0x1000
                or len(filesystem.image_bytes) % 2 or start + len(filesystem.image_bytes) // 2 > 0x400000):
            raise ValueError("native filesystem resource backing requires a bounded aligned word span")
        table, identity = value["partitionTableWords"], value["jedecIdWords"]
        if (type(table) is not list or len(table) != 24
                or any(type(word) is not int or not 0 <= word <= 65535 for word in table)):
            raise ValueError("native filesystem table requires exactly 24 explicit uint16 words")
        if (type(identity) is not list or len(identity) != 2
                or any(type(word) is not int for word in identity) or identity != [0x62, 0x1612]):
            raise ValueError("native filesystem profile requires the explicit pinned reference flash identity")
        self.filesystem, self.initial_bank, self.resource_start = filesystem, bank, start
        self.jedec_words, self.table_words = tuple(identity), tuple(table)
        self.sha256, self.label = hashlib.sha256(raw).hexdigest(), provenance["label"]

    def read_word(self, bank, address):
        if (type(bank) is not int or not 0x3000 <= bank <= 65535 or bank & 1
                or type(address) is not int or not 0x4000 <= address < 0x5000):
            raise NativeExecutionError("unsupported-sqif-window", address if type(address) is int else 0, "sqif")
        offset = ((bank - 0x3000) // 2) * 0x1000 + address - 0x4000
        if offset < len(self.table_words):
            return self.table_words[offset]
        relative = offset - self.resource_start
        if not 0 <= relative < len(self.filesystem.image_bytes) // 2:
            raise NativeExecutionError("unbacked-sqif-word", offset, "sqif")
        at = relative * 2
        return int.from_bytes(self.filesystem.image_bytes[at:at + 2], "little")

    def to_report(self):
        return {"kind": "EXPLICIT_REFERENCE_SQIF_FILESYSTEM_INPUT", "sha256": self.sha256,
            "label": self.label, "initialBank": self.initial_bank, "jedecIdWords": list(self.jedec_words),
            "partitionTableWords": list(self.table_words), "resourceStartWord": self.resource_start,
            "resourceWords": len(self.filesystem.image_bytes) // 2, "stockOTASHA256": self.filesystem.sha256,
            "filesystemSHA256": self.filesystem.image_sha256, "fileCount": len(self.filesystem.files),
            "partitionLayoutCaptured": False, "bankRegisterHardwareVerified": False,
            "physicalMappingVerified": False, "flashWritesImplemented": False}


class FilesystemCPU(LinkPolicyCPU):
    _FILESYSTEM_RETURNS = {0x1afef: 0x1af43, 0x22ebd: 0x22e45}
    _DEVICE_SITES = LinkPolicyCPU._DEVICE_SITES | frozenset(_FILESYSTEM_RETURNS)

    def __init__(self, *args, filesystem_input, **options):
        if type(filesystem_input) is not NativeFilesystemInput:
            raise ValueError("filesystem CPU requires validated read-only backing")
        self.filesystem_input, self.flash_bank = filesystem_input, filesystem_input.initial_bank
        self.flash_reads, self.flash_bank_writes, self.code_rom_reads = [], [], []
        super().__init__(*args, **options)
        self.code_rom_view = None
        self.sdp_constant_view = None
        self.vm_image_view = None
        self.ps_flash_input = None
        self.boot_fstab_input = None
        if self.baseband_registers is not None:
            from native_code_rom import NativeCodeROMView
            self.code_rom_view = NativeCodeROMView(self._code, self._constants)
        if (any(start < 0x5000 and 0x4000 < end for start, end in self._ram_ranges)
                or any(0x4000 <= address < 0x5000 for address in self._alias_words)):
            raise ValueError("native filesystem window cannot shadow declared RAM or constant aliases")

    def read(self, address):
        if type(address) is int and address == 0xf8df:
            return self.flash_bank
        if type(address) is int and 0x4000 <= address < 0x5000:
            if self.ps_flash_input is not None and self.ps_flash_input.handles_bank(self.flash_bank):
                return self.ps_flash_input.read_word(self.pc, self.flash_bank, address, self._executing)
            if (self.boot_fstab_input is not None
                    and self.boot_fstab_input.handles_bank(self.flash_bank)):
                return self.boot_fstab_input.read_word(self.pc, self.flash_bank,
                    address, self._executing)
            if self.vm_image_view is not None and self.vm_image_view.handles_bank(self.flash_bank):
                return self.vm_image_view.read_word(self.flash_bank, address)
            if self.code_rom_view is not None and self.code_rom_view.handles_bank(self.flash_bank):
                program_word, value = self.code_rom_view.read(self, address, self.flash_bank)
                if len(self.code_rom_reads) >= 8192:
                    raise NativeExecutionError("code-ROM-read-budget", address, "sqif")
                self.code_rom_reads.append({"word": self.pc, "bank": self.flash_bank,
                    "address": address, "programWord": program_word, "value": value,
                    "frameEntryWords": tuple(self.frame_entry_words[-6:])})
                return value
            database = self.att_database_view
            sdp = self.sdp_constant_view
            if sdp is not None and sdp.handles_constant_rom_word(self.flash_bank, address):
                return sdp.read_constant_rom_word(self, self.flash_bank, address)
            if database is not None and database.handles_rom_bank(self.flash_bank):
                return database.read_rom_window(self, address, self.flash_bank)
            value = self.filesystem_input.read_word(self.flash_bank, address)
            if self._executing:
                if len(self.flash_reads) >= 65536:
                    raise ValueError("native filesystem read observation budget")
                self.flash_reads.append({"word": self.pc, "bank": self.flash_bank, "address": address, "value": value})
            return value
        return super().read(address)

    def write(self, address, value):
        if type(address) is int and address == 0xf8df:
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            if type(value) is not int or not 0 <= value <= 65535 or len(self.flash_bank_writes) >= 65536:
                raise ValueError("native filesystem bank requires bounded uint16 storage and event capacity")
            self.flash_bank = value
            self.flash_bank_writes.append({"word": self.pc, "value": value, "originalInstruction": self._executing})
            return
        if type(address) is int and 0x4000 <= address < 0x5000:
            if (self.flash_erase_input is not None
                    and self.flash_erase_input.active(self.pc, self.frame_entry_words)):
                return self.flash_erase_input.stage_window(self.pc,
                    self.frame_entry_words, self.flash_bank, address, value, self._executing)
            if self.ps_flash_input is not None and self.ps_flash_input.stage_first_word:
                return self.ps_flash_input.stage_word(self.pc, self.flash_bank, address, value,
                    self._executing, self.flash_control_input)
            raise NativeExecutionError("read-only-sqif-window", address, "sqif")
        if (address == 0xfb86 and self.ps_flash_input is not None
                and self.ps_flash_input.virtual_flash):
            result = super().write(address, value)
            if _driver_pc(self.pc) == 0xc0005b:
                self.ps_flash_input.commit_virtual_word(self.pc, self.flash_control_input)
            return result
        return super().write(address, value)

    def _step_with_devices(self):
        original_pc = self.pc
        bank, reads, writes, code_reads = (self.flash_bank, len(self.flash_reads),
            len(self.flash_bank_writes), len(self.code_rom_reads))
        sdp_reads = None if self.sdp_constant_view is None else len(self.sdp_constant_view.constant_reads)
        ps_checkpoint = None if self.ps_flash_input is None else self.ps_flash_input.checkpoint()
        boot_fstab_checkpoint = (None if self.boot_fstab_input is None
            else self.boot_fstab_input.checkpoint())
        try:
            if self.pc in self._FILESYSTEM_RETURNS:
                entry = self._FILESYSTEM_RETURNS[self.pc]
                if (not self.frame_entry_words or self.frame_entry_words[-1] != entry
                        or self.frame_stack[-1] != (self.read(0xffe4) - 1, 9)
                        or len(self.manual_epilogues) >= 256):
                    raise ValueError("native filesystem extra-argument return does not match its compiler frame")
                return_word = self.pc
                result = super()._step_with_devices()
                self.frame_stack.pop()
                self.frame_entry_words.pop()
                self.manual_epilogues.append({"entryWord": entry, "returnWord": return_word,
                    "originalTailExecuted": True, "extraArgumentWords": 1})
                return result
            return super()._step_with_devices()
        except ValueError as error:
            self.flash_bank = bank
            del self.flash_reads[reads:]
            del self.flash_bank_writes[writes:]
            del self.code_rom_reads[code_reads:]
            if sdp_reads is not None:
                del self.sdp_constant_view.constant_reads[sdp_reads:]
            if ps_checkpoint is not None:
                self.ps_flash_input.restore(ps_checkpoint)
            if boot_fstab_checkpoint is not None:
                self.boot_fstab_input.restore(boot_fstab_checkpoint)
            if self._fault is None:
                self.pc = original_pc
                self._fault = {"kind": getattr(error, "kind", "native-filesystem-contract-fault"),
                    "message": str(error), "pcWord": original_pc,
                    "address": getattr(error, "address", None), "space": getattr(error, "space", None)}
                self._stop = {"kind": "fault"}
            raise

    def snapshot(self):
        result = super().snapshot()
        result["nativeFilesystemBacking"] = {"input": self.filesystem_input.to_report(), "bank": self.flash_bank,
            "erasedPSInput": None if self.ps_flash_input is None else self.ps_flash_input.to_report(),
            "bootFSTABInput": None if self.boot_fstab_input is None else self.boot_fstab_input.to_report(),
            "reads": len(self.flash_reads), "bankWrites": len(self.flash_bank_writes),
            "readTail": deepcopy(self.flash_reads[-64:]), "bankWriteTail": deepcopy(self.flash_bank_writes[-64:]),
            "codeROMReads": len(self.code_rom_reads), "codeROMReadTail": deepcopy(self.code_rom_reads[-64:]),
            "windowContract": "explicit read-only 4096-word bank window; original source consistency inference",
            "fullNativeFilesystemStartupExecuted": False,
            "initialMountStatePolicy": ("source-derived cold BSS; optional original boot FSTAB enumeration"
                if self.boot_fstab_input is not None else
                "source-derived cold BSS; dynamic mounts only, no default FSTAB enumeration"),
            "physicalHardwareAccess": False}
        return result
