"""Read-only stock iFel bytes at an explicit synthetic boot FSTAB endpoint."""

from firmware_filesystem import FirmwareFilesystem
from native_xap_execution import NativeExecutionError


_OTA_SHA256 = "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c"
_IMAGE_SHA256 = "ac975e3a3afeb476555d46c3ee87a059ae063880fe334115d5c214ee394031e6"
_END_WORD = 0xfb000
_IMAGE_WORDS = 0x82a64
_START_WORD = _END_WORD - _IMAGE_WORDS


class NativeBootFSTABInput:
    def __init__(self, filesystem, label):
        if (type(filesystem) is not FirmwareFilesystem
                or filesystem.sha256 != _OTA_SHA256
                or filesystem.image_sha256 != _IMAGE_SHA256
                or len(filesystem.image_bytes) != _IMAGE_WORDS * 2
                or type(label) is not str or not label.strip() or len(label) > 256):
            raise ValueError("boot FSTAB input requires pinned stock iFel bytes and synthetic label")
        self.image = filesystem.image_bytes
        self.label = label
        self.reads = []

    @staticmethod
    def handles_bank(bank):
        return type(bank) is int and 0x20f0 <= bank <= 0x21f6 and bank % 2 == 0

    def read_word(self, pc, bank, address, executing):
        if (executing is not True or not self.handles_bank(bank)
                or type(address) is not int or not 0x4000 <= address < 0x5000
                or len(self.reads) >= 65536):
            raise NativeExecutionError("unsupported-boot-fstab-read", address, "sqif")
        absolute = ((bank - 0x2000) // 2) * 0x1000 + address - 0x4000
        if not _START_WORD <= absolute < _END_WORD:
            raise NativeExecutionError("unbacked-boot-fstab-word", absolute, "sqif")
        offset = (absolute - _START_WORD) * 2
        value = int.from_bytes(self.image[offset:offset + 2], "little")
        self.reads.append((pc, bank, address, absolute, value))
        return value

    def checkpoint(self):
        return len(self.reads)

    def restore(self, checkpoint):
        del self.reads[checkpoint:]

    def to_report(self):
        return {"kind": "SYNTHETIC_STOCK_IFEL_BOOT_FSTAB_PLACEMENT",
            "label": self.label, "stockOTASHA256": _OTA_SHA256,
            "imageSHA256": _IMAGE_SHA256,
            "logicalStartWord": _START_WORD, "logicalEndWordExclusive": _END_WORD,
            "readCount": len(self.reads), "readTail": list(self.reads[-32:]),
            "installedFlashPlacementVerified": False, "physicalReads": 0}
