"""Read-only stock VM image window for explicitly diagnostic native calls."""
import hashlib

from xap2_trace import VM_HASH, load_vm
from native_xap_execution import NativeExecutionError


class NativeVMImageDiagnostic:
    def __init__(self, image, guest):
        if type(image) is not bytes or hashlib.sha256(image).hexdigest() != VM_HASH:
            raise ValueError("native VM image diagnostic requires the pinned normalized v147 image")
        code, _ = load_vm(image)
        constant_start = 48 + 2 * len(code)
        constants = tuple(int.from_bytes(image[i:i + 2], "big")
            for i in range(constant_start, len(image), 2))
        if (tuple(guest.words) != tuple(code) or guest.rom_start != 0x7400
                or guest.rom_end != 0x7400 + len(constants)
                or tuple(guest.memory[guest.rom_start:guest.rom_end]) != constants):
            raise ValueError("native VM image does not match the running guest code and constants")
        self.image = image
        self.constant_flash_base = 24 + len(code) - 0x7400
        self.reads = 0
        self.file_index = None
        self.dsp_file_index = None
        self.source_token = None

    def handles_bank(self, bank):
        return 0x2000 <= bank < 0x3000 and bank % 2 == 0

    def read_word(self, bank, address):
        offset = ((bank - 0x2000) // 2) * 0x1000 + address - 0x4000
        if not 0 <= offset < len(self.image) // 2:
            raise NativeExecutionError("unbacked-diagnostic-vm-word", offset, "sqif")
        if self.reads >= 65536:
            raise NativeExecutionError("diagnostic-vm-read-budget", offset, "sqif")
        self.reads += 1
        return int.from_bytes(self.image[2 * offset:2 * offset + 2], "big")

    def report(self):
        return {"kind": "PINNED_V147_VM_IMAGE_DIAGNOSTIC", "sha256": VM_HASH,
            "syntheticFlashBaseWord": 0, "nativeVMLoaderExecuted": False,
            "physicalFlashLayoutVerified": False, "readOnly": True, "reads": self.reads,
            "fileIndex": self.file_index, "dspFileIndex": self.dsp_file_index,
            "sourceToken": self.source_token}
