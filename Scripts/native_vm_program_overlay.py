"""Opt-in executable view of the pinned VM file at the original loader address."""

import hashlib

from inspect_native_stack import NativeTable
from native_xap_execution import NativeExecutionError
from xap2_trace import VM_HASH, load_vm


class NativeVMProgramMemory:
    def __init__(self, image, code_base, code_words, *, cpu=None, page_one_base=None):
        if (cpu is None) != (page_one_base is None):
            raise ValueError("guest page backing requires both CPU and loader base")
        if cpu is not None and (type(page_one_base) is not int
                or not all(cpu._is_ram(page_one_base + offset) for offset in (0, 255))):
            raise ValueError("loader page one must be declared native RAM")
        self.cpu, self.page_one_base = cpu, page_one_base
        self.code_base, self.code_end = code_base, code_base + code_words
        constant_start = 48 + 2 * code_words
        self.constants = tuple(int.from_bytes(image[index:index + 2], "big")
            for index in range(constant_start, len(image), 2))
        self.rom_start, self.rom_end = 0x7400, 0x7400 + len(self.constants)
        self.ram, self.undo, self.active = {}, [], False

    def is_program_pc(self, pc):
        return self.code_base <= pc < self.code_end

    def handles(self, pc, address, native_owned):
        if not self.active or not 0 <= address < self.rom_end:
            return False
        if self.is_program_pc(pc):
            return True
        if 0x100 <= address < 0x200:
            native_callback = (pc, address) in ((0x10880, 0x190), (0x10882, 0x18f))
            native_irq_handler = (pc == 0x10057 and 0x111 <= address < 0x131
                or pc == 0x1005b and 0x100 <= address < 0x111)
            return not (native_owned and (native_callback or native_irq_handler))
        return address in self.ram and not native_owned

    def read(self, address):
        if address >= self.rom_start:
            return self.constants[address - self.rom_start]
        if self.page_one_base is not None and 0x100 <= address < 0x200:
            return self.cpu.read(self.page_one_base + address - 0x100)
        if address not in self.ram:
            raise NativeExecutionError("uninitialized-vm-data", address)
        return self.ram[address]

    def write(self, address, value):
        if address >= self.rom_start:
            raise NativeExecutionError("write-to-vm-constant", address)
        self.undo.append((address, self.ram.get(address)))
        self.ram[address] = value & 65535
        if self.page_one_base is not None and 0x100 <= address < 0x200:
            self.cpu.write(self.page_one_base + address - 0x100, value)

    def checkpoint(self):
        return len(self.undo)

    def restore(self, checkpoint):
        while len(self.undo) > checkpoint:
            address, previous = self.undo.pop()
            if previous is None:
                self.ram.pop(address, None)
            else:
                self.ram[address] = previous


class NativeVMProgramOverlay:
    def __init__(self, filesystem, cpu):
        from firmware_filesystem import FirmwareFilesystem
        if type(filesystem) is not FirmwareFilesystem or cpu._fault is not None:
            raise ValueError("VM program overlay requires pinned filesystem and unfaulted CPU")
        raw = filesystem.files["vm.app"]
        normalized = b"".join(raw[index:index + 2][::-1]
            for index in range(0, len(raw), 2))
        if hashlib.sha256(normalized).hexdigest() != VM_HASH:
            raise ValueError("VM program overlay requires the pinned normalized VM image")
        words, entry = load_vm(normalized)
        file_base = (cpu.read(0xe842) << 16) | cpu.read(0xe843)
        code_base = (cpu.read(0xe844) << 16) | cpu.read(0xe845)
        context_pc = ((cpu.read(0xddc1) >> 8) << 16) | cpu.read(0xddc2)
        cold_scheduler_handoff = (cpu.read(0xddc0) == 0 and cpu.pc == code_base
            and cpu.instruction_words[-1:] == [0x11dbc]
            and cpu.frame_entry_words == [0x1a0bc, 0x14fac, 0x11d94])
        if (cpu.read(0xe841) != 1
                or not (cpu.read(0xddc0) == 0x01ff or cold_scheduler_handoff)
                or file_base + 24 != code_base or context_pc != code_base
                or code_base + len(words) > 1 << 24):
            raise ValueError("original VM loader did not select the pinned file code start")
        self.table = NativeTable("code", code_base,
            {code_base + index: word for index, word in enumerate(words)}, VM_HASH)
        self.memory = NativeVMProgramMemory(normalized, code_base, len(words),
            cpu=cpu, page_one_base=cpu.read(0xe190))
        self.code_base, self.entry_offset, self.word_count = code_base, entry, len(words)
        self.cold_scheduler_handoff = cold_scheduler_handoff

    def to_report(self):
        return {"kind": "PINNED_VM_EXECUTION_DIAGNOSTIC", "imageSHA256": VM_HASH,
            "codeBaseWord": self.code_base, "headerEntryOffset": self.entry_offset,
            "codeWords": self.word_count, "guestRAMWords": len(self.memory.ram),
            "guestConstantWords": len(self.memory.constants),
            "guestPageOneBaseWord": self.memory.page_one_base,
            "coldSchedulerHandoff": self.cold_scheduler_handoff,
            "physicalExecutionMappingVerified": False}
