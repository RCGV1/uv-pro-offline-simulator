"""Narrow stock-code data views for original ROM-copy readers."""
import hashlib

from inspect_native_stack import NativeTable, SDK199_CODE_HASH, SDK199_DATA_HASH
from native_xap_execution import NativeExecutionError


STATE_START, STATE_END = 0x3612, 0x3685
PROGRAM_START, PROGRAM_END = 0x72496, 0x724bf
STATE_SHA256 = "ced18ac78b58e7b2ec86de8692d9a9eb236f766933f82351a1bdae88a24046d4"
PROGRAM_SHA256 = "a3c805c5f8f3b6438d148570d8966b2efe630ad41534980e42f757333ec3db57"
PROGRAM_BANK = 0x20e4
DISPATCH_ENTRY, READER_ENTRY, READER_WORD = 0x659be, 0x26172, 0x2618c
LE_ACTION_START = 0x7260a
LE_ACTION_WORDS = (0xc44a, 0xc271, 0xc20a, 0xc56c, 0xc54a, 0xc1f3, 0x0505, 0x0505, 0x0505)
LE_PROCEDURE_START, LE_PROCEDURE_END = 0x72597, 0x725b8
LE_PROCEDURE_SHA256 = "9e67cadf9d8d80ece20724c62b6a8640b55238c07c6a23a81399e03959554fc3"
FLASH_DRIVER_START, FLASH_DRIVER_END = 0x4eac1, 0x4eb31
FLASH_DRIVER_BODY_START = FLASH_DRIVER_START + 2
FLASH_DRIVER_SHA256 = "c6b47ff23ae0f017e2b0132d66ac3c77396fffc253b13e32897892d8153a8b53"
FLASH_DRIVER_BANK = 0x209c
FLASH_DRIVER_CALLERS = (0x64321, 0x1c6d8, 0x3193c, 0x14160, 0x26172)
FLASH_BOOTSTRAP_CALLERS = (0x409f7, 0x1c752, 0x3196a, 0x14160, 0x26172)
FLASH_ERASE_START, FLASH_ERASE_END = 0x4eb31, 0x4eb7b
FLASH_ERASE_SHA256 = "3125e56917c0f7e18c3306c240a53e7af1d440a81af2e66dc1e02d9edc1ed992"
FLASH_ERASE_CALLERS = (0x642c7, 0x1c691, 0x31953, 0x14160, 0x26172)
BOOT_PATCH_START, BOOT_PATCH_END = 0x23396, 0x2339f
BOOT_PATCH_SHA256 = "bbf2032da23a2c885c0a1cda339e20f420111da7226e448b463cd4cab4cb57f8"
BOOT_PATCH_BANK = 0x2046
BOOT_PATCH_CALLERS = (0x13158, 0x14160, 0x26172)
PSU_CALLBACK_START, PSU_CALLBACK_END = 0x1BFE5, 0x1C021
PSU_CALLBACK_SHA256 = "fd671496eefcea885a9c9be592d4160d6a2ad1cf4d31b4a7a7d7e4806f9ccc81"
PSU_CALLBACK_BANKS = (0x2036, 0x2038)
PSU_CALLBACK_CALLERS = (0x4F733, 0x1C0BF, 0x1C096, 0x14160, 0x26172)


def _digest_span(words, start, end):
    try:
        return hashlib.sha256(b"".join(words[address].to_bytes(2, "big")
            for address in range(start, end))).hexdigest()
    except (KeyError, AttributeError, OverflowError) as error:
        raise ValueError("scan-enable ROM source is incomplete or invalid") from error


class NativeCodeROMView:
    def __init__(self, code, constants):
        if (type(code) is not NativeTable or type(constants) is not NativeTable
                or code.kind != "code" or code.load_base != 0x10000
                or constants.kind != "constant" or constants.load_base != 0
                or code.sha256 != SDK199_CODE_HASH or constants.sha256 != SDK199_DATA_HASH
                or _digest_span(code.words, PROGRAM_START, PROGRAM_END) != PROGRAM_SHA256
                or _digest_span(code.words, LE_PROCEDURE_START, LE_PROCEDURE_END) != LE_PROCEDURE_SHA256
                or _digest_span(code.words, FLASH_DRIVER_START, FLASH_DRIVER_END) != FLASH_DRIVER_SHA256
                or _digest_span(code.words, FLASH_ERASE_START, FLASH_ERASE_END) != FLASH_ERASE_SHA256
                or _digest_span(code.words, BOOT_PATCH_START, BOOT_PATCH_END) != BOOT_PATCH_SHA256
                or _digest_span(code.words, PSU_CALLBACK_START, PSU_CALLBACK_END) != PSU_CALLBACK_SHA256
                or _digest_span(constants.words, STATE_START + 0x4000, STATE_END + 0x4000) != STATE_SHA256):
            raise ValueError("scan-enable ROM view requires the pinned stock code and state table")
        self._words = tuple(code.words[address] for address in range(PROGRAM_START, PROGRAM_END))
        self._le_actions = tuple(code.read(LE_ACTION_START + i) for i in range(len(LE_ACTION_WORDS)))
        if self._le_actions != LE_ACTION_WORDS:
            raise ValueError("LE action directory does not match pinned reference code")
        self._le_procedures = tuple(code.read(i) for i in range(LE_PROCEDURE_START, LE_PROCEDURE_END))
        self._flash_driver = tuple(code.words[address]
            for address in range(FLASH_DRIVER_START, FLASH_DRIVER_END))
        self._flash_erase = tuple(code.words[address]
            for address in range(FLASH_ERASE_START, FLASH_ERASE_END))
        self._boot_patch = tuple(code.words[address]
            for address in range(BOOT_PATCH_START, BOOT_PATCH_END))
        self._psu_callback = tuple(code.words[address]
            for address in range(PSU_CALLBACK_START, PSU_CALLBACK_END))

    @staticmethod
    def handles_bank(bank):
        return type(bank) is int and bank in (
            PROGRAM_BANK, FLASH_DRIVER_BANK, BOOT_PATCH_BANK, *PSU_CALLBACK_BANKS)

    def read(self, cpu, address, bank):
        if (not self.handles_bank(bank) or not cpu._executing or cpu.pc != READER_WORD
                or type(address) is not int or not 0x4000 <= address < 0x5000):
            raise NativeExecutionError("code-ROM-outside-original-reader", address, "sqif")
        program_word = ((bank - 0x2000) // 2) * 0x1000 + address - 0x4000
        if (bank == BOOT_PATCH_BANK
                and tuple(cpu.frame_entry_words) == BOOT_PATCH_CALLERS
                and BOOT_PATCH_START <= program_word < BOOT_PATCH_END):
            return program_word, self._boot_patch[program_word - BOOT_PATCH_START]
        if (bank in PSU_CALLBACK_BANKS
                and tuple(cpu.frame_entry_words) == PSU_CALLBACK_CALLERS
                and PSU_CALLBACK_START <= program_word < PSU_CALLBACK_END):
            return program_word, self._psu_callback[program_word - PSU_CALLBACK_START]
        if bank == PROGRAM_BANK and cpu.frame_entry_words[-2:] == [DISPATCH_ENTRY, READER_ENTRY]:
            if (getattr(cpu, "le_connection_contract", False)
                    and cpu.frame_entry_words[-3:] == [0x5c322, DISPATCH_ENTRY, READER_ENTRY]
                    and LE_ACTION_START <= program_word < LE_ACTION_START + len(self._le_actions)):
                return program_word, self._le_actions[program_word - LE_ACTION_START]
            if (getattr(cpu, "le_connection_contract", False)
                    and cpu.frame_entry_words[-3:] == [0x5a01b, DISPATCH_ENTRY, READER_ENTRY]
                    and LE_PROCEDURE_START <= program_word < LE_PROCEDURE_END):
                return program_word, self._le_procedures[program_word - LE_PROCEDURE_START]
            if PROGRAM_START <= program_word < PROGRAM_END:
                return program_word, self._words[program_word - PROGRAM_START]
        if (bank == FLASH_DRIVER_BANK and len(cpu.frame_entry_words) >= len(FLASH_DRIVER_CALLERS)
                and ((tuple(cpu.frame_entry_words[-len(FLASH_DRIVER_CALLERS):]) == FLASH_BOOTSTRAP_CALLERS
                    and FLASH_DRIVER_START <= program_word < FLASH_DRIVER_START + 2)
                or (tuple(cpu.frame_entry_words[-len(FLASH_DRIVER_CALLERS):]) == FLASH_DRIVER_CALLERS
                    and FLASH_DRIVER_BODY_START <= program_word < FLASH_DRIVER_END))):
            return program_word, self._flash_driver[program_word - FLASH_DRIVER_START]
        if (bank == FLASH_DRIVER_BANK and len(cpu.frame_entry_words) >= len(FLASH_ERASE_CALLERS)
                and tuple(cpu.frame_entry_words[-len(FLASH_ERASE_CALLERS):]) == FLASH_ERASE_CALLERS
                and FLASH_ERASE_START <= program_word < FLASH_ERASE_END):
            return program_word, self._flash_erase[program_word - FLASH_ERASE_START]
        raise NativeExecutionError("outside-pinned-code-ROM-source", address, "sqif")
