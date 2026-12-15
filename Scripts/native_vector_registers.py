"""Original reference vector stores, not hardware IRQ routing."""

from native_xap_execution import NativeExecutionError


_STORES = ((0x11d9c, 0xfffc, 1), (0x11d9f, 0xfffd, 0xc7c3))
_GUEST_RESTORE = ((0x1c7d3, 0xfffc, 1), (0x1c7d6, 0xfffd, 0xc7c3))
_MAX_GUEST_RESTORES = 256
_MAX_SCHEDULER_HANDBACKS = 64


class NativeVectorRegisters:
    def __init__(self, guest_service_restore=False):
        if type(guest_service_restore) is not bool:
            raise ValueError("guest vector restore must be explicitly enabled")
        self._cursor, self._restore_cursor, self._restore_count = 0, 0, 0
        self._handback_cursor, self._handback_count = 0, 0
        self.guest_service_restore = guest_service_restore
        self.guest_code_base = 0x81de42

    def bind_guest_program(self, code_base):
        if (type(code_base) is not int or not 0 <= code_base < 1 << 24
                or self._cursor != len(_STORES) or self.guest_service_restore):
            raise ValueError("guest vector binding requires original stores and an unused code base")
        self.guest_code_base = code_base
        self.guest_service_restore = True

    def handles(self, address):
        return type(address) is int and address in (0xfffc, 0xfffd)

    def read(self, address, pc, executing):
        if (executing is True and self._cursor == len(_STORES)
                and (pc, address) in ((self.guest_code_base + 0x28a, 0xfffc),
                                      (self.guest_code_base + 0x28d, 0xfffd))):
            return 1 if address == 0xfffc else 0xc7c3
        raise NativeExecutionError("vector-register-read-not-modeled", address)

    def write(self, address, value, pc, executing):
        if (self.guest_service_restore and executing is True
                and self._cursor == len(_STORES)
                and self._handback_cursor == 0
                and self._restore_count < _MAX_GUEST_RESTORES
                and (pc, address, value) == _GUEST_RESTORE[self._restore_cursor]):
            self._restore_cursor += 1
            if self._restore_cursor == len(_GUEST_RESTORE):
                self._restore_cursor = 0
                self._restore_count += 1
            return
        if (self.guest_service_restore and executing is True
                and self._cursor == len(_STORES) and self._restore_cursor == 0
                and self._handback_count < _MAX_SCHEDULER_HANDBACKS
                and (pc, address, value) == _STORES[self._handback_cursor]):
            self._handback_cursor += 1
            if self._handback_cursor == len(_STORES):
                self._handback_cursor = 0
                self._handback_count += 1
            return
        if (not self.handles(address) or executing is not True
                or type(value) is not int or not 0 <= value <= 0xffff
                or self._cursor >= len(_STORES)
                or (pc, address, value) != _STORES[self._cursor]):
            raise NativeExecutionError("vector-store-outside-original-sequence", address)
        self._cursor += 1

    def checkpoint(self):
        return (self._cursor, self._restore_cursor, self._restore_count,
                self._handback_cursor, self._handback_count)

    def restore(self, checkpoint):
        (self._cursor, self._restore_cursor, self._restore_count,
         self._handback_cursor, self._handback_count) = checkpoint

    def snapshot(self):
        return {"originalStores": self._cursor, "candidateEntryWord": 0x1c7c3
            if self._cursor == len(_STORES) else None,
            "interruptsGenerated": 0, "guestTrampolineReadbackConditional": True,
            "guestServiceVectorRestores": self._restore_count,
            "schedulerHandbackVectorStores": self._handback_count,
            "guestCodeBase": self.guest_code_base,
            "installedROMMappingVerified": False}
