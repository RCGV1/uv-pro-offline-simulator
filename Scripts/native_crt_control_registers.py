"""Four original CRT low-register stores, with no physical controller effects."""

from native_xap_execution import NativeExecutionError


_STORES = ((0x100e5, 0x003f, 1), (0x100e6, 0x0040, 14),
    (0x100e7, 0x003d, 1), (0x100e8, 0x003e, 14))
_ADDRESSES = frozenset(address for _, address, _ in _STORES)


class NativeCRTControlRegisters:
    def __init__(self):
        self._cursor = 0

    def handles(self, address):
        return type(address) is int and address in _ADDRESSES

    def read(self, address, pc, executing):
        raise NativeExecutionError("crt-control-register-read-not-modeled", address)

    def write(self, address, value, pc, executing):
        if (not self.handles(address) or executing is not True
                or type(value) is not int or not 0 <= value <= 0xffff
                or self._cursor >= len(_STORES)
                or (pc, address, value) != _STORES[self._cursor]):
            raise NativeExecutionError("crt-control-store-outside-original-sequence", address)
        self._cursor += 1

    def checkpoint(self):
        return self._cursor

    def restore(self, cursor):
        self._cursor = cursor

    def snapshot(self):
        return {"originalStores": self._cursor, "allOriginalStoresExecuted": self._cursor == len(_STORES),
            "physicalEffectsModeled": False, "nativeResetExecuted": False}
