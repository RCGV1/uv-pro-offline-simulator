"""Volatile serial-flash staging slot for the offline stock updater."""


class UpgradeStagingFlash:
    SERIAL_FLASH = 1
    RAW_SERIAL = 3
    PARTITION = 0
    SINK = 0xDE01
    MAP_BASE = 0xF800
    MAP_END = 0xFC00

    def __init__(self, capacity_words, *, expected_partition=None):
        if type(capacity_words) is not int or not 0 < capacity_words <= 0x7fffffff:
            raise ValueError("upgrade flash capacity must fit the SDK's uint32 byte count")
        if expected_partition is not None and (type(expected_partition) is not bytes
                or not 2 <= len(expected_partition) <= 2 * capacity_words):
            raise ValueError("expected partition must fit the simulated flash slot")
        self.capacity_words = capacity_words
        self._expected_partition = expected_partition
        self.closed_verified = False
        self.first_word = None
        self._mapped = False
        self._claimed = []
        self._staged = bytearray()

    def info(self, device, partition):
        if (device, partition) == (self.SERIAL_FLASH, self.PARTITION):
            return {1: self.capacity_words, 2: self.RAW_SERIAL}
        return None

    def resume_sink(self, device, partition, first_word):
        if self.closed_verified or (device, partition) != (self.SERIAL_FLASH, self.PARTITION):
            return 0
        # The SDK holds this word until the stream is verified and closed.
        # Resuming an already open stream returns its original handle.
        if self.first_word is None:
            self.first_word = first_word
        return self.SINK

    def owns_sink(self, sink):
        return sink == self.SINK and self.first_word is not None and not self.closed_verified

    @property
    def staged(self):
        return bytes(self._staged)

    def position(self, sink):
        if not self.owns_sink(sink):
            raise ValueError("unknown upgrade flash sink")
        return len(self._staged)

    def reserves(self, pointer, count=1):
        return pointer < self.MAP_END and self.MAP_BASE < pointer + count

    def contains(self, pointer, count=1):
        return self._mapped and self.MAP_BASE <= pointer <= pointer + count <= self.MAP_BASE + len(self._claimed)

    def map_sink(self):
        self._mapped = True
        return self.MAP_BASE

    def claim(self, count):
        offset = len(self._claimed)
        available = min(self.MAP_END - self.MAP_BASE, 2 * self.capacity_words - len(self._staged))
        if not 0 <= count <= available - offset:
            return 0xffff
        self._claimed.extend([None] * count)
        return offset

    def write(self, pointer, value):
        if not self.contains(pointer) or not 0 <= value <= 255:
            raise ValueError("upgrade flash write requires an owned byte cell")
        self._claimed[pointer - self.MAP_BASE] = value

    def read(self, pointer):
        if not self.contains(pointer):
            raise ValueError("upgrade flash read requires an owned byte cell")
        value = self._claimed[pointer - self.MAP_BASE]
        if value is None:
            raise ValueError("upgrade flash byte cell is uninitialized")
        return value

    def flush(self, count):
        if not 0 < count <= len(self._claimed) or any(cell is None for cell in self._claimed[:count]):
            return False
        self._staged.extend(self._claimed[:count])
        del self._claimed[:count]
        return True

    def close(self):
        # A successful close seals an exact readback of the fixture's admitted
        # partition. The package/footer and any boot selection are separate.
        if (not self.owns_sink(self.SINK) or self._claimed or self._expected_partition is None
                or self._staged != self._expected_partition
                or self.first_word != int.from_bytes(self._expected_partition[:2], "big")):
            return False
        self._mapped = False
        self.closed_verified = True
        return True
