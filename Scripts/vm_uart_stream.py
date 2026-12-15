"""Explicit opt-in HLE UART sink capturing only guest-written byte cells.

Helper names describe a synthetic HLE contract, not executed native UART code.
The logical mapping anchor is original native SinkMap 01D284 -> D400; it is
not a physical mapping. The caller owns HLE integration and TaskData validation.
No RX, ACK, task events, callbacks, timing progress, or boot success are modeled.
Calls must be serialized by the caller.
"""

import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate virtual UART input key")
        result[key] = value
    return result


def _uint16(value):
    return type(value) is int and 0 <= value <= 0xffff


class VirtualUARTInput:
    __slots__ = ("configuration_words", "sink_handle", "source_handle",
                 "capacity_words", "cts_word", "label", "sha256")

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("virtual UART input is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("virtual UART input is immutable")

    def __init__(self, rawbytes):
        if type(rawbytes) is not bytes or not 0 < len(rawbytes) <= 8192:
            raise ValueError("virtual UART input requires bounded JSON bytes")
        try:
            value = json.loads(rawbytes, object_pairs_hook=_object)
        except (ValueError, RecursionError) as error:
            raise ValueError("invalid virtual UART JSON") from error
        fields = {"kind", "schema", "provenance", "configurationWords",
                  "sinkHandle", "sourceHandle", "capacityWords", "ctsWord"}
        if (type(value) is not dict or set(value) != fields
                or value["kind"] != "UVPRO_VIRTUAL_UART_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1
                or not _uint16(value["sinkHandle"]) or value["sinkHandle"] != 0xBA5F
                or not _uint16(value["sourceHandle"]) or value["sourceHandle"] != 0x2EA0
                or not _uint16(value["ctsWord"])
                or type(value["capacityWords"]) is not int
                or not 1 <= value["capacityWords"] <= 1024):
            raise ValueError("virtual UART input requires the exact bounded schema")
        words = value["configurationWords"]
        if type(words) is not list or len(words) != 3 or not all(_uint16(w) for w in words):
            raise ValueError("configurationWords must be three explicit uint16 words")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str
                or not provenance["label"].strip() or len(provenance["label"]) > 1024):
            raise ValueError("virtual UART input requires explicit synthetic-fixture provenance")
        self.configuration_words = tuple(words)
        self.sink_handle = value["sinkHandle"]
        self.source_handle = value["sourceHandle"]
        self.capacity_words = value["capacityWords"]
        self.cts_word = value["ctsWord"]
        self.label = provenance["label"]
        self.sha256 = hashlib.sha256(rawbytes).hexdigest()

    def to_report(self):
        return {"kind": "UVPRO_VIRTUAL_UART_INPUT", "schema": 1,
                "provenance": {"kind": "synthetic-fixture", "label": self.label},
                "configurationWords": list(self.configuration_words),
                "sinkHandle": self.sink_handle, "sourceHandle": self.source_handle,
                "capacityWords": self.capacity_words, "ctsWord": self.cts_word, "sha256": self.sha256,
                "physicalUARTAccess": False, "nativeUARTInstructionsExecuted": False,
                "timingAccurate": False, "receivedBytesInvented": False}


class VirtualUARTStream:
    """Bounded logical byte-cell sink; one VM word holds one supplied byte."""

    RX_BASE = 0xe400
    RX_CAPACITY = 1024

    def __init__(self, input):
        if type(input) is not VirtualUARTInput:
            raise ValueError("an explicit validated VirtualUARTInput is required")
        self._input = input
        self._configuration = None
        self._task = 0
        self._mapped = False
        self._cells = []
        self._transmissions = []
        self._transmitted_bytes = 0
        self._capture_hash = hashlib.sha256()
        self._rx_enabled = False
        self._rx = bytearray()
        self._rx_received = 0
        self._rx_dropped = 0

    @property
    def transmissions(self):
        return list(self._transmissions)

    @property
    def rx_task(self):
        return self._task

    @property
    def rx_source(self):
        return self._input.source_handle

    def enable_rx(self):
        if self._rx_enabled or self._configuration is None or self._task == 0:
            raise ValueError("UART RX requires one configured registered source")
        self._rx_enabled = True

    def rx_is_reserved_word(self, pointer):
        return self._rx_enabled and self.RX_BASE <= pointer < self.RX_BASE + self.RX_CAPACITY

    def rx_contains(self, pointer, count=1):
        return (self._rx_enabled and type(pointer) is int and type(count) is int
            and 0 <= count and self.RX_BASE <= pointer <= pointer + count <= self.RX_BASE + len(self._rx))

    def rx_read(self, pointer):
        if not self.rx_contains(pointer):
            raise ValueError("UART SourceMap read is outside the available receive prefix")
        return self._rx[pointer - self.RX_BASE]

    def rx_feed(self, data):
        if (not self._rx_enabled or type(data) is not bytes or not data
                or len(data) > self.rx_credit):
            raise ValueError("UART RX requires bounded explicit peer bytes")
        self._rx.extend(data)
        self._rx_received += len(data)

    @property
    def rx_credit(self):
        return min(self.RX_CAPACITY - len(self._rx), 65536 - self._rx_received) if self._rx_enabled else 0

    def rx_size(self, source):
        if not self._rx_enabled or source != self.rx_source:
            raise ValueError("unknown virtual UART receive Source")
        return len(self._rx)

    def rx_map(self, source):
        self.rx_size(source)
        return self.RX_BASE

    def rx_drop(self, source, count):
        if (type(count) is not int or not 0 <= count <= self.rx_size(source)):
            raise ValueError("SourceDrop exceeds available UART receive bytes")
        del self._rx[:count]
        self._rx_dropped += count

    def validate_configuration(self, rate, stop, parity):
        words = (rate, stop, parity)
        if not all(_uint16(w) for w in words) or words != self._input.configuration_words:
            raise ValueError("configuration must match the explicit UART document")
        return words

    def configure(self, rate, stop, parity):
        self._configuration = self.validate_configuration(rate, stop, parity)

    def sink(self):
        if self._configuration is None:
            raise ValueError("virtual UART must be configured first")
        return self._input.sink_handle

    def cts(self):
        return self._input.cts_word

    def _sink(self, handle):
        if not _uint16(handle) or handle != self.sink():
            raise ValueError("unknown virtual UART sink")

    def source_from_sink(self, handle):
        self._sink(handle)
        return self._input.source_handle

    def sink_from_source(self, handle):
        if not _uint16(handle) or handle != self._input.source_handle:
            raise ValueError("unknown virtual UART source")
        return self.sink()

    def register_task(self, sink, task):
        self._sink(sink)
        if not _uint16(task) or task == 0:
            raise ValueError("task must be an unmasked nonnull uint16")
        previous = self._task
        self._task = task
        return previous

    def slack(self, sink):
        self._sink(sink)
        return self._input.capacity_words - len(self._cells)

    def claim(self, sink, count):
        self._sink(sink)
        if not _uint16(count):
            raise ValueError("claim count must be uint16")
        offset = len(self._cells)
        if count > self._input.capacity_words - offset:
            return 0xffff
        self._cells.extend([None] * count)
        return offset

    def map(self, sink):
        self._sink(sink)
        self._mapped = True
        return 0xD400

    def is_reserved_word(self, pointer):
        return _uint16(pointer) and 0xD400 <= pointer < 0xD800

    def contains(self, pointer, count=1, writing=False):
        return (type(writing) is bool and self._mapped and _uint16(pointer)
                and _uint16(count) and count > 0 and pointer >= 0xD400
                and pointer + count <= 0xD400 + len(self._cells))

    def read(self, pointer):
        if not self.contains(pointer):
            raise ValueError("unowned virtual UART byte cell")
        value = self._cells[pointer - 0xD400]
        if value is None:
            raise ValueError("uninitialized virtual UART byte cell")
        return value

    def write(self, pointer, value):
        if not self.contains(pointer, writing=True):
            raise ValueError("unowned virtual UART byte cell")
        if type(value) is not int or not 0 <= value <= 255:
            raise ValueError("virtual UART byte must be an exact integer in 0..255")
        self._cells[pointer - 0xD400] = value

    def flush(self, sink, count):
        self._sink(sink)
        if not _uint16(count) or not 1 <= count <= len(self._cells):
            raise ValueError("flush count must be positive and claimed")
        if any(cell is None for cell in self._cells[:count]):
            raise ValueError("flush prefix contains uninitialized byte cells")
        if self._transmitted_bytes + count > 1024 * 1024 or len(self._transmissions) >= 4096:
            raise ValueError("virtual UART capture budget exhausted")
        actual = bytes(self._cells[:count])
        self._transmissions.append(actual)
        self._capture_hash.update(actual)
        self._transmitted_bytes += count
        del self._cells[:count]
        return True

    def snapshot(self):
        return {"input": self._input.to_report(),
                "configuration": None if self._configuration is None else list(self._configuration),
                "task": self._task, "claimed": len(self._cells), "mapped": self._mapped,
                "transmittedBytes": self._transmitted_bytes,
                "captureSHA256": self._capture_hash.hexdigest(),
                "transmissions": [{"bytesHex": data.hex()} for data in self._transmissions],
                "hardwareAccess": False, "generatedPeerMessages": 0, "fullBoot": False,
                "nativeUARTInstructionsExecuted": False, "timingAccurate": False,
                "receivedBytesInvented": False,
                "rxEnabled": self._rx_enabled, "rxAvailable": len(self._rx),
                "rxReceivedBytes": self._rx_received, "rxDroppedBytes": self._rx_dropped,
                "rxWindow": [self.RX_BASE, self.RX_BASE + self.RX_CAPACITY]
                    if self._rx_enabled else None}
