"""Bounded original flash-probe bytes and optional synthetic reference ID."""

from native_xap_execution import NativeExecutionError


_BOOT_COMMANDS = (0xab, 0xff, 0xf5, 0x66, 0x99, 0x66, 0x99, 0x04)
_FRAMES = (0x22af8, 0x22a95, 0x40abf, 0x40a87,
    0x64370, 0x70acf, 0x728a2, 0x2340e)
_PRE_ID_FRAMES = (0x22af8, 0x22a95, 0x22a69, 0x40a87,
    0x64370, 0x70acf, 0x728a2, 0x2340e)
_ID_QUERY_FRAMES = (0x22af8, 0x22a95, 0x22a69, 0x40a8f,
    0x6437b, 0x70acf, 0x728a2, 0x2340e)
_ID_READ_FRAMES = _ID_QUERY_FRAMES[:-1]
_ID_READS = ((0x2341d, 0xfd6a), (0x2341d, 0xfd6a),
    (0x2341a, 0xfd6b))
_STATUS_QUERY_FRAMES = (0x22af8, 0x22a95, 0x40e84, 0x6446c,
    0x64479, 0x6437b, 0x70acf, 0x728a2, 0x2340e)
_STATUS_READ_FRAMES = _STATUS_QUERY_FRAMES[:-1]


class NativeSerialPortInput:
    def __init__(self, label, *, max_commands=5, reference_id=None,
            reference_status=None):
        if (type(label) is not str or not label.strip() or len(label) > 256
                or type(max_commands) is not int or max_commands not in (5, 7, 8)
                or (reference_id is not None and (max_commands != 8
                    or type(reference_id) is not tuple or len(reference_id) != 3
                    or any(type(byte) is not int or not 0 <= byte <= 255
                        for byte in reference_id)))
                or (reference_status is not None and (reference_id is None
                    or type(reference_status) is not int
                    or reference_status not in (0x00, 0xff)))):
            raise ValueError("serial port requires a bounded synthetic label")
        self.label, self.max_commands, self.transmits = label, max_commands, []
        self.reference_id = reference_id
        self.id_queries, self.id_reads = [], []
        self.reference_status = reference_status
        self.status_queries, self.status_reads = [], []

    def handles_write(self, address):
        return address == 0xfd6d or (self.reference_id is not None and address == 0xfd6c)

    def handles_read(self, address):
        return self.reference_id is not None and address in (0xfd6a, 0xfd6b)

    def write(self, address, value, pc, frames, ah, executing):
        if address == 0xfd6c and self.reference_id is not None:
            if value == 0x05 and self.reference_status is not None:
                if (executing is not True or pc != 0x23415 or ah != 0
                        or tuple(frames[-len(_STATUS_QUERY_FRAMES):]) != _STATUS_QUERY_FRAMES
                        or len(self.id_reads) != 3 or self.status_queries):
                    raise NativeExecutionError("unsupported-virtual-serial-status-query", address)
                self.status_queries.append((pc, address, value))
                return
            if (executing is not True or pc != 0x23415 or ah != 0
                    or type(value) is not int or value != 0x9f
                    or tuple(frames[-len(_ID_QUERY_FRAMES):]) != _ID_QUERY_FRAMES
                    or len(self.transmits) != 8 or self.id_queries):
                raise NativeExecutionError("unsupported-virtual-serial-query", address)
            self.id_queries.append((pc, address, value))
            return
        index = len(self.transmits)
        expected_frames = _PRE_ID_FRAMES if index == 7 else _FRAMES
        if (executing is not True or address != 0xfd6d or pc != 0x23412
                or tuple(frames[-len(expected_frames):]) != expected_frames or ah != 1
                or index >= self.max_commands or type(value) is not int
                or value != _BOOT_COMMANDS[index]):
            raise NativeExecutionError("unsupported-virtual-serial-transmit", address)
        self.transmits.append((pc, address, value))

    def read(self, address, pc, frames, executing):
        if self.status_queries and self.reference_status is not None:
            if (executing is not True or self.status_reads
                    or (pc, address) != (0x2341a, 0xfd6b)
                    or tuple(frames[-len(_STATUS_READ_FRAMES):]) != _STATUS_READ_FRAMES):
                raise NativeExecutionError("unsupported-virtual-serial-status-receive", address)
            self.status_reads.append((pc, address, self.reference_status))
            return self.reference_status
        index = len(self.id_reads)
        if (executing is not True or self.reference_id is None
                or not self.id_queries or index >= len(_ID_READS)
                or (pc, address) != _ID_READS[index]
                or tuple(frames[-len(_ID_READ_FRAMES):]) != _ID_READ_FRAMES):
            raise NativeExecutionError("unsupported-virtual-serial-receive", address)
        value = self.reference_id[index]
        self.id_reads.append((pc, address, value))
        return value

    def checkpoint(self):
        return (len(self.transmits), len(self.id_queries), len(self.id_reads),
            len(self.status_queries), len(self.status_reads))

    def restore(self, checkpoint):
        del self.transmits[checkpoint[0]:]
        del self.id_queries[checkpoint[1]:]
        del self.id_reads[checkpoint[2]:]
        del self.status_queries[checkpoint[3]:]
        del self.status_reads[checkpoint[4]:]

    def to_report(self):
        return {"kind": "SYNTHETIC_SERIAL_BOOT_PORT", "label": self.label,
            "virtualTransmits": list(self.transmits),
            "virtualIDQueries": list(self.id_queries),
            "syntheticResponseReads": list(self.id_reads),
            "virtualStatusQueries": list(self.status_queries),
            "syntheticStatusReads": list(self.status_reads),
            "referenceID": None if self.reference_id is None else list(self.reference_id),
            "referenceStatus": self.reference_status,
            "maxCommands": self.max_commands,
            "physicalCommandsSubmitted": 0,
            "responsesSupplied": len(self.id_reads) + len(self.status_reads),
            "externalFlashPresentVerified": False}
