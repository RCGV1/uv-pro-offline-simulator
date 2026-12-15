"""Scoped synthetic VM activation control latches, without hardware effects."""

from native_xap_execution import NativeExecutionError


class NativeVMControlInput:
    def __init__(self, label):
        if (type(label) is not str or not 1 <= len(label) <= 128 or not label.strip()
                or any(not 32 <= ord(character) <= 126 for character in label)):
            raise ValueError("VM control input requires a printable fixture label")
        self.label = label

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_VM_CONTROL_SAMPLE",
            "label": self.label, "fcd1UsesExistingNativeVMLatch": True,
            "hardwareRegisterEffectsVerified": False, "VMActivated": False}


class NativeVMControlRegisters:
    WRITE_PCS = {0x107ff: 0xfcd0, 0x22756: 0xf86f, 0x22759: 0xf875}
    HOST_DESCRIPTOR = ((0x226cb, 0xf86f), (0x226ce, 0xf872), (0x226d1, 0xf871))

    def __init__(self, input):
        if type(input) is not NativeVMControlInput:
            raise ValueError("VM control registers require validated input")
        self.input = input
        self.words = {}
        self.writes = []

    @staticmethod
    def handles(address):
        return address in (0xfcd0, 0xf86f, 0xf875)

    def read(self, address, pc, executing):
        raise NativeExecutionError("vm-control-read-outside-original-instruction", address)

    def write(self, address, value, pc, executing):
        if (executing is not True or self.WRITE_PCS.get(pc) != address
                or type(value) is not int or not 0 <= value <= 0xffff
                or len(self.writes) >= 32):
            raise NativeExecutionError("vm-control-write-outside-original-instruction", address)
        self.words[address] = value
        self.writes.append((address, pc, value))

    def write_host_descriptor(self, cpu, address, value):
        site = (cpu.pc, address)
        if (site not in self.HOST_DESCRIPTOR or not cpu._executing or cpu._fault is not None
                or tuple(cpu.frame_entry_words) != (0x13158, 0x1cb4d, 0x1084a, 0x16953,
                                                     0x16921, 0x17078, 0x226c8)):
            raise NativeExecutionError("vm-control-host-descriptor-outside-setup", address)
        index = self.HOST_DESCRIPTOR.index(site)
        pointer = cpu.reg["X"]
        if (pointer != cpu.reg["Y"] + 2 or type(value) is not int or not 0 <= value <= 65535
                or value != cpu.reg["AL"] or value != cpu.read(pointer + index)
                or index and [(p, a) for a, p, _ in self.writes[-index:]] != list(self.HOST_DESCRIPTOR[:index])
                or len(self.writes) >= 32):
            raise NativeExecutionError("vm-control-invalid-host-descriptor", address)
        self.words[address] = value
        self.writes.append((address, cpu.pc, value))

    def checkpoint(self):
        return dict(self.words), len(self.writes)

    def restore(self, state):
        words, writes = state
        self.words = words
        del self.writes[writes:]

    def snapshot(self):
        return {"input": self.input.to_report(),
            "currentWords": {f"{address:04x}": value for address, value in self.words.items()},
            "writes": [{"address": f"0x{address:04x}", "pcWord": pc, "value": value}
                for address, pc, value in self.writes],
            "physicalVMActivated": False}
