"""Opt-in register samples for bounded original Kalimba control traces.

Read persistence and sample values are diagnostic inputs, not recovered
hardware reset state or a DSP implementation.
"""
from native_xap_execution import NativeExecutionError


class NativeDSPControlInput:
    def __init__(self, f80c, fa8c, fa8d, faeb, label, *, fafe=None, faea=None,
                 fae9=None, fae0=None, fb00=None, fb06=None, fb0e=None, event_budget=64):
        if any(type(word) is not int or not 0 <= word <= 0xffff
                for word in (f80c, fa8c, fa8d, faeb)):
            raise ValueError("DSP control samples require exact uint16 words")
        if any(word is not None and (type(word) is not int or not 0 <= word <= 0xffff)
                for word in (fafe, faea, fae9, fae0, fb00, fb06, fb0e)):
            raise ValueError("optional DSP control samples require exact uint16 words")
        if (type(label) is not str or not 1 <= len(label) <= 128 or not label.strip()
                or any(not 32 <= ord(character) <= 126 for character in label)):
            raise ValueError("DSP control samples require a printable fixture label")
        if type(event_budget) is not int or not 1 <= event_budget <= 4096:
            raise ValueError("DSP control event budget must be between 1 and 4096")
        self.words = {0xf80c: f80c, 0xfa8c: fa8c, 0xfa8d: fa8d, 0xfaeb: faeb}
        if fafe is not None:
            self.words[0xfafe] = fafe
        if faea is not None:
            self.words[0xfaea] = faea
        if fae9 is not None:
            self.words[0xfae9] = fae9
        if fae0 is not None:
            self.words[0xfae0] = fae0
        if fb00 is not None:
            self.words[0xfb00] = fb00
        if fb06 is not None:
            self.words[0xfb06] = fb06
        if fb0e is not None:
            self.words[0xfb0e] = fb0e
        self.label = label
        self.event_budget = event_budget

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_DSP_REGISTER_SAMPLES",
            "initialWords": {f"{address:04x}": value for address, value in self.words.items()},
            "label": self.label, "hardwareResetValuesVerified": False,
            "dspCodeExecuted": False, "dspMessagesDelivered": False,
            "eventBudget": self.event_budget}


class NativeDSPControlRegisters:
    READ_PCS = {0xf80c: frozenset((0x107f2, 0x131eb, 0x2269d, 0x226a3,
                                  0x231c6, 0x211cf, 0x2116a, 0x23710,
                                  0x24855, 0x248b2, 0x248bb,
                                  0x1b3d4, 0x1b3d9, 0x1b3f7,
                                  0x1b4dd, 0x1b4eb, 0x2495d, 0x13c3b)),
        0xfa8c: frozenset((0x1b193, 0x1b198, 0x1b19d,
            0x1b3e2, 0x1b3ef, 0x1b403)),
        0xfa8d: frozenset((0x1b3ea,)), 0xfaeb: frozenset((0x1b1a3,)),
        0xfafe: frozenset((0x14a95, 0x1b48f, 0x1b49d)),
        0xfaea: frozenset((0x1b18b,)),
        0xfae9: frozenset((0x1b206, 0x1b211)),
        0xfae0: frozenset((0x11096,)),
        0xfb00: frozenset((0x1b32b, 0x1b337, 0x1b341,
            0x1b34c, 0x1b350, 0x1b358, 0x1b369)),
        0xfb06: frozenset((0x11091, 0x1b501, 0x1b4f6, 0x1b360)),
        0xfb0e: frozenset((0x1b4af, 0x1b4b4)),
        0xfb05: frozenset((0x1b4c6, 0x1b4ce))}
    WRITE_MASKS = {(0xf80c, 0x107f6): 0x400,
        (0xf80c, 0x131ef): 0x1000,
        (0xf80c, 0x226a1): 0x0100,
        (0xf80c, 0x226a6): 0x0002,
        (0xf80c, 0x231c9): 0x0008,
        (0xf80c, 0x211d2): 0x0008,
        (0xf80c, 0x2116d): 0x0008,
        (0xf80c, 0x23713): 0x0001,
        (0xf80c, 0x248bf): 0x4000,
        (0xf80c, 0x2485d): 0x4000,
        (0xf80c, 0x24961): 0x0100,
        (0xf80c, 0x13c3f): 0x0100,
        (0xf80c, 0x1b3d7): 0x40, (0xf80c, 0x1b3dd): 0x80,
        (0xf80c, 0x1b3fb): 0x80, (0xf80c, 0x1b4e0): 0x40,
        (0xf80c, 0x1b4ee): 0x40,
        (0xfa8c, 0x1b196): 0x4, (0xfa8c, 0x1b19b): 0x2,
        (0xfa8c, 0x1b1a0): 0x1, (0xfa8c, 0x1b3e5): 0x1,
        (0xfa8c, 0x1b3f2): 0x2, (0xfa8c, 0x1b406): 0x4,
        (0xfae9, 0x1b20a): 0x10, (0xfae9, 0x1b213): 0x10,
        (0xfafe, 0x14a98): 0x2,
        (0xfafe, 0x1b370): 0x1, (0xfafe, 0x1b492): 0x1,
        (0xfafe, 0x1b4a0): 0x1,
        (0xfb00, 0x1b32f): 0x1,
        (0xfb00, 0x1b33d): 0x2, (0xfb00, 0x1b347): 0x80,
        (0xfb00, 0x1b353): 0x54,
        (0xfb00, 0x1b35e): 0x100, (0xfb06, 0x1b366): 0x4,
        (0xfb06, 0x1b504): 0x3,
        (0xfb06, 0x1b4f9): 0x3}
    WRITE_ONLY_PCS = {0xfb05: frozenset((0x1b1f7,)),
        0xfaff: frozenset((0x10bdb,)),
        0xfad4: frozenset((0x1b20d,)),
        0xfb04: frozenset((0x1b327,)), 0xfb03: frozenset((0x1b329,)),
        0xfb02: frozenset((0x1b333,)), 0xfb01: frozenset((0x1b335,)),
        0xf893: frozenset((0x1fbec, 0x1fbee, 0x1fbf0)),
        0xfaf4: frozenset((0x1b410, 0x1b472)),
        0xfaf7: frozenset((0x1b416, 0x1b478)),
        0xfaf8: frozenset((0x1b419, 0x1b47b)),
        0xfaf6: frozenset((0x1b41c, 0x1b47e)),
        0xfaf5: frozenset((0x1b422, 0x1b484))}

    def __init__(self, input):
        if type(input) is not NativeDSPControlInput:
            raise ValueError("DSP control registers require validated explicit samples")
        self.input = input
        self.words = dict(input.words)
        self.reads, self.writes = [], []

    def handles(self, address):
        return type(address) is int and (address in self.words or address in self.WRITE_ONLY_PCS)

    def read(self, address, pc, executing):
        if executing is not True or pc not in self.READ_PCS.get(address, ()):
            raise NativeExecutionError("dsp-control-read-outside-original-instruction", address)
        if len(self.reads) >= self.input.event_budget:
            raise NativeExecutionError("dsp-control-read-budget", address)
        value = self.words[address]
        self.reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        mask = self.WRITE_MASKS.get((address, pc))
        if (executing is not True or mask is None and
                pc not in self.WRITE_ONLY_PCS.get(address, ())):
            raise NativeExecutionError("dsp-control-write-outside-original-instruction", address)
        if type(value) is not int or not 0 <= value <= 0xffff:
            raise ValueError("DSP control write requires exact uint16")
        if mask is not None and (self.words[address] ^ value) & ~mask:
            raise NativeExecutionError("dsp-control-write-changed-unobserved-bits", address)
        if (address, pc) == (0xf80c, 0x131ef) and value != (self.words[address] & 0xefff):
            raise NativeExecutionError("dsp-control-write-unexpected-boot-mask", address)
        if address == 0xf80c and pc in (0x231c9, 0x211d2) and value != (self.words[address] | 0x0008):
            raise NativeExecutionError("dsp-control-write-unexpected-startup-bit", address)
        if (address, pc) == (0xf80c, 0x2116d) and value != (self.words[address] & 0xfff7):
            raise NativeExecutionError("dsp-control-write-unexpected-adc-cleanup", address)
        if (address, pc) == (0xf80c, 0x23713) and value != (self.words[address] | 0x0001):
            raise NativeExecutionError("dsp-control-write-unexpected-late-startup-bit", address)
        if (address, pc) == (0xf80c, 0x248bf) and value != (self.words[address] | 0x4000):
            raise NativeExecutionError("dsp-control-write-unexpected-clock-bit", address)
        if (address, pc) == (0xf80c, 0x226a1) and value != (self.words[address] | 0x0100):
            raise NativeExecutionError("dsp-control-write-unexpected-boot-set", address)
        if (address, pc) == (0xf80c, 0x24961) and value != (self.words[address] | 0x0100):
            raise NativeExecutionError("dsp-control-write-unexpected-timer-bit", address)
        if (address, pc) == (0xf80c, 0x13c3f) and value != (self.words[address] & 0xfeff):
            raise NativeExecutionError("dsp-control-write-unexpected-timer-clear", address)
        if (address, pc) == (0xf80c, 0x226a6) and value != (self.words[address] & 0xfffd):
            raise NativeExecutionError("dsp-control-write-unexpected-boot-clear", address)
        if address == 0xfb05 and value != 0xffff:
            raise NativeExecutionError("dsp-control-unobserved-mask-width", address)
        if address == 0xfad4 and value != 0x63:
            raise NativeExecutionError("dsp-control-unobserved-stream-port-value", address)
        if address == 0xf893 and value != {0x1fbec: 0, 0x1fbee: 20,
                                           0x1fbf0: 0}.get(pc):
            raise NativeExecutionError("dsp-control-unobserved-f893-value", address)
        if len(self.writes) >= self.input.event_budget:
            raise NativeExecutionError("dsp-control-write-budget", address)
        self.words[address] = value
        self.writes.append((address, pc, value))

    def checkpoint(self):
        return dict(self.words), len(self.reads), len(self.writes)

    def restore(self, state):
        self.words, reads, writes = state
        del self.reads[reads:]
        del self.writes[writes:]

    def snapshot(self):
        return {"input": self.input.to_report(),
            "currentWords": {f"{address:04x}": value for address, value in self.words.items()},
            "reads": [{"address": f"0x{address:04x}", "pcWord": pc, "value": value}
                for address, pc, value in self.reads],
            "writes": [{"address": f"0x{address:04x}", "pcWord": pc, "value": value}
                for address, pc, value in self.writes],
            "physicalDSPModeled": False}
