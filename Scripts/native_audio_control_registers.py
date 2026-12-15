"""Opt-in, scoped audio control latches for original native code.

The initial value and simple read/write persistence are synthetic inputs, not
observed CSR reset state or proof of audio behavior.
"""
from native_xap_execution import NativeExecutionError


class NativeAudioControlInput:
    STREAM_WORDS = frozenset((0xf1e6, 0xf1e9, 0xf207, 0xf1ea, 0xf1f6))
    CONNECTOR_WORDS = frozenset((0xf995, 0xfa02, 0xf1fc, 0xf1e1, 0xf1f8))

    def __init__(self, initial_f431, label, *, initial_f1f4=None, initial_f20a=None,
                 stream_words=None, connector_words=None):
        if (type(initial_f431) is not int or not 0 <= initial_f431 <= 0xffff
                or initial_f1f4 is not None and
                (type(initial_f1f4) is not int or not 0 <= initial_f1f4 <= 0xffff)
                or initial_f20a is not None and
                (type(initial_f20a) is not int or not 0 <= initial_f20a <= 0xffff)):
            raise ValueError("audio control input requires exact uint16 words")
        if (type(label) is not str or not 1 <= len(label) <= 128 or not label.strip()
                or any(not 32 <= ord(character) <= 126 for character in label)):
            raise ValueError("audio control input requires a printable synthetic-fixture label")
        self.initial_f431, self.initial_f1f4 = initial_f431, initial_f1f4
        self.initial_f20a, self.label = initial_f20a, label
        if stream_words is not None and (type(stream_words) is not dict or
                set(stream_words) != self.STREAM_WORDS or
                any(type(k) is not int or type(v) is not int or not 0 <= v <= 0xffff
                    for k, v in stream_words.items())):
            raise ValueError("stream profile requires all five explicit uint16 register samples")
        self.stream_words = tuple(sorted((stream_words or {}).items()))
        if connector_words is not None and (not self.stream_words or initial_f1f4 is None
                or type(connector_words) is not dict or set(connector_words) != self.CONNECTOR_WORDS
                or any(type(k) is not int or type(v) is not int or not 0 <= v <= 0xffff
                    for k, v in connector_words.items())):
            raise ValueError("first StreamConnect requires stream samples, F1F4 and five connector samples")
        self.connector_words = tuple(sorted((connector_words or {}).items()))

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_NATIVE_AUDIO_CONTROL_INPUT",
            "initialF431": self.initial_f431, "initialF1F4": self.initial_f1f4,
            "initialF20A": self.initial_f20a,
            "streamSamples": {f"{k:04x}": v for k, v in self.stream_words},
            **({"firstStreamConnectSamples": {f"{k:04x}": v for k, v in self.connector_words}}
               if self.connector_words else {}),
            "label": self.label,
            "hardwareResetValueVerified": False, "audioEffectsModeled": False}


class NativeAudioControlRegisters:
    # SDK19.9 first connector only. F1F9 has no sample: it must have been
    # written by 4ea14 before the connector can save, clear, and restore it.
    CONNECTOR_READ_PCS = {0xf995: (0x4e4b2, 0x13814, 0x13aa7), 0xf1f9: (0x4e704,),
        0xfa02: (0x4e70a, 0x4e3e1),
        0xf207: (0x4e70f, 0x4e730, 0x4e735, 0x4e744, 0x4e74a, 0x4e929),
        0xf1fc: (0x30b85,), 0xf1e1: (0x2e4ad,),
        0xf1f8: (0x2e58b, 0x4e76a, 0x2e1e7, 0x2e1ed),
        0xf1e9: (0x2e2c0, 0x2e2d6), 0xf1ea: (0x2e2c8, 0x2e2e0),
        0xf1f4: (0x4e941, 0x4e946, 0x4e94b, 0x4e955)}
    CONNECTOR_WRITE_MASKS = {(0xf995, 0x4e4b6): 0x0100,
        (0xf995, 0x13820): 0x8000, (0xf995, 0x13aab): 0x4000,
        (0xf1f9, 0x4e708): 0xffff, (0xf1f9, 0x4e789): 0xffff,
        (0xfa02, 0x4e70d): 0x0010, (0xfa02, 0x4e3ed): 0x0051,
        (0xf207, 0x4e713): 0x1000, (0xf207, 0x4e73a): 0x0001,
        (0xf207, 0x4e748): 0x1000, (0xf207, 0x4e750): 0x0003,
        (0xf1e1, 0x2e4b2): 0x00ff, (0xf1f8, 0x2e592): 0x0004,
        (0xf1f8, 0x4e76e): 0x0200, (0xf1e9, 0x2e2de): 0x00f0,
        (0xf1ea, 0x2e2e9): 0x0f00, (0xf1f4, 0x4e944): 0x0001,
        (0xf1f4, 0x4e949): 0x0004, (0xf1f4, 0x4e94e): 0x0002,
        (0xf1f4, 0x4e96b): 0x0008}
    READ_PCS = {0xf431: frozenset((0x4ea2c, 0x4ea47, 0x4ea5a, 0x4ea7b, 0x4ea95, 0x4eaa8)),
        0xf1f4: frozenset((0x4ea3a, 0x4ea88)),
        0xf20a: frozenset((0x4ea68,)),
        0xf1e6: frozenset((0x30ab1,)), 0xf1e9: frozenset((0x30ab3, 0x30b20)),
        0xf207: frozenset((0x31150,)), 0xf1ea: frozenset((0x2e368, 0x2e375)),
        0xf1f6: frozenset((0x3123f, 0x31245, 0x30bb2, 0x30bba))}
    WRITE_MASKS = {(0xf431, 0x4ea38): 0x000c, (0xf431, 0x4ea52): 0x1000,
        (0xf431, 0x4ea61): 0x00f0, (0xf431, 0x4ea86): 0x0003,
        (0xf431, 0x4eaa0): 0x2000, (0xf431, 0x4eaaf): 0x0f00,
        (0xf1f4, 0x4ea45): 0x8000, (0xf1f4, 0x4ea93): 0x0080,
        (0xf20a, 0x4ea70): 0x81ff,
        (0xf1e9, 0x30b48): 0x0f00, (0xf207, 0x31153): 0x0010,
        (0xf1ea, 0x2e37e): 0x00f0, (0xf1f6, 0x31243): 1,
        (0xf1f6, 0x3124b): 2, (0xf1f6, 0x30bb8): 4, (0xf1f6, 0x30bc0): 8}
    WRITE_ONLY_PCS = {0xf1f9: frozenset((0x4ea14,)),
        0xf208: frozenset((0x4ea18,)),
        0xf1fa: frozenset((0x4ea1d,)),
        0xf209: frozenset((0x4ea21,))}

    def __init__(self, input):
        if type(input) is not NativeAudioControlInput:
            raise ValueError("audio control registers require a validated explicit input")
        self.input = input
        self.words = {0xf431: input.initial_f431}
        if input.initial_f1f4 is not None:
            self.words[0xf1f4] = input.initial_f1f4
        if input.initial_f20a is not None:
            self.words[0xf20a] = input.initial_f20a
        self.words.update(input.stream_words)
        if input.connector_words:
            self.words.update(input.connector_words)
            self.READ_PCS = dict(self.READ_PCS)
            for address, pcs in self.CONNECTOR_READ_PCS.items():
                self.READ_PCS[address] = self.READ_PCS.get(address, frozenset()).union(pcs)
            self.WRITE_MASKS = {**self.WRITE_MASKS, **self.CONNECTOR_WRITE_MASKS}
        if input.stream_words:
            self.WRITE_ONLY_PCS = {**self.WRITE_ONLY_PCS,
                0xf20c: frozenset((0x311f7,)), 0xf205: frozenset((0x311fa,))}
        self.reads, self.writes = [], []

    def handles(self, address):
        return type(address) is int and (address in self.words or address in self.WRITE_ONLY_PCS)

    def read(self, address, pc, executing):
        if (address not in self.READ_PCS or address not in self.words
                or executing is not True or pc not in self.READ_PCS[address]):
            raise NativeExecutionError("audio-control-read-outside-original-instruction", address)
        if len(self.reads) >= 64:
            raise NativeExecutionError("audio-control-read-budget", address)
        value = self.words[address]
        self.reads.append((address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        if not self.handles(address) or executing is not True or (address, pc) not in self.WRITE_MASKS and (
                address not in self.WRITE_ONLY_PCS or pc not in self.WRITE_ONLY_PCS[address]):
            raise NativeExecutionError("audio-control-write-outside-original-instruction", address)
        if type(value) is not int or not 0 <= value <= 0xffff:
            raise ValueError("audio control write requires exact uint16")
        mask = self.WRITE_MASKS.get((address, pc))
        if mask is not None and (address not in self.words or (self.words[address] ^ value) & ~mask):
            raise NativeExecutionError("audio-control-write-changed-unobserved-bits", address)
        if address == 0xf1f9 and pc in (0x4e708, 0x4e789):
            saved = next((v for a, p, v in reversed(self.reads) if (a, p) == (address, 0x4e704)), None)
            if saved is None or value != (0 if pc == 0x4e708 else saved):
                raise NativeExecutionError("audio-control-write-outside-save-restore", address)
        if len(self.writes) >= 64:
            raise NativeExecutionError("audio-control-write-budget", address)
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
            "physicalAudioModeled": False}
