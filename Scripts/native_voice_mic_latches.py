"""SDK19.9 mic1 -> DSP port 0, only inside the stock guest's 0x23556 call.

F1E2..F1E5 contain two byte selectors per word in native routine 2e4c5.
Selectors 6/7 write the low/high byte of F1E5. The other new read inputs
are preserved fields, not measured board defaults. No hardware is accessed.
"""

from contextlib import contextmanager

from inspect_native_stack import SDK199_CODE_HASH, SDK199_DATA_HASH
from native_dsp_control_registers import NativeDSPControlRegisters
from native_xap_execution import NativeExecutionError


_SOURCE = (0x1d234, 0x1a8cb, 0x1ccd3, 0x31da7, 0x1b7f0, 0x2dda2, 0x4c120, 0x2d798)
_PORT = (0x1d234, 0x1a8cb, 0x1ccd3, 0x31d13, 0x1a453, 0x1b215, 0x1b1fe)
PORT_WRITES = ((0xfae9, 0x1b20a, 0x430), (0xfae4, 0x1b20d, 0x5c), (0xfae9, 0x1b213, 0x530))
_SELECT = (0x2e53e, 0x2e545, 0x2e237, 0x2e23b, 0x2e249, 0x2e24e, 0x2e250, 0x2e259)
_CLEAR = (0x2e32a, 0x2e335, 0x2e33c)

# Order matters: the second byte update must see the first one. The address,
# direction and source register for every PC are decoded from pinned native code.
_AUDIO = (
    0x30b85, 0x2e515, 0x2e51a, *_SELECT, *_CLEAR,
    0x30b85, 0x2e51d, 0x2e524, *_SELECT, *_CLEAR,
    0x30b85, 0x30b85, 0x30ac6, 0x30ac9, 0x30b3d, 0x30b48,
    0x30e25, 0x30e28, 0x30e2b, 0x30e2e, 0x4eaa8, 0x4eaaf,
    0x4ea7b, 0x4ea86, 0x4ea88, 0x4ea93, 0x4ea95, 0x4eaa0,
    0x4eab6, 0x4eabe, *_CLEAR, 0x30ecf, 0x30ed3, 0x30ed5, 0x30ed9,
    0x30eeb, 0x30eef, 0x30f25, 0x30f2c, 0x30f2e, 0x30f34,
    0x30ab1, 0x30ab3, 0x30b20, 0x30b48, 0x30e19, 0x30e1c, 0x30e1f, 0x30e22,
    0x4ea5a, 0x4ea61, 0x4ea2c, 0x4ea38, 0x4ea3a, 0x4ea45, 0x4ea47, 0x4ea52,
    0x4ea68, 0x4ea70, *_CLEAR, 0x30ead, 0x30eb1, 0x30eb3, 0x30eb7,
    0x30ec9, 0x30eef, 0x30f10, 0x30f16, 0x30f18, 0x30f1f,
    0x4e4b2, 0x4e4b6, 0x4e3fb, 0x4e3fe, 0x4e403, 0x4e407, 0x4e409, 0x4e40c,
    0x4e8f2, 0x4e8fb, 0x4e8fd, 0x4e905, 0x4e90a, 0x4e915, 0x4e917, 0x4e922,
    0x4e51f, 0x4e528, 0x4e533, 0x4e538, 0x4e541, 0x4e54c, 0x4e5fa, 0x4e607,
    0x4e609, 0x4e60c, 0x4e60f, 0x4e66a, 0x4e66d, 0x4e670,
    0x2e1e7, 0x30b85, 0x2e1e7,
)

_SEEDS = {0xf1e5, 0xf20b, 0xf1f7, 0xf1f5, 0xf312, 0xf35e}
_RATE_STORES = {0x30e25: 5, 0x30e28: 0, 0x30e2b: 0, 0x30e2e: 0,
                0x30e19: 5, 0x30e1c: 0, 0x30e1f: 0, 0x30e22: 0}
# Fields replaced at stores to the six newly sampled words on this route.
_FIELDS = {0x4eabe: (0x81ff, 0),
           0x30ed3: (0x30, 0x20), 0x30ed9: (0xc00, 0xc00), 0x30f2c: (0xc0, 0x80),
           0x30eb1: (3, 2), 0x30eb7: (0x300, 0x300), 0x30f16: (0xc, 8),
           0x4e8fb: (0x10, 0x10), 0x4e905: (1, 1), 0x4e915: (0x800, 0x800),
           0x4e922: (0x80, 0x80), 0x4e66d: (0, 0), 0x4e670: (0, 0)}


class _Audio:
    def __init__(self, cpu, words, seeds, handles):
        if (cpu._code.sha256 != SDK199_CODE_HASH or set(seeds) != _SEEDS
                or any(type(v) is not int or not 0 <= v <= 0xffff for v in seeds.values())
                or _SEEDS.intersection(words)):
            raise ValueError("mic1 requires six new, explicit uint16 preservation samples")
        self.cpu, self.words, self.log, self.handles_pair = cpu, {**words, **seeds}, [], handles
        self.ops = {pc: cpu._code.instruction(pc) for pc in set(_AUDIO)}
        if any(op.mode != 1 or op.mnemonic not in ("ld", "st") for op in self.ops.values()):
            raise ValueError("mic1 sites must all be original direct word loads/stores")
        self.addresses = {op.operand & 0xffff for op in self.ops.values()}
        if any((op.operand & 0xffff) not in self.words for op in self.ops.values() if op.mnemonic == "ld"):
            raise ValueError("mic1 requires existing audio configuration and the six samples")

    def handles(self, address):
        return address in self.addresses

    def _check(self, address, pc, executing, direction):
        op = self.ops.get(pc)
        if (executing is not True or not self.cpu._executing or self.cpu.pc != pc
                or tuple(self.cpu.frame_entry_words[:len(_SOURCE)]) != _SOURCE
                or len(self.log) >= len(_AUDIO) or pc != _AUDIO[len(self.log)]
                or op.mnemonic != direction or (op.operand & 0xffff) != address):
            raise NativeExecutionError("mic1-outside-original-access", address)
        if not self.log:
            top, size = self.cpu.frame_stack[0]
            src = self.cpu.read(top - size)
            if (size != 4 or (self.cpu.read(src), self.cpu.read(src + 1)) != (0x48e, 0x301)
                    or ((self.cpu.read(src + 2) >> 8) ^ 0x2ea1, self.cpu.read(top - size + 1)) != self.handles_pair):
                raise NativeExecutionError("mic1-wrong-source-or-owned-sink", address)
        return op

    def read(self, address, pc, executing):
        self._check(address, pc, executing, "ld")
        value = self.words[address]
        self.log.append(("read", address, pc, value))
        return value

    def write(self, address, value, pc, executing):
        op = self._check(address, pc, executing, "st")
        if type(value) is not int or value != self.cpu.reg[op.register] or not 0 <= value <= 0xffff:
            raise NativeExecutionError("mic1-not-native-source-register", address)
        old = self.words.get(address, 0)
        field = _FIELDS.get(pc)
        if address == 0xf1e5:
            # 2d7d3..2d7e5 decode the current descriptor; 2db6c..2db6e
            # pass selector and value to 2e571 -> 2e4c5. Neither is a sample.
            top, size = self.cpu.frame_stack[len(_SOURCE) - 1]
            y = top - size
            desc = self.cpu.read(y + 0xe)
            selector = (self.cpu.read(desc + 1) >> 3) & 7
            arg = self.cpu.read(desc + 2)
            if (self.cpu.read(self.cpu.read(y + 0xd)) != desc or selector != self.cpu.read(y + 0x20)
                    or arg != self.cpu.read(y + 0x1d) or selector != (6 if pc == 0x2e51a else 7)
                    or selector == 7 and self.cpu.read(desc) != self.handles_pair[0]):
                raise NativeExecutionError("mic1-selector-descriptor-mismatch", address)
            shift = 8 * (selector & 1)
            field = (0xff << shift, (arg & 0xff) << shift)
        if pc == 0x30eef:  # Common store; 30eeb / 30ec9 load the two channel arms.
            bit = 0x200 if self.log[-1][2] == 0x30eeb else 4
            field = (bit, bit)
        if (pc in _RATE_STORES and value != _RATE_STORES[pc]
                or field is not None and value != ((old & ~field[0]) | field[1])):
            raise NativeExecutionError("mic1-register-fields-mismatch", address)
        self.words[address] = value
        self.log.append(("write", address, pc, value))

    def checkpoint(self):
        return self.words.copy(), len(self.log)

    def restore(self, checkpoint):
        self.words, length = checkpoint
        del self.log[length:]


class _PortZero(NativeDSPControlRegisters):
    def __init__(self, cpu, backing):
        self.cpu, self.input, self.words = cpu, backing.input, backing.words
        self.reads, self.writes = backing.reads, backing.writes
        self.start = len(self.writes)
        self.WRITE_ONLY_PCS = {**backing.WRITE_ONLY_PCS, 0xfae4: (0x1b20d,)}
        self.WRITE_MASKS = {**backing.WRITE_MASKS, (0xfae9, 0x1b20a): 0x100, (0xfae9, 0x1b213): 0x100}

    def write(self, address, value, pc, executing):
        i = len(self.writes) - self.start
        if (tuple(self.cpu.frame_entry_words) != _PORT or i >= len(PORT_WRITES)
                or PORT_WRITES[i] != (address, pc, value)):
            raise NativeExecutionError("mic1-unexpected-port-store", address)
        super().write(address, value, pc, executing)


@contextmanager
def voice_mic_latches(cpu, row, *, initial_f1e5=0xa55a, initial_f20b=0x5aa5,
                      initial_f1f7=0xa55a, initial_f1f5=0x5aa5, initial_f312=0x1234, initial_f35e=0x4321):
    """Enter after the voice route verifies the caller and owned mic1/port0 handles."""
    from native_voice_stream import PEER_TAG, STROBE, _IRQTrace

    args = row.get("arguments")
    if (row.get("voiceRouteBasis") != PEER_TAG or row.get("selector") != 75
            or row.get("guestReturnWord") != 0x23556 or row.get("nativeEntryWord") != 0x1d234
            or type(args) is not tuple or len(args) != 2 or any(type(v) is not int or not 0 < v <= 65535 for v in args)
            or row.get("originalFunctionReturned") is not False or cpu.frame_stack or cpu._fault
            or cpu._constants.sha256 != SDK199_DATA_HASH):
        raise ValueError("mic1 latches require the verified final voice connector")
    backing, dsp, mic, irq = (cpu.audio_control_registers, cpu.dsp_control_registers,
                              cpu.micbias_registers, cpu.irq_registers)
    seeds = {0xf1e5: initial_f1e5, 0xf20b: initial_f20b, 0xf1f7: initial_f1f7,
             0xf1f5: initial_f1f5, 0xf312: initial_f312, 0xf35e: initial_f35e}
    audio, port = _Audio(cpu, backing.words, seeds, args), _PortZero(cpu, dsp)
    if dsp.words.get(0xfae9) != 0x430 or not irq.initialized:
        raise ValueError("mic1 port requires the preceding verified port enables")
    reads, masks = mic._read_pcs, mic._write_masks
    irq_start = len(irq._writes)
    irq_view = _IRQTrace(irq, cpu)
    mic._read_pcs = {**reads, 0xf433: reads[0xf433].union((0x30edb, 0x30ee3, 0x30eb9, 0x30ec1))}
    mic._write_masks = {**masks, 0x30ee1: (0xf433, 0x3000), 0x30ee9: (0xf433, 0xc000),
                        0x30ebf: (0xf433, 0x0300), 0x30ec7: (0xf433, 0x0c00)}
    cpu.audio_control_registers, cpu.dsp_control_registers, cpu.irq_registers = audio, port, irq_view
    try:
        yield
        if (len(audio.log) != len(_AUDIO) or tuple(port.writes[port.start:]) != PORT_WRITES
                or tuple(irq._writes[irq_start:]) != STROBE):
            raise ValueError("incomplete original final voice connector")
    finally:
        cpu.audio_control_registers, cpu.dsp_control_registers, cpu.irq_registers = backing, dsp, irq
        mic._read_pcs, mic._write_masks = reads, masks
        dsp.words = port.words
        # Keep effects on already-backed latches. Do not extend later routes'
        # register authorization with this connector's synthetic inputs.
        backing.words.update((h, audio.words[h]) for h in backing.words.keys() & audio.addresses)
        row.update(micLatchSamples=seeds, micLatchFinal={h: audio.words[h] for h in seeds},
                   micLatchAccesses=audio.log, portWrites=port.writes[port.start:],
                   irqWrites=irq._writes[irq_start:], hardwareResetValueVerified=False)
