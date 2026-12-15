"""Opt-in CSR compiler-contract frame lowering, not native VM ABI verification.

Uses the explicit non-enhanced prologue/epilogue from CSR's GCC backend.
This models ABI-visible code-generation behavior; enhanced opcode micro-ops,
flags/clobbers, aliasing, faults and the v147 interpreter remain unverified.
The strict VMModel is unchanged and remains the default boot-probe backend.
"""
from functools import lru_cache

from vm_isa_model import UnsupportedInstruction, VMModel
from xap2_trace import decode


class UninitializedVMRead(UnsupportedInstruction):
    def __init__(self, address):
        self.data_address = address
        super().__init__(f"compiler-contract execution requires initialized data at word {address:#06x}")


def size_operand(value, low):
    high, byte = divmod(value + 128, 256)
    byte -= 128
    return ([high << 8] if high else []) + [((byte & 255) << 8) | low]


@lru_cache(maxsize=1024)
def frame_expansion(size, entering):
    if entering:
        # ST XH,@(-1,Y); ST X,@(-2,Y); SUB Y,size.
        words = (0xff0a, 0xfe2b, *size_operand(size, 0x5c))
    else:
        # ADD Y,size; LD XH,@(-1,Y); BRA @(-2,Y).
        words = (*size_operand(size, 0x3c), 0xff0e, 0xfee3)
    items = []
    pc = 0
    while pc < len(words):
        item = decode(words, pc)
        items.append(item)
        pc = item.next_address
    return words, tuple(items)


class CompilerFrameVM(VMModel):
    FRAME_CONTRACT = "CSR GCC explicit non-enhanced large-frame expansion"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.frame_stack = []
        self.frame_entry_words = []
        self.frames_lowered = 0
        self.lowering_steps = 0
        self.frame_events = []
        self.initialized_data = set()
        self.stack_lower_bound = 0x900
        self.stack_upper_bound = 0x7400

    def read(self, address):
        address &= 65535
        if (address not in self.initialized_data and not 0xffe0 <= address < 0xffe5
                and not self.rom_start <= address < self.rom_end):
            raise UninitializedVMRead(address)
        return super().read(address)

    def write(self, address, value):
        super().write(address, value)
        self.initialized_data.add(address & 65535)

    def freeze_program_for_execution(self):
        """Cache decodes by PC only for this immutable guest program, never a native overlay."""
        if type(self.words) not in (list, tuple):
            raise ValueError("instruction cache requires a flat guest program")
        program = self.words = self._frozen_program = tuple(self.words)
        self._decode_frozen = lru_cache(maxsize=16384)(lambda pc: decode(program, pc))

    def step(self):
        item = (self._decode_frozen(self.pc) if self.words is getattr(self, "_frozen_program", None)
                else decode(self.words, self.pc))
        if item.mnemonic not in ("enter", "enterl", "leave", "leavel"):
            return self._execute_decoded(item)
        return CompilerFrameVM._execute_frame(self, item)

    def _execute_frame(self, item):
        if item.mnemonic not in ("enterl", "leavel") or item.unsigned:
            raise UnsupportedInstruction("compiler-contract backend supports ordinary large frames only")
        size = -item.operand
        if not 2 <= size <= 4096:
            raise UnsupportedInstruction("compiler-contract frame size must be 2..4096 words")
        entering = item.mnemonic == "enterl"
        y = self.reg["Y"]
        top = y if entering else y + size
        bottom = top - size
        if not self.stack_lower_bound <= bottom < top <= min(self.rom_start, self.stack_upper_bound):
            raise UnsupportedInstruction("compiler-contract stack must remain in ordinary nonwrapping RAM")
        if entering:
            if len(self.frame_stack) >= 1024:
                raise UnsupportedInstruction("compiler-contract frame depth limit")
        elif not self.frame_stack or self.frame_stack[-1] != (top, size):
            raise UnsupportedInstruction("compiler-contract epilogue does not match an entered frame")
        expansion, primitives = frame_expansion(size, entering)
        original_words, original_pc, original_steps = self.words, self.pc, self.steps
        try:
            self.words, self.pc = expansion, 0
            for primitive in primitives:
                self._execute_decoded(primitive)
            next_pc = item.next_address if entering else self.pc
        finally:
            self.words, self.pc, self.steps = original_words, original_pc, original_steps
        self.pc, self.steps = next_pc, original_steps + 1
        if entering:
            self.frame_stack.append((top, size))
            self.frame_entry_words.append(item.start)
        else:
            self.frame_stack.pop()
            self.frame_entry_words.pop()
        self.frames_lowered += 1
        self.lowering_steps += len(primitives)
        if len(self.frame_events) < 128:
            self.frame_events.append({"word": item.start, "operation": item.mnemonic,
                "frameWords": size, "entryY": top, "bodyY": bottom, "nextWord": self.pc})
        return item
