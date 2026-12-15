"""Bounded XAP instruction model, not a complete BlueCore VM/ROM emulator.

Base ISA semantics follow C6086-M-004 v0.6, Appendix A. Unsupported VM
extensions and unspecified arithmetic outcomes stop before state mutation.
"""
from xap2_trace import decode, signed


_REGISTER_ALIASES = ("AH", "AL", "XH", "X", "Y")
_BRANCH_FLAG = {
    "beq": ("Z", False), "bne": ("Z", True), "bcc": ("C", True), "bcs": ("C", False),
    "bpl": ("N", True), "bmi": ("N", False), "blt": ("S", False), "bge": ("S", True),
}


class UnsupportedInstruction(ValueError):
    pass


class VMModel:
    DOCUMENTED_ADDITIONS = frozenset({"and", "or", "xor", "asl", "asr", "lsl", "lsr",
        "smult", "umult", "sdiv", "udiv", "blt", "bgt", "bge", "ble", "nadd"})

    def __init__(self, words, constants=(), constant_base=0x7400):
        self.words, self.pc, self.steps = words, 0, 0
        self.reg = {"AH": 0, "AL": 0, "X": 0, "XH": 0, "Y": 0x7000}
        self.flags = {"C": False, "S": False, "N": False, "Z": False}
        self.flag_control = 0
        self.memory = [0xa5a5] * 65536
        self.rom_start, self.rom_end = constant_base, constant_base + len(constants)
        if not 0 <= self.rom_start <= self.rom_end <= 65536:
            raise ValueError("invalid constant mapping")
        self.memory[self.rom_start:self.rom_end] = constants

    def read(self, address):
        address &= 65535
        if 0xffe0 <= address <= 0xffe4:
            return self.reg[_REGISTER_ALIASES[address - 0xffe0]]
        return self.memory[address]

    def write(self, address, value):
        address &= 65535
        if self.rom_start <= address < self.rom_end:
            raise ValueError("model attempted to write constant ROM")
        if 0xffe0 <= address <= 0xffe4:
            self.reg[_REGISTER_ALIASES[address - 0xffe0]] = value & (255 if address == 0xffe2 else 65535)
        else:
            self.memory[address] = value & 65535

    def address(self, instruction):
        if instruction.mode == 1:
            return instruction.operand & 65535
        if instruction.mode in (2, 3):
            return (self.reg["X" if instruction.mode == 2 else "Y"] + instruction.operand) & 65535
        raise ValueError("immediate operand has no data address")

    def operand(self, instruction):
        return instruction.operand & 65535 if instruction.mode == 0 else self.read(self.address(instruction))

    def nz(self, value):
        self.flags["N"], self.flags["Z"] = bool(value & 0x8000), (value & 65535) == 0

    def flags_word(self):
        return self.flag_control | sum(int(self.flags[name]) << bit
            for bit, name in enumerate(("Z", "N", "S", "C")))

    def branch_address(self, instruction):
        if instruction.mode == 0:
            return (instruction.opcode_address + instruction.operand) & 0xffffff
        old_x = (self.reg["XH"] << 16) | self.reg["X"]
        if instruction.mode == 2:
            return (old_x + instruction.operand) & 0xffffff
        return (old_x & 0xff0000) | self.read(self.address(instruction))

    def shift(self, mnemonic, count):
        value = (self.reg["AH"] << 16) | self.reg["AL"]
        left = mnemonic in ("asl", "lsl", "rol")
        if mnemonic in ("rol", "ror"):
            if count not in (0, 1):
                raise UnsupportedInstruction("multi-bit rotate-with-carry behavior is not independently verified")
            result = ((value << 1) | int(self.flags["C"])) if left else (
                (value >> 1) | (int(self.flags["C"]) << 31))
        else:
            count = min(count, 32)
            result = value << count if left else (
                signed(value, 32) >> count if mnemonic == "asr" else value >> count)
        edge = 32 - max(count, 1) if left else max(count, 1) - 1
        self.flags["C"] = bool(value & (1 << edge))
        if count:
            self.reg["AH"], self.reg["AL"] = (result >> 16) & 65535, result & 65535

    def divide(self, mnemonic, divisor):
        dividend = (self.reg["AH"] << 16) | self.reg["AL"]
        if mnemonic == "sdiv":
            dividend, divisor = signed(dividend, 32), signed(divisor, 16)
        if not divisor:
            raise UnsupportedInstruction("division by zero has no verified model outcome")
        quotient = abs(dividend) // abs(divisor)
        if (dividend < 0) != (divisor < 0):
            quotient = -quotient
        low, high = (-32768, 32767) if mnemonic == "sdiv" else (0, 65535)
        if not low <= quotient <= high:
            raise UnsupportedInstruction("division quotient overflow has no verified model outcome")
        remainder = dividend - quotient * divisor
        self.reg["AH"], self.reg["AL"] = remainder & 65535, quotient & 65535

    def step(self):
        return self._execute_decoded(decode(self.words, self.pc))

    def _execute_decoded(self, instruction):
        mnemonic = instruction.mnemonic
        next_pc = instruction.next_address
        # Dispatch on the opcode before inspecting register-specific variants.
        if mnemonic == "ld":
            if instruction.register == "FLAGS":
                value = self.operand(instruction)
                self.flag_control = value & 0xf0
                self.flags.update({name: bool(value & (1 << bit))
                    for bit, name in enumerate(("Z", "N", "S", "C"))})
                if getattr(self, "banked_registers", None) is not None:
                    self.banked_registers.switch(self, bool(value & 0x10))
            elif instruction.register in ("UX", "UY"):
                if getattr(self, "banked_registers", None) is None:
                    raise UnsupportedInstruction("user register load requires banked XAP context")
                self.banked_registers.load_user(self, instruction.register, self.operand(instruction))
            elif instruction.register == "XH" and getattr(self, "banked_registers", None) is not None:
                self.banked_registers.load_xh(self, self.operand(instruction))
            elif instruction.register in self.reg:
                value = self.operand(instruction)
                self.reg[instruction.register] = value & (255 if instruction.register == "XH" else 65535)
                if (instruction.words[-1] >> 4) & 15:
                    self.nz(value)
            else:
                raise UnsupportedInstruction(f"unsupported {mnemonic} at word {self.pc:#x}")
        elif mnemonic == "st":
            if instruction.register == "FLAGS":
                self.write(self.address(instruction), self.flags_word())
            elif instruction.register in ("UX", "UY"):
                if getattr(self, "banked_registers", None) is None:
                    raise UnsupportedInstruction("user register store requires banked XAP context")
                self.write(self.address(instruction), self.banked_registers.store_user(self, instruction.register))
            elif instruction.register == "XH" and getattr(self, "banked_registers", None) is not None:
                self.write(self.address(instruction), self.banked_registers.store_xh(self))
            elif instruction.register in self.reg:
                self.write(self.address(instruction), self.reg[instruction.register])
                if (instruction.words[-1] >> 4) & 15:
                    self.nz(self.reg[instruction.register])
            else:
                raise UnsupportedInstruction(f"unsupported {mnemonic} at word {self.pc:#x}")
        elif mnemonic in ("bsr", "bra"):
            next_pc = self.branch_address(instruction)
            if mnemonic == "bsr":
                link = instruction.next_address
                self.reg["X"], self.reg["XH"] = link & 65535, (link >> 16) & 255
        elif mnemonic == "tst":
            self.nz(self.operand(instruction))
        elif mnemonic in _BRANCH_FLAG:
            flag, invert = _BRANCH_FLAG[mnemonic]
            if bool(self.flags[flag]) != invert:
                next_pc = self.branch_address(instruction)
        elif mnemonic in ("bcz", "bgt", "ble"):
            flags = self.flags
            either = flags["Z"] or flags["C" if mnemonic == "bcz" else "S"]
            if bool(either) != (mnemonic == "bgt"):
                next_pc = self.branch_address(instruction)
        elif mnemonic == "brxl":
            next_pc = (instruction.opcode_address + 1 + signed(self.reg["X"], 16)) & 0xffffff
        elif mnemonic == "rts":
            next_pc = (self.reg["XH"] << 16) | self.reg["X"]
        elif mnemonic in ("enter", "enterl", "leave", "leavel"):
            raise UnsupportedInstruction("VM frame save/restore layout is deliberately not modeled")
        elif mnemonic in ("add", "addc", "sub", "subc", "cmp") and instruction.register in self.reg:
            left, right = self.reg[instruction.register], self.operand(instruction)
            carry = int(self.flags["C"]) if mnemonic in ("addc", "subc") else 0
            result = left + right + carry if mnemonic in ("add", "addc") else left - right - carry
            self.flags["C"] = bool(result & 0x10000)
            self.flags["S"] = bool(((left >> 15) ^ (right >> 15) ^ ((result & 0x1ffff) >> 16)) & 1)
            self.nz(result)
            if mnemonic != "cmp":
                self.reg[instruction.register] = result & 65535
        elif mnemonic == "nadd" and instruction.register in self.reg:
            left, right = self.reg[instruction.register], self.operand(instruction)
            # Complement-plus-one adder carry, not SUB's borrow. The CSR
            # compiler's 32-bit negation uses this carry to increment ~AH.
            result = (left ^ 65535) + right + 1
            self.flags["C"] = bool(result & 0x10000)
            self.flags["S"] = bool(((left ^ 65535) >> 15) ^ (right >> 15) ^ (result >> 16))
            self.reg[instruction.register] = result & 65535
            self.nz(result)
        elif mnemonic in ("and", "or", "xor") and instruction.register in self.reg:
            left, right = self.reg[instruction.register], self.operand(instruction)
            value = left & right if mnemonic == "and" else left | right if mnemonic == "or" else left ^ right
            self.reg[instruction.register] = value & 65535
            self.nz(value)
        elif mnemonic in ("asl", "asr", "lsl", "lsr", "rol", "ror"):
            self.shift(mnemonic, self.operand(instruction))
        elif mnemonic in ("smult", "umult"):
            left, right = self.reg["AL"], self.operand(instruction)
            if mnemonic == "smult":
                left, right = signed(left, 16), signed(right, 16)
            value = (left * right) & 0xffffffff
            self.reg["AH"], self.reg["AL"] = value >> 16, value & 65535
        elif mnemonic in ("sdiv", "udiv"):
            self.divide(mnemonic, self.operand(instruction))
        elif mnemonic == "rti" and getattr(self, "banked_registers", None) is not None:
            target = self.banked_registers.rti_target(self)
            value = self.read((self.reg["Y"] + instruction.operand) & 0xffff)
            self.flag_control = value & 0xf0
            self.flags.update({name: bool(value & (1 << bit))
                for bit, name in enumerate(("Z", "N", "S", "C"))})
            self.banked_registers.switch(self, bool(value & 0x10))
            self.banked_registers.complete_rti()
            next_pc = target
        elif mnemonic != "nop":
            raise UnsupportedInstruction(f"unsupported {mnemonic} at word {self.pc:#x}")
        self.pc = next_pc
        self.steps += 1
        return instruction

    def run_until(self, stop, limit=20000):
        for _ in range(limit):
            if self.pc == stop:
                return
            self.step()
        raise ValueError("model instruction budget exceeded")
