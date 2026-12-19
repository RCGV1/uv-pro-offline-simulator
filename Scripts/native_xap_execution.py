"""Bounded offline native-XAP slices, not boot or native ABI verification.

RAM ranges are explicit half-open CPU word ranges. Constants are inaccessible
unless a ConstantAlias is declared; neither holes nor MMIO acquire defaults.
The conservative >=0xf000 deny policy is not a recovered hardware memory map.
Only VMModel's five architectural register aliases are admitted there.
"""
from collections import ChainMap
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from functools import lru_cache
import hashlib
from types import MappingProxyType

from inspect_native_stack import MAX_WORDS, NativeTable
from vm_compiler_model import CompilerFrameVM
from vm_isa_model import UnsupportedInstruction, VMModel
from xap2_trace import decode


PROGRAM_WORDS = 1 << 24
DATA_WORDS = 1 << 16
RESERVED_START = 0xf000
MAX_STEPS = 4_000_000
REGISTER_ALIASES = {0xffe0: "AH", 0xffe1: "AL", 0xffe2: "XH", 0xffe3: "X", 0xffe4: "Y"}


def _uint(value, end, label):
    if type(value) is not int or not 0 <= value < end:
        raise ValueError(f"{label} must be an integer in [0, {end})")
    return value


def _provenance(value):
    if type(value) is not str or not value.strip() or len(value) > 4096:
        raise ValueError("requires nonempty bounded fixture provenance")
    return value


class NativeExecutionError(UnsupportedInstruction):
    def __init__(self, kind, address, space="data"):
        self.kind, self.address, self.space = kind, address, space
        super().__init__(f"{kind}: {space} word {address:#x}")


@dataclass(frozen=True)
class ConstantAlias:
    artifact_start: int
    cpu_start: int
    count: int
    provenance: str

    def __post_init__(self):
        _uint(self.artifact_start, DATA_WORDS, "artifact start")
        _uint(self.cpu_start, RESERVED_START, "CPU alias start")
        _uint(self.count - 1 if type(self.count) is int else None, DATA_WORDS, "alias count minus one")
        if self.artifact_start + self.count > DATA_WORDS or self.cpu_start + self.count > RESERVED_START:
            raise ValueError("constant alias wraps or enters reserved data")
        _provenance(self.provenance)


def _table_copy(table, kind, limit):
    if not isinstance(table, NativeTable) or table.kind != kind or not isinstance(table.words, Mapping):
        raise ValueError(f"requires a NativeTable of kind {kind}")
    if not 0 < len(table.words) <= limit:
        raise ValueError("native table explicit-word budget exceeded or empty table")
    _uint(table.load_base, PROGRAM_WORDS, "table load base")
    if kind == "constant" and table.load_base:
        raise ValueError("constant artifact relocation is not supported")
    if (type(table.sha256) is not str or len(table.sha256) != 64
            or any(char not in "0123456789abcdef" for char in table.sha256)):
        raise ValueError("requires source SHA256 metadata")
    words = {}
    for address, value in table.words.items():
        words[_uint(address, PROGRAM_WORDS if kind == "code" else DATA_WORDS, "table address")] = _uint(value, DATA_WORDS, "table word")
    return NativeTable(kind, table.load_base, MappingProxyType(words), table.sha256)


class _SparseCode:
    """Absolute indices let VMModel.decode retain the native opcode-PC anchor."""
    def __init__(self, table, dynamic_read=None):
        self.table, self.dynamic_read = table, dynamic_read

    def __len__(self):
        return PROGRAM_WORDS

    def __getitem__(self, address):
        if isinstance(address, slice):
            start, end = address.start, address.stop
            if address.step not in (None, 1) or not 0 <= start <= end <= PROGRAM_WORDS or end - start > 4:
                raise ValueError("only bounded instruction slices are supported")
            return tuple(self[index] for index in range(start, end))
        _uint(address, PROGRAM_WORDS, "program address")
        if address not in self.table.words:
            if self.dynamic_read is not None:
                value = self.dynamic_read(address)
                if value is not None:
                    return value
            raise NativeExecutionError("missing-code", address, "program")
        return self.table.words[address]


def _table_report(table):
    if table is None:
        return None
    digest = hashlib.sha256()
    for address, value in sorted(table.words.items()):
        digest.update(address.to_bytes(4, "big") + value.to_bytes(2, "big"))
    return {"sourceSHA256": table.sha256, "sourceHashIndependentlyVerified": False,
        "wordMapSHA256": digest.hexdigest(), "loadBaseWord": table.load_base,
        "explicitWords": len(table.words)}


class NativeXAPModel(VMModel):
    """VMModel operations with sparse native code and explicitly admitted data.

    write() outside step() is an explicit host fixture write, retained in reports
    under fixture_provenance. run() returns a snapshot at a stop/budget/fault;
    step() raises on faults. Faults are terminal. Run budgets may be resumed.
    compiler_frame_contract reuses the existing GCC lowering, NOT verified native
    frame semantics. It is disabled by default and does not admit HLE services.
    """
    def __init__(self, code, *, entry, fixture_provenance, ram_ranges=(), ram=None,
                 registers=None, constants=None, constant_aliases=(),
                 max_code_words=MAX_WORDS, max_steps=20000, compiler_frame_contract=False,
                 block_copy_contract=None, documented_block_copy=False):
        _uint(max_code_words - 1 if type(max_code_words) is int else None, MAX_WORDS, "code budget minus one")
        _uint(max_steps - 1 if type(max_steps) is int else None, MAX_STEPS, "step budget minus one")
        _uint(entry, PROGRAM_WORDS, "entry")
        if type(compiler_frame_contract) is not bool:
            raise ValueError("compiler_frame_contract must be explicit bool")
        if type(documented_block_copy) is not bool:
            raise ValueError("documented_block_copy must be explicit bool")
        self._documented_block_copy = documented_block_copy
        self._code = _table_copy(code, "code", max_code_words)
        self._execution_code = self._code
        self._decode_static = lru_cache(maxsize=16384)(self._execution_code.instruction)
        self._code_overlay_report = None
        self._constants = None if constants is None else _table_copy(constants, "constant", DATA_WORDS)
        self.words = _SparseCode(self._code, self._dynamic_code_word)
        # Do not allocate VMModel's sentinel-filled RAM. Only scalar defaults are
        # reused as labeled fixtures, never as an assertion about reset state.
        self.pc, self.steps, self.max_steps = entry, 0, max_steps
        self.reg = {"AH": 0, "AL": 0, "X": 0, "XH": 0, "Y": 0x7000}
        self.flags = {"C": False, "S": False, "N": False, "Z": False}
        self.flag_control = 0
        from native_copy_contract import CompilerBlockCopyContract
        if block_copy_contract is not None and type(block_copy_contract) is not CompilerBlockCopyContract:
            raise ValueError("requires a validated original compiler BC2 contract")
        self._block_copy_contract = block_copy_contract
        self._unknown_registers, self._unknown_flags, self._copy_events = set(), set(), []
        self.rom_start = self.rom_end = DATA_WORDS
        self._ram, self._host_writes = {}, {}
        self._executing, self._fault = False, None
        self._stop = {"kind": "not-started"}
        self._last_instruction = None
        self._provenance = _provenance(fixture_provenance)
        if not isinstance(ram_ranges, (tuple, list)) or len(ram_ranges) > 256:
            raise ValueError("requires at most 256 explicit RAM ranges")
        ranges = []
        for item in ram_ranges:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise ValueError("RAM range must be (start, exclusive end)")
            start, end = item
            _uint(start, RESERVED_START, "RAM start")
            _uint(end - 1 if type(end) is int else None, RESERVED_START, "RAM end minus one")
            if start >= end or any(start < old_end and old_start < end for old_start, old_end in ranges):
                raise ValueError("empty or overlapping RAM range")
            ranges.append((start, end))
        self._ram_ranges = tuple(sorted(ranges))
        if not isinstance(constant_aliases, (tuple, list)) or len(constant_aliases) > 256:
            raise ValueError("requires at most 256 constant aliases")
        self._aliases = tuple(constant_aliases)
        self._alias_words = {}
        sources = set()
        for alias in self._aliases:
            if not isinstance(alias, ConstantAlias) or self._constants is None:
                raise ValueError("constant aliases require declarations and a constant NativeTable")
            for offset in range(alias.count):
                cpu, artifact = alias.cpu_start + offset, alias.artifact_start + offset
                if cpu in self._alias_words or artifact in sources or self._is_ram(cpu):
                    raise ValueError("constant alias overlaps RAM or rebinds an alias/source")
                self._alias_words[cpu] = artifact
                sources.add(artifact)
        if registers is not None:
            if not isinstance(registers, Mapping) or not set(registers) <= set(self.reg):
                raise ValueError("unknown register fixture")
            for name, value in registers.items():
                self.reg[name] = _uint(value, 256 if name == "XH" else DATA_WORDS, "register fixture")
        if ram is not None:
            if not isinstance(ram, Mapping) or len(ram) > RESERVED_START:
                raise ValueError("invalid bounded RAM fixture")
            for address, value in ram.items():
                _uint(address, DATA_WORDS, "RAM fixture address")
                _uint(value, DATA_WORDS, "RAM fixture word")
                if not self._is_ram(address):
                    raise ValueError("RAM fixture outside declared RAM")
                self._ram[address] = value
        self._fixture = {"provenance": self._provenance, "ramRanges": list(self._ram_ranges),
            "ramWords": dict(self._ram), "registers": dict(self.reg), "flags": dict(self.flags),
            "registerDefaults": "VMModel scalar fixture defaults, not native reset state"}
        self._compiler_frame_contract = compiler_frame_contract
        if compiler_frame_contract:
            self.frame_stack, self.frame_entry_words, self.frame_events = [], [], []
            self.frames_lowered = self.lowering_steps = 0
            self.stack_lower_bound = 0x900
            self.stack_upper_bound = 0x7400
        self._code_report, self._constant_report = _table_report(self._code), _table_report(self._constants)

    def install_code_overlay(self, overlay):
        if self._fault is not None or self._code_overlay_report is not None:
            raise ValueError("code overlay requires an unfaulted, unmapped execution")
        overlay = _table_copy(overlay, "code", MAX_WORDS)
        if any(address in self._code.words for address in overlay.words):
            raise ValueError("code overlay overlaps the native program")
        self._execution_code = NativeTable("code", self._code.load_base,
            ChainMap(overlay.words, self._code.words), self._code.sha256)
        self._decode_static = lru_cache(maxsize=16384)(self._execution_code.instruction)
        self.words = _SparseCode(self._execution_code, self._dynamic_code_word)
        self._code_overlay_report = _table_report(overlay)

    def _dynamic_code_word(self, address):
        return None

    @property
    def memory(self):
        return MappingProxyType(self._ram)

    @property
    def constant_aliases(self):
        return self._aliases

    @property
    def _ram_ranges(self):
        return self._declared_ram_ranges

    @_ram_ranges.setter
    def _ram_ranges(self, ranges):
        # Diagnostic fixtures can extend the declared RAM after construction.
        mask = bytearray(RESERVED_START)
        for start, end in ranges:
            mask[start:end] = b"\x01" * (end - start)
        self._declared_ram_ranges = ranges
        self._ram_mask = bytes(mask)

    def _is_ram(self, address):
        return 0 <= address < RESERVED_START and bool(self._ram_mask[address])

    def flags_word(self):
        if self._unknown_flags:
            raise UnsupportedInstruction("flags word includes undefined BC2 flags: " + ",".join(sorted(self._unknown_flags)))
        return super().flags_word()

    def read(self, address):
        _uint(address, DATA_WORDS, "data address")
        if address in REGISTER_ALIASES:
            name = REGISTER_ALIASES[address]
            if name in self._unknown_registers:
                raise NativeExecutionError("undefined-register", address)
            return self.reg[name]
        if address >= RESERVED_START:
            raise NativeExecutionError("unimplemented-register-or-MMIO", address)
        if address in self._alias_words:
            artifact = self._alias_words[address]
            if artifact not in self._constants.words:
                raise NativeExecutionError("missing-constant", address)
            return self._constants.words[artifact]
        if not self._ram_mask[address]:
            raise NativeExecutionError("undeclared-data", address)
        if address not in self._ram:
            raise NativeExecutionError("uninitialized-data", address)
        return self._ram[address]

    def write(self, address, value):
        _uint(address, DATA_WORDS, "data address")
        if type(value) is not int:
            raise ValueError("data write must be an integer")
        if self._fault is not None:
            raise NativeExecutionError("terminal-fault", self.pc, "program")
        if address in REGISTER_ALIASES:
            name = REGISTER_ALIASES[address]
            self.reg[name] = value & (255 if address == 0xffe2 else 65535)
            self._unknown_registers.discard(name)
        elif address >= RESERVED_START:
            raise NativeExecutionError("unimplemented-register-or-MMIO", address)
        elif address in self._alias_words:
            raise NativeExecutionError("write-to-constant-alias", address)
        elif not self._ram_mask[address]:
            raise NativeExecutionError("undeclared-data", address)
        else:
            if self._executing and address not in self._write_undo:
                self._write_undo[address] = self._ram.get(address)
            self._ram[address] = value & 65535
        if not self._executing:
            self._host_writes[address] = value & (255 if address == 0xffe2 else 65535)

    def _check_defined_inputs(self, item):
        registers, flags = set(), set()
        mnemonic = item.mnemonic
        if item.mode in (2, 3) and mnemonic not in ("enter", "enterl", "leave", "leavel", "bc2", "brxl"):
            registers.add("X" if item.mode == 2 else "Y")
        if mnemonic in ("enter", "enterl"):
            registers.update(("Y", "X", "XH"))
        elif mnemonic in ("leave", "leavel"):
            registers.add("Y")
        elif mnemonic == "bc2":
            registers.update(("AL", "AH", "X"))
        elif mnemonic == "bc":
            registers.update(("AL", "X", "Y"))
        elif mnemonic in ("add", "addc", "sub", "subc", "cmp", "and", "or", "xor", "nadd", "st"):
            if item.register in self.reg:
                registers.add(item.register)
            if item.register == "FLAGS":
                flags.update(self.flags)
            if mnemonic in ("addc", "subc"):
                flags.add("C")
        elif mnemonic in ("asl", "asr", "lsl", "lsr", "rol", "ror", "sdiv", "udiv"):
            # A left shift's low word does not depend on the old high word.
            # shift() retains the unknown high result/carry until overwritten.
            partial_left = (mnemonic in ("asl", "lsl") and "AH" in self._unknown_registers
                and "AL" not in self._unknown_registers and 1 <= self.operand(item) <= 16)
            registers.update(("AL",) if partial_left else ("AL", "AH"))
            if mnemonic in ("rol", "ror"):
                flags.add("C")
        elif mnemonic in ("smult", "umult"):
            registers.add("AL")
        elif mnemonic == "brxl":
            registers.add("X")
        elif mnemonic == "rts":
            registers.update(("X", "XH"))
        if item.flow in ("branch", "call", "indirect-branch", "indirect-call", "conditional", "indirect-conditional"):
            if item.mode == 2:
                registers.update(("X", "XH"))
            elif item.mode in (1, 3) and mnemonic != "brxl":
                registers.add("XH")
        flags.update({"beq": {"Z"}, "bne": {"Z"}, "bcc": {"C"}, "bcs": {"C"},
            "bpl": {"N"}, "bmi": {"N"}, "blt": {"S"}, "bcz": {"C", "Z"},
            "bgt": {"S", "Z"}, "bge": {"S"}, "ble": {"S", "Z"}}.get(mnemonic, ()))
        unknown = registers & self._unknown_registers
        if unknown:
            raise UnsupportedInstruction("instruction reads undefined BC2 register: " + ",".join(sorted(unknown)))
        unknown_flags = flags & self._unknown_flags
        if unknown_flags:
            raise UnsupportedInstruction("instruction reads undefined BC2 flags: " + ",".join(sorted(unknown_flags)))

    def _mark_defined_outputs(self, item):
        mnemonic = item.mnemonic
        if mnemonic == "rti":
            self._unknown_flags.clear()
        if mnemonic == "ld":
            if item.register == "FLAGS":
                self._unknown_flags.clear()
            elif item.register in self.reg:
                self._unknown_registers.discard(item.register)
        if mnemonic in ("add", "addc", "sub", "subc", "nadd", "and", "or", "xor"):
            self._unknown_registers.discard(item.register)
        if mnemonic in ("add", "addc", "sub", "subc", "nadd", "cmp"):
            self._unknown_flags.clear()
        elif mnemonic in ("and", "or", "xor", "tst"):
            self._unknown_flags.difference_update(("N", "Z"))
        elif mnemonic in ("ld", "st") and item.register in self.reg and (item.words[-1] >> 4) & 15:
            self._unknown_flags.difference_update(("N", "Z"))
        if mnemonic in ("smult", "umult", "sdiv", "udiv"):
            self._unknown_registers.difference_update(("AH", "AL"))
        if mnemonic == "bsr":
            self._unknown_registers.difference_update(("X", "XH"))
        if self._compiler_frame_contract and mnemonic in ("enterl", "leavel"):
            self._unknown_registers.discard("Y")
            if mnemonic == "leavel":
                self._unknown_registers.discard("XH")
            # Ordinary GCC lowering includes a defined ADD/SUB of Y.
            self._unknown_flags.clear()

    def shift(self, mnemonic, count):
        partial_left = (mnemonic in ("asl", "lsl") and "AH" in self._unknown_registers
            and "AL" not in self._unknown_registers and 1 <= count <= 16)
        super().shift(mnemonic, count)
        if partial_left:
            if count == 16:
                self._unknown_registers.discard("AH")
            self._unknown_flags.add("C")
        else:
            self._unknown_flags.discard("C")

    def _documented_copy(self, item):
        count, source, destination = self.reg["AL"], self.reg["X"], self.reg["Y"]
        _uint(count, DATA_WORDS, "BC count")
        _uint(source, DATA_WORDS, "BC source")
        _uint(destination, DATA_WORDS, "BC destination")
        if not 1 <= count <= 4096 or len(self._copy_events) >= 4096:
            raise UnsupportedInstruction("documented BC requires a positive bounded count and event budget")
        if (source + count > RESERVED_START or destination + count > RESERVED_START
                or source < destination + count and destination < source + count):
            raise UnsupportedInstruction("documented BC requires nonoverlapping nonwrapping ordinary spans")
        if not all(self._is_ram(destination + n) and destination + n not in self._alias_words for n in range(count)):
            raise UnsupportedInstruction("documented BC requires a complete writable RAM destination")
        if not all(self._is_ram(source + n) or source + n in self._alias_words for n in range(count)):
            raise UnsupportedInstruction("documented BC requires declared RAM or constant-alias sources, not MMIO")
        values = tuple(NativeXAPModel.read(self, source + n) for n in range(count))
        for offset, value in enumerate(values):
            self.write(destination + offset, value)
        self.reg.update(AL=0, X=source + count, Y=destination + count)
        self._unknown_registers.difference_update(("AL", "X", "Y"))
        self._copy_events.append({"contract": "DOCUMENTED_XAP2_BC", "word": item.start,
            "sourceWord": source, "destinationWord": destination, "words": count,
            "scope": "XAP2 C6086-M-004 v0.6 p87 positive nonoverlapping BC; hardware unverified"})
        self.pc, self.steps = item.next_address, self.steps + 1

    def _compiler_block_copy(self, item):
        count, source, destination = self.reg["AL"], self.reg["X"], self.reg["AH"]
        _uint(count, DATA_WORDS, "BC2 count")
        _uint(source, DATA_WORDS, "BC2 source")
        _uint(destination, DATA_WORDS, "BC2 destination")
        if not 1 <= count <= self._block_copy_contract.MAX_WORDS or len(self._copy_events) >= 4096:
            raise UnsupportedInstruction("BC2 compiler copy requires a positive bounded count and event budget")
        if not 0 <= source <= source + count <= RESERVED_START or not 0 <= destination <= destination + count <= RESERVED_START:
            raise UnsupportedInstruction("BC2 copy cannot wrap or enter registers/MMIO")
        if source < destination + count and destination < source + count:
            raise UnsupportedInstruction("overlapping BC2 compiler copy is not modeled")
        ordinary_destination = all(self._is_ram(destination + offset)
            and destination + offset not in self._alias_words for offset in range(count))
        page_destination = (not ordinary_destination
            and self._compiler_bc2_page_destination(item, count, source, destination))
        if not ordinary_destination and not page_destination:
            raise UnsupportedInstruction("BC2 destination needs a complete writable declared RAM span")
        values = [self.read(source + offset) for offset in range(count)]
        for offset, value in enumerate(values):
            self.write(destination + offset, value)
        self.reg["AL"] = 0
        self._unknown_registers.update(("AH", "X"))
        self._unknown_flags.update(self.flags)
        event = {"word": item.start, "sourceWord": source, "destinationWord": destination,
            "words": count, "scope": "original compiler data-effect contract, not verified enhanced hardware semantics"}
        if page_destination:
            event["destinationStorage"] = "explicit-reference-page-MMU"
        self._copy_events.append(event)
        self.pc, self.steps = item.next_address, self.steps + 1

    def _compiler_bc2_page_destination(self, item, count, source, destination):
        return False

    def step(self):
        if self._fault is not None:
            raise NativeExecutionError("terminal-fault", self.pc, "program")
        if self.steps >= self.max_steps:
            raise NativeExecutionError("step-budget", self.pc, "program")
        original_pc, original_steps = self.pc, self.steps
        original_reg, original_flags, original_control = dict(self.reg), dict(self.flags), self.flag_control
        original_unknown = (set(self._unknown_registers), set(self._unknown_flags), len(self._copy_events))
        self._write_undo = {}
        try:
            # Retain the absolute PC for validation and execution. Dynamic
            # instruction words must still be decoded against their live map.
            _uint(self.pc, PROGRAM_WORDS, "PC")
            if self._dynamic_code_word(self.pc) is not None:
                item = decode(self.words, self.pc)
            else:
                item = self._decode_static(self.pc)
            if item.unsigned and item.mnemonic not in ("umult", "udiv", "lsl", "lsr"):
                raise UnsupportedInstruction("unverified unsigned modifier on native instruction")
            # BC/BC2 can leave inputs undefined. Most instructions execute
            # with a fully defined register file and need no dependency sets.
            if self._unknown_registers or self._unknown_flags:
                self._check_defined_inputs(item)
            self._executing = True
            if item.mnemonic == "bc2" and self._block_copy_contract is not None:
                self._compiler_block_copy(item)
            elif item.mnemonic == "bc" and self._documented_block_copy:
                self._documented_copy(item)
            elif self._compiler_frame_contract and item.mnemonic in ("enter", "enterl", "leave", "leavel"):
                # This exact instruction has already been decoded against the
                # current code map. Keep the checked GCC frame expansion.
                CompilerFrameVM._execute_frame(self, item)
                if self._unknown_registers or self._unknown_flags:
                    self._mark_defined_outputs(item)
            else:
                self._execute_decoded(item)
                if self._unknown_registers or self._unknown_flags:
                    self._mark_defined_outputs(item)
            self.pc &= PROGRAM_WORDS - 1
        except ValueError as error:
            for address, previous in self._write_undo.items():
                if previous is None:
                    self._ram.pop(address, None)
                else:
                    self._ram[address] = previous
            self.pc, self.steps = original_pc, original_steps
            self.reg.clear()
            self.reg.update(original_reg)
            self.flags.clear()
            self.flags.update(original_flags)
            self.flag_control = original_control
            self._unknown_registers, self._unknown_flags = original_unknown[:2]
            del self._copy_events[original_unknown[2]:]
            self._fault = {"kind": getattr(error, "kind", "unsupported-instruction-or-decode"),
                "message": str(error), "pcWord": self.pc,
                "address": getattr(error, "address", None), "space": getattr(error, "space", None)}
            self._stop = {"kind": "fault"}
            raise
        finally:
            self._executing = False
        # The decoded instruction is frozen. Serialize only when a report is requested.
        self._last_instruction = item
        self._stop = {"kind": "stepped"}
        return item

    def run(self, *, stop_pc=None, max_steps=1000):
        if stop_pc is not None:
            _uint(stop_pc, PROGRAM_WORDS, "stop PC")
        _uint(max_steps, MAX_STEPS + 1, "run budget")
        start = self.steps
        while self._fault is None:
            if self.pc == stop_pc:
                self._stop = {"kind": "stop-address", "pcWord": stop_pc}
                break
            if self.steps >= self.max_steps:
                self._stop = {"kind": "step-budget"}
                break
            if self.steps - start >= max_steps:
                self._stop = {"kind": "run-budget"}
                break
            try:
                self.step()
            except ValueError:
                break
        return self.snapshot()

    def snapshot(self):
        from copy import deepcopy
        return deepcopy({"kind": "BOUNDED_NATIVE_XAP_EXECUTION", "schema": 1,
            "pcWord": self.pc, "modeledInstructions": self.steps, "stepBudget": self.max_steps,
            "registers": {name: None if name in self._unknown_registers else value for name, value in self.reg.items()},
            "flags": {name: None if name in self._unknown_flags else value for name, value in self.flags.items()},
            "unknownRegisters": sorted(self._unknown_registers), "unknownFlags": sorted(self._unknown_flags),
            "blockCopyContract": None if self._block_copy_contract is None else self._block_copy_contract.to_report(),
            "compilerCopyEvents": [row for row in self._copy_events if row.get("contract") != "DOCUMENTED_XAP2_BC"],
            "documentedBlockCopyEnabled": self._documented_block_copy,
            "documentedCopyEvents": [row for row in self._copy_events if row.get("contract") == "DOCUMENTED_XAP2_BC"],
            "flagControl": self.flag_control,
            "ramWords": self._ram, "fixture": self._fixture,
            "hostWriteFixtures": {"provenance": self._provenance, "words": self._host_writes},
            "code": self._code_report, "codeOverlay": self._code_overlay_report,
            "constants": self._constant_report,
            "constantAliases": [asdict(alias) for alias in self._aliases],
            "constantMappingVerified": False, "stop": self._stop, "fault": self._fault,
            "lastInstruction": None if self._last_instruction is None else asdict(self._last_instruction),
            "canResume": self._fault is None and self.steps < self.max_steps,
            "compilerFrameContract": CompilerFrameVM.FRAME_CONTRACT if self._compiler_frame_contract else None,
            "framesLowered": getattr(self, "frames_lowered", 0),
            "nativeOpcodeABIVerified": False, "fullCompatibilityVerified": False,
            "completeBoot": False, "hardwareAccess": False, "hleServices": False,
            "scope": "Supplied native slices under explicit fixtures; base ISA model, not native hardware/boot verification"})
