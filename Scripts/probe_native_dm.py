"""Pinned native DM registration evidence; no radio or controller completions.

Code coordinates follow the paired XPV packaging rules. Table lookup uses the
explicit +0x4000 artifact convention, not a verified live CPU/MMU mapping.
"""
import argparse
from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import MappingProxyType

from inspect_native_stack import MAX_WORDS, NativeTable, SDK199_CODE_HASH, SDK199_DATA_HASH, parse_table
from native_xap_execution import ConstantAlias, NativeExecutionError, NativeXAPModel
from recover_vm_boot_contracts import read_regular


RETURN_FIXTURE = 0x7fffff
PAYLOAD_FIXTURE = 0x2000
STACK_RANGE = (0x6800, 0x7000)
CODE_WORD_MAP_HASH = "a13f205d266893fcdc71fefe2e782ef86ded9b43453878bb315ef103e65f0ef7"
DATA_WORD_MAP_HASH = "612b572ca2460c9367e355d4143da4b47fc88ed7a807784d1249c9910cc9622a"


SCOPES = {
    "dmSendWrapper": (0x4f467, 0x4f46e),
    "primitiveConversion": (0x4e248, 0x4e297),
    "nativeDMDispatch": (0x326d4, 0x326fd),
    "registrationHandler": (0x327d4, 0x327f4),
    "initialQueryGate": (0x330d0, 0x3310f),
    "confirmationProducer": (0x32642, 0x32653),
    "confirmationDestination": (0x323b8, 0x323c1),
}


def reference_tables(code_raw, data_raw):
    for raw, expected in ((code_raw, SDK199_CODE_HASH), (data_raw, SDK199_DATA_HASH)):
        if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("native DM probe requires pinned original SDK19.9 Gordon artifacts")
    code = parse_table(code_raw, "code", load_base=0x10000)
    data = parse_table(data_raw, "constant")
    return (replace(code, words=MappingProxyType(code.words)),
            replace(data, words=MappingProxyType(data.words)))


def _word_map_digest(table):
    if not isinstance(table, NativeTable) or not isinstance(table.words, Mapping) or not 0 < len(table.words) <= MAX_WORDS:
        raise ValueError("requires a bounded native word map")
    limit = (1 << 24) if table.kind == "code" else (1 << 16)
    for address, word in table.words.items():
        if type(address) is not int or not 0 <= address < limit or type(word) is not int or not 0 <= word <= 65535:
            raise ValueError("native map contains invalid address/word values")
    digest = hashlib.sha256()
    for address, word in sorted(table.words.items()):
        digest.update(address.to_bytes(4, "big") + word.to_bytes(2, "big"))
    return digest.hexdigest()


def _validated_contract(code, data):
    if (not isinstance(code, NativeTable) or not isinstance(data, NativeTable)
            or code.sha256 != SDK199_CODE_HASH or data.sha256 != SDK199_DATA_HASH
            or code.kind != "code" or data.kind != "constant" or code.load_base != 0x10000 or data.load_base != 0):
        raise ValueError("native DM contract requires the pinned original code/data coordinates")
    # Validate and execute the same detached maps, even for caller-created tables.
    code = replace(code, words=MappingProxyType(dict(code.words)))
    data = replace(data, words=MappingProxyType(dict(data.words)))
    if (_word_map_digest(code) != CODE_WORD_MAP_HASH or _word_map_digest(data) != DATA_WORD_MAP_HASH):
        raise ValueError("decoded native word map differs from the pinned original artifacts")

    def require(address, mnemonic, register, mode, operand, target=None):
        item = code.instruction(address)
        if (item.mnemonic, item.register, item.mode, item.operand, item.target) != (
                mnemonic, register, mode, operand, target):
            raise ValueError("pinned native DM instruction mismatch")

    wrapper = 0x5213 + 2 * 118
    if (data.read(wrapper), data.read(wrapper + 1)) != (0x0204, 0xf467):
        raise ValueError("native DM assisted table entry changed")
    if (data.read(0x5476), data.read(0x5477)) != (3, 0x27d4):
        raise ValueError("native DM registration handler table changed")
    require(0x4f469, "ld", "AL", 0, 4)
    require(0x4f46a, "bsr", None, 0, -126120, 0x307c4)
    require(0x4e258, "cmp", "AL", 0, 0x300)
    require(0x4e25a, "beq", None, 0, 0x3a, 0x4e294)
    require(0x4e294, "ld", "AL", 0, 0x10)
    require(0x4e295, "st", "AL", 2, 1)
    require(0x326d8, "and", "AH", 0, -64)
    require(0x326d9, "cmp", "AH", 0, 0x300)
    require(0x326e3, "and", "AL", 0, 0x3f)
    require(0x326e6, "ld", "AL", 2, 0x1477)
    require(0x326e9, "ld", "AL", 2, 0x1476)
    require(0x327d6, "ld", "AL", 2, 1)
    require(0x327d7, "st", "AL", 1, -8814)
    require(0x327e1, "or", "AL", 0, 2)
    require(0x327e2, "st", "AL", 1, -5898)
    require(0x327e4, "bsr", None, 0, 0x8eb, 0x330d0)
    require(0x327ea, "and", "AL", 0, 0x40f)
    require(0x327ee, "cmp", "AL", 0, 0x40f)
    require(0x327f1, "bsr", None, 0, -432, 0x32642)
    require(0x32648, "ld", "AH", 0, 0x340)
    require(0x3264b, "ld", "AH", 0, 0x400)
    require(0x3264e, "ld", "AH", 0, 0)
    require(0x323bb, "ld", "AL", 1, -8814)

    slices = {}
    for label, (start, end) in SCOPES.items():
        pc, rows = start, []
        while pc < end:
            item = code.instruction(pc)
            if item.next_address > end:
                raise ValueError("native DM scope splits an instruction")
            rows.append({"word": pc, "rawWords": list(item.words), "mnemonic": item.mnemonic,
                "register": item.register, "mode": item.mode, "operand": item.operand,
                "targetWord": item.target})
            pc = item.next_address
        slices[label] = rows
    return code, data, {
        "kind": "PINNED_NATIVE_DM_REGISTRATION_CONTRACT", "schema": 1,
        "codeSHA256": code.sha256, "dataSHA256": data.sha256,
        "codeWordMapSHA256": CODE_WORD_MAP_HASH, "dataWordMapSHA256": DATA_WORD_MAP_HASH,
        "wordMapsVerifiedAgainstPinnedArtifacts": True,
        "assistedSelector": 118, "nativeWrapperWord": 0x4f467,
        "handlerCodeWord": 0x327d4,
        "handlerTable": {"logicalWord": 0x1476, "artifactWord": 0x5476,
            "cpuMappingVerified": False},
        "convertedProtocolHandle": 0x10, "registeredHandleDataWord": 0xdd92,
        "initializationStateDataWord": 0xe8f6, "registrationStateBit": 2,
        "confirmationRequiredStateMask": 0x40f,
        "confirmationProducerWord": 0x32642, "confirmationPrimitiveType": 0x340,
        "confirmationVersionWord": 0x400, "confirmationPatchWord": 0,
        "initialQueryOpcodes": [0x1003, 0x1001, 0x1005],
        "staticInstructionSlices": slices,
        "nativeInstructionsExecuted": False, "nativeResetExecuted": False,
        "nativeControllerBootProven": False, "v147CompatibilityVerified": False,
        "hardwareAccess": False, "confirmationGenerated": False,
        "scope": "Original native code/table correspondence; no handler call, allocation, event or success response inferred",
    }


def registration_contract(code, data):
    return _validated_contract(code, data)[2]


class _DMSlice(NativeXAPModel):
    """Four explicit compiler scratch-storage words, not general MMIO support."""
    def __init__(self, *args, **options):
        self.scratch, self.payload_reads, self.instruction_words = {}, [], []
        super().__init__(*args, **options)

    def step(self):
        self.instruction_words.append(self.pc)
        return super().step()

    def read(self, address):
        if type(address) is int and 0xfff8 <= address <= 0xfffb:
            if address not in self.scratch:
                raise NativeExecutionError("uninitialized-scratch-fixture", address)
            return self.scratch[address]
        value = super().read(address)
        if self._executing and PAYLOAD_FIXTURE <= address < PAYLOAD_FIXTURE + 3:
            self.payload_reads.append(address - PAYLOAD_FIXTURE)
        return value

    def write(self, address, value):
        if type(address) is int and 0xfff8 <= address <= 0xfffb:
            if self._fault is not None or type(value) is not int:
                raise ValueError("invalid or terminal scratch write")
            self.scratch[address] = value & 65535
            return
        super().write(address, value)


def _model(code, *, entry, ram, registers=None, constants=None, aliases=(), extra_ranges=(), block_copy_contract=None):
    return _DMSlice(code, entry=entry,
        fixture_provenance="Explicit native DM slice RAM/register/compiler-scratch fixtures; not native reset state",
        ram_ranges=(STACK_RANGE, (PAYLOAD_FIXTURE, PAYLOAD_FIXTURE + 3),
            (0xdd92, 0xdd93), (0xe8f6, 0xe8f7), *extra_ranges),
        ram=ram, registers={"AL": PAYLOAD_FIXTURE, "X": 0xffff, "XH": 0x7f, **(registers or {})},
        constants=constants, constant_aliases=aliases, compiler_frame_contract=True, max_steps=512,
        block_copy_contract=block_copy_contract)


def _run(model, stops):
    while model.steps < model.max_steps and model.pc not in stops:
        model.step()
    if model.pc not in stops:
        raise ValueError("native DM slice did not reach a declared boundary within its budget")
    return model.snapshot()


def _scope():
    return {"nativeInstructionSliceModeled": True, "nativeEnhancedOpcodeABIVerified": False,
        "scratchFixtureWords": [0xfff8, 0xfff9, 0xfffa, 0xfffb],
        "scratchHardwareSemanticsVerified": False,
        "nativeResetExecuted": False, "controllerBootProven": False,
        "v147CompatibilityVerified": False, "controllerEventsInjected": 0,
        "hardwareAccess": False}


def probe_conversion(code, data, *, reserved_flags=None):
    code, data, _ = _validated_contract(code, data)
    if reserved_flags is not None and (type(reserved_flags) is not int or not 0 <= reserved_flags <= 65535):
        raise ValueError("reserved flags fixture must be uint16 or absent")
    ram = {PAYLOAD_FIXTURE: 0x300, PAYLOAD_FIXTURE + 1: 0}
    if reserved_flags is not None:
        ram[PAYLOAD_FIXTURE + 2] = reserved_flags
    model = _model(code, entry=0x4e248, ram=ram)
    execution = _run(model, {RETURN_FIXTURE})
    return {**_scope(), "kind": "NATIVE_DM_PRIMITIVE_CONVERSION_SLICE",
        "nativeEntryWord": 0x4e248, "execution": execution,
        "resultProtocolHandle": model.read(PAYLOAD_FIXTURE + 1),
        "reservedFlagsFixture": reserved_flags, "reservedFlagsRead": 2 in model.payload_reads,
        "reservedFlagsAfter": model.memory.get(PAYLOAD_FIXTURE + 2),
        "primitiveQueued": False, "confirmationGenerated": False}


def probe_dispatch(code, data):
    code, data, _ = _validated_contract(code, data)
    model = _model(code, entry=0x326d4,
        ram={0x6f02: PAYLOAD_FIXTURE, PAYLOAD_FIXTURE: 0x300}, registers={"Y": 0x6f00},
        constants=data, aliases=(ConstantAlias(0x5476, 0x1476, 2,
            "Explicit original-tool-corresponding +0x4000 table-pointer fixture; not verified CPU window"),))
    execution = _run(model, {0x327d4})
    return {**_scope(), "kind": "NATIVE_DM_HANDLER_DISPATCH_SLICE", "execution": execution,
        "postDequeueFrameFixture": True, "resolvedHandlerCodeWord": model.pc,
        "primitivePointerArgument": model.reg["AL"], "handlerExecuted": False,
        "confirmationGenerated": False}


def probe_registration(code, data, *, initial_state, reserved_flags=None, protocol_handle=0x10):
    code, data, _ = _validated_contract(code, data)
    for value in (initial_state, protocol_handle):
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError("native state/protocol handle fixtures must be uint16")
    if reserved_flags is not None and (type(reserved_flags) is not int or not 0 <= reserved_flags <= 65535):
        raise ValueError("reserved flags fixture must be uint16 or absent")
    ram = {PAYLOAD_FIXTURE: 0x300, PAYLOAD_FIXTURE + 1: protocol_handle, 0xe8f6: initial_state}
    if reserved_flags is not None:
        ram[PAYLOAD_FIXTURE + 2] = reserved_flags
    model = _model(code, entry=0x327d4, ram=ram)
    execution = _run(model, {RETURN_FIXTURE, 0x14aad, 0x14a90})
    if model.pc == 0x14aad:
        caller = model.frame_entry_words[-1]
        boundary = "confirmation-allocation-required" if caller == 0x32642 else "initial-HCI-query-allocation-required"
    elif model.pc == 0x14a90:
        boundary = "native-panic-required"
    else:
        boundary = "returned-without-confirmation"
    return {**_scope(), "kind": "NATIVE_DM_REGISTRATION_HANDLER_SLICE",
        "initialStateFixture": initial_state, "protocolHandleFixture": protocol_handle,
        "reservedFlagsFixture": reserved_flags, "reservedFlagsRead": 2 in model.payload_reads,
        "registeredProtocolHandle": model.memory.get(0xdd92),
        "stateAfter": model.read(0xe8f6), "boundary": boundary,
        "nextNativeCodeWord": model.pc, "allocationSizeArgument": model.reg["AL"] if model.pc == 0x14aad else None,
        "confirmationGenerated": False, "execution": execution}


def probe_confirmation_buffer(code, data):
    code, data, _ = _validated_contract(code, data)
    buffer = 0x2100
    # This starts AFTER allocation with a declared four-word caller buffer;
    # no native allocator result, controller boot state or service return is supplied.
    model = _model(code, entry=0x32647, ram={0xdd92: 0x10}, registers={"AL": buffer},
        extra_ranges=((buffer, buffer + 4),))
    execution = _run(model, {0x1a086, 0x14a90})
    if model.pc != 0x1a086:
        raise ValueError("native confirmation fixture did not reach its queue boundary")
    return {**_scope(), "kind": "NATIVE_DM_CONFIRMATION_BUFFER_FIXTURE", "execution": execution,
        "postAllocationBufferFixture": True, "initializationGateExecuted": False,
        "bufferWordsWrittenByNativeInstructions": [model.read(buffer + offset) for offset in range(4)],
        "queueBoundary": {"nextNativeCodeWord": model.pc, "destination": model.reg["AL"],
            "messageID": model.reg["AH"], "payload": model.read(model.reg["Y"])},
        "nativeAllocatorExecuted": False, "nativeQueueExecuted": False,
        "controllerConfirmationDelivered": False, "confirmationGenerated": False}


def probe_vm_stack_conversion(code, data, *, logical_pointer, payload_words, native_pool_fixture=False,
                              pool_available=True, block_copy_contract=None):
    """Execute native pointer/size conversion, stopping before allocation/copy.

    Native base0x9000 and limit0x400 are explicit fixtures. The logical pointer
    may come from the opt-in VM stack profile; no physical mapping is captured.
    Optional pool state executes the original allocator and stops before BC2.
    """
    code, data, _ = _validated_contract(code, data)
    if type(native_pool_fixture) is not bool or type(pool_available) is not bool:
        raise ValueError("native pool fixture options must be explicit booleans")
    if block_copy_contract is not None and not native_pool_fixture:
        raise ValueError("compiler copy execution requires explicit native pool state")
    if type(logical_pointer) is not int or not 1 <= logical_pointer <= 65535:
        raise ValueError("logical stack pointer fixture must be uint16 and nonnull")
    if (type(payload_words) is not tuple or not 1 <= len(payload_words) < 20
            or any(type(word) is not int or not 0 <= word <= 65535 for word in payload_words)):
        raise ValueError("requires an immutable 1..19-word stack payload fixture")
    native_base, limit = 0x9000, 0x400
    ram = {0xe18c: limit, 0xe190: native_base}
    extra_ranges = ((native_base, native_base + limit), (0xe18c, 0xe18d), (0xe190, 0xe191))
    if native_pool_fixture:
        # One explicit four-word native pool, not a manufactured allocator result.
        descriptor = (4, 1, 0xa003, 0xa000 if pool_available else 0, 0, 0, 0)
        ram.update({0x3b: 3, 0xe17b: 1, 0xe17c: 0xa000, 0xe17d: 0xa100,
                    0xe17e: 0, 0xe17f: 0, 0xe180: 0, 0xa000: 0})
        ram.update({0xa100 + offset: word for offset, word in enumerate(descriptor)})
        extra_ranges += ((0x3b, 0x3c), (0xe17b, 0xe181), (0xa000, 0xa004), (0xa100, 0xa107))
    native_source = native_base + logical_pointer - 0x100
    if 0x101 <= logical_pointer <= 0x4ff:
        ram[native_source - 1] = len(payload_words)
        for offset, value in enumerate(payload_words):
            if native_source + offset < native_base + limit:
                ram[native_source + offset] = value
    model = _model(code, entry=0x1563e, ram=ram, registers={"AL": logical_pointer},
        extra_ranges=extra_ranges, block_copy_contract=block_copy_contract)
    stop = RETURN_FIXTURE if block_copy_contract is not None else 0x1be4e if native_pool_fixture else 0x1be43
    execution = _run(model, {stop, 0x155bb})
    accepted = model.pc != 0x155bb
    copied = bool(execution["compilerCopyEvents"])
    source = native_source if copied else model.reg["X"] if native_pool_fixture else model.reg["AL"]
    count = len(payload_words) if copied else model.reg["AL"] if native_pool_fixture else model.reg["AH"]
    destination = model.reg["AL"] if copied else model.reg["AH"] if accepted and native_pool_fixture else None
    return {**_scope(), "kind": "VM_LOGICAL_STACK_TO_NATIVE_COPY_BOUNDARY",
        "logicalPointerFixture": logical_pointer, "payloadWordCount": len(payload_words),
        "nativeStackBaseFixture": native_base, "stackLimitFixture": limit,
        "acceptedByStackConverterOnly": accepted,
        "nativeSourceArgument": source if accepted else None,
        "nativeWordCountArgument": count if accepted else None,
        "nativeDestinationArgument": destination,
        "copiedPayloadWords": [model.read(destination + offset) for offset in range(count)] if copied else None,
        "nextNativeCodeWord": model.pc, "nativeAllocatorExecuted": 0x1474b in model.instruction_words,
        "nativePoolFixture": None if not native_pool_fixture else {
            "basis": "Synthetic one-block/four-word pool and critical-section-control storage; not captured native pool state",
            "physicalPoolLayoutVerified": False, "availableAtStart": pool_available,
            "freeListHeadAfter": model.read(0xa103), "inUseAfter": model.read(0xa104),
            "highWaterAfter": model.read(0xa105), "allocationFailuresAfter": model.read(0xa106),
            "controlWordAfter": model.read(0x3b)},
        "payloadCopied": copied, "primitiveQueued": False, "confirmationGenerated": False,
        "execution": execution}


def build_report(code_raw, data_raw, *, instruction_fixtures=False):
    if type(instruction_fixtures) is not bool:
        raise ValueError("instruction fixtures option must be boolean")
    code, data = reference_tables(code_raw, data_raw)
    report = {"kind": "NATIVE_DM_REGISTRATION_DIAGNOSTIC", "schema": 1,
        "contract": registration_contract(code, data), "hardwareAccess": False,
        "firmwareModified": False, "completeBoot": False, "peripheralReady": False,
        "instructionFixturesEnabled": instruction_fixtures,
        "controllerEventsInjected": 0, "confirmationDeliveredToVM": False}
    if instruction_fixtures:
        report["instructionFixtures"] = {
            "conversionWithUnassignedFlags": probe_conversion(code, data),
            "handlerDispatch": probe_dispatch(code, data),
            "registrationGateCases": [probe_registration(code, data, initial_state=state)
                for state in (0, 1, 0xf, 0x40d)],
            "postAllocationConfirmationBuffer": probe_confirmation_buffer(code, data),
            "logicalStackNativePoolCopyBoundary": probe_vm_stack_conversion(code, data,
                logical_pointer=0x4e7, payload_words=(0x300, 0, 0x400), native_pool_fixture=True),
            "exhaustedNativePool": probe_vm_stack_conversion(code, data, logical_pointer=0x4e7,
                payload_words=(0x300, 0, 0x400), native_pool_fixture=True, pool_available=False),
        }
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_code", type=Path)
    parser.add_argument("native_data", type=Path)
    parser.add_argument("new_report", type=Path)
    parser.add_argument("--instruction-fixtures", action="store_true",
        help="execute bounded original slices under declared RAM/pool fixtures; NOT a controller boot")
    parser.add_argument("--compiler-frame-contract", action="store_true",
        help="explicitly opt into compiler lowering, not verified native enhanced opcode semantics")
    args = parser.parse_args(argv)
    if args.instruction_fixtures != args.compiler_frame_contract:
        parser.error("instruction fixtures and compiler frame contract must be explicitly enabled together")
    if args.new_report.exists() or args.new_report.is_symlink():
        parser.error("report path must be new")
    report = build_report(read_regular(args.native_code, 16 << 20), read_regular(args.native_data, 16 << 20),
        instruction_fixtures=args.instruction_fixtures)
    with args.new_report.open("x", encoding="ascii") as output:
        output.write(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.new_report), "instructionFixtures": args.instruction_fixtures,
        "completeBoot": False, "peripheralReady": False}))
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"error: {error}")
        raise SystemExit(2)
