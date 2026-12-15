"""Bounded stock-VM boot prerequisites, not a BlueCore runtime or UI simulator."""
import argparse
from collections import Counter, deque
import hashlib
import heapq
import json
import os
from pathlib import Path
import stat

from recover_rom_services import find_wrappers, verify_hub
from vm_isa_model import UnsupportedInstruction, VMModel
from xap2_trace import VM_HASH, decode, load_vm

MAX_VM_BYTES = 600000
MAX_STEPS = 100000
MAX_STATIC_INSTRUCTIONS = 30000
ROM_ENTRY = 0x289
ROM_BRANCH = 0x28d
GLOBAL_BASE = 0x500
REGISTER_ALIASES = {0xffe0, 0xffe1, 0xffe2, 0xffe3, 0xffe4}
FRAME_OPS = {"enter", "enterl", "leave", "leavel"}
# Selected families not fully modeled, not a replacement ISA implementation.
UNMODELED_FAMILIES = {"and", "or", "xor", "nadd", "smult", "umult", "sdiv", "udiv",
                      "asl", "asr", "lsl", "lsr", "rol", "ror", "blt", "bgt", "bge", "ble"} - VMModel.DOCUMENTED_ADDITIONS
STARTUP_ROOTS = {
    "startupProducer": 0x162b0,
    "startupRequest": 0x162a9,
    "startupSchedule": 0x166b8,
    "startupResponseProducer": 0x2b140,
    "serviceRequestBody": 0x2b11a,
    "serviceCompletionBody": 0x2b172,
    "serviceInitialization": 0x29097,
    "messageCallbackLoop": 0x3d8d3,
}


def bounded_integer(value, maximum, name):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer from 1 to {maximum}")


def read_regular_vm(path):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("VM input must be a regular, non-symlink file")
    # Recheck the opened file; never deliberately open a non-regular input.
    # O_NONBLOCK also prevents a raced FIFO from hanging before fstat.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("VM input must be a regular, non-symlink file")
        if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("VM input changed while opening")
        if info.st_size > MAX_VM_BYTES:
            raise ValueError("VM input exceeds the offline size budget")
        data = source.read(MAX_VM_BYTES + 1)
    if len(data) > MAX_VM_BYTES:
        raise ValueError("VM input exceeds the offline size budget")
    return data


def pinned_sections(data):
    if len(data) > MAX_VM_BYTES or hashlib.sha256(data).hexdigest() != VM_HASH:
        raise ValueError("requires pinned normalized v147 VM image")
    words, entry = load_vm(data)
    offset = 48 + 2 * len(words)
    constants = [int.from_bytes(data[i:i + 2], "big") for i in range(offset, len(data), 2)]
    return words, entry, constants


def describe(item):
    return {
        "word": item.start, "opcodeWord": item.opcode_address,
        "nextWord": item.next_address, "fileByteOffset": 48 + 2 * item.start,
        "rawWords": list(item.words),
        "rawBytesBE": b"".join(word.to_bytes(2, "big") for word in item.words).hex(),
        "mnemonic": item.mnemonic, "register": item.register, "mode": item.mode,
        "operand": item.operand, "flow": item.flow, "targetWord": item.target,
        "unsigned": item.unsigned,
    }


def wrapper_info(row):
    result = {key: row[key] for key in (
        "entryWord", "selector", "selectorWord", "branchWord", "rawWords",
        "normalizedFileByteOffset", "hubWord", "apiName",
    )}
    result["rawBytesBE"] = b"".join(word.to_bytes(2, "big") for word in row["rawWords"]).hex()
    return result


def run_probe(words, constants, entry, max_steps=12000, globals_count=0x3f7, wrappers=(), *, model_factory=VMModel):
    """Start a fresh, unchanged VMModel and stop at its first execution barrier."""
    bounded_integer(max_steps, MAX_STEPS, "step budget")
    if type(globals_count) is not int or not 0 <= globals_count <= 65536 - GLOBAL_BASE:
        raise ValueError("invalid globals range")
    model = model_factory(words, constants)
    model.pc = entry
    before_memory = model.memory.copy()
    before_registers = model.reg.copy()
    tail, writes, transfers = deque(maxlen=32), {}, Counter()
    rom_edges = []
    selector_load = None
    wrappers_by_entry = {row["entryWord"]: row for row in wrappers}
    independent_frame_root = False
    if 0 <= entry < len(words):
        try:
            independent_frame_root = decode(words, entry).mnemonic in FRAME_OPS
        except ValueError:
            pass  # The normal decode barrier below retains malformed input evidence.
    while True:
        pc = model.pc
        if not 0 <= pc < len(words):
            barrier = {"kind": "outside-code", "word": pc, "reason": "PC outside declared VM code"}
            break
        if pc in (ROM_ENTRY, ROM_BRANCH):
            barrier = {"kind": "unmodeled-rom", "word": pc,
                       "selector": model.reg["X"] if pc == ROM_ENTRY and selector_load is not None else None,
                       "selectorLoadWord": selector_load if pc == ROM_ENTRY else None,
                       "selectorEvidence": "executed immediate X load, unchanged through trampoline entry"
                       if pc == ROM_ENTRY and selector_load is not None else None,
                       "highDataAddress": 0xfffc, "targetDataAddress": 0xfffd,
                       "reason": "ROM boundary reached; no trampoline or ROM body executed"}
            try:
                barrier["instruction"] = describe(decode(words, pc))
            except ValueError as error:
                barrier.update(decodeError=str(error), rawWords=list(words[pc:pc + 4]))
            break
        if model.steps >= max_steps:
            barrier = {"kind": "step-limit", "word": pc, "reason": "bounded instruction budget exhausted"}
            break
        try:
            item = decode(words, pc)
        except ValueError as error:
            barrier = {"kind": "decode-error", "word": pc, "rawWords": list(words[pc:pc + 4]),
                       "fileByteOffset": 48 + 2 * pc, "reason": str(error)}
            break
        store_address = None
        old_x = model.reg["X"]
        if item.mnemonic == "st" and (item.register in model.reg or item.register == "FLAGS") and item.mode in (1, 2, 3):
            store_address = model.address(item)
            # Observation must not become a guest read of uninitialized RAM.
            old_value = VMModel.read(model, store_address)
        try:
            model.step()
        except (UnsupportedInstruction, ValueError) as error:
            barrier = {"kind": "unsupported-frame" if item.mnemonic in FRAME_OPS else
                       "uninitialized-data" if hasattr(error, "data_address") else
                       "unsupported-instruction" if isinstance(error, UnsupportedInstruction) else "model-error",
                       "word": pc, "instruction": describe(item), "reason": str(error)}
            if hasattr(error, "data_address"):
                barrier["dataWord"] = error.data_address
            if pc in wrappers_by_entry:
                barrier["staticWrapper"] = wrapper_info(wrappers_by_entry[pc])
                barrier["selectorEvidence"] = "canonical static wrapper, not an executed selector load"
            break
        tail.append(describe(item))
        if (model.reg["X"] != old_x or item.mnemonic == "bsr" or
                item.register == "X" and item.mnemonic not in ("st", "cmp") or store_address == 0xffe3):
            selector_load = None
        if item.mnemonic == "ld" and item.register == "X" and item.mode == 0:
            selector_load = pc
        if store_address is not None:
            if store_address not in writes:
                writes[store_address] = {"dataWord": store_address, "before": old_value,
                                        "firstStoreWord": pc, "stores": 0,
                                        "registerAlias": store_address in REGISTER_ALIASES}
            writes[store_address].update(after=model.read(store_address), lastStoreWord=pc)
            writes[store_address]["stores"] += 1
        if item.flow != "next":
            transfers[(pc, model.pc, item.mnemonic)] += 1
        if (independent_frame_root and item.mnemonic == "leavel"
                and hasattr(model, "frame_stack") and not model.frame_stack):
            barrier = {"kind": "independent-root-return", "word": model.pc,
                       "instruction": describe(item), "returnLinkInitializedByCaller": False,
                       "reason": "Fresh isolated function returned; no supplied caller context is executed"}
            break
        if model.pc in (ROM_ENTRY, ROM_BRANCH):
            rom_edges.append({"instruction": describe(item), "resolvedTargetWord": model.pc,
                              "selector": model.reg["X"] if model.pc == ROM_ENTRY and selector_load is not None else None,
                              "selectorLoadWord": selector_load if model.pc == ROM_ENTRY else None,
                              "executedROM": False})
    global_end = GLOBAL_BASE + globals_count
    written_globals = {address for address in writes if GLOBAL_BASE <= address < global_end}
    global_values = model.memory[GLOBAL_BASE:global_end]
    fully_written = bool(globals_count) and len(written_globals) == globals_count
    return {
        "entryWord": entry, "executedInstructions": model.steps, "stepBudget": max_steps,
        "initialization": "independent fresh VMModel; no inherited CRT, frame or runtime state",
        "initialRegisters": before_registers, "registers": model.reg.copy(), "flags": model.flags.copy(),
        "flagsWord": model.flags_word(),
        "firstBarrier": barrier, "lastExecutedInstructions": list(tail),
        "controlTransfers": [{"fromWord": a, "toWord": b, "mnemonic": m, "count": count}
                             for (a, b, m), count in sorted(transfers.items())],
        "romBoundaryTransfers": rom_edges,
        "dataWrites": [writes[key] for key in sorted(writes)],
        "changedMemoryWords": [{"dataWord": i, "before": old, "after": new}
                               for i, (old, new) in enumerate(zip(before_memory, model.memory)) if old != new],
        "globals": {"startWord": GLOBAL_BASE, "wordCount": globals_count,
                    "writtenWords": len(written_globals), "fullyWritten": fully_written,
                    "changedWords": sum(old != new for old, new in
                                        zip(before_memory[GLOBAL_BASE:global_end], global_values)),
                    "finalBE16SHA256": hashlib.sha256(b"".join(value.to_bytes(2, "big")
                                                              for value in global_values)).hexdigest()
                    if fully_written else None},
        "romBodiesExecuted": False, "frameInstructionsExecuted": bool(getattr(model, "frames_lowered", 0)),
        "compilerFrameLowering": None if not hasattr(model, "frames_lowered") else {
            "contract": model.FRAME_CONTRACT, "nativeEnhancedOpcodesVerified": False,
            "frameOperations": model.frames_lowered, "expandedInstructions": model.lowering_steps,
            "openFrames": len(model.frame_stack), "events": model.frame_events},
        "producedDrawCommands": False,
    }


def static_function(words, entry, instruction_budget):
    """Follow both branch arms and post-call fallthrough, never execute a frame/call."""
    bounded_integer(instruction_budget, MAX_STATIC_INSTRUCTIONS, "static instruction budget")
    pending, decoded, owners, boundaries, calls = [entry], {}, {}, [], []
    while pending:
        pc = heapq.heappop(pending)
        if pc in decoded:
            continue
        if len(decoded) >= instruction_budget:
            boundaries.append({"kind": "instruction-limit", "word": pc})
            break
        if not 0 <= pc < len(words):
            boundaries.append({"kind": "outside-code", "word": pc})
            continue
        if pc in owners:
            boundaries.append({"kind": "target-inside-instruction", "word": pc, "ownerWord": owners[pc]})
            continue
        try:
            item = decode(words, pc)
        except ValueError as error:
            boundaries.append({"kind": "decode-error", "word": pc, "reason": str(error)})
            continue
        if any(address in owners for address in range(pc, item.next_address)):
            boundaries.append({"kind": "overlapping-instruction", "word": pc})
            continue
        if pc != entry and item.mnemonic in ("enter", "enterl"):
            boundaries.append({"kind": "another-frame-entry", "word": pc})
            calls.append({"functionWord": entry, "siteWord": pc, "targetWord": pc,
                          "kind": "frame-boundary-dependency", "instruction": describe(item)})
            continue
        if pc in (ROM_ENTRY, ROM_BRANCH):
            boundaries.append({"kind": "rom-boundary", "word": pc, "instruction": describe(item)})
            continue
        decoded[pc] = item
        for address in range(pc, item.next_address):
            owners[address] = pc
        if item.flow == "call":
            calls.append({"functionWord": entry, "siteWord": pc, "targetWord": item.target,
                          "kind": "direct-call", "instruction": describe(item)})
        if item.flow in ("branch", "conditional"):
            heapq.heappush(pending, item.target)
        if item.flow in ("next", "call", "conditional", "indirect-call", "indirect-conditional"):
            heapq.heappush(pending, item.next_address)
        if item.flow.startswith("indirect-") or item.flow == "stop":
            boundaries.append({"kind": item.flow, "word": pc, "instruction": describe(item)})
    previous = {item.next_address: item for item in decoded.values()}
    for call in calls:
        context, cursor = [], call["siteWord"]
        for _ in range(6):
            item = previous.get(cursor)
            if item is None or item.flow != "next":
                break
            context.insert(0, describe(item))
            cursor = item.start
        call["precedingContiguousInstructions"] = context
    return {"entryWord": entry, "instructions": [describe(decoded[pc]) for pc in sorted(decoded)],
            "calls": calls, "boundaries": boundaries, "pendingWords": sorted(set(pending))}


def dependency_map(words, roots, wrappers=(), max_instructions=12000, max_functions=192, max_depth=6):
    bounded_integer(max_instructions, MAX_STATIC_INSTRUCTIONS, "static instruction budget")
    bounded_integer(max_functions, 512, "function budget")
    bounded_integer(max_depth, 16, "dependency depth")
    by_wrapper = {row["entryWord"]: row for row in wrappers}
    pending = deque((pc, 0) for pc in roots.values())
    functions, omitted, used = {}, [], 0
    while pending:
        pc, depth = pending.popleft()
        if pc in functions:
            continue
        if depth > max_depth or len(functions) >= max_functions or used >= max_instructions:
            omitted.append({"entryWord": pc, "depth": depth, "reason": "dependency budget"})
            continue
        if pc in by_wrapper:
            row = by_wrapper[pc]
            function = {"entryWord": pc, "wrapper": wrapper_info(row), "calls": [], "boundaries": [],
                        "instructions": [], "pendingWords": []}
        else:
            function = static_function(words, pc, max_instructions - used)
        functions[pc] = function
        used += len(function["instructions"])
        for call in function["calls"]:
            pending.append((call["targetWord"], depth + 1))
    paths, path_depth_limits = [], []
    for label, root in roots.items():
        seen, queue = set(), deque([(root, [])])
        while queue:
            pc, chain = queue.popleft()
            if pc in seen:
                continue
            seen.add(pc)
            function = functions.get(pc)
            if function is None:
                continue
            if "wrapper" in function:
                paths.append({"root": label, "rootWord": root, "calls": chain,
                              "wrapper": function["wrapper"], "executed": False})
            if len(chain) == max_depth and function["calls"]:
                path_depth_limits.append({"root": label, "functionWord": pc})
                continue
            for call in function["calls"]:
                queue.append((call["targetWord"], chain + [{key: call[key] for key in
                              ("functionWord", "siteWord", "targetWord", "kind")}]))
    return {
        "scope": "Static dependencies only: both conditional arms and post-call fallthrough; no feasibility or runtime claim",
        "roots": roots, "instructionsDecoded": used,
        "budgets": {"instructions": max_instructions, "functions": max_functions, "depth": max_depth},
        "functions": [functions[pc] for pc in sorted(functions)],
        "omittedDependencies": omitted, "romPaths": paths,
        "romPathDepthLimits": path_depth_limits,
        "complete": False, "frameLayoutVerified": False, "romBodiesPresent": False,
    }


def static_isa_gaps(graph):
    groups = {}
    for function in graph["functions"]:
        for item in function["instructions"]:
            if item["mnemonic"] in UNMODELED_FAMILIES:
                group = groups.setdefault(item["mnemonic"], {"mnemonic": item["mnemonic"],
                                                            "sites": 0, "examples": []})
                group["sites"] += 1
                if len(group["examples"]) < 8:
                    group["examples"].append(item)
    return {"scope": "Selected instruction families without complete VMModel support; static sites, not executed barriers or an exhaustive support audit",
            "families": [groups[name] for name in sorted(groups)],
            "startupProducerSites": [item for function in graph["functions"]
                                     if function["entryWord"] == STARTUP_ROOTS["startupProducer"]
                                     for item in function["instructions"] if item["mnemonic"] in UNMODELED_FAMILIES]}


def build_report(data, max_steps=12000, static_limit=12000, *, compiler_frame_contract=False):
    if type(compiler_frame_contract) is not bool:
        raise ValueError("compiler frame contract option must be boolean")
    model_factory = VMModel
    if compiler_frame_contract:
        from vm_compiler_model import CompilerFrameVM
        model_factory = CompilerFrameVM
    words, entry, constants = pinned_sections(data)
    trampoline = verify_hub(words)
    wrappers = find_wrappers(words)
    global_count = int.from_bytes(data[16:18], "big")
    runs = {label: run_probe(words, constants, pc, max_steps, global_count, wrappers, model_factory=model_factory)
            for label, pc in {"crtWordZero": 0, "headerEntry": entry,
                              "startupProducer": STARTUP_ROOTS["startupProducer"]}.items()}
    entries = dependency_map(words, {"crtWordZero": 0, "constructor": 0x1eaf, "headerEntry": entry},
                             wrappers, max_instructions=static_limit, max_depth=1)
    startup = dependency_map(words, STARTUP_ROOTS, wrappers, max_instructions=static_limit)
    return {
        "schema": 1, "imageSHA256": VM_HASH, "inputBytes": len(data),
        "addressesAreWords": True, "codeFileByteOffset": 48,
        "headerEntryWord": entry, "codeWords": len(words), "constantWords": len(constants),
        "hardwareAccess": False, "imageModified": False, "nativeVMExecution": False,
        "completeBoot": False, "physicalVMLoaderEntryVerified": False,
        "modelAssumptions": {"implementation": "vm_compiler_model.CompilerFrameVM" if compiler_frame_contract else "vm_isa_model.VMModel",
                             "constantBase": 0x7400, "initialY": 0x7000, "uninitializedDataFill": 0xa5a5,
                             "frameABI": "compiler-expanded large-frame contract; native enhanced opcode side effects unverified" if compiler_frame_contract else "unsupported",
                             "nativeEnhancedFrameOpcodesVerified": False,
                             "romImplementations": "absent",
                             "independentExecutionRoots": True},
        "runs": runs, "entryDependencies": entries, "startupDependencies": startup,
        "staticISAGaps": static_isa_gaps(startup),
        "staticRootCaveat": "Independent analysis anchors; no edge across asynchronous request/completion/callback delivery is assumed",
        "romTrampoline": {"entryWord": ROM_ENTRY, "indirectBranchWord": ROM_BRANCH,
                          "instructions": [describe(decode(words, item["start"])) for item in trampoline],
                          "highDataAddress": 0xfffc, "targetDataAddress": 0xfffd,
                          "targetExpression": "((data[0xfffc] & 0xff) << 16) | data[0xfffd]",
                          "targetValue": None, "apiNamesVerified": False, "bodiesExecuted": False},
        "remainingPrerequisites": [
            "Verify and implement native enter/leave save order, Y adjustment and return ABI before crossing the reported frames.",
            "Resolve remaining ISA gaps, including multi-bit rotates; source-backed ISA additions do not establish VM frame behavior.",
            "Supply evidence-backed numeric ROM semantics and argument/return contracts; never treat a missing body as successful.",
            "Establish task registration, callback arguments and event order delivering startup state and response data.",
            "Execute the actual serializer/allocation/flush path and capture its bytes before passing any draw commands to the MCU.",
        ],
    }


def report_markdown(report):
    lines = ["# Bounded VM Boot Prerequisites", "",
             f"Pinned normalized image: `{report['imageSHA256']}`.",
             "Instruction-model execution only. No ROM bodies, verified native frame opcodes, full boot or draw commands are supplied.", "",
             f"Frame backend: {report['modelAssumptions']['frameABI']}.", "",
             "## Independent Execution Probes", ""]
    for name, run in report["runs"].items():
        barrier = run["firstBarrier"]
        instruction = barrier.get("instruction", {})
        lines.append(f"- {name}: {run['executedInstructions']} executed instructions; "
                     f"`{barrier['kind']}` at word `0x{barrier['word']:06x}`, "
                     f"bytes `{instruction.get('rawBytesBE', '')}`, "
                     f"{instruction.get('mnemonic', '')} {instruction.get('operand', '')}.")
    globals_result = report["runs"]["crtWordZero"]["globals"]
    lines += ["", "## Modeled CRT Globals", "",
              f"Written {globals_result['writtenWords']}/{globals_result['wordCount']} words at `0x0500`; "
              f"fully written: {globals_result['fullyWritten']}.",
              f"Final BE16 SHA256 (only when fully written): `{globals_result['finalBE16SHA256']}`.", "",
              "## Static Startup Numeric ROM Dependencies", "",
              "These paths cross unexecuted frames and both conditional arms. They are not observed ROM calls or API names.", ""]
    for path in report["startupDependencies"]["romPaths"]:
        chain = " -> ".join(f"0x{call['siteWord']:06x}" for call in path["calls"])
        row = path["wrapper"]
        lines.append(f"- {path['root']}: call sites `{chain}` -> wrapper `0x{row['entryWord']:06x}` "
                     f"-> selector `{row['selector']}` (`0x{row['selector']:x}`) -> `0x000289/0x00028d`.")
    startup = report["startupDependencies"]
    lines += ["", f"Static budget: {startup['instructionsDecoded']} instructions, "
              f"{len(startup['functions'])} functions, {len(startup['omittedDependencies'])} omitted dependency entries.",
              f"Per-root ROM paths are limited to {startup['budgets']['depth']} edges; "
              f"{len(startup['romPathDepthLimits'])} path expansions hit that bound.",
              report["staticRootCaveat"],
              "All undecodable/indirect/frame/limit boundaries and exact call bytes are in report.json.", "",
              "## Selected Missing ISA Families", "",
              ", ".join(item["mnemonic"] for item in report["staticISAGaps"]["families"]),
              "These are static dependencies, not additional executed instructions or verified semantics.", "",
              "## Additional Work", ""]
    lines.extend(f"- {item}" for item in report["remainingPrerequisites"])
    return "\n".join(lines) + "\n"


def write_report(report, output):
    payload = json.dumps(report, indent=2) + "\n"
    output.mkdir(parents=True, exist_ok=False)
    with (output / "report.json").open("x") as destination:
        destination.write(payload)
    with (output / "summary.md").open("x") as destination:
        destination.write(report_markdown(report))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("normalized_vm", type=Path, help="pinned regular normalized VM file, not a device or symlink")
    parser.add_argument("new_output", type=Path, help="new offline report directory; never overwritten")
    parser.add_argument("--max-steps", type=int, default=12000)
    parser.add_argument("--static-limit", type=int, default=12000)
    parser.add_argument("--compiler-frame-contract", action="store_true",
        help="opt-in source-backed frame expansion, NOT verified native ENTERL/LEAVEL semantics")
    args = parser.parse_args(argv)
    try:
        bounded_integer(args.max_steps, MAX_STEPS, "step budget")
        bounded_integer(args.static_limit, MAX_STATIC_INSTRUCTIONS, "static instruction budget")
        if os.path.lexists(args.new_output):
            raise ValueError("report output must be a new directory")
        data = read_regular_vm(args.normalized_vm)
        report = build_report(data, args.max_steps, args.static_limit,
            compiler_frame_contract=args.compiler_frame_contract)
        write_report(report, args.new_output)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps({name: {"steps": run["executedInstructions"], "barrier": run["firstBarrier"]}
                      for name, run in report["runs"].items()}, indent=2))
    return 0


if __name__ == "__main__":
    main()
