"""Offline, encoding-level XAP/BlueCore VM trace. Not a CPU emulator or recovered C."""
import argparse
from dataclasses import asdict, dataclass
import hashlib
import heapq
import json
from pathlib import Path

VM_HASH = "ede877d1e995e298b59c825f404faf2cc51cee81dfc505af20707fddf96389f3"
REGISTERS = ("AH", "AL", "X", "Y")


def signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


@dataclass(frozen=True)
class Instruction:
    start: int
    opcode_address: int
    next_address: int
    words: tuple
    mnemonic: str
    operand: int
    mode: int
    register: str | None
    flow: str
    target: int | None
    unsigned: bool


def decode(words, address):
    if not 0 <= address < len(words):
        raise ValueError("instruction address outside code")
    start, extension, prefixes, unsigned = address, 0, 0, False
    while True:
        if address >= len(words):
            raise ValueError("truncated prefix sequence")
        word = words[address]
        if word & 255 == 0 and (word != 0 or prefixes):
            if prefixes == 2:
                raise ValueError("more than two operand prefixes")
            extension = extension * 256 + signed(word >> 8, 8)
            prefixes += 1
        elif word == 9:
            if unsigned:
                raise ValueError("repeated unsigned modifier")
            unsigned = True
        else:
            break
        address += 1
    low, high = word & 255, word >> 8
    opcode, register, mode = (low >> 4), (low >> 2) & 3, low & 3
    operand = signed(extension * 256 + signed(high, 8), 24)
    mnemonic, flow, reg, target = "unknown", "stop", None, None
    fixed = {0: "nop", 4: "brk", 8: "sleep", 12: "sif", 0xfd09: "bc2", 0xfe09: "brxl", 0xff09: "bc", 0x00e2: "rts"}
    if word in fixed:
        mnemonic = fixed[word]
        flow = "return" if mnemonic == "rts" else "indirect-branch" if mnemonic == "brxl" else "next"
        if mnemonic == "brk":
            flow = "stop"
    elif opcode == 0:
        special = {1: ("st", "FLAGS"), 2: ("st", "UX"), 3: ("st", "UY"), 10: ("st", "XH"),
                   5: ("ld", "FLAGS"), 6: ("ld", "UX"), 7: ("ld", "UY"), 14: ("ld", "XH")}
        if low in special:
            mnemonic, reg = special[low]
            mode, flow = 3, "next"
        elif low in (11, 15):
            # BlueCore VM extensions; stack effects remain unmodeled.
            mnemonic = "enter" if low == 11 else "leave"
            if signed(operand, 16) < 0:
                mnemonic += "l"
            flow = "next" if low == 11 else "inferred-vm-return"
        elif low == 13:
            mnemonic, flow = "rti", "return"
        elif low == 9 and 0xa0 <= high <= 0xbf:
            mnemonic, reg, flow = "print", "X" if high < 0xb0 else "Y", "next"
    elif opcode in (1, 3, 4, 5, 6, 7, 8, 11, 12, 13):
        mnemonic = {1: "ld", 3: "add", 4: "addc", 5: "sub", 6: "subc", 7: "nadd",
                    8: "cmp", 11: "or", 12: "and", 13: "xor"}[opcode]
        reg, flow = REGISTERS[register], "next"
    elif opcode == 2:
        if mode == 0:
            mnemonic, flow = ("bgt", "bge", "ble", "bcz")[register], "conditional"
        else:
            mnemonic, reg, flow = "st", REGISTERS[register], "next"
    elif opcode == 9:
        mnemonic = ("umult" if unsigned else "smult", "udiv" if unsigned else "sdiv", "tst", "bsr")[register]
        flow = "call" if register == 3 else "next"
    elif opcode == 10:
        mnemonic = ("lsl" if unsigned else "asl", "lsr" if unsigned else "asr", "rol", "ror")[register]
        flow = "next"
    elif opcode in (14, 15):
        mnemonic = (("bra", "blt", "bpl", "bmi") if opcode == 14 else ("bne", "beq", "bcc", "bcs"))[register]
        flow = "branch" if mnemonic == "bra" else "conditional"
    if flow in ("branch", "conditional", "call"):
        if mode == 0:
            # PC refers to the opcode word, not its prefixes, and is not preincremented.
            target = (address + operand) & 0xffffff
        else:
            flow = "indirect-" + flow
    return Instruction(start, address, address + 1, tuple(words[start:address + 1]),
                       mnemonic, operand, mode, reg, flow, target, unsigned)


def trace(words, entry, limit=250000, extra_entries=(), resolved_targets=None):
    seeds = {entry, *extra_entries}
    pending, decoded, owners, edges, issues, roots = sorted(seeds), {}, {}, [], [], set(seeds)
    stopped = set()
    resolved_targets = resolved_targets or {}
    while pending:
        address = heapq.heappop(pending)
        if address in decoded or address in stopped:
            continue
        if not 0 <= address < len(words):
            stopped.add(address)
            issues.append({"address": address, "kind": "outside-declared-code"})
            continue
        if address in owners:
            stopped.add(address)
            issues.append({"address": address, "kind": "target-inside-prefix-sequence", "owner": owners[address]})
            continue
        if len(decoded) >= limit:
            raise ValueError("trace instruction budget exceeded")
        try:
            instruction = decode(words, address)
        except ValueError as error:
            stopped.add(address)
            issues.append({"address": address, "kind": "decode-stopped", "reason": str(error)})
            continue
        if any(pc in owners for pc in range(address, instruction.next_address)):
            stopped.add(address)
            issues.append({"address": address, "kind": "overlapping-instruction"})
            continue
        decoded[address] = instruction
        for pc in range(address, instruction.next_address):
            owners[pc] = address
        if instruction.target is not None:
            edges.append({"from": address, "kind": instruction.flow, "to": instruction.target})
            heapq.heappush(pending, instruction.target)
            if instruction.flow == "call":
                roots.add(instruction.target)
        recovered = resolved_targets.get(address)
        if recovered is not None and instruction.flow == "indirect-branch":
            for target in recovered:
                if not 0 <= target < len(words):
                    raise ValueError("recovered target outside code")
                edges.append({"from": address, "kind": "static-pattern-switch", "to": target})
                heapq.heappush(pending, target)
        elif instruction.flow == "stop" or instruction.flow.startswith("indirect-"):
            issues.append({"address": address, "kind": instruction.flow, "mnemonic": instruction.mnemonic})
        if instruction.flow in ("next", "call", "conditional", "indirect-call", "indirect-conditional"):
            heapq.heappush(pending, instruction.next_address)
    return {"instructions": [asdict(decoded[key]) for key in sorted(decoded)], "edges": edges,
            "headerEntry": entry, "heuristicSeeds": sorted(seeds - {entry}), "decodedWords": len(owners),
            "functionEntryCandidates": sorted(roots), "unresolved": issues}


def load_vm(data):
    if len(data) < 48 or data[:8] != b"BIGvmApp" or len(data) % 2:
        raise ValueError("not a normalized BIGvmApp")
    code_count, constants, entry = int.from_bytes(data[10:14], "big"), int.from_bytes(data[14:16], "big"), int.from_bytes(data[20:22], "big")
    if 48 + (code_count + constants) * 2 != len(data) or int.from_bytes(data[34:38], "big") * 2 != len(data) or entry >= code_count:
        raise ValueError("invalid VM section sizes/entry")
    words = [int.from_bytes(data[i:i + 2], "big") for i in range(48, 48 + code_count * 2, 2)]
    return words, entry


def frame_candidates(words):
    candidates = set()
    for index, word in enumerate(words):
        if word & 255 != 11:
            continue
        start = index
        for distance in (1, 2):
            previous = index - distance
            if previous < 0 or words[previous] & 255 != 0:
                break
            if words[previous] != 0:
                start = previous
        candidates.add(start)
    return sorted(candidates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("normalized_vm", type=Path)
    parser.add_argument("new_output", type=Path)
    parser.add_argument("--include-frame-candidates", action="store_true",
                        help="Also trace unverified opcode-0x0b frame patterns; not proof of function ownership or execution")
    args = parser.parse_args()
    data = args.normalized_vm.read_bytes()
    if hashlib.sha256(data).hexdigest() != VM_HASH:
        parser.error("requires pinned normalized v147 VM image")
    if args.new_output.exists():
        parser.error("output directory must be new")
    words, entry = load_vm(data)
    seeds = frame_candidates(words) if args.include_frame_candidates else []
    result = trace(words, entry, extra_entries=seeds)
    result.update({"schema": 1, "hardwareAccess": False, "complete": False, "buildableFirmware": False,
                   "addressesAreWords": True, "imageSHA256": VM_HASH, "entry": entry,
                   "scope": "Static encoding-level reachability; VM extension semantics and indirect targets unverified"})
    args.new_output.mkdir(parents=True)
    (args.new_output / "trace.json").write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# Heuristic XAP/BlueCore VM encoding listing. Not original source or a CPU execution trace.",
             "# Addresses are words; operands are signed 24-bit prefix accumulations. Indexed targets need live registers."]
    for item in result["instructions"]:
        raw = " ".join(f"{word:04x}" for word in item["words"])
        lines.append(f'{item["start"]:06x}  {raw:<19}  {item["mnemonic"]:<8} arg={item["operand"]:d} mode={item["mode"]} reg={item["register"]} target={item["target"]}')
    (args.new_output / "listing.txt").write_text("\n".join(lines) + "\n")
    summary = {"instructions": len(result["instructions"]), "functionEntryCandidates": len(result["functionEntryCandidates"]),
               "heuristicSeeds": len(result["heuristicSeeds"]), "decodedWords": result["decodedWords"], "declaredWords": len(words),
               "unresolved": len(result["unresolved"]), "hardwareAccess": False, "complete": False}
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
