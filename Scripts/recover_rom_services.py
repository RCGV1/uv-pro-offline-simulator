"""Catalog canonical numeric ROM wrappers offline; never emulate or name ROM bodies."""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from xap2_trace import VM_HASH, decode, load_vm

HUB = 0x289
MAX_VM_BYTES = 600000
MAX_TRACE_BYTES = 128 * 1024 * 1024
HUB_SHAPE = (
    ("st", "X", 3, 0), ("ld", "X", 1, -4),
    ("st", "X", 3, -1), ("ld", "XH", 3, -1),
    ("bra", None, 1, -3),
)
FOCUS = {
    23: "record-store-like; startup-gates.md key-4 writer",
    24: "record-retrieve-like; startup-gates.md key-4 readers",
    118: "primitive-request-like; state1-service.md request 0x0c14",
    121: "handle-to-pointer-like; state1-service.md completion word 3",
    122: "task-registration-like; state1-service.md service initialization",
    131: "FileFind-like; Docs/BootLogo.md filename routine",
    134: "FileSource-like; supplied investigation hypothesis only",
    136: "DSP-load-like; supplied investigation hypothesis only",
    242: "source-like; supplied investigation hypothesis only",
}


def instruction_record(item):
    result = asdict(item)
    result["words"] = list(item.words)
    return result


def verify_hub(words, hub=HUB):
    records, cursor = [], hub
    for expected in HUB_SHAPE:
        item = decode(words, cursor)
        actual = (item.mnemonic, item.register, item.mode, item.operand)
        if actual != expected or item.unsigned:
            raise ValueError(f"unexpected ROM trampoline at word {cursor:#x}")
        records.append(instruction_record(item))
        cursor = item.next_address
    return records


def find_wrappers(words, hub=HUB):
    """Scan every word for the exact frame/load/[0..2 NOP]/branch shape."""
    records = []
    for start, word in enumerate(words):
        if word != 0xfd0b:
            continue
        try:
            frame = decode(words, start)
            selector = decode(words, frame.next_address)
            if (selector.mnemonic, selector.register, selector.mode) != ("ld", "X", 0):
                continue
            if selector.unsigned or not 0 <= selector.operand <= 0xffff:
                continue
            sequence = [frame, selector]
            branch = decode(words, selector.next_address)
            for _ in range(2):
                if branch.mnemonic != "nop":
                    break
                sequence.append(branch)
                branch = decode(words, branch.next_address)
            if branch.flow != "branch" or branch.mnemonic != "bra" or branch.target != hub:
                continue
            sequence.append(branch)
        except ValueError:
            continue
        records.append({
            "entryWord": start, "endWordExclusive": branch.next_address,
            "normalizedFileByteOffset": 0x30 + 2 * start,
            "selector": selector.operand, "selectorWord": selector.start,
            "branchWord": branch.start, "hubWord": hub,
            "rawWords": list(words[start:branch.next_address]),
            "instructions": [instruction_record(item) for item in sequence],
            "apiName": None,
            "nameProvenance": {"status": "unresolved", "primaryDefinition": None,
                               "sdkVersion": None, "firmwareSDKMatch": "unknown"},
            "usageHypothesisNotAPIProof": FOCUS.get(selector.operand),
        })
    return records


def validate_trace(words, trace):
    if not isinstance(trace, dict) or trace.get("imageSHA256") != VM_HASH or trace.get("addressesAreWords") is not True:
        raise ValueError("requires matching pinned word-addressed trace")
    if not isinstance(trace.get("instructions"), list) or len(trace["instructions"]) > len(words):
        raise ValueError("trace instruction budget exceeded or invalid")
    indexed, owned = {}, set()
    for record in trace["instructions"]:
        fresh = instruction_record(decode(words, record["start"]))
        if any(record.get(key) != value for key, value in fresh.items()):
            raise ValueError(f"trace instruction mismatch at {record['start']:#x}")
        span = set(range(fresh["start"], fresh["next_address"]))
        if owned.intersection(span):
            raise ValueError("overlapping/duplicate trace instructions")
        owned.update(span)
        indexed[fresh["start"]] = fresh
    return indexed


def build_catalog(words, trace):
    trampoline = verify_hub(words)
    indexed = validate_trace(words, trace)
    wrappers = find_wrappers(words)
    wrapper_branches = {row["branchWord"] for row in wrappers}
    references = {}
    for item in indexed.values():
        if item["flow"] in ("call", "branch", "conditional"):
            references.setdefault(item["target"], []).append(
                {"siteWord": item["start"], "kind": item["flow"]})
    for row in wrappers:
        row["allInstructionsInSuppliedTrace"] = all(
            indexed.get(item["start"]) == item for item in row["instructions"])
        row["directReferencesInSuppliedTrace"] = references.get(row["entryWord"], [])
    return {
        "schema": 1, "imageSHA256": VM_HASH, "codeWords": len(words),
        "addressesAreWords": True, "codeFileByteOffset": 0x30,
        "hardwareAccess": False, "imageModified": False, "romBodyPresent": False,
        "completeROMRecovery": False, "sdkVersion": None,
        "scope": "All code-word starts scanned for canonical numeric wrappers; not all possible wrapper styles or runtime calls",
        "caveats": [
            "Instruction interpretation uses xap2_trace; native enter/leave ABI remains unverified",
            "Trace membership is static boundary evidence, not runtime execution",
            "Direct references are limited to the supplied trace; computed calls are not counted",
            "Usage hypotheses are not SDK trap-ID/name definitions",
            "No authenticated version-matched primary SDK numeric definitions accepted",
            "ROM contents and runtime values at data 0xfffc/0xfffd are absent",
        ],
        "trampoline": {"entryWord": HUB, "indirectBranchWord": 0x28d,
                       "highDataAddress": 0xfffc, "targetDataAddress": 0xfffd,
                       "instructions": trampoline},
        "wrapperCount": len(wrappers),
        "uniqueSelectors": sorted({row["selector"] for row in wrappers}),
        "unclassifiedDirectHubReferencesInTrace": [
            row for row in references.get(HUB, []) if row["siteWord"] not in wrapper_branches],
        "wrappers": wrappers,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("normalized_vm", type=Path)
    parser.add_argument("trace", type=Path)
    parser.add_argument("new_output_directory", type=Path)
    args = parser.parse_args()
    with args.normalized_vm.open("rb") as source:
        data = source.read(MAX_VM_BYTES + 1)
    with args.trace.open("rb") as source:
        trace_bytes = source.read(MAX_TRACE_BYTES + 1)
    if len(data) > MAX_VM_BYTES or len(trace_bytes) > MAX_TRACE_BYTES:
        parser.error("VM or trace input exceeds the offline resource budget")
    if hashlib.sha256(data).hexdigest() != VM_HASH:
        parser.error("requires pinned normalized v147 VM")
    if args.new_output_directory.exists():
        parser.error("output directory must be new")
    try:
        words, _ = load_vm(data)
        catalog = build_catalog(words, json.loads(trace_bytes))
    except (ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    catalog["traceSHA256"] = hashlib.sha256(trace_bytes).hexdigest()
    args.new_output_directory.mkdir(parents=True)
    with (args.new_output_directory / "catalog.json").open("x") as output:
        output.write(json.dumps(catalog, indent=2) + "\n")
    lines = ["entry_word\tselector_dec\tselector_hex\tfile_byte_offset\tbranch_word\ttrace_references\tapi_name\tsdk_version"]
    for row in catalog["wrappers"]:
        lines.append(f"0x{row['entryWord']:06x}\t{row['selector']}\t0x{row['selector']:x}"
                     f"\t0x{row['normalizedFileByteOffset']:x}\t0x{row['branchWord']:06x}"
                     f"\t{len(row['directReferencesInSuppliedTrace'])}\tunresolved\tunknown")
    with (args.new_output_directory / "wrappers.tsv").open("x") as output:
        output.write("\n".join(lines) + "\n")
    print(json.dumps({"wrappers": catalog["wrapperCount"],
                      "uniqueSelectors": len(catalog["uniqueSelectors"]),
                      "outsideTrace": sum(not row["allInstructionsInSuppliedTrace"] for row in catalog["wrappers"]),
                      "unclassifiedHubReferences": len(catalog["unclassifiedDirectHubReferencesInTrace"]),
                      "verifiedAPINames": 0, "romBodyPresent": False}, indent=2))


if __name__ == "__main__":
    main()
