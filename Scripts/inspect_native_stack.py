"""Inspect original XAP code/constant tables without linking or executing them.

XPV code relocation must be supplied explicitly from its paired merge rules.
XDV data is not relocated. Missing words remain missing; neither file is a
physical ROM backup or proof of compatibility with a VM namespace marker.
"""
import argparse
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re

from recover_vm_boot_contracts import read_regular
from vm_isa_model import VMModel
from xap2_trace import VM_HASH, decode


MAX_BYTES = 16 << 20
MAX_WORDS = 1 << 20
SDK199_CODE_HASH = "a4be78a6e4c67fa24ced6a8c968fc1397db0881f86c3675a5e205eec191422d8"
SDK199_DATA_HASH = "7e16c69a5c008e93772ceb8caf1234d0d26aa766a945b1e26fbf72b11aa4ed65"


@dataclass(frozen=True)
class NativeTable:
    kind: str
    load_base: int
    words: dict
    sha256: str

    def read(self, address):
        if type(address) is not int or address not in self.words:
            raise ValueError("native table word is absent; holes are not zero-filled")
        return self.words[address]

    def instruction(self, address):
        if self.kind != "code":
            raise ValueError("constant data is not executable code")
        window = []
        for position in range(address, min(address + 6, 1 << 24)):
            if position not in self.words:
                break
            window.append(self.words[position])
        item = decode(window, 0)
        return replace(item, start=address, opcode_address=address + item.opcode_address,
            next_address=address + item.next_address,
            target=None if item.target is None else (address + item.target) & 0xffffff)


def parse_table(raw, kind, *, load_base=0):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("native text image exceeds the 16MiB input budget")
    if kind not in ("code", "constant") or type(load_base) is not int or not 0 <= load_base < 1 << 24:
        raise ValueError("requires an explicit code/constant kind and uint24 load base")
    if kind == "constant" and load_base:
        raise ValueError("constant-table relocation is unsupported; use the original data addresses")
    text = raw.decode("ascii")
    title = "Code Table" if kind == "code" else "Constant Table"
    if (not re.search(r'^// Title\s*:\s*"' + title + r'"\s*$', text, re.M)
            or not re.search(r"^// WORDSIZE 16\s*$", text, re.M)):
        raise ValueError("requires the matching original XAP table title and 16-bit word header")
    words = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        match = re.fullmatch(r"@([0-9A-Fa-f]{1,6})\s+([0-9A-Fa-f]{4})", line)
        if not match:
            raise ValueError(f"invalid native word record at line {number}")
        address, word = int(match[1], 16) + load_base, int(match[2], 16)
        if address >= 1 << 24 or kind == "constant" and address > 65535:
            raise ValueError("native table address exceeds its declared address space")
        if address in words or len(words) >= MAX_WORDS:
            raise ValueError("duplicate native word or table word budget exceeded")
        words[address] = word
    if not words:
        raise ValueError("native table has no explicit words")
    return NativeTable(kind, load_base, words, hashlib.sha256(raw).hexdigest())


def reference_native_path(code, constants):
    """Preserve concrete SDK19.9 code evidence without claiming a v147 match."""
    if (code.sha256 != SDK199_CODE_HASH or constants.sha256 != SDK199_DATA_HASH
            or code.load_base != 0x10000):
        return None

    def require(address, expected):
        item = code.instruction(address)
        actual = (item.mnemonic, item.register, item.mode, item.operand, item.target)
        if actual != expected:
            raise ValueError("pinned native reference instruction mismatch")

    def section(start, end):
        rows, pc = [], start
        while pc < end:
            item = code.instruction(pc)
            if item.next_address > end:
                raise ValueError("native reference scope splits an instruction")
            rows.append({"word": pc, "rawWords": list(item.words), "mnemonic": item.mnemonic,
                "register": item.register, "mode": item.mode, "operand": item.operand, "targetWord": item.target})
            pc = item.next_address
        return rows

    require(0x11d9b, ("ld", "X", 0, 1, None))
    require(0x11d9c, ("st", "X", 1, -4, None))
    require(0x11d9d, ("ld", "X", 0, -14397, None))
    require(0x11d9f, ("st", "X", 1, -3, None))
    require(0x1c7cf, ("bsr", None, 0, 86669, 0x31a5e))
    require(0x31a68, ("cmp", "X", 0, 256, None))
    require(0x31a6a, ("bcz", None, 0, 3, 0x31a6d))
    require(0x31a6e, ("asl", None, 0, 1, None))
    require(0x31a70, ("ld", "AL", 2, 0x1214, None))
    require(0x31a72, ("ld", "AH", 2, 0x1213, None))
    require(0x45762, ("ld", "AL", 1, -7466, None))
    require(0x4576c, ("st", "AL", 1, -7466, None))
    require(0x1bcf4, ("ld", "AL", 1, -7466, None))
    require(0x1bcf8, ("ld", "AH", 0, -32706, None))
    require(0x27c16, ("ld", "AL", 0, 12, None))
    require(0x27c17, ("bsr", None, 0, -262, 0x27b12))
    require(0x27c1a, ("st", "AL", 2, 0, None))
    require(0x14ea2, ("ld", "AL", 1, -28, None))
    require(0x14ea3, ("add", "AL", 0, 5, None))
    require(0x14ea4, ("bsr", None, 0, 77053, 0x27ba3))
    require(0x14eab, ("ld", "AH", 3, 5, None))
    require(0x1ae42, ("cmp", "AL", 1, 0x114a, None))
    if constants.read(0x514a) != 0x000a:
        raise ValueError("pinned reference KAP revision candidate mismatch")
    entries = []
    for selector in (0, 1, 3, 9, 16, 18, 23, 24, 27, 57, 60, 118, 122, 245):
        address = 0x5213 + 2 * selector
        high, low = constants.read(address), constants.read(address + 1)
        entries.append({"selector": selector, "artifactDataWord": address, "rawWords": [high, low],
            "candidateABIClass": high >> 8, "candidateCodeWord": ((high & 255) << 16) | low})
    if entries[-1]["rawWords"] != [0x0104, 0x5760]:
        raise ValueError("pinned native BCCMD candidate table entry mismatch")
    return {"artifactProfile": "original SDK19.9 Gordon native stack; NOT a verified v147 runtime",
        "sourceURL": "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/328b39fb3fa322fff40dba1bff09bb9a386eca4d/firmware/assisted/unified/gordon/stack_unsigned.xpv",
        "packagingCodeBaseWord": 0x10000, "cpuAddressMappingVerified": False,
        "vectorWrites": {"highDataWord": 0xfffc, "highValue": 1,
            "lowDataWord": 0xfffd, "lowValue": 0xc7c3, "candidateEntryCodeWord": 0x1c7c3},
        "candidateDispatcherCodeWord": 0x31a5e,
        "candidateTableMapping": {"indexedDataBaseWord": 0x1213, "artifactDataBaseWord": 0x5213,
            "differenceWords": 0x4000, "mappingVerified": False, "selectedEntries": entries},
        "kapRevisionComparison": {"nativeCodeWord": 0x1ae42, "comparedCPUDataWord": 0x114a,
            "candidateArtifactDataWord": 0x514a, "candidateRevisionWord": 0x000a,
            "assumedArtifactToDataDifferenceWords": 0x4000, "mappingVerified": False,
            "v147LoaderCompatibilityVerified": False},
        "bccmdSemanticCorroboration": {"candidateSelector": 245, "registrationCodeWord": 0x45760,
            "taskSlotDataWord": 0xe2d6, "messageProducerCodeWord": 0x1bcf2, "messageID": 0x803e,
            "scope": "The same native data slot is read/replaced by registration and read for message0x803e delivery",
            "nativeCodeExecuted": False, "v147BindingVerified": False},
        "vmHeaderVersionGate": {"headerWordIndex": 12, "loaderOutputWordOffset": 0,
            "callerBufferFrameOffset": 5, "modeledCases": probe_version_gate(code),
            "scope": "Original loader extracts header word12; isolated original comparison instructions accept3200..3209, not a complete image/feature/build compatibility proof",
            "headerLoaderExecuted": False, "nativeInstructionSliceModeled": True,
            "v147FullCompatibilityVerified": False},
        "staticInstructionSlices": {"vectorInitialization": section(0x11d94, 0x11da1),
            "assistedEntry": section(0x1c7c3, 0x1c7d7),
            "dispatcherLookup": section(0x31a5e, 0x31a83),
            "registration": section(0x45760, 0x45770),
            "hostMessageProducer": section(0x1bcf2, 0x1bcfe),
            "headerWord12Read": section(0x27c16, 0x27c1b),
            "versionGate": section(0x14eab, 0x14eb7)}}


def probe_version_gate(code, values=(0x3100, 0x31ff, 0x3200, 0x3205, 0x3207, 0x3209, 0x320a, 0x32ff, 0x3300)):
    """Model only the pinned native loader's comparisons, not its file loader."""
    if code.sha256 != SDK199_CODE_HASH or code.load_base != 0x10000:
        raise ValueError("version-gate probe requires the pinned SDK19.9 code reference")
    start, end = 0x14eab, 0x14eb7
    words = [code.read(address) for address in range(start, end)]
    cases = []
    for version in values:
        if type(version) is not int or not 0 <= version <= 65535:
            raise ValueError("version-gate fixture must be uint16")
        model = VMModel(words)
        # Explicit post-loader frame fixture. No file-reader/frame/ROM result is invented.
        model.write(model.reg["Y"] + 5, version)
        while 0 <= model.pc < len(words) and model.steps < 16:
            model.step()
        target = (start + model.pc) & 0xffffff
        if target not in (0x14edd, 0x14eb7, 0x14ec0):
            raise ValueError("unexpected native version-gate slice outcome")
        cases.append({"suppliedHeaderWord12": version, "nextNativeCodeWord": target,
            "acceptedByThisGateOnly": target == 0x14ec0, "modeledInstructions": model.steps})
    return cases


def probe_capability_gate(code, constants, requirements):
    """Conditional slice: the artifact-to-data constant window is NOT proven."""
    if code.sha256 != SDK199_CODE_HASH or constants.sha256 != SDK199_DATA_HASH or code.load_base != 0x10000:
        raise ValueError("capability probe requires the pinned SDK19.9 code/data reference")
    if (len(requirements) != 4
            or any(type(value) is not int or not 0 <= value <= 65535 for value in requirements)):
        raise ValueError("capability fixture must contain four uint16 requirements")
    start, end = 0x14eca, 0x14ed8
    model = VMModel([code.read(address) for address in range(start, end)])
    masks = [constants.read(0x4df3 + offset) for offset in range(4)]
    for offset, (requested, supported) in enumerate(zip(requirements, masks)):
        model.write(model.reg["Y"] + 8 + offset, requested)
        model.write(0x0df3 + offset, supported)
    while 0 <= model.pc < len(model.words) and model.steps < 64:
        model.step()
    target = (start + model.pc) & 0xffffff
    if target not in (0x14ed8, 0x14eb8):
        raise ValueError("unexpected native capability-gate slice outcome")
    return {"requiredWords": list(requirements), "referenceSupportedWords": masks,
        "unsupportedBits": [requested & (~supported & 65535) for requested, supported in zip(requirements, masks)],
        "passesUnderCandidateConstantMapping": target == 0x14ed8,
        "nextNativeCodeWord": target, "modeledInstructions": model.steps,
        "assumedArtifactToDataDifferenceWords": 0x4000, "constantMappingVerified": False,
        "nativeHeaderLoaderExecuted": False, "fullCompatibilityVerified": False}


def build_native_audit(code_raw, constant_raw, *, code_base, expected_code_hash, expected_constant_hash, target_vm=None):
    for raw, expected in ((code_raw, expected_code_hash), (constant_raw, expected_constant_hash)):
        if (type(expected) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected)
                or hashlib.sha256(raw).hexdigest() != expected):
            raise ValueError("native artifact hash does not match its complete-file evidence")
    code = parse_table(code_raw, "code", load_base=code_base)
    constants = parse_table(constant_raw, "constant")
    target_check = None
    if target_vm is not None:
        if (type(target_vm) is not bytes or len(target_vm) > 600000
                or hashlib.sha256(target_vm).hexdigest() != VM_HASH):
            raise ValueError("native compatibility comparison requires pinned normalized v147 VM")
        requirements = [int.from_bytes(target_vm[26 + 2 * index:28 + 2 * index], "big") for index in range(4)]
        target_check = {"imageSHA256": VM_HASH, "headerWord12": int.from_bytes(target_vm[24:26], "big"),
            "capabilities": probe_capability_gate(code, constants, requirements),
            "nativeVMImageLoaded": False, "fullCompatibilityVerified": False}
    vectors = []
    for address, word in code.words.items():
        if word >> 8 not in (0xf4, 0xf5, 0xfc, 0xfd) or word & 255 not in (0x21, 0x25, 0x29, 0x2d):
            continue
        # This is a raw-word candidate scan, not an instruction-boundary proof.
        vectors.append({"codeWord": address, "rawWord": word,
            "possibleDataWord": 0xff00 | (word >> 8), "instructionAlignmentVerified": False,
            "context": [{"word": point, "rawWord": code.words[point]}
                for point in range(max(0, address - 8), min((1 << 24), address + 5)) if point in code.words]})
    return {"kind": "OFFLINE_NATIVE_XAP_STACK_AUDIT", "schema": 1,
        "code": {"sha256": code.sha256, "loadBaseWord": code_base, "explicitWords": len(code.words),
            "firstWord": min(code.words), "lastWord": max(code.words)},
        "constants": {"sha256": constants.sha256, "loadBaseWord": 0,
            "explicitWords": len(constants.words), "firstWord": min(constants.words), "lastWord": max(constants.words)},
        "opaqueVersionLiteralCandidates": [{"dataWord": address, "value": word, "meaningVerified": False}
            for address, word in constants.words.items() if word in (0x3205, 0x3207, 0x3209, 0x3500)],
        "rawTrapVectorStoreCandidates": vectors, "nativeCodeExecuted": False,
        "referenceNativePath": reference_native_path(code, constants),
        "targetVMRequirements": target_check,
        "v147CompatibilityVerified": False, "selector245BindingVerified": False,
        "completeBoot": False, "hardwareAccess": False, "firmwareModified": False,
        "scope": "Supplied file hashes and sparse native tables; vector/opcode matches are candidates, not reachable code or a ROM backup"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("code_xpv", type=Path)
    parser.add_argument("constant_xdv", type=Path)
    parser.add_argument("new_report", type=Path)
    parser.add_argument("--code-base", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--code-sha256", required=True)
    parser.add_argument("--constant-sha256", required=True)
    parser.add_argument("--target-vm", type=Path, help="optional pinned v147 requirement comparison; not native boot")
    args = parser.parse_args()
    report = build_native_audit(read_regular(args.code_xpv, MAX_BYTES), read_regular(args.constant_xdv, MAX_BYTES),
        code_base=args.code_base, expected_code_hash=args.code_sha256, expected_constant_hash=args.constant_sha256,
        target_vm=read_regular(args.target_vm, 600000) if args.target_vm else None)
    with args.new_report.open("x", encoding="ascii") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"codeWords": report["code"]["explicitWords"],
        "dataWords": report["constants"]["explicitWords"],
        "vectorCandidates": len(report["rawTrapVectorStoreCandidates"]),
        "versionLiterals": report["opaqueVersionLiteralCandidates"], "completeBoot": False}))
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"error: {error}")
        raise SystemExit(2)
