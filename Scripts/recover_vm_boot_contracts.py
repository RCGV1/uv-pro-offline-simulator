"""Audit boot callsites against original compiler evidence, without binding guessed APIs."""
import argparse
import hashlib
import gzip
import io
import json
import os
from pathlib import Path
import re
import stat

from recover_rom_services import find_wrappers, verify_hub
from xap2_trace import VM_HASH, decode, load_vm

MAX_SOURCE_BYTES = 2 * 1024 * 1024
DONOR_COMMIT = "2124faae36fb154b790b4fa8943bef1c6bb01975"
SDK_COMMIT = "328b39fb3fa322fff40dba1bff09bb9a386eca4d"
SOURCES = {
    "libc-assisted-19.5.a": (
        "b2c8ebbebb745133351d80ca4ee0f576a3ce10b70e97c340d8f5a0fb5c787782",
        "https://github.com/layne11/csr8670_adk4_1/blob/9cf63ef4d0c015a111793af25f615b7d1c4da67e/tools/lib/gcc-lib/xap-local-xap-assisted/3.3.3/libc.a"),
    "assisted-crt0-19.5.o": (
        "abf6dc4e7bae16a3c9601fe349a2556c6ca6b9146bc0e36789ee2804f9b23d7d",
        "https://github.com/layne11/csr8670_adk4_1/blob/9cf63ef4d0c015a111793af25f615b7d1c4da67e/tools/lib/gcc-lib/xap-local-xap-assisted/3.3.3/assisted-crt0.o"),
    "ps-19.5.h": (
        "00ba0f0ef2e9d8b69485fcf99dede282835438be1616131b2d5643f42862e798",
        "https://github.com/layne11/csr8670_adk4_1/blob/9cf63ef4d0c015a111793af25f615b7d1c4da67e/tools/include/firmware/ps.h"),
    "panic-19.5.h": (
        "98acdf00fa53e4a2fc5167e832596f2295caebf4c07b3a3a137e85ba24248afd",
        "https://github.com/layne11/csr8670_adk4_1/blob/9cf63ef4d0c015a111793af25f615b7d1c4da67e/tools/include/firmware/panic.h"),
    "dm_prim-19.9.h": (
        "12a481d909b71ca18d310b7639f04f562c2095233376fb5d4f25228eb70c82da",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/app/bluestack/dm_prim.h"),
    "hci-19.9.h": (
        "8442d860db87601c3f75a44d1fcfd4df1ab41ebf8947936174f6e5af42613226",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/app/bluestack/hci.h"),
    "system_message-19.9.h": (
        "73739e3eeec5085d784e5550f1f9036627feef996d23c6b9e192083015bfe3d3",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/app/message/system_message.h"),
    "blutunode-assisted.xap": (
        "a375d9e146d979fbda551ff62ba546149c17ece867d3d997d2e68f459bc7bd1b",
        f"https://github.com/pfalcon/blutunode/blob/{DONOR_COMMIT}/blutunode.xap"),
    "native_if.inc": (
        "e53c04890534471d9bf0a38253bd3f7b39eb7779a3662b27fa0db525bf061f38",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/lib/gcc-lib/xap-local-xap/3.3.3/native_if.inc"),
    "ps-19.9.h": (
        "eda9de1d78d20f4624a672c7dfd64dc1d1d36a64fb7c33a6afecb968e2cb7add",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/ps.h"),
    "message-19.9.h": (
        "91ab76296c809d2dd583a0b7d61cfe16ed49b6213ab08cbe3cef68806841f6a2",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/message.h"),
    "vm-19.9.h": (
        "decf8aaf3dc667825f2b595fe8b2f6bf06ea65607c199f3d1920ff413dbff692",
        f"https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/{SDK_COMMIT}/tools/include/firmware/vm.h"),
}

# These are independent static slices, not a feasible boot trace or async edges.
SCOPES = {
    "crt": (0, 0x24), "constructor": (0x1eaf, 0x1ee1),
    "headerMain": (0x1eef, 0x1f29),
    "record185Query": (0x162c7, 0x162cf),
    "record185Read": (0x162e5, 0x162ed),
    "serviceRequest": (0x2b11a, 0x2b140),
    "serviceResponse": (0x2b140, 0x2b172),
    "serviceCompletion": (0x2b172, 0x2b1b8),
    "serviceRegistration": (0x29097, 0x290aa),
    "sendWrapper": (0x3d8b8, 0x3d8c2),
    "callbackLoop": (0x3d8d3, 0x3d8f6),
    "conditionalSendWrapper": (0x3d8f6, 0x3d901),
}
EXPECTED_SITES = {
    0x1d: 60, 0x23: 4, 0x1ec7: 6, 0x1f01: 28,
    0x162cc: 24, 0x162ea: 24, 0x2b12b: 118,
    0x2b147: 9, 0x2b157: 3, 0x2b15b: 1,
    0x2b17b: 121, 0x290a7: 122,
    0x3d8be: 16, 0x3d8d6: 18, 0x3d8f1: 20, 0x3d8fd: 19,
}


def read_regular(path, limit):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("requires bounded regular non-symlink input")
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_size > limit or
                (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
            raise ValueError("input changed or exceeds regular-file budget")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds byte budget")
    return data


def parse_compiler_stubs(source, assisted=False):
    """Read only explicit named native stubs; never infer IDs from symbol order."""
    rows, numbers = {}, set()
    pattern = re.compile(r"^\s*MODULE\s+(\w+)\s*$([\s\S]*?)^\s*ENDMOD[^\n]*", re.M)
    for module in pattern.finditer(source):
        name, body = module.groups()
        frame = "SHARED_TRAP_HANDLER_STACK_USAGE" if assisted else "3"
        stub = re.search(r"^\$_" + re.escape(name) + r":\s*\n"
                         r"\s*enterl\s+#" + frame + r"\s*\n\s*ld\s+x,#(\d+)\s*\n"
                         r"\s*bra\s+\$common_trap_code\s*$", body, re.M)
        if stub is None:
            continue
        selector = int(stub[1])
        if name in rows or selector in numbers or selector > 65535:
            raise ValueError("duplicate or out-of-range original stub")
        numbers.add(selector)
        rows[name] = {"apiName": name, "selector": selector,
                      "line": source.count("\n", 0, module.start()) + 1}
    if not rows:
        raise ValueError("no explicit original compiler stubs")
    return rows


def parse_interface(source):
    result = {}
    for name in ("SHARED_TRAP_HANDLER_ASSISTED_HWRD", "SHARED_TRAP_HANDLER_ASSISTED_LWRD",
                 "SHARED_TRAP_HANDLER_HWRD", "SHARED_TRAP_HANDLER_LWRD",
                 "SHARED_TRAP_HANDLER_STACK_USAGE"):
        matches = re.findall(r"^" + name + r"\s+EQU\s+(H'[0-9A-F]+|\d+)\s*$", source, re.M)
        if len(matches) != 1:
            raise ValueError("missing/ambiguous original interface constant")
        value = matches[0]
        result[name] = int(value[2:], 16) if value.startswith("H'") else int(value)
    return result


def record(item):
    return {"word": item.start, "fileByteOffset": 48 + 2 * item.start,
            "rawWords": list(item.words), "mnemonic": item.mnemonic,
            "register": item.register, "mode": item.mode, "operand": item.operand,
            "flow": item.flow, "targetWord": item.target}


def local_name_contract(texts):
    """Check the exact original macro relationships, not a guessed trap table."""
    hci, dm, system = (texts[name] for name in
                       ("hci-19.9.h", "dm_prim-19.9.h", "system_message-19.9.h"))
    checks = ((hci, r"#define HCI_HOST_BB \(\(hci_op_code_t\)0x0C00\)"),
              (hci, r"#define HCI_READ_LOCAL_NAME \(\(hci_op_code_t\)HCI_HOST_BB \| 0x0014\)"),
              (hci, r"#define HCI_VAR_ARG_POOL_SIZE 32"),
              (hci, r"#define HCI_NAME_LENGTH 248"),
              (hci, r"#define HCI_LOCAL_NAME_BYTES_PER_PTR HCI_VAR_ARG_POOL_SIZE"),
              (hci, r"#define HCI_LOCAL_NAME_BYTE_PACKET_PTRS \(\(HCI_NAME_LENGTH \+ HCI_LOCAL_NAME_BYTES_PER_PTR -1\) / HCI_LOCAL_NAME_BYTES_PER_PTR\)"),
              (dm, r"#define DM_HCI_WITH_HANDLE 0x0200"),
              (dm, r"ENUM_DM_HCI_READ_LOCAL_NAME_REQ = HCI_READ_LOCAL_NAME,"),
              (dm, r"ENUM_DM_HCI_READ_LOCAL_NAME_CFM = HCI_READ_LOCAL_NAME \| DM_HCI_WITH_HANDLE,"),
              (system, r"#define SYSTEM_MESSAGE_BASE_ 0x8000"),
              (system, r"#define MESSAGE_BLUESTACK_BASE_ \(SYSTEM_MESSAGE_BASE_\)"),
              (system, r"#define MESSAGE_BLUESTACK_DM_PRIM \(MESSAGE_BLUESTACK_BASE_ \+ 4\)"))
    for source, pattern in checks:
        if not re.search(pattern.replace(" ", r"\s+"), source):
            raise ValueError("original local-name macro relationship changed")
    clean = re.sub(r"/\*[\s\S]*?\*/", "", dm)
    if not re.search(r"typedef\s+struct\s*\{\s*dm_prim_t\s+type;\s*"
                     r"phandle_t\s+phandle;\s*uint8_t\s+status;\s*"
                     r"uint8_t\s*\*name_part\[HCI_LOCAL_NAME_BYTE_PACKET_PTRS\];\s*"
                     r"\}\s*DM_HCI_READ_LOCAL_NAME_CFM_T;", clean):
        raise ValueError("original local-name confirmation layout changed")
    return {"request": 0x0c00 | 0x14, "confirmation": 0x0c14 | 0x0200,
            "message": 0x8000 + 4, "nameParts": (248 + 32 - 1) // 32,
            "elementsPerPart": 32, "maximumNameElements": 248,
            "confirmationFieldOrder": ["type", "phandle", "status", "name_part[8]"],
            "trapIDBindingProven": False, "realNameValueProvided": False,
            "scope": "Original SDK primitive constants/layout match v147 usage; not runtime compatibility or event delivery proof"}


def audit_sites(words, wrappers, scopes=SCOPES, expected=EXPECTED_SITES):
    by_entry = {row["entryWord"]: row for row in wrappers}
    calls, indirect = [], []
    for name, (start, end) in scopes.items():
        context, pc = [], start
        while pc < end:
            item = decode(words, pc)
            if item.next_address > end:
                raise ValueError("scope cuts through an instruction")
            if item.target in by_entry and item.flow in ("call", "branch"):
                wrapper = by_entry[item.target]
                calls.append({"scope": name, "site": record(item),
                              "selector": wrapper["selector"], "apiName": None,
                              "wrapperEntryWord": wrapper["entryWord"],
                              "precedingInstructionsNotArgumentProof": context[-8:],
                              "executed": False, "hleEligible": False})
            if item.flow.startswith("indirect-"):
                indirect.append({"scope": name, "instruction": record(item)})
            context.append(record(item))
            pc = item.next_address
    found = {row["site"]["word"]: row["selector"] for row in calls}
    if any(found.get(site) != selector for site, selector in expected.items()):
        raise ValueError("pinned boot selector/site mismatch")
    return calls, indirect


def build_audit(data, sources):
    if len(data) > 600000 or hashlib.sha256(data).hexdigest() != VM_HASH:
        raise ValueError("requires pinned normalized v147 VM")
    texts, provenance = {}, []
    for name, (digest, url) in SOURCES.items():
        content = sources[name]
        if len(content) > MAX_SOURCE_BYTES or hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"original evidence hash mismatch: {name}")
        if content.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(content)) as compressed:
                expanded = compressed.read(MAX_SOURCE_BYTES + 1)
            if len(expanded) > MAX_SOURCE_BYTES:
                raise ValueError("expanded original evidence exceeds budget")
            texts[name] = expanded.decode("ascii")
        else:
            texts[name] = content.decode("ascii")
        provenance.append({"file": name, "sha256": digest, "url": url,
                           "delivery": "third-party mirror; not authenticated publisher delivery"})
    donor = parse_compiler_stubs(texts["blutunode-assisted.xap"])
    assisted = parse_compiler_stubs(texts["libc-assisted-19.5.a"], assisted=True)
    by_selector = {row["selector"]: row for row in assisted.values()}
    if not re.search(r"\bDC\s+12805\b", texts["assisted-crt0-19.5.o"]):
        raise ValueError("assisted CRT version marker changed")
    interface = parse_interface(texts["native_if.inc"])
    words, entry = load_vm(data)
    verify_hub(words)
    wrappers = find_wrappers(words)
    calls, indirect = audit_sites(words, wrappers)
    if len(wrappers) != 148:
        raise ValueError("unexpected pinned wrapper bank")
    references = []
    for filename in ("ps-19.5.h", "panic-19.5.h", "ps-19.9.h", "message-19.9.h", "vm-19.9.h"):
        version = re.search(r"generated for firmware version (\d+\.\d+)", texts[filename])
        if version is None:
            raise ValueError("missing explicit SDK header version")
        prototypes = re.findall(r"^([^/#\n][^\n]*\([^;\n]*\));$", texts[filename], re.M)
        references.append({"source": filename, "firmwareVersion": version[1],
                           "prototypes": prototypes, "numericIDsProvided": False,
                           "boundToV147": False})
    return {
        "schema": 1, "imageSHA256": VM_HASH, "headerMainWord": entry,
        "hardwareAccess": False, "imageModified": False, "executionPerformed": False,
        "scope": "Independent bounded static boot slices; not complete boot dependencies or event ordering",
        "scopes": SCOPES, "wrapperCount": len(wrappers), "bootCallsites": calls,
        "indirectBoundaries": indirect, "observedSelectors": sorted({row["selector"] for row in calls}),
        "verifiedV147Bindings": [], "hleReady": False, "romBodiesProvided": False,
        "sourceSupportedAssistedMappings": [
            {"selector": row["selector"], "sdkAPIName": by_selector[row["selector"]]["apiName"],
             "sdkSourceLine": by_selector[row["selector"]]["line"],
             "v147WrapperEntryWord": row["entryWord"],
             "sdkVersion": "19.5", "assistedCRTVersionWord": 12805,
             "firmwareCompatibilityVerified": False}
            for row in wrappers if row["selector"] in by_selector],
        "donorCompiler": {"source": "blutunode-assisted.xap", "versionWord": 17925,
                          "compiler": "GCC 3.3.3 CSR version 29, xapnative",
                          "mode": "native, not assisted despite local filename",
                          "numericStubs": list(donor.values()), "boundToV147": False},
        "sdkInterfaceConstants": interface, "referenceHeaders": references,
        "localNamePrimitiveReference": local_name_contract(texts),
        "v147OpaqueVersionEvidence": {"headerByteOffset": 24,
                                       "headerRawWord": int.from_bytes(data[24:26], "big"),
                                       "firstConstantRawWord": int.from_bytes(data[48 + 2 * len(words):][:2], "big"),
                                       "sdkVersionInterpretation": None},
        "provenance": provenance,
        "missingEvidence": [
            "Confirm assisted ABI compatibility between original 19.5 CRT marker 0x3205 and v147 marker 0x3207; matching named numeric assisted stubs are now available, without an offset inference.",
            "Native enter/leave save layout and return ABI; interface stack usage alone does not specify it.",
            "Real persistent values, controller primitive layouts/state and event delivery provenance; signatures alone cannot provide successful boot inputs.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("normalized_vm", type=Path)
    parser.add_argument("evidence_directory", type=Path)
    parser.add_argument("new_report", type=Path)
    args = parser.parse_args()
    try:
        if args.new_report.exists() or args.new_report.is_symlink():
            raise ValueError("report must be new")
        data = read_regular(args.normalized_vm, 600000)
        sources = {name: read_regular(args.evidence_directory / name, MAX_SOURCE_BYTES)
                   for name in SOURCES}
        report = build_audit(data, sources)
        with args.new_report.open("x") as output:
            output.write(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    print(json.dumps({"bootCallsites": len(report["bootCallsites"]),
                      "observedSelectors": report["observedSelectors"],
                      "verifiedV147Bindings": 0, "hleReady": False}))


if __name__ == "__main__":
    main()
