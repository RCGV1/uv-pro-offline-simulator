"""Pinned application-source evidence for v147's BCCMD registration candidate.

This is deliberately separate from numeric definitions in assisted libc.
Matching original application routines support an experimental API binding;
they do not provide the missing native ROM body or a matching numeric stub.
"""
import hashlib

from recover_rom_services import find_wrappers, verify_hub
from recover_vm_boot_contracts import record
from xap2_trace import VM_HASH, decode, load_vm


SDK = "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/328b39fb3fa322fff40dba1bff09bb9a386eca4d/"
HOST_SOURCES = {
    "ahi_host_spi-19.9.c": (
        "9cf345764ed125d3ebc157d85cb73ea24902203e0f7f164c3e95eedb3e6c66c5",
        SDK + "apps/sink/ahi_host_spi.c"),
    "message-19.9.h": (
        "91ab76296c809d2dd583a0b7d61cfe16ed49b6213ab08cbe3cef68806841f6a2",
        SDK + "tools/include/firmware/message.h"),
    "system_message-19.9.h": (
        "73739e3eeec5085d784e5550f1f9036627feef996d23c6b9e192083015bfe3d3",
        SDK + "tools/include/firmware/app/message/system_message.h"),
}


def build_host_contract(data, sources):
    if type(data) is not bytes or len(data) > 600000 or hashlib.sha256(data).hexdigest() != VM_HASH:
        raise ValueError("requires pinned normalized v147 VM for BCCMD source correspondence")
    texts, provenance = {}, []
    for name, (digest, url) in HOST_SOURCES.items():
        content = sources[name]
        if (type(content) is not bytes or len(content) > 200000
                or hashlib.sha256(content).hexdigest() != digest):
            raise ValueError("original BCCMD evidence hash mismatch: " + name)
        texts[name] = content.decode("ascii")
        provenance.append({"file": name, "sha256": digest, "url": url,
            "delivery": "original SDK artifact in third-party mirror; publisher delivery unauthenticated"})
    application, header, system = (texts[name] for name in HOST_SOURCES)
    required = (
        (header, "Task MessageHostBccmdTask(Task task);"),
        (header, "The previous registered task, if any, or zero otherwise."),
        (system, "#define SYSTEM_MESSAGE_BASE_               0x8000"),
        (system, "#define MESSAGE_HOST_BCCMD              (SYSTEM_MESSAGE_BASE_ + 62)"),
        (application, "static const TaskData hbTask = { hostBccmdHandleMessage };"),
        (application, "bytes = (msg->len << 1);"),
        (application, "data = PanicUnlessMalloc(bytes);"),
        (application, "ByteUtilsMemCpyToStream(data, (uint8 *)msg->message, bytes);"),
        (application, "AhiTransportProcessData((TaskData *)&ahiTask, data);"),
        (application, "free(data);"),
        (application, "case MESSAGE_HOST_BCCMD:"),
        (application, "handleMessageHostBccmd(task, message);"),
        (application, "MessageHostBccmdTask((TaskData*)&hbTask);"),
    )
    if any(needle not in source for source, needle in required):
        raise ValueError("original BCCMD application contract changed")
    words, _ = load_vm(data)
    verify_hub(words)
    wrappers = [row for row in find_wrappers(words) if row["selector"] == 245]
    if len(wrappers) != 1 or wrappers[0]["entryWord"] != 0x27b:
        raise ValueError("v147 BCCMD candidate wrapper mismatch")
    scopes = {"registration": (0x2f7, 0x2fc), "messageDispatch": (0x2ef, 0x2f7),
        "payloadUnpack": (0x2d4, 0x2ef), "callerDiscardsReturn": (0x1fa4, 0x1fae)}
    slices = {}
    for name, (start, end) in scopes.items():
        rows, pc = [], start
        while pc < end:
            item = decode(words, pc)
            if item.next_address > end:
                raise ValueError("BCCMD scope cuts an instruction")
            rows.append(record(item))
            pc = item.next_address
        slices[name] = rows
    load_task, call, message = (decode(words, address) for address in (0x2f8, 0x2fa, 0x2f1))
    if ((load_task.mnemonic, load_task.register, load_task.mode, load_task.operand)
            != ("ld", "AL", 0, 0x781b)
            or call.target != 0x27b or call.mnemonic != "bsr"
            or (message.mnemonic, message.register, message.operand & 65535) != ("cmp", "AH", 0x803e)
            or decode(words, 0x2f5).target != 0x2d4):
        raise ValueError("v147 BCCMD dataflow correspondence changed")
    position = 48 + 2 * len(words) + 2 * (0x781b - 0x7400)
    if data[position:position + 4] != bytes.fromhex("000002ef"):
        raise ValueError("v147 BCCMD static task changed")
    return {"kind": "V147_BCCMD_APPLICATION_SOURCE_CONTRACT", "schema": 1,
        "imageSHA256": VM_HASH, "selector": 245, "apiName": "MessageHostBccmdTask",
        "signature": "Task MessageHostBccmdTask(Task task)",
        "bindingEvidence": "pinned original-application-source correspondence",
        "sourceCorrespondenceVerified": True, "numericStubVerified": False,
        "nativeROMBodyProvided": False, "nativeCompatibilityVerified": False,
        "hostMessageID": 0x803e, "taskDataWord": 0x781b, "handlerCodeWord": 0x2ef,
        "argumentRegisters": ["AL"], "returnRegister": "AL", "returnMeaning": "previous task or zero",
        "wrapper": wrappers[0], "staticInstructionSlices": slices, "sourceEvidence": provenance,
        "unsupported": ["NULL deregistration semantics", "native register/flag clobbers",
            "BCCMD transport delivery", "AHI host connection", "exact numeric SDK namespace"],
        "hardwareAccess": False, "imageModified": False, "executionPerformed": False}
