"""Hash-checked SDK19.9 DSP-ready dispatch anchors, not v147 ROM semantics."""

from inspect_native_stack import NativeTable, SDK199_CODE_HASH, SDK199_DATA_HASH


SDK_READY_MESSAGES = (
    "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/"
    "328b39fb3fa322fff40dba1bff09bb9a386eca4d/"
    "kalimba/external_includes/firmware/kalimba_messages.h"
)


def pinned_reference_ready_route(code, constants):
    if (not isinstance(code, NativeTable) or code.kind != "code"
            or code.sha256 != SDK199_CODE_HASH or code.load_base != 0x10000
            or not isinstance(constants, NativeTable) or constants.kind != "constant"
            or constants.sha256 != SDK199_DATA_HASH or constants.load_base != 0):
        raise ValueError("DSP ready route requires pinned SDK19.9 code and constant tables")
    callback_words = tuple(constants.read(0x50c3 + offset) for offset in range(6))
    if callback_words != (1, 0x0dcd, 0xe8b3, 0x200, 0, 0):
        raise ValueError("pinned DSP callback candidate changed")
    task_six_words = tuple(constants.read(0x506f + offset) for offset in range(6))
    if (task_six_words != (3, 0x26a2, 0xe89a, 0x101, 0, 0)
            or (0x50c3 - 0x506f) // 6 + 6 != 20
            or (0x50c3 - 0x506f) % 6):
        raise ValueError("pinned DSP callback candidate is not task 20")
    callback_entry = (callback_words[0] << 16) | callback_words[1]
    if code.instruction(callback_entry).mnemonic != "enterl":
        raise ValueError("pinned DSP callback candidate is not an original entry")
    anchors = {
        0x10b41: ("ld", "AL", 0, None),
        0x10b42: ("st", "AL", 0xde89, None),
        0x10b47: ("bsr", None, None, 0x10607),
        0x10b55: ("tst", None, 0xde89, None),
        0x10b86: ("tst", None, 0xde89, None),
        0x10ba5: ("tst", None, 0xde89, None),
        0x10dce: ("tst", None, 0xde89, None),
        0x10ddb: ("st", "AH", 0xde89, None),
        0x10e0a: ("tst", None, 0xde89, None),
        0x10dd4: ("cmp", "AL", 0x8000, None),
        0x10dd7: ("cmp", "AL", 0x803a, None),
        0x10e3d: ("cmp", "AL", 0x8000, None),
        0x10e41: ("bra", None, None, 0x10e98),
        0x10e82: ("cmp", "AL", 0x803a, None),
        0x10e84: ("beq", None, None, 0x10e95),
        0x10e98: ("bsr", None, None, 0x1add2),
        0x1ae06: ("bsr", None, None, 0x1adb8),
        0x4f501: ("cmp", "AL", 1, None),
        0x4f513: ("bsr", None, None, 0x31a59),
        0x31a5a: ("bsr", None, None, 0x27c6d),
        0x27c6d: ("st", "AL", 0xddbe, None),
    }
    for pc, (mnemonic, register, operand, target) in anchors.items():
        item = code.instruction(pc)
        if (item.mnemonic != mnemonic or item.register != register
                or target is not None and item.target != target
                or operand is not None and item.operand & 0xffff != operand):
            raise ValueError(f"pinned DSP ready route changed at {pc:#x}")
    return {"referenceCodeSHA256": code.sha256,
        "sdkReadyMessageDefinitions": SDK_READY_MESSAGES,
        "readyMessageIDs": (0x8000, 0x803a),
        "nativeDispatchWord": 0x10e98,
        "nativeEventGateInitializerWord": 0x10b40,
        "nativeEventGateDataWord": 0xde89,
        "candidateCallbackDescriptorWord": 0x50c3,
        "candidateCallbackEntryWord": callback_entry,
        "candidateSchedulerTask": 20,
        "candidateTaskQueueWord": callback_words[2],
        "callbackHardwareInvocationObserved": False,
        "conditionalKAPContinuationWord": 0x1adb8,
        "callbackStatusWriteWord": 0x27c6d,
        "callbackStatusDataWord": 0xddbe,
        "installedV147ROMVerified": False,
        "dspReadyDeliveredToNative": False,
        "dspCodeExecuted": False}
