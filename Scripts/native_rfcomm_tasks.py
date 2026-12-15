"""Experimental reference RFCOMM/L2CAP dispatch; not verified silicon behavior.

The sole extra BC2 register effect is a call-site inference. The ordinary
compiler contract still leaves AH/X unknown at every other BC2 instruction.
"""
from native_vm_messages import NativeVMCPU
from native_xap_execution import ConstantAlias


CONTEXT_SLOT = 0xa408


def memory_inputs():
    return ({CONTEXT_SLOT: 0, 0xe89c: 0, 0xeb28: 0, 0xeb29: 0, 0xeb2a: 0},
        ((CONTEXT_SLOT, CONTEXT_SLOT + 1),),
        (ConstantAlias(0x61e6, 0x21e6, 6, "Pinned original RFCOMM zero-initialized handler template"),
         ConstantAlias(0x5b3e, 0x1b3e, 20, "Pinned native DM primitive-shape directory"),
         ConstantAlias(0x5cfa, 0x1cfa, 20, "Pinned native DM HCI-information primitive shapes"),
         ConstantAlias(0x5ebf, 0x1ebf, 5, "Pinned native local-version confirmation layout program"),
         ConstantAlias(0x6052, 0x2052, 29 * 3, "Pinned native DM 29-record HCI opcode bitmap directory"),
         ConstantAlias(0x6192, 0x2192, 6, "Pinned native HCI-information request/response opcode bitmap words")))


class ExperimentalRFCOMMCPU(NativeVMCPU):
    def _compiler_block_copy(self, item):
        if item.start != 0x4d5d5:
            return super()._compiler_block_copy(item)
        destination = self.reg["AH"]
        if (self.reg["AL"] != 6 or self.reg["X"] != 0x21e6
                or destination != self.reg["Y"] + 3
                or tuple(self.read(0x21e6 + n) for n in range(6)) != (0,) * 6):
            raise ValueError("experimental RFCOMM BC2 inference requires the exact original frame/template")
        super()._compiler_block_copy(item)
        # The original ADD AH,-8 then passes the dequeue ID-output slot Y+1.
        # This constrains AH to destination+6, but is not a hardware capture.
        self.reg["AH"] = destination + 6
        self._unknown_registers.discard("AH")
        self._copy_events[-1]["inferredAHAfter"] = destination + 6
        self._copy_events[-1]["registerEffectEvidence"] = "reference call-site inference; silicon unverified"

    def snapshot(self):
        result = super().snapshot()
        result["experimentalRFCOMMBC2Inference"] = {"enabled": True,
            "word": 0x4d5d5, "postAH": "destination + 6", "hardwareVerified": False,
            "unknownXAndFlagsPreserved": True}
        return result
