"""Whole original controller initialization under an explicit reference profile."""
from copy import deepcopy
import hashlib

from native_xap_execution import ConstantAlias


DRIVER_RAM = ((0xded8, 0xdfab), (0xe07a, 0xe08d))
_ALIASES = ((0x46e9, 0x06e9, 50), (0x5036, 0x1036, 3),
            (0x45df, 0x05df, 37), (0x46e1, 0x06e1, 8),
            (0x5cb0, 0x1cb0, 2), (0x5cb2, 0x1cb2, 2),
            (0x5d6e, 0x1d6e, 3), (0x5d71, 0x1d71, 4), (0x618c, 0x218c, 1),
            (0x5c8a, 0x1c8a, 2), (0x6185, 0x2185, 1),
            (0x5c38, 0x1c38, 2), (0x6178, 0x2178, 1),
            (0x7612, 0x3612, 0x73))
NORMALIZED_PS241A = (
    13079, 96, 8744, 336, 60416, 10519, 80, 9256, 320, 61440,
    11287, 64, 9000, 304, 62464, 11031, 48, 9000, 288, 63488,
    6423, 16, 8744, 272, 64512, 11287, 16, 9256, 256, 0,
    12056, 0, 12841, 256, 1024, 15469, 0, 15213, 256, 2048,
)


def constant_aliases():
    return tuple(ConstantAlias(artifact, logical, count,
        "Pinned original controller configuration/shape/packed response-size data; not physical MMIO")
        for artifact, logical, count in _ALIASES)


class NativeBasebandStartup:
    def __init__(self, runtime):
        self.runtime, self.initialization = runtime, None
        self.clock_initialization = None
        self.attempted = False

    def initialize(self):
        runtime, cpu = self.runtime, self.runtime.cpu
        if (self.attempted or self.initialization is not None or runtime.crt_startup is None
                or len(runtime.startup_calls) != 6 or runtime.requests or runtime.rfcomm_requests
                or runtime.protocol_startup_calls or cpu._fault is not None
                or cpu.frame_stack or cpu.frame_entry_words or cpu.steps + 320002 > cpu.max_steps
                or not cpu.irq_registers.initialized or runtime.retained_clock_initialization is not None
                or any(pc in cpu.instruction_words for pc in (0x224d4, 0x2af19, 0x239c4))):
            raise ValueError("baseband initialization requires unused original startup and a clean bounded CPU")
        self.attempted = True
        start = cpu.steps
        oscillator = cpu.reference_oscillator
        if oscillator is not None:
            runtime._call(0x23293, 0, max_steps=150000)
            if not oscillator.taps or cpu.instruction_words[-1] != 0x23395:
                raise ValueError("reference clock initializer did not calibrate and return")
            frequencies = tuple(cpu.read(a) << 16 | cpu.read(a + 1) for a in (0xe136, 0xe139, 0xe632))
            if not frequencies[0] or len(set(frequencies)) != 1:
                raise ValueError("original clock routine did not publish a consistent reference frequency")
            self.clock_initialization = {"entryWord": 0x23293, "epilogueWord": 0x23395,
                "referenceHz": frequencies[0], "selectedTap": oscillator.taps[-1],
                "syntheticTrimWindow": oscillator.window, "nativeInstructions": cpu.steps - start}
        runtime._call(0x224d4, 0)
        validated = cpu.read(0xefe1)
        calibrated = cpu.radio_calibration is not None and cpu.radio_calibration.rx_calibration is not None
        runtime._call(0x239c4, 0, max_steps=400000 if calibrated else 300000)
        pointer, count = cpu.read(0xe4b0), cpu.read(0xe4af)
        if (cpu.frame_stack or cpu.frame_entry_words or cpu._fault is not None
                or not all(pc in cpu.instruction_words for pc in (0x23db2, 0x416df, 0x2c29e, 0x2af19))
                or count != 0x800 or runtime.live_pool_allocation_words(pointer) != 40):
            raise ValueError("original controller initializer lacks its complete returned power-table state")
        lifetime = cpu.pool_lifetimes.get(pointer)
        words = tuple(cpu.read(pointer + n) for n in range(40))
        if (lifetime is None or lifetime.get("allocatedStep", -1) < start
                or lifetime.get("freedStep") is not None or words != NORMALIZED_PS241A):
            raise ValueError("original controller power table lacks its current normalized allocation")
        self.initialization = {"entryWord": 0x239c4, "epilogueWord": 0x23db2,
            "originalFunctionReturned": True, "hostParentFrameRestore": False,
            "nativeInstructions": cpu.steps - start, "powerTablePointer": pointer,
            "powerTableAllocationStep": lifetime["allocatedStep"], "powerTableWords": words,
            "powerTableSHA256": hashlib.sha256(b"".join(word.to_bytes(2, "big") for word in words)).hexdigest(),
            "powerTableEntries": 8, "packedTableCount": count,
            "validatedRetentionFlag": validated, "retainedClockCalledByOriginalInitializer": True,
            "hostSelectedInitialization": True, "hardwareMappingVerified": False,
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False}
        return deepcopy(self.initialization)

    def snapshot(self):
        return deepcopy({"kind": "ORIGINAL_REFERENCE_BASEBAND_STARTUP", "attempted": self.attempted,
            "initialization": self.initialization, "clockCalibration": self.clock_initialization, "additionalDriverRAM": {
                "spans": DRIVER_RAM, "seededWords": 0, "hardwareMappingVerified": False},
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False})
