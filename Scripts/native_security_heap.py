"""Explicit synthetic heap ingress for bounded original DM security requests.

This is a marshalling adapter, not a shared/native guest heap backend. Unknown
guest bytes require supplied fixture words; they never acquire allocator zeros.
"""
from copy import deepcopy
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native security-input key")
        result[key] = value
    return result


class NativeSecurityHeapInput:
    __slots__ = ("tail_words", "sha256", "label")

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("native security-input configuration is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("native security-input attributes cannot be deleted")

    def __init__(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError("native security input requires bounded JSON bytes")
        value = json.loads(raw, object_pairs_hook=_object)
        if (type(value) is not dict or set(value) != {"kind", "schema", "provenance", "tailWords"}
                or value["kind"] != "UVPRO_NATIVE_SECURITY_HEAP_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native security input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or len(provenance["label"]) > 1024):
            raise ValueError("native security input requires explicit synthetic-fixture provenance")
        words = value["tailWords"]
        if (type(words) is not list or len(words) != 2
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)):
            raise ValueError("native security tail requires exactly two explicit uint16 words")
        self.tail_words, self.sha256, self.label = tuple(words), hashlib.sha256(raw).hexdigest(), provenance["label"]

    def to_report(self):
        return {"kind": "EXPLICIT_SYNTHETIC_SECURITY_HEAP_INPUT", "sha256": self.sha256,
            "label": self.label, "tailWords": list(self.tail_words), "guestOffsets": [26, 27],
            "hardwareCaptureVerified": False, "fullNativeVMHeapBackend": False}


class NativeSecurityHeapBridge:
    def __init__(self, runtime, source):
        self.runtime, self.source = runtime, source
        self.ingress = []

    def request_words(self, machine, pointer):
        if type(pointer) is not int or machine.heap.blocks.get(pointer) != 28:
            raise ValueError("security ingress requires an exact owned 28-word guest allocation")
        words = tuple(machine.read(pointer + offset) for offset in range(26))
        if words[0] != 0x380 or words[1] & 0x400:
            raise ValueError("security ingress requires DM0380 with the optional encryption-size fields disabled")
        unknown = tuple(offset for offset in (26, 27)
            if pointer + offset not in machine.initialized_data and machine.heap_input is None)
        tail = tuple(self.source.tail_words[offset - 26] if offset in unknown else machine.read(pointer + offset)
            for offset in (26, 27))
        return words + tail, unknown

    def send(self, source_pointer, words, synthetic_offsets):
        runtime, cpu = self.runtime, self.runtime.cpu
        if (type(source_pointer) is not int or not 0x1000 <= source_pointer <= 0x4000 - 28
                or type(words) is not tuple or len(words) != 28
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or words[0] != 0x380 or words[1] & 0x400
                or type(synthetic_offsets) is not tuple
                or any(type(offset) is not int for offset in synthetic_offsets)
                or synthetic_offsets not in ((), (26,), (27,), (26, 27))):
            raise ValueError("security ingress requires a bounded explicit DM0380 payload")
        if any(words[offset] != self.source.tail_words[offset - 26] for offset in synthetic_offsets):
            raise ValueError("synthetic security tail differs from its explicit input")
        first = (not self.ingress and len(runtime.requests) == 3
            and tuple(row["words"][0] for row in runtime.requests) == (0x300, 0x1001, 0x301)
            and len(runtime.vm_messages.transfers) == 4 and not runtime.vm_messages.owned
            and all(row["released"] for row in runtime.vm_messages.transfers))
        repeat = (runtime.native_payload_aliases and runtime.att_startup is not None
            and 1 <= len(self.ingress) < 16 and len(runtime.vm_messages.transfers) >= 7
            and all(row["released"] for row in runtime.vm_messages.transfers[:6])
            and all(row["state"] == "queued" and row["sourceReleased"] for row in self.ingress)
            and len(cpu.security_producers) == len(self.ingress)
            and all(any(transfer.get("nativeProducerStore", {}).get("nativeStep") == store["nativeStep"]
                for transfer in runtime.vm_messages.transfers if transfer.get("primitiveType") == 0x3c0)
                for store in cpu.security_producers))
        if not (first or repeat):
            raise ValueError("security ingress requires the four consumed original startup confirmations")
        for queue in (0xe89a, 0xe899, 0xe89b, 0xe89c, 0xe89d, 0xe8af, 0xe2ca):
            if cpu.read(queue):
                raise ValueError("security ingress requires idle reference queues")
        start = cpu.steps
        row = {"sourceLogicalPointer": source_pointer, "words": words,
            "syntheticGuestOffsets": synthetic_offsets, "state": "allocating",
            "nativeLogicalPointer": None, "nativePayload": None,
            "nativeAllocatorEntryWord": 0x157eb, "allocatorOwnerContextFixture": [0, 0],
            "sourceReleased": False, "nativeOwnershipTransferred": False, "fullNativeVMHeapBackend": False}
        self.ingress.append(row)
        # Original malloc/map routine; explicit null owner context and pool mode.
        # The outer VM wrapper's current-task context is not fabricated here.
        runtime._call(0x157eb, 28, ah=0, stack_words=(0, 0))
        logical = cpu.reg["AL"]
        row.update(nativeLogicalPointer=logical, state="allocated")
        if logical & 255 or not 0x900 <= logical < (0x4000 if runtime.native_payload_aliases else 0x1000):
            raise ValueError("native security allocation is outside the isolated handle window")
        slot = 0xe18e + 2 * (logical >> 8)
        native, extent = cpu.read(slot), cpu.read(slot + 1)
        row["nativePayload"] = native
        if extent != 28 or runtime.live_pool_allocation_words(native) != 32:
            raise ValueError("native security allocation has the wrong owned extent or pool class")
        for offset, word in enumerate(words):
            cpu.write(native + offset, word)
        queued_before = cpu.read(0xe27d)
        row["nativeQueueCountBeforeSend"] = queued_before
        row["state"] = "sending"
        runtime._call(0x4f467, logical)
        row["state"] = "native-send-returned"
        if (cpu.read(slot), cpu.read(slot + 1)) != (0, 0):
            raise ValueError("native security sender did not detach the owned handle")
        if cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15)):
            raise ValueError("native security sender left the owned handle bitmap set")
        head = cpu.read(0xe89a)
        if (not head or cpu.read(head) != 0 or cpu.read(head + 1) != 4
                or cpu.read(head + 2) != native or cpu.read(0xe27d) != queued_before + 1):
            raise ValueError("native security sender did not queue the original allocation")
        row["nativeOwnershipTransferred"] = True
        cpu.pc = 0x31bbb
        cpu.step()
        cpu.step()
        if cpu.pc != 0x31bbd:
            raise ValueError("original void ABI projection changed")
        from probe_native_dm import RETURN_FIXTURE
        cpu.pc = RETURN_FIXTURE
        row.update(state="queued", nativeInstructions=cpu.steps - start,
            nativeStepsAfterSend=cpu.steps,
            voidABIRegisters={"AH": cpu.reg["AH"], "AL": cpu.reg["AL"]}, nativeQueueHead=head)
        runtime.requests.append({"logicalPointer": logical, "sourceLogicalPointer": source_pointer,
            "words": words, "storage": "explicit-hle-to-native-owned-heap-marshalling",
            "nativeInstructions": row["nativeInstructions"], "nativeQueueHead": head,
            "voidABIRegisters": row["voidABIRegisters"]})
        return deepcopy(row)

    def snapshot(self):
        return {"input": self.source.to_report(), "ingress": deepcopy(self.ingress),
            "physicalHeapMapVerified": False, "fullNativeVMHeapBackend": False,
            "controllerCompletionsInvented": 0}
