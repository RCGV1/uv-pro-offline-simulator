"""Bounded guest EIR handle export through the original native VM allocator."""
from copy import deepcopy


EIR_PREFIX = (9, 16, 1, 0, 10, 0, 2, 0, 3, 0, 2, 10, 4, 3, 2, 31, 17, 10, 9)
EIR_SOURCE = 0x171e
EIR_WORDS = 32
EIR_COPY_WORDS = 29


class NativeEIRStartup:
    def __init__(self, runtime):
        self.runtime = runtime
        self.exports = []

    def handles_guest(self, machine, pointer):
        if type(pointer) is not int or machine.heap.blocks.get(pointer) != EIR_WORDS:
            return False
        calls = machine.hle_calls
        return (len(calls) >= 2 and calls[-2].get("selector") in (0, 9)
            and calls[-2].get("AL") == EIR_WORDS
            and calls[-2].get("returnedPointer") == pointer
            and calls[-1].get("selector") == 3 and calls[-1].get("AL") == pointer
            and calls[-1].get("source") == EIR_SOURCE
            and calls[-1].get("words") == EIR_COPY_WORDS)

    def export(self, machine, pointer):
        runtime, cpu = self.runtime, self.runtime.cpu
        if (runtime.sdp_startup is None or runtime.sdp_startup.initialization is None
                or machine.native_controller is not runtime or not self.handles_guest(machine, pointer)
                or self.exports or cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or pointer in machine.queued_payloads
                or any(row[1] == pointer for row in machine.delivered_messages)):
            raise ValueError("native EIR export requires its first exact owned guest producer")
        generation = machine.heap.generations.get(pointer)
        source_generation = machine.heap.generations.get(EIR_SOURCE)
        if (generation is None or machine.heap.blocks.get(EIR_SOURCE) != EIR_COPY_WORDS
                or source_generation is None or EIR_SOURCE in machine.queued_payloads
                or any(row[1] == EIR_SOURCE for row in machine.delivered_messages)
                or any(pointer <= task < pointer + EIR_WORDS
                    or EIR_SOURCE <= task < EIR_SOURCE + EIR_COPY_WORDS
                    for task in machine.registered_tasks())):
            raise ValueError("native EIR export cannot consume a registered task or stale allocation")
        if (any(pointer + n not in machine.initialized_data for n in range(EIR_WORDS))
                or any(EIR_SOURCE + n not in machine.initialized_data
                    for n in range(EIR_COPY_WORDS))):
            raise ValueError("native EIR export requires initialized guest source and destination")
        words = tuple(machine.read(pointer + n) for n in range(EIR_WORDS))
        source = tuple(machine.read(EIR_SOURCE + n) for n in range(EIR_COPY_WORDS))
        if (words[:EIR_COPY_WORDS] != source or words[:len(EIR_PREFIX)] != EIR_PREFIX
                or words[28:] != (0, 0, 0, 0)
                or any(type(word) is not int or not 0 <= word <= 255 for word in words)
                or any(not 32 <= word <= 126 for word in words[19:28])):
            raise ValueError("native EIR export has an unsupported guest-built payload")
        start = cpu.steps
        runtime._call(0x157eb, EIR_WORDS, ah=0, stack_words=(0, 0))
        logical = cpu.reg["AL"]
        if logical & 255 or not 0x900 <= logical < 0x4000:
            raise ValueError("original native EIR allocation left its bounded VM page window")
        slot = 0xe18e + 2 * (logical >> 8)
        backing, extent = cpu.read(slot), cpu.read(slot + 1)
        lifetime = cpu.pool_lifetimes.get(backing)
        if (extent != EIR_WORDS or runtime.live_pool_allocation_words(backing) < EIR_WORDS
                or lifetime is None or lifetime.get("allocatedStep") is None
                or lifetime.get("freedStep") is not None):
            raise ValueError("original native EIR allocation lacks a live mapped generation")
        for offset, word in enumerate(words):
            cpu.write(backing + offset, word)
        runtime._call(0x4f43c, logical)
        bitmap = cpu.read(0xe20e + ((logical >> 8) >> 4))
        if (cpu.reg["AL"] != backing or (cpu.read(slot), cpu.read(slot + 1)) != (0, 0)
                or bitmap & (1 << ((logical >> 8) & 15))
                or tuple(cpu.read(backing + n) for n in range(EIR_WORDS)) != words
                or machine.heap.generations.get(pointer) != generation
                or machine.heap.generations.get(EIR_SOURCE) != source_generation):
            raise ValueError("original native EIR handle detach changed its payload or ownership")
        if machine.heap.release(pointer) != EIR_WORDS:
            raise ValueError("native EIR source owner changed during export")
        machine.initialized_data.difference_update(range(pointer, pointer + EIR_WORDS))
        row = {"guestPointer": pointer, "guestGeneration": generation,
            "guestSourcePointer": EIR_SOURCE, "guestSourceGeneration": source_generation,
            "nativeHandle": backing,
            "nativeAllocationStep": lifetime["allocatedStep"], "nativeLogicalPointer": logical,
            "words": words, "state": "exported", "sourceReleased": True,
            "nativeEntryWords": (0x157eb, 0x4f43c), "nativeInstructions": cpu.steps - start,
            "originalFunctionsReturned": True, "fullSharedNativeHeap": False}
        self.exports.append(row)
        return deepcopy(row)

    def send(self, pointer, words):
        if (len(self.exports) != 1 or self.exports[0]["state"] != "exported"
                or type(words) is not tuple or len(words) != 11
                or words != (0x0c52, 11, 0, self.exports[0]["nativeHandle"])
                    + (0,) * 7):
            raise ValueError("native EIR send requires the exact first DM0c52 owned handle request")
        row = self.exports[0]
        if (self.runtime.cpu.pool_lifetimes.get(row["nativeHandle"], {}).get("allocatedStep")
                != row["nativeAllocationStep"] or self.runtime.cpu.pool_lifetimes[
                    row["nativeHandle"]].get("freedStep") is not None):
            raise ValueError("native EIR handle was freed or reused before send")
        result = self.runtime.send_dm(pointer, words)
        self.runtime.cpu.eir_copy_provenance = {"nativeHandle": row["nativeHandle"],
            "nativeAllocationStep": row["nativeAllocationStep"], "words": row["words"]}
        row.update(state="queued", nativeStepsAfterSend=result["nativeStepsAfterSend"])
        return result

    def confirmation(self, payload):
        runtime, cpu = self.runtime, self.runtime.cpu
        if len(self.exports) != 1 or self.exports[0]["state"] != "queued":
            raise ValueError("native EIR confirmation lacks its unique queued handle")
        row = self.exports[0]
        matching = [store for store in cpu.eir_producers if store["nativePayload"] == payload]
        reply_lifetime = cpu.pool_lifetimes.get(payload)
        if (len(matching) != 1 or matching[0]["nativeStep"] <= row["nativeStepsAfterSend"]
                or reply_lifetime is None
                or reply_lifetime.get("allocatedStep") != matching[0]["nativeAllocationStep"]
                or reply_lifetime.get("freedStep") is not None
                or runtime.live_pool_allocation_words(payload) != 4
                or tuple(cpu.read(payload + n) for n in range(3)) != (0xe52, 0x10, 0)
                or len(runtime.requests) == 0 or runtime.requests[-1]["words"] !=
                    (0xc52, 11, 0, row["nativeHandle"]) + (0,) * 7
                or cpu.read(0xe89a) != 0):
            raise ValueError("native EIR confirmation lacks its original request and producer")
        source_lifetime = cpu.pool_lifetimes.get(row["nativeHandle"])
        retained = cpu.read(0xe5ab)
        retained_lifetime = cpu.pool_lifetimes.get(retained)
        if (source_lifetime is None or source_lifetime.get("allocatedStep") != row["nativeAllocationStep"]
                or source_lifetime.get("freedStep") is None
                or source_lifetime["freedStep"] <= row["nativeStepsAfterSend"]
                or source_lifetime.get("freeStoreWord") != 0x1486f
                or not retained or retained == row["nativeHandle"]
                or retained_lifetime is None or retained_lifetime.get("allocatedStep") is None
                or retained_lifetime.get("freedStep") is not None
                or cpu.read(0xe5ac) != 10 or cpu.read(0xe5a9) != 0):
            raise ValueError("native EIR confirmation lacks source cleanup and retained object ownership")
        return deepcopy({"nativeProducerStore": matching[0],
            "nativeEIRReply": {"requestType": 0xc52, "nativeHandle": row["nativeHandle"],
                "sourceFreedStep": source_lifetime["freedStep"], "retainedObject": retained,
                "retainedAllocationStep": retained_lifetime["allocatedStep"],
                "controllerReplyGeneratedByOriginalCode": True,
                "physicalControllerVerified": False}})

    def mark_delivered(self, payload):
        if (len(self.exports) != 1 or self.exports[0]["state"] != "queued"
                or not any(store["nativePayload"] == payload
                    for store in self.runtime.cpu.eir_producers)):
            raise ValueError("native EIR delivery changed its queued producer")
        self.exports[0]["state"] = "retained"

    def snapshot(self):
        return deepcopy({"kind": "PINNED_NATIVE_EIR_STARTUP", "exports": self.exports,
            "nativeCompletionGeneratedByOriginalCode": bool(self.runtime.cpu.eir_producers),
            "physicalControllerVerified": False, "fullSharedNativeHeap": False})
