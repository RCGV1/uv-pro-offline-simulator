"""Pinned owned and borrowed SDP transfers; no fabricated handles or replies."""
from copy import deepcopy
import hashlib

from native_xap_execution import NativeExecutionError


# Pinned v147 serialized Device-ID attributes. Four uint16 wire values are
# patched into the constant template's ff/ff octets by the guest.
DEVICE_ID_RECORD = (9, 0, 1, 53, 3, 25, 18, 0, 9, 2, 0, 9, 1, 3, 9, 2, 1,
    9, 0, 10, 9, 2, 2, 9, 0, 2, 9, 2, 3, 9, 0, 3, 9, 2, 4, 40, 1,
    9, 2, 5, 9, 0, 1)
DEVICE_ID_VALUE_OCTETS = frozenset((18, 19, 24, 25, 30, 31, 41, 42))
DEVICE_ID_TEMPLATE = tuple(255 if n in DEVICE_ID_VALUE_OCTETS else word
    for n, word in enumerate(DEVICE_ID_RECORD))
VOICE_GATEWAY_SOURCE = 0xbcd0
VOICE_GATEWAY_RECORD = (9, 0, 1, 53, 6, 25, 17, 31, 25, 18, 3,
    9, 0, 4, 53, 12, 53, 3, 25, 1, 0, 53, 5, 25, 0, 3, 8, 3,
    9, 0, 9, 53, 8, 53, 6, 25, 17, 30, 9, 1, 7, 9, 1, 0,
    37, 13, 86, 111, 105, 99, 101, 32, 71, 97, 116, 101,
    119, 97, 121, 9, 3, 1, 8, 1, 9, 3, 17, 9, 0, 228)
VOICE_GATEWAY_VALUE_OCTETS = frozenset((27, 40, 69))
VOICE_GATEWAY_TEMPLATE = tuple({27: 0, 40: 1, 69: 0}.get(n, word)
    for n, word in enumerate(VOICE_GATEWAY_RECORD))
STATIC_GUEST_POINTER = 0x8f71
STATIC_NATIVE_HANDLE = 0x5b71
STATIC_RECORD_WORDS = 64
STATIC_RECORD_SHA256 = "4c93481cf97e96248f3394b5b10d5c5e87c14b917ebb71ae8a2525546b14f9a9"
SPP_GUEST_POINTER = 0xb7ea
SPP_NATIVE_HANDLE = 0x83ea
SPP_RECORD_WORDS = 50
SPP_RECORD_SHA256 = "3fd02fc0628e1cd57361ff667ec994cc8bb64a318aa568958a20a5ec486e35ab"
SPP_SERVER_ID = 0x112f


class NativeSDPStartup:
    def __init__(self, runtime):
        self.runtime = runtime
        self.initialization = None
        self.exports, self.requests = [], []
        self.constant_reads = []

    def handles_constant_rom_word(self, bank, address):
        return (type(bank) is int and type(address) is int and
            (bank == 0x2010 and 0x4f71 <= address < 0x4f71 + STATIC_RECORD_WORDS
             or bank == 0x2016 and 0x47ea <= address < 0x47ea + SPP_RECORD_WORDS))

    def read_constant_rom_word(self, cpu, bank, address):
        if (not self.handles_constant_rom_word(bank, address)
                or not cpu._executing or cpu.pc != 0x27b0d
                or not cpu.frame_entry_words or cpu.frame_entry_words[-1] != 0x27aff
                or 0x4a36a not in cpu.frame_entry_words
                or len(self.constant_reads) >= 8192):
            raise NativeExecutionError("SDP-ROM-window-outside-original-reader", address)
        source = STATIC_GUEST_POINTER if bank == 0x2010 else SPP_GUEST_POINTER
        digest = STATIC_RECORD_SHA256 if bank == 0x2010 else SPP_RECORD_SHA256
        matches = [row for row in self.exports if row["guestPointer"] == source
            and row["state"] in ("queued", "retained")]
        if (len(matches) != 1 or matches[0]["sourceReleased"]
                or matches[0]["sourceSHA256"] != digest):
            raise NativeExecutionError("SDP-ROM-source-not-exported", address)
        row = matches[0]
        image_base = (cpu.read(0xe846) << 16) | cpu.read(0xe847)
        absolute = ((bank - 0x2000) // 2) * 0x1000 + address - 0x4000
        guest = absolute - image_base
        if (image_base != row["nativeImageBaseWord"]
                or cpu.scratch.get(0xfff9) != (absolute & 65535)):
            raise NativeExecutionError("SDP-ROM-reader-address-mismatch", address)
        value = row["words"][guest - source]
        self.constant_reads.append({"word": cpu.pc, "bank": bank, "address": address,
            "guestPointer": guest, "value": value})
        return value

    def _clean_cpu(self, budget=40002):
        cpu = self.runtime.cpu
        if (cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or cpu.steps + budget > cpu.max_steps):
            raise ValueError("native SDP transfer requires a clean bounded returned CPU")
        if self.runtime.crt_startup is None or len(self.runtime.startup_calls) != 6:
            raise ValueError("native SDP transfer requires original reference controller startup")

    def initialize(self):
        self._clean_cpu(20001)
        cpu = self.runtime.cpu
        if (self.initialization is not None or self.exports or self.requests
                or any(pc in cpu.instruction_words for pc in (0x4d6d4, 0x6adfb, 0x6a907))
                or not cpu.read(0xe2ee)
                or any(cpu.read(address) for address in range(0xeb44, 0xeb4e))):
            raise ValueError("native SDP initialization requires unused gated server state")
        start = cpu.steps
        self.runtime._call(0x4d6d4, 0)
        if not all(pc in cpu.instruction_words for pc in (0x6adfb, 0x6a907, 0x6a8a7)):
            raise ValueError("original SDP client/server initialization did not execute")
        self.initialization = {"entryWord": 0x4d6d4, "originalFunctionReturned": True,
            "nativeInstructions": cpu.steps - start, "hostSelectedInitialization": True,
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False}
        return deepcopy(self.initialization)

    def quarantined_owners(self, machine):
        return tuple(row["guestPointer"] for row in self.exports if not row["sourceReleased"]
            and row["guestGeneration"] is not None
            and machine.heap.generations.get(row["guestPointer"]) == row["guestGeneration"])

    def quarantine_contains(self, machine, pointer, count=1):
        if type(pointer) is not int or type(count) is not int or count < 1:
            return False
        end = pointer + count
        for row in self.exports:
            generation = row["guestGeneration"]
            if generation is None or row["sourceReleased"]:
                continue
            source = row["guestPointer"]
            if source < end and pointer < source + row["wordCount"] and machine.heap.generations.get(source) == generation:
                return True
        return False

    def _live_export(self, handle):
        if type(handle) is not int:
            raise ValueError("native SDP export requires an exact native handle")
        lifetime = self.runtime.cpu.pool_lifetimes.get(handle)
        matches = [row for row in self.exports if row.get("nativeHandle") == handle
            and row["state"] in ("exported", "queued", "retained") and lifetime is not None
            and row.get("nativeAllocationStep") == lifetime.get("allocatedStep")]
        if len(matches) != 1:
            raise ValueError("native SDP handle has no unique current export ownership")
        row, cpu = matches[0], self.runtime.cpu
        if (lifetime is None or lifetime.get("allocatedStep") != row["nativeAllocationStep"]
                or lifetime.get("freedStep") is not None
                or self.runtime.live_pool_allocation_words(handle) != row["allocationWords"]):
            raise ValueError("native SDP handle has a stale or freed allocation generation")
        return row

    @staticmethod
    def handles_constant(pointer):
        return type(pointer) is int and pointer in (STATIC_GUEST_POINTER, SPP_GUEST_POINTER)

    def export_constant(self, machine, pointer):
        self._clean_cpu()
        if pointer == STATIC_GUEST_POINTER:
            count, handle, digest = STATIC_RECORD_WORDS, STATIC_NATIVE_HANDLE, STATIC_RECORD_SHA256
            descriptor = (pointer + count, count, pointer)
        elif pointer == SPP_GUEST_POINTER:
            count, handle, digest = SPP_RECORD_WORDS, SPP_NATIVE_HANDLE, SPP_RECORD_SHA256
            descriptor = (SPP_SERVER_ID, count, pointer)
            requests = [row for row in self.runtime.rfcomm_requests
                if row["words"] == (0x601, 0, 0, SPP_SERVER_ID, 1)]
            replies = [row for row in self.runtime.vm_messages.transfers
                if row.get("primitiveType") == 0x681
                and row.get("deliveredWords") == (0x681, 0x10, 1, 1, SPP_SERVER_ID)
                and row["released"]]
            if len(requests) != 1 or len(replies) != 1:
                raise ValueError("native SPP constant export requires the original RFCOMM server binding")
        else:
            raise ValueError("native SDP constant export requires a pinned ROM pointer")
        if (not self.handles_constant(pointer) or self.initialization is None
                or machine.pc != 0x289 or machine.reg["X"] != 120 or machine.reg["AL"] != pointer
                or not machine.rom_start <= pointer < pointer + count <= machine.rom_end
                or len(self.exports) >= 64
                or any(row["guestPointer"] == pointer for row in self.exports)):
            raise ValueError("native SDP constant export requires the exact original API and ROM source")
        if not machine.delivered_messages or machine.delivered_messages[-1][0] != 63:
            raise ValueError("native SDP constant export requires the current original descriptor message")
        message = machine.delivered_messages[-1][1]
        if (machine.heap.blocks.get(message) != 3 or message not in machine.heap.generations
                or message in machine.queued_payloads
                or tuple(machine.read(message + n) for n in range(3))
                    != descriptor):
            raise ValueError("native SDP constant export requires its exact live length/source descriptor")
        words = tuple(machine.read(pointer + n) for n in range(count))
        if (any(type(word) is not int or not 0 <= word <= 255 for word in words)
                or hashlib.sha256(bytes(words)).hexdigest() != digest):
            raise ValueError("native SDP constant source differs from the pinned service record")
        cpu = self.runtime.cpu
        image_base = (cpu.read(0xe846) << 16) | cpu.read(0xe847)
        if image_base != 0:
            raise ValueError("native SDP constant export requires its pinned zero image base")
        before_pool = deepcopy(cpu.pool_lifetimes)
        before_guest = dict(machine.heap.blocks)
        start = cpu.steps
        self.runtime._call(0x4f43c, pointer)
        if (cpu.reg["AL"] != handle or cpu._fault is not None
                or cpu.frame_stack or cpu.frame_entry_words
                or cpu.pool_lifetimes != before_pool or machine.heap.blocks != before_guest
                or ((cpu.read(0xe846) << 16) | cpu.read(0xe847)) != image_base
                or tuple(machine.read(pointer + n) for n in range(count)) != words):
            raise ValueError("original SDP constant-handle path changed its borrowed source")
        row = {"guestPointer": pointer, "guestGeneration": None,
            "wordCount": count, "words": words,
            "sourceSHA256": digest, "sourceStorage": "read-only guest constant",
            "sourceReleased": False, "state": "exported", "nativeHandle": cpu.reg["AL"],
            "descriptorPointer": message, "descriptorGeneration": machine.heap.generations[message],
            "descriptorWords": descriptor,
            "expectedSenderWords": (0x800, 0, 2 if pointer == STATIC_GUEST_POINTER else 0,
                count, handle),
            "nativeImageBaseWord": image_base,
            "nativePoolAllocationCreated": False, "fullSharedNativeHeap": False,
            "nativeInstructions": cpu.steps - start, "nativeEntryWords": (0x4f43c, 0x4a356),
            "originalFunctionsReturned": True}
        self.exports.append(row)
        return deepcopy(row)

    def _borrowed_export(self, machine, handle):
        matches = [row for row in self.exports if row.get("nativeHandle") == handle
            and row.get("sourceStorage") == "read-only guest constant" and row["state"] == "exported"]
        if len(matches) != 1 or machine is None or machine.native_controller is not self.runtime:
            raise ValueError("native SDP constant handle has no unique current export")
        row = matches[0]
        message = row["descriptorPointer"]
        if (machine.heap.blocks.get(message) != 3
                or machine.heap.generations.get(message) != row["descriptorGeneration"]
                or message in machine.queued_payloads
                or not machine.delivered_messages or machine.delivered_messages[-1] != (63, message)
                or tuple(machine.read(message + n) for n in range(3)) != row["descriptorWords"]
                or tuple(machine.read(row["guestPointer"] + n) for n in range(row["wordCount"])) != row["words"]
                or hashlib.sha256(bytes(row["words"])).hexdigest() != row["sourceSHA256"]):
            raise ValueError("native SDP constant send requires its unchanged live guest descriptor")
        return row

    def export_record(self, machine, pointer):
        self._clean_cpu()
        count = machine.heap.blocks.get(pointer) if type(pointer) is int else None
        if count == len(DEVICE_ID_RECORD):
            source, template, mutable, expected_words, schema = (0x863a, DEVICE_ID_TEMPLATE,
                DEVICE_ID_VALUE_OCTETS, None, "pinned v147 serialized Device-ID attribute bytes")
        elif count == len(VOICE_GATEWAY_RECORD):
            source, template, mutable, expected_words, schema = (VOICE_GATEWAY_SOURCE,
                VOICE_GATEWAY_TEMPLATE, VOICE_GATEWAY_VALUE_OCTETS, VOICE_GATEWAY_RECORD,
                "pinned v147 Voice Gateway service-record bytes")
        else:
            raise ValueError("native SDP export requires one exact bounded owned record schema")
        if (type(pointer) is not int
                or pointer not in machine.heap.generations or len(self.exports) >= 64
                or pointer in machine.queued_payloads
                or any(row[1] == pointer for row in machine.delivered_messages)):
            raise ValueError("native SDP export requires an exact bounded owned Device-ID byte record")
        generation = machine.heap.generations[pointer]
        if any(row["guestPointer"] == pointer and row["guestGeneration"] == generation for row in self.exports):
            raise ValueError("native SDP source generation has already been exported or quarantined")
        if any(pointer <= task < pointer + count for task in machine.registered_tasks()):
            raise ValueError("native SDP export cannot consume registered task ownership")
        if (not machine.rom_start <= source < source + count <= machine.rom_end
                or any(pointer + n not in machine.initialized_data for n in range(count))):
            raise ValueError("native SDP export requires the complete initialized pinned byte-record source")
        words = tuple(machine.read(pointer + n) for n in range(count))
        constant = tuple(machine.read(source + n) for n in range(count))
        if (constant != template
                or any(type(word) is not int or not 0 <= word <= 255 for word in words)
                or expected_words is not None and words != expected_words
                or any(word != template[n] for n, word in enumerate(words)
                    if n not in mutable)):
            raise ValueError("native SDP export has an unsupported serialized payload schema")
        writes = [row for row in machine.hle_calls if row["selector"] in (0, 9, 3)
            and (row.get("returnedPointer") == pointer or row["selector"] == 3 and row["AL"] == pointer)]
        if (len(writes) < 2 or writes[-2].get("returnedPointer") != pointer
                or writes[-2]["AL"] != count or writes[-1]["selector"] != 3
                or writes[-1].get("source") != source or writes[-1].get("words") != count):
            raise ValueError("native SDP export lacks its original allocation/constant-copy provenance")
        row = {"guestPointer": pointer, "guestGeneration": generation, "wordCount": len(words),
            "words": words, "state": "allocating", "sourceReleased": False,
            "nativeHandle": None, "payloadSchema": schema,
            "fullSharedNativeHeap": False, "syntheticPayloadWords": 0}
        self.exports.append(row)
        runtime, cpu, start = self.runtime, self.runtime.cpu, self.runtime.cpu.steps
        runtime._call(0x157eb, len(words), ah=0, stack_words=(0, 0))
        logical = cpu.reg["AL"]
        if logical & 255 or not 0x900 <= logical < 0x4000:
            raise ValueError("original SDP buffer allocation did not select an ordinary native VM page")
        slot = 0xe18e + 2 * (logical >> 8)
        backing, extent = cpu.read(slot), cpu.read(slot + 1)
        capacity = runtime.live_pool_allocation_words(backing)
        lifetime = cpu.pool_lifetimes.get(backing)
        if (extent != len(words) or capacity < len(words) or lifetime is None
                or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
            raise ValueError("original SDP buffer lacks its live exact allocation/mapping generation")
        row.update(state="mapped", nativeLogicalPointer=logical, nativeHandle=backing,
            allocationWords=capacity, nativeAllocationStep=lifetime["allocatedStep"])
        for n, word in enumerate(words):
            cpu.write(backing + n, word)
        row["state"] = "exporting"
        runtime._call(0x4f43c, logical)
        if (cpu.reg["AL"] != backing or (cpu.read(slot), cpu.read(slot + 1)) != (0, 0)
                or cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))
                or tuple(cpu.read(backing + n) for n in range(len(words))) != words
                or machine.heap.generations.get(pointer) != generation):
            raise ValueError("original SDP handle export failed its detach/ownership checks")
        row["state"] = "exported"
        self._live_export(backing)
        released = machine.heap.release(pointer)
        if released != len(words):
            raise ValueError("native SDP source owner changed during export")
        machine.initialized_data.difference_update(range(pointer, pointer + released))
        row.update(sourceReleased=True, nativeInstructions=cpu.steps - start,
            nativeEntryWords=(0x157eb, 0x4f43c), originalFunctionsReturned=True)
        return deepcopy(row)

    def send_record(self, pointer, words, *, machine=None):
        self._clean_cpu()
        if (self.initialization is None or type(words) is not tuple or len(words) != 5
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or words[0] != 0x800 or len(self.requests) >= 64):
            raise ValueError("native SDP sender requires initialized startup and an exact register primitive")
        borrowed = words[4] in (STATIC_NATIVE_HANDLE, SPP_NATIVE_HANDLE)
        row = self._borrowed_export(machine, words[4]) if borrowed else self._live_export(words[4])
        if (row["state"] != "exported" or row["sourceReleased"] == borrowed
                or words[3] != row["wordCount"]
                or borrowed and words != row["expectedSenderWords"]):
            raise ValueError("native SDP sender requires one exact unsent record source and length")
        if self.runtime.cpu.read(0xe89f):
            raise ValueError("native SDP sender requires an idle destination queue")
        result = self.runtime._send_primitive(0x4f460, 0xe89f, self.requests, pointer, words)
        cpu = self.runtime.cpu
        head = cpu.read(0xe89f)
        outer = cpu.read(head + 2)
        if (cpu.read(head) != 0 or cpu.read(head + 1) != 7
                or tuple(cpu.read(outer + n) for n in range(5)) != (0x800, 0x10, words[2], words[3], words[4])):
            raise ValueError("original SDP sender did not preserve the owned record and reserved field")
        lifetime = cpu.pool_lifetimes.get(outer)
        if lifetime is None or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None:
            raise ValueError("original SDP outer request lacks its current pool generation")
        result.update(nativeOuterPayload=outer, nativeOuterAllocationStep=lifetime["allocatedStep"],
            nativeHandle=words[4], nativeRecordWords=words[3], reservedWord=words[2],
            nativeRecordAllocationStep=row.get("nativeAllocationStep"), sourceBorrowed=borrowed,
            sourceSHA256=row.get("sourceSHA256"),
            reservedWordFreshInitializationProved=False, originalFunctionReturned=True)
        self.requests[-1] = deepcopy(result)
        row.update(state="queued", nativeStepsAfterSend=result["nativeStepsAfterSend"])
        return deepcopy(result)

    def confirmation(self, payload):
        runtime, cpu = self.runtime, self.runtime.cpu
        stores = cpu.sdp_producers
        matching = [n for n, store in enumerate(stores) if store["nativePayload"] == payload]
        index = matching[-1] if matching else None
        used = {row.get("nativeProducerStore", {}).get("nativeStep")
            for row in runtime.vm_messages.transfers if row.get("primitiveType") == 0x840}
        if (index is None or index >= len(self.requests) or stores[index]["nativeStep"] in used
                or stores[index]["nativeStep"] <= self.requests[index]["nativeStepsAfterSend"]
                or runtime.live_pool_allocation_words(payload) < 6):
            raise ValueError("native SDP confirmation lacks its current original request/producer generation")
        request = self.requests[index]
        words = tuple(cpu.read(payload + n) for n in range(6))
        if words[:2] != (0x840, 0x10):
            raise ValueError("native SDP confirmation has an unexpected original destination")
        outer = cpu.pool_lifetimes.get(request["nativeOuterPayload"])
        if (outer is None or outer.get("allocatedStep") != request["nativeOuterAllocationStep"]
                or outer.get("freedStep") is None or outer["freedStep"] <= request["nativeStepsAfterSend"]):
            raise ValueError("native SDP consumer did not free its original outer request")
        candidates = [row for row in self.exports if row["nativeHandle"] == request["nativeHandle"]
            and row.get("nativeAllocationStep") == request["nativeRecordAllocationStep"]
            and row["state"] in ("queued", "retained", "rejected")]
        if len(candidates) != 1:
            raise ValueError("native SDP confirmation has no unique original record export")
        exported = candidates[0]
        borrowed = request.get("sourceBorrowed") is True
        if borrowed:
            if (exported.get("sourceStorage") != "read-only guest constant"
                    or exported["guestPointer"] not in (STATIC_GUEST_POINTER, SPP_GUEST_POINTER)
                    or exported["sourceReleased"]
                    or hashlib.sha256(bytes(exported["words"])).hexdigest() != exported["sourceSHA256"]
                    or exported["sourceSHA256"] != (STATIC_RECORD_SHA256
                        if exported["guestPointer"] == STATIC_GUEST_POINTER else SPP_RECORD_SHA256)
                    or request["nativeHandle"] != exported["nativeHandle"]
                    or request["nativeRecordAllocationStep"] is not None
                    or request["words"] != exported["expectedSenderWords"]
                    or request["nativeRecordWords"] != exported["wordCount"]
                    or request["nativeHandle"] in cpu.pool_lifetimes):
                raise ValueError("native SDP borrowed confirmation has changed source or ownership")
        record_id = (words[3] << 16) | words[4]
        record = None
        if words[5] == 0:
            if not borrowed:
                self._live_export(request["nativeHandle"])
            pointer, seen, last = cpu.read(0xeb46), set(), 0
            while pointer:
                if pointer in seen or len(seen) >= 64 or runtime.live_pool_allocation_words(pointer) < 12:
                    raise ValueError("native SDP database has invalid live metadata ownership")
                seen.add(pointer)
                fields = tuple(cpu.read(pointer + n) for n in range(12))
                if fields[11] == request["nativeHandle"]:
                    actual_id = sum(fields[7 + n] << (24 - n * 8) for n in range(4))
                    if record is not None or actual_id != record_id or (fields[1] << 8 | fields[2]) != exported["wordCount"]:
                        raise ValueError("native SDP database record identity/length differs from its original confirmation")
                    retention = [row for row in cpu.sdp_retentions if row["nativeHandle"] == fields[11]
                        and row["nativeRecordNode"] == pointer and row["nativeStep"] > request["nativeStepsAfterSend"]]
                    if len(retention) != 1:
                        raise ValueError("native SDP record lacks its original retention store")
                    record = {"nativeHandle": fields[11], "nativeRecordNode": pointer,
                        "recordID": record_id, "recordWords": fields,
                        "nativeAllocationStep": exported.get("nativeAllocationStep"),
                        "sourceBorrowed": borrowed, "payloadRetained": True}
                last, pointer = pointer, fields[0]
            if record is None or last != cpu.read(0xeb45):
                raise ValueError("native SDP success has no matching retained database record")
            exported.update(state="retained", recordID=record_id, nativeRecordNode=record["nativeRecordNode"])
        else:
            lifetime = cpu.pool_lifetimes.get(request["nativeHandle"])
            if (words[5] not in (0x2001, 0x2002)
                    or borrowed and lifetime is not None
                    or not borrowed and (lifetime is None
                        or lifetime.get("allocatedStep") != exported["nativeAllocationStep"]
                        or lifetime.get("freedStep") is None)):
                raise ValueError("native SDP rejection did not end the original record allocation")
            exported["state"] = "rejected"
            record = {"nativeHandle": request["nativeHandle"], "recordID": record_id,
                "sourceBorrowed": borrowed, "payloadRetained": False}
        return {"nativeProducerStore": deepcopy(stores[index]), "nativeSDPRecord": deepcopy(record)}

    def snapshot(self):
        return deepcopy({"kind": "OWNED_ORIGINAL_NATIVE_SDP_STARTUP", "initialization": self.initialization,
            "exports": self.exports, "requests": self.requests,
            "constantROMReadCount": len(self.constant_reads), "constantROMReadTail": self.constant_reads[-32:],
            "payloadsSynthesized": 0,
            "fullSharedNativeHeap": False, "completeBoot": False, "peripheralReady": False})
