"""Pinned read-only guest ATT database view, not a fabricated native buffer.

The original API120 constant-pointer path supplies the handle. No source heap
allocation, page mapping, detach or free is substituted for a borrowed constant.
"""
from copy import deepcopy
import hashlib

from native_xap_execution import NativeExecutionError


GUEST_POINTER = 0x8843
NATIVE_HANDLE = 0x5443
DATABASE_WORDS = 124
DATABASE_SHA256 = "18e0512a61c42febc3417866da792686afac04cc0bfa24cdbebcc56d01ccf78d"


class NativeATTDatabase:
    MAX_EXPORTS = 64
    MAX_READS = 8192

    def __init__(self, runtime):
        self.runtime = runtime
        self.exports, self.requests, self._reads = [], [], []
        self.producers, self.completed, self.retentions = [], [], []
        self._words, self._checkpoint, self._image_base = None, None, None

    @staticmethod
    def handles_guest(pointer):
        return type(pointer) is int and pointer == GUEST_POINTER

    def handles(self, address):
        return (self._words is not None and type(address) is int
            and NATIVE_HANDLE <= address < NATIVE_HANDLE + DATABASE_WORDS)

    def _clean_cpu(self):
        runtime, cpu = self.runtime, self.runtime.cpu
        if (runtime.baseband_startup is None or runtime.baseband_startup.initialization is None
                or runtime.att_startup is None or runtime.att_startup.initialization is None
                or cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or cpu.steps + 20002 > cpu.max_steps):
            raise ValueError("ATT database requires original startup and a clean bounded native CPU")

    def export_database(self, machine, pointer):
        self._clean_cpu()
        if (not self.handles_guest(pointer) or len(self.exports) >= self.MAX_EXPORTS
                or any(row["state"] != "borrowed-read-only" for row in self.exports)
                or not machine.rom_start <= pointer < pointer + DATABASE_WORDS <= machine.rom_end
                or any(base < pointer + DATABASE_WORDS and pointer < base + count
                    for base, count in machine.heap.blocks.items())):
            raise ValueError("ATT database export requires the exact bounded read-only guest constant")
        words = tuple(machine.read(pointer + n) for n in range(DATABASE_WORDS))
        if (any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or hashlib.sha256(b"".join(word.to_bytes(2, "big") for word in words)).hexdigest() != DATABASE_SHA256):
            raise ValueError("ATT database does not match the pinned packed constant schema")
        cpu = self.runtime.cpu
        if (self._words is not None and self._words != words
                or any(cpu._is_ram(address) or address in cpu._alias_words
                    for address in range(NATIVE_HANDLE, NATIVE_HANDLE + DATABASE_WORDS))):
            raise ValueError("ATT database constant view overlaps native storage or changed source")
        image_base = (cpu.read(0xe846) << 16) | cpu.read(0xe847)
        if (image_base + GUEST_POINTER + DATABASE_WORDS > 0x800000
                or self._image_base is not None and self._image_base != image_base):
            raise ValueError("ATT database image-base context is changed or outside the bounded ROM window")
        row = {"guestPointer": pointer, "nativeHandle": None, "sourceWords": DATABASE_WORDS,
            "sourceSHA256": DATABASE_SHA256, "sourceStorage": "read-only guest constant",
            "sourceReleased": False, "sourceHeapAllocationCreated": False,
            "nativePoolAllocationCreated": False, "state": "executing-constant-handle-path",
            "fullSharedNativeHeap": False, "syntheticPayloadWords": 0}
        self.exports.append(row)
        start = cpu.steps
        try:
            self.runtime._call(0x4f43c, pointer)
            if (cpu.reg["AL"] != NATIVE_HANDLE or cpu._fault is not None
                    or cpu.frame_stack or cpu.frame_entry_words or 0x4a356 not in cpu.instruction_words):
                raise ValueError("original ATT constant-handle path did not return its read-only handle")
        except ValueError:
            row["state"] = "failed-constant-handle-path"
            raise
        self._words, self._image_base = words, image_base
        row.update(nativeHandle=cpu.reg["AL"], state="borrowed-read-only",
            nativeEntryWords=(0x4f43c, 0x4a356), nativeInstructions=cpu.steps - start,
            originalFunctionsReturned=True, nativeReadOnlyView=True,
            nativeDataAliasInstalled=False, nativeImageBaseWord=image_base,
            nativeResetExecuted=False, completeBoot=False, peripheralReady=False)
        return deepcopy(row)

    def read(self, address, pc, executing):
        if type(address) is not int:
            raise ValueError("ATT constant address requires an exact integer")
        if not self.handles(address):
            raise NativeExecutionError("outside-pinned-ATT-constant-view", address)
        if executing:
            if len(self._reads) >= self.MAX_READS:
                raise NativeExecutionError("ATT-constant-read-budget", address)
            self._reads.append((address, pc))
        return self._words[address - NATIVE_HANDLE]

    def write(self, address):
        raise NativeExecutionError("write-to-read-only-ATT-constant-view", address)

    def handles_rom_bank(self, bank):
        if self._words is None or type(bank) is not int:
            return False
        first = (self._image_base + GUEST_POINTER) >> 12
        last = (self._image_base + GUEST_POINTER + DATABASE_WORDS - 1) >> 12
        return any(bank == 0x2000 + 2 * page for page in range(first, last + 1))

    def read_rom_window(self, cpu, address, bank):
        image_base = (cpu.read(0xe846) << 16) | cpu.read(0xe847)
        if (not self.handles_rom_bank(bank) or not cpu._executing or cpu.pc != 0x27b0d
                or not cpu.frame_entry_words or cpu.frame_entry_words[-1] != 0x27aff
                or 0x4a36a not in cpu.frame_entry_words or image_base != self._image_base
                or type(address) is not int or not 0x4000 <= address < 0x5000):
            raise NativeExecutionError("ATT-ROM-window-outside-original-reader", address)
        absolute = ((bank - 0x2000) // 2) * 0x1000 + address - 0x4000
        guest = absolute - image_base
        if (not GUEST_POINTER <= guest < GUEST_POINTER + DATABASE_WORDS
                or cpu.scratch.get(0xfff9) != (absolute & 65535)):
            raise NativeExecutionError("outside-pinned-ATT-ROM-source", address)
        return self.read(NATIVE_HANDLE + guest - GUEST_POINTER, cpu.pc, True)

    def checkpoint(self):
        token = object()
        self._checkpoint = token, tuple(map(len, (self._reads, self.producers, self.completed, self.retentions)))
        return token

    def restore(self, token):
        if self._checkpoint is None or token is not self._checkpoint[0]:
            raise ValueError("stale or foreign ATT database checkpoint")
        for log, count in zip((self._reads, self.producers, self.completed, self.retentions), self._checkpoint[1]):
            del log[count:]
        self._checkpoint = None

    def preflight_send(self, pointer, words):
        self._clean_cpu()
        runtime, cpu = self.runtime, self.runtime.cpu
        self._validate_source()
        if (self._words is None or not self.exports or self.requests
                or type(words) is not tuple or len(words) != 5
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or (words[0], words[2], words[3], words[4]) != (0x902, 0, DATABASE_WORDS, NATIVE_HANDLE)
                or cpu.read(0xe8a0) or cpu.read(0xe8a1)):
            raise ValueError("ATT database sender requires one exact request and its borrowed constant view")
        runtime.vm_messages._validate_att_binding()
        runtime._validate_primitive_source(pointer, words)

    def _validate_source(self):
        cpu = self.runtime.cpu
        if (type(self._words) is not tuple or len(self._words) != DATABASE_WORDS
                or any(type(word) is not int or not 0 <= word <= 65535 for word in self._words)
                or any(row["state"] != "borrowed-read-only" for row in self.exports)
                or ((cpu.read(0xe846) << 16) | cpu.read(0xe847)) != self._image_base
                or hashlib.sha256(b"".join(word.to_bytes(2, "big") for word in self._words)).hexdigest() != DATABASE_SHA256):
            raise ValueError("ATT database borrowed source or image-base context changed")

    def send(self, pointer, words):
        self.preflight_send(pointer, words)
        runtime, cpu = self.runtime, self.runtime.cpu
        result = runtime._send_primitive(0x4f939, 0xe8a0, self.requests, pointer, words)
        queued = runtime.att_startup._queued(0xe8a0)
        if len(queued["nodes"]) != 1:
            raise ValueError("original ATT database sender did not queue one request")
        node = queued["nodes"][0]
        payload = node["nativePayload"]
        lifetime = cpu.pool_lifetimes.get(payload, {})
        if (node["messageID"] != 0x12 or node["allocationWords"][:5] != (0x902, 0x10, 0, DATABASE_WORDS, NATIVE_HANDLE)
                or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
            raise ValueError("ATT database request lacks its original copied fields and live allocation epoch")
        result.update(nativeOuterPayload=payload, nativeOuterAllocationStep=lifetime["allocatedStep"],
            nativeHandle=NATIVE_HANDLE, databaseSourceSHA256=DATABASE_SHA256,
            databaseSourceWords=DATABASE_WORDS, sourceBorrowed=True, sourceReleased=False,
            callerPhandleFreshInitializationProved=False, originalFunctionReturned=True,
            fullSharedNativeHeap=False, confirmationGenerated=False)
        self.requests[-1] = deepcopy(result)
        return deepcopy(result)

    def observe_write(self, cpu, address, value):
        if not self.requests:
            return
        if cpu.pc in (0x71ceb, 0x71cee, 0x71cf2):
            expected = {0x71ceb: (0xeb2f, NATIVE_HANDLE), 0x71cee: (0xeb30, DATABASE_WORDS),
                0x71cf2: (self.requests[0]["nativeOuterPayload"] + 4, 0)}
            if (address, value) != expected[cpu.pc] or len(self.retentions) >= 3:
                raise ValueError("ATT database retention differs from its original borrowed request")
            self.retentions.append({"storeWord": cpu.pc, "address": address, "value": value,
                                   "nativeStep": cpu.steps})
        elif cpu.pc == 0x6cc1c:
            lifetime = cpu.pool_lifetimes.get(address, {})
            if (value != 0x982 or len(self.producers) >= 64 or lifetime.get("allocatedStep") is None
                    or lifetime.get("freedStep") is not None):
                raise ValueError("ATT database confirmation requires its live original producer allocation")
            self.producers.append({"storeWord": cpu.pc, "nativePayload": address, "primitiveType": value,
                "nativeStep": cpu.steps, "nativeAllocationStep": lifetime["allocatedStep"]})
        elif cpu.pc == 0x6cc20:
            payload = address - 2
            lifetime = cpu.pool_lifetimes.get(payload, {})
            stores = [row for row in self.producers if row["nativePayload"] == payload
                and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
            if len(stores) != 1 or len(self.completed) >= 64:
                raise ValueError("ATT database completed body lacks a unique original producer")
            self.completed.append({"storeWord": cpu.pc, "nativePayload": payload,
                "nativeStep": cpu.steps, "nativeAllocationStep": lifetime["allocatedStep"],
                "producerStep": stores[0]["nativeStep"],
                "words": tuple(cpu.read(payload + n) for n in range(3))})

    def confirmation(self, payload):
        runtime, cpu = self.runtime, self.runtime.cpu
        self._validate_source()
        head = cpu.read(0xe8af)
        if (type(payload) is not int or len(self.requests) != 1 or not head
                or (cpu.read(head + 1), cpu.read(head + 2)) != (0x12, payload)
                or runtime.live_pool_allocation_words(payload) != 4):
            raise ValueError("ATT database confirmation requires its original request, queue and extent")
        binding = runtime.vm_messages._validate_att_binding()
        words = tuple(cpu.read(payload + n) for n in range(3))
        lifetime = cpu.pool_lifetimes.get(payload, {})
        matches = [row for row in self.producers if row["nativePayload"] == payload
            and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
        used = {row.get("nativeProducerStore", {}).get("nativeStep")
            for row in runtime.vm_messages.transfers if row.get("primitiveType") == 0x982}
        if (words[:2] != (0x982, 0x10) or cpu.read(0xe2cc) != binding["nativeTask"]
                or len(matches) != 1 or lifetime.get("freedStep") is not None
                or matches[0]["nativeStep"] in used or used):
            raise ValueError("ATT database confirmation lacks its current producer/recipient generation")
        store, request = matches[0], self.requests[0]
        completed = [row for row in self.completed if row["nativePayload"] == payload
            and row["producerStep"] == store["nativeStep"]
            and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
        outer = cpu.pool_lifetimes.get(request["nativeOuterPayload"], {})
        if (len(completed) != 1 or completed[0]["words"] != words
                or completed[0]["storeWord"] != 0x6cc20
                or store["storeWord"] != 0x6cc1c or store["primitiveType"] != 0x982
                or type(request["words"]) is not tuple or len(request["words"]) != 5
                or (request["words"][0], *request["words"][2:]) != (0x902, 0, DATABASE_WORDS, NATIVE_HANDLE)
                or not request["nativeStepsAfterSend"] < lifetime["allocatedStep"] <= store["nativeStep"]
                    < completed[0]["nativeStep"] < cpu.steps
                or outer.get("allocatedStep") != request["nativeOuterAllocationStep"]
                or outer.get("freedStep") is None
                or not request["nativeStepsAfterSend"] < outer["freedStep"] < cpu.steps
                or outer.get("freeStoreWord") != 0x1486f
                or NATIVE_HANDLE in cpu.pool_lifetimes):
            raise ValueError("ATT database confirmation lacks original body/outer cleanup and borrowed-source provenance")
        if words[2] == 0:
            if (len(self.retentions) != 3
                    or [(row["storeWord"], row["address"], row["value"]) for row in self.retentions]
                        != [(0x71ceb, 0xeb2f, NATIVE_HANDLE), (0x71cee, 0xeb30, DATABASE_WORDS),
                            (0x71cf2, request["nativeOuterPayload"] + 4, 0)]
                    or not request["nativeStepsAfterSend"] < self.retentions[0]["nativeStep"]
                        < self.retentions[1]["nativeStep"] < self.retentions[2]["nativeStep"] < store["nativeStep"]
                    or (cpu.read(0xeb2f), cpu.read(0xeb30)) != (NATIVE_HANDLE, DATABASE_WORDS)):
                raise ValueError("ATT database success lacks its original borrowed retention and handle-slot clearing")
        elif words[2] not in (0xff7c, 0xff7d) or self.retentions:
            raise ValueError("ATT database failure differs from its original parser status/ownership")
        return {"nativeProducerStore": deepcopy(store), "nativeATTDatabase": {
            "nativeHandle": NATIVE_HANDLE, "sourceWords": DATABASE_WORDS, "sourceSHA256": DATABASE_SHA256,
            "sourceBorrowed": True, "sourceReleased": False, "newDatabaseRetained": words[2] == 0,
            "originalOuterRequestFreed": True}, "nativeAllocationStep": lifetime["allocatedStep"]}

    def validate_release(self, row, transfer):
        runtime, cpu = self.runtime, self.runtime.cpu
        payload = row["nativePayload"]
        store = row.get("nativeProducerStore", {})
        lifetime = cpu.pool_lifetimes.get(payload, {})
        logical = row.get("nativeLogicalPayload", row["logicalPayload"])
        if (row != transfer or row["messageID"] != 0x8012 or row.get("primitiveType") != 0x982
                or row["words"] != 4 or row.get("primitiveWordCount") != 3
                or runtime.live_pool_allocation_words(payload) != 4
                or tuple(cpu.read(payload + n) for n in range(3)) != row["deliveredWords"]
                or row["deliveredWords"][:2] != (0x982, 0x10)
                or lifetime.get("allocatedStep") != store.get("nativeAllocationStep")
                or lifetime.get("freedStep") is not None or store not in self.producers
                or row.get("nativeATTDatabase", {}).get("nativeHandle") != NATIVE_HANDLE
                or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))):
            raise ValueError("ATT database MessageFree requires its immutable original confirmation allocation")
        runtime.vm_messages._validate_att_binding()

    def snapshot(self):
        return deepcopy({"kind": "BORROWED_PINNED_ATT_DATABASE", "exports": self.exports,
            "requests": self.requests, "viewInstalled": self._words is not None,
            "nativeReadOnlySpan": (NATIVE_HANDLE, NATIVE_HANDLE + DATABASE_WORDS),
            "nativeDataAliasInstalled": False, "nativeImageBaseWord": self._image_base,
            "constantReaderEntryWords": (0x4a36a, 0x27aff), "constantWindowReadWord": 0x27b0d,
            "sourceSHA256": DATABASE_SHA256, "readCount": len(self._reads), "readTail": self._reads[-32:],
            "producerStores": self.producers, "completedStores": self.completed, "retentionStores": self.retentions,
            "sourceHeapAllocationCreated": False, "nativePoolAllocationCreated": False,
            "hardwareMappingVerified": False, "physicalBLEAccess": False,
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False})
