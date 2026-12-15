"""Original asynchronous ADC request acceptance, without a synthesized sample.

Descriptor marshalling is a boundary copy, not a shared guest/native heap.
The original allocator, validation, FIFO enqueue and Boolean return execute.
Conversion, scheduler completion and result-message delivery remain separate.
"""
from copy import deepcopy


# Original producer suffixes from allocator return through the nonempty FIFO append.
_ALLOCATOR_RETURN = [0x147b1, 0x14ab0, 0x14ab1, 0x14ab4]
_FIFO_APPEND = [
    0x1fbaf, 0x1fbb0, 0x1fbb1, 0x1fbb2, 0x1fbb3,
    0x1fbb4, 0x73c67, 0x73c68, 0x73c69, 0x73c6a, 0x73c6c, 0x73c6d, 0x73c6f,
    0x1fbb7, 0x1fbb9, 0x1fbbe, 0x1fbc0, 0x1fbc1, 0x1fbc2, 0x1fbc3,
]
_TYPE1_APPEND = _ALLOCATOR_RETURN + [
    0x1cad4, 0x1cad5, 0x1cad6, 0x1cad7, 0x1cada, 0x24a2e, 0x24a2f, 0x24a30, 0x24a31,
] + _FIFO_APPEND
_TYPE5_APPEND = _ALLOCATOR_RETURN + [0x6f221, 0x6f222, 0x6f223, 0x6f224] + _FIFO_APPEND


def _matches_append(trace, index, signature):
    allocator = trace[index:index + 32]
    if not allocator or allocator[0] != 0x1478e or 0x147b1 not in allocator:
        return False
    end = allocator.index(0x147b1)
    return (all(0x1478e < pc < 0x147b1 for pc in allocator[1:end])
            and trace[index + end:index + end + len(signature)] == signature)


class NativeADCRequests:
    request_limit = 64
    _type1_append_proof = None
    _type5_append_proof = None

    def __init__(self, runtime):
        self.runtime = runtime
        self.binding = None
        self.static_binding = None
        self.binding_attempted = False
        self.requests = []
        self.compacted_requests = 0
        self.accepted_source4 = False
        self.accepted_source4_receipt = None
        self.descriptor_syncs = 0
        self._accepted_conversion = None

    def compact_completed(self, keep=8):
        """Bound diagnostic history after the original conversion is released."""
        if type(keep) is not int or not 1 <= keep < self.request_limit:
            raise ValueError("native ADC compaction requires a positive bounded tail")
        cpu = self.runtime.cpu
        remove = max(0, len(self.requests) - keep)
        recipient = cpu.read(0xe2d0)
        pending = cpu.read(0xe8e8)
        if cpu.read(0xe2ca) or (not recipient and any(cpu.read(address) for address in
                (0xe8e8, 0xe662, 0xe663, 0xe3d3))):
            raise ValueError("native ADC compaction requires released or attributable queues")
        if recipient:
            active = next((row for row in reversed(self.requests)
                if row.get("returnedBoolean") == 1 and row.get("nativeTask") == recipient), None)
            if pending != 1 or active is None or all(active is not row for row in self.requests[remove:]):
                raise ValueError("native ADC compaction would discard the active request receipt")
        if remove:
            del self.requests[:remove]
            self.compacted_requests += remove
        return remove

    def _clean_cpu(self):
        cpu = self.runtime.cpu
        if cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words:
            raise ValueError("native ADC request requires a clean returned CPU")
        if cpu.steps + 40002 > cpu.max_steps:
            raise ValueError("native ADC request requires its bounded native instruction budget")
        if (self.runtime.att_startup is None or self.runtime.att_startup.initialization is None
                or self.runtime.crt_startup is None):
            raise ValueError("native ADC request requires initialized original reference startup")

    def _validate_binding(self):
        binding, cpu = self.binding, self.runtime.cpu
        if binding is None:
            raise ValueError("native ADC descriptor has not been allocated")
        logical = binding["nativeTask"]
        slot = 0xe18e + 2 * (logical >> 8)
        recipient = cpu.read(0xe2d0)
        static = next((row for row in reversed(self.requests)
                       if row.get("staticGuestTask") and row.get("returnedBoolean") == 1), None)
        static_task = None if self.static_binding is None else self.static_binding["nativeTask"]
        static_pending = (recipient == static_task and cpu.read(0xe8e8) == 1 and static is not None
                          and static.get("pendingRecords") == self._pending_records(source=1))
        if ((cpu.read(slot), cpu.read(slot + 1)) != (binding["nativePayload"], 2)
                or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))
                or self.runtime.live_pool_allocation_words(binding["nativePayload"]) != binding["allocationWords"]
                or tuple(cpu.read(binding["nativePayload"] + n) for n in range(2)) != binding["copiedDescriptor"]
                or recipient not in (0, logical) and not static_pending):
            raise ValueError("native ADC descriptor slot, bitmap, pool or pending recipient changed")
        return binding

    def _validate_static_binding(self):
        binding, cpu = self.static_binding, self.runtime.cpu
        if binding is None:
            raise ValueError("static ADC descriptor has not been allocated")
        logical = binding["nativeTask"]
        slot = 0xe18e + 2 * (logical >> 8)
        if ((cpu.read(slot), cpu.read(slot + 1)) != (binding["nativePayload"], 2)
                or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))
                or self.runtime.live_pool_allocation_words(binding["nativePayload"]) != binding["allocationWords"]
                or tuple(cpu.read(binding["nativePayload"] + n) for n in range(2)) != binding["descriptor"]):
            raise ValueError("static ADC descriptor slot, bitmap or allocation lifetime changed")
        return binding

    def protected_guest_tasks(self):
        return (() if self.binding is None else (self.binding["guestTask"],)) + (
            () if self.static_binding is None else (self.static_binding["guestTask"],))

    def sync_from_guest(self, machine):
        binding = self._validate_binding()
        task, owner = binding["guestTask"], binding["guestOwner"]
        if machine.heap.blocks.get(task) != owner[1] or self.descriptor_syncs >= 4096:
            raise ValueError("native ADC descriptor lost its guest owner or synchronization budget")
        words = tuple(machine.read(task + n) for n in range(2))
        self.runtime.vm_messages._att_descriptor(task, words, owner)
        if words == binding["copiedDescriptor"]:
            return
        for offset, word in enumerate(words):
            self.runtime.cpu.write(binding["nativePayload"] + offset, word)
        binding["copiedDescriptor"] = words
        self.descriptor_syncs += 1

    def _queued_tail(self, head, tail):
        """Prove an original type-1 or type-5 append to the source-4 head."""
        runtime, cpu = self.runtime, self.runtime.cpu
        if head == tail or any(runtime.live_pool_allocation_words(p) != 8 for p in (head, tail)):
            raise ValueError("native ADC overlap requires a distinct live eight-word allocation")
        words = tuple(cpu.read(tail + i) for i in range(7))
        if words == (0, 1, 0, 0, 0, 0, 0):
            kind, signature, producer, proof_attr = 1, _TYPE1_APPEND, 0x24a30, "_type1_append_proof"
        elif words[:2] == (0, 5):
            # 6f217 initializes the type and link. The other words can retain
            # earlier pool contents and the stock busy path never reads them.
            kind, signature, producer, proof_attr = 5, _TYPE5_APPEND, 0x6f223, "_type5_append_proof"
        else:
            raise ValueError("native ADC overlap lacks a supported original FIFO tail")

        head_life = cpu.pool_lifetimes.get(head, {})
        life = cpu.pool_lifetimes.get(tail, {})
        generation = life.get("allocatedStep")
        if (not cpu.pool_lifetime_contract or type(generation) is not int or type(head_life.get("allocatedStep")) is not int
                or not head_life["allocatedStep"] < generation < cpu.steps
                or any(r.get("freedStep") is not None or r.get("allocationStoreWord") != 0x1478e
                       for r in (head_life, life))
                or type(life.get("poolDescriptorWord")) is not int
                or life["poolDescriptorWord"] != head_life.get("poolDescriptorWord")):
            raise ValueError(f"native ADC overlap lacks the live original type-{kind} tail")

        identity = (head, head_life["allocatedStep"], tail, generation, life["poolDescriptorWord"])
        trace = cpu.instruction_words
        proof = getattr(self, proof_attr)
        if proof is None:
            # Some modeled steps do not enter the trace. The later type-5
            # sequence can cover other allocations, so require one complete
            # matching producer and append in the generation's search window.
            lo = max(0, generation - (cpu.steps - len(trace)))
            candidates = [i for i in range(lo, min(generation + 1, len(trace))) if trace[i] == 0x1478e]
            if kind == 5:
                candidates = [i for i in candidates if _matches_append(trace, i, signature)]
            if len(candidates) != 1:
                raise ValueError(f"missing or ambiguous native ADC type-{kind} allocation trace")
            alloc = candidates[0]
        else:
            pinned, alloc = proof
            if pinned != identity:
                raise ValueError("native ADC overlap no longer owns its pinned FIFO generations")

        if not _matches_append(trace, alloc, signature):
            raise ValueError(f"native ADC overlap lacks the original type-{kind} FIFO append")
        setattr(self, proof_attr, (identity, alloc))
        return {"nativePayload": tail, "words": words, "allocatedStep": generation,
            "allocationTraceIndex": alloc, "headAllocatedStep": head_life["allocatedStep"],
            "producerStoreWord": producer, "linkStoreWord": 0x1fbc1, "tailStoreWord": 0x1fbc3}

    def _pending_records(self, *, source=4, static_busy=False):
        cpu, runtime = self.runtime.cpu, self.runtime
        if type(source) is not int or source not in (1, 4):
            raise ValueError("native ADC pending records require an observed queued source")
        q = cpu.read(0xe662)
        if not q:
            return self._selected_conversion()
        if runtime.live_pool_allocation_words(q) < 7:
            raise ValueError("native ADC pending hardware node is not live")
        q_words = tuple(cpu.read(q + n) for n in range(7))
        p = q_words[3]
        tail = cpu.read(0xe663)
        overlap = static_busy and tail != q and q_words[0] == tail and tail != 0
        hardware_source = 0 if source == 4 else 0x8002
        if (q_words[1:3] != (7, hardware_source) or not overlap and (q_words[0] or tail != q)
                or runtime.live_pool_allocation_words(p) < 9):
            raise ValueError("native ADC pending hardware FIFO differs from the original source contract")
        p_words = tuple(cpu.read(p + n) for n in range(9))
        c = p_words[3]
        if p_words[:3] != (0, 23, 65535) or runtime.live_pool_allocation_words(c) < 3:
            raise ValueError("native ADC pending completion record is not the original unconverted request")
        c_words = tuple(cpu.read(c + n) for n in range(3))
        if c_words != (source, 1, 0x4e59):
            raise ValueError("native ADC pending callback differs from the original source callback")
        records = {"hardware": {"nativePayload": q, "words": q_words},
            "completion": {"nativePayload": p, "words": p_words},
            "context": {"nativePayload": c, "words": c_words}}
        if overlap:
            prior = next((r["pendingRecords"] for r in reversed(self.requests)
                if r.get("source") == 4 and r.get("returnedBoolean") == 1),
                None if self.accepted_source4_receipt is None
                else self.accepted_source4_receipt["pendingRecords"])
            if (not prior or prior["hardware"] != {"nativePayload": q, "words": (0, *q_words[1:])}
                    or any(prior[key] != records[key] for key in ("completion", "context"))
                    or tail in (p, c, self.binding["nativePayload"])):
                raise ValueError("native ADC overlap changed the original accepted source-4 work")
            records["queuedTail"] = self._queued_tail(q, tail)
        return records

    def _selected_conversion(self):
        """The slot planner can dequeue source 4 before the ADC has sampled it."""
        cpu = self.runtime.cpu
        if not self._accepted_conversion or cpu.read(0xe663) or cpu.read(0xe3ca) != 0:
            return None
        start, live = self._accepted_conversion
        if cpu.read(0xe3d3) != live[0][1] or cpu.read(0xe8e8) != 1:
            return None
        trace = cpu.instruction_words
        try:
            i = trace.index(0x1f5b7, start)
        except ValueError:
            return None
        if trace[i:i+4] != [0x1f5b7, 0x1f5b9, 0x1f5ba, 0x1f5bb]:
            return None
        result = {"selectedBySlotPlanner": True}
        for name, ptr, generation, words in live:
            life = cpu.pool_lifetimes.get(ptr, {})
            if (life.get("allocatedStep") != generation or life.get("freedStep") is not None
                    or self.runtime.live_pool_allocation_words(ptr) < len(words)
                    or tuple(cpu.read(ptr + j) for j in range(len(words))) != words):
                return None
            result[name] = {"nativePayload": ptr, "words": words}
        return result

    def request(self, task, source, task_words, owner_span):
        self._clean_cpu()
        self.runtime.vm_messages._att_descriptor(task, task_words, owner_span)
        if type(source) is not int or source not in (1, 4):
            raise ValueError("native ADC startup admits only observed queued sources")
        if len(self.requests) >= self.request_limit:
            raise ValueError("native ADC request observation budget exceeded")
        cpu, runtime = self.runtime.cpu, self.runtime
        if self.binding is not None:
            binding = self._validate_binding()
            if (binding["guestTask"], binding["guestOwner"]) != (task, owner_span):
                raise ValueError("native ADC task replacement is not yet supported")
            if (source == 1 and (not self.accepted_source4
                    or any(cpu.read(address) for address in
                           (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe2ca, 0xe3d3))
                    or cpu.read(0xe3ca) != 0xffff)):
                raise ValueError("queued source1 requires the completed initial source4 lifecycle")
        elif self.binding_attempted or any(cpu.read(address) for address in (0xe2d0, 0xe8e8, 0xe662, 0xe663)):
            raise ValueError("native ADC first binding requires unused pending request and FIFO state")
        elif source != 4:
            raise ValueError("native ADC first binding requires the observed source4 request")
        start = cpu.steps
        row = {"guestTask": task, "source": source, "nativeEntryWord": 0x4ee6a,
            "stage": "descriptor-preflight-complete", "originalFunctionReturned": False,
            "hardwareConversionExecuted": False, "adcResultMessagesGenerated": 0}
        self.requests.append(row)
        if self.binding is None:
            self.binding_attempted = True
            runtime._call(0x157eb, 2, ah=0, stack_words=(0, 0))
            logical = cpu.reg["AL"]
            if logical & 255 or not 0x900 <= logical < 0x1000:
                raise ValueError("native ADC descriptor allocation exceeded the isolated handle window")
            slot = 0xe18e + 2 * (logical >> 8)
            payload, extent = cpu.read(slot), cpu.read(slot + 1)
            capacity = runtime.live_pool_allocation_words(payload)
            if extent != 2 or capacity < 2:
                raise ValueError("native ADC descriptor allocation has an unexpected extent")
            self.binding = {"guestTask": task, "guestOwner": owner_span, "nativeTask": logical,
                "nativePayload": payload, "allocationWords": capacity, "descriptorWords": 2,
                "fullSharedNativeHeap": False, "copiedDescriptor": task_words}
        binding = self.binding
        for offset, word in enumerate(task_words):
            cpu.write(binding["nativePayload"] + offset, word)
        binding["copiedDescriptor"] = task_words
        row.update(stage="original-request-running", nativeTask=binding["nativeTask"])
        runtime._call(0x4ee6a, binding["nativeTask"], ah=source)
        returned = cpu.reg["AL"]
        if returned not in (0, 1) or cpu.read(0xe2d0) != binding["nativeTask"] or cpu.read(0xe8e8) != 1:
            raise ValueError("original ADC queued acceptance/pending state differs from its source contract")
        pending = self._pending_records(source=source)
        if pending is None:
            raise ValueError("original ADC request did not retain its pending hardware work")
        self._validate_binding()
        if returned == 1:
            self._type1_append_proof = self._type5_append_proof = None
            self._accepted_conversion = None
            if cpu.pool_lifetime_contract and "hardware" in pending:
                live = []
                for name in ("completion", "context"):
                    ptr = pending[name]["nativePayload"]
                    live.append((name, ptr, cpu.pool_lifetimes[ptr]["allocatedStep"], pending[name]["words"]))
                self._accepted_conversion = len(cpu.instruction_words), tuple(live)
        row.update(stage="original-request-returned", originalFunctionReturned=True,
            returnedBoolean=returned, nativeInstructions=cpu.steps - start,
            pendingTask=cpu.read(0xe2d0), pendingFlag=cpu.read(0xe8e8), pendingRecords=pending,
            abiClass=3, abiRegisters={"AL": returned, "AH": 0},
            fullAssistedWrapperExecuted=False, descriptorBoundaryCopy=True)
        if source == 4 and returned == 1:
            self.accepted_source4 = True
            self.accepted_source4_receipt = deepcopy(row)
        return deepcopy(row)

    def request_while_busy(self, task, source, descriptor):
        """Execute the stock static battery task through its busy or fresh-request branch."""
        if type(source) is not int or (task, source, descriptor) != (0x92d3, 1, (0, 0xff63)):
            raise ValueError("unknown static ADC recipient")
        self._clean_cpu()
        binding = self._validate_binding()
        cpu = self.runtime.cpu
        owner = binding["nativeTask"]
        idle = (not any(cpu.read(address) for address in
                        (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe2ca, 0xe3d3))
                and cpu.read(0xe3ca) == 0xffff)
        if idle:
            if len(self.requests) >= self.request_limit:
                raise ValueError("native ADC request history budget exhausted")
            start = cpu.steps
            if self.static_binding is None:
                self.runtime._call(0x157eb, 2, ah=0, stack_words=(0, 0))
                logical = cpu.reg["AL"]
                if logical & 255 or not 0x900 <= logical < 0x1000:
                    raise ValueError("static ADC descriptor allocation exceeded the isolated handle window")
                slot = 0xe18e + 2 * (logical >> 8)
                payload, extent = cpu.read(slot), cpu.read(slot + 1)
                capacity = self.runtime.live_pool_allocation_words(payload)
                if extent != 2 or capacity < 2:
                    raise ValueError("static ADC descriptor allocation has an unexpected extent")
                self.static_binding = {"guestTask": task, "nativeTask": logical,
                    "nativePayload": payload, "allocationWords": capacity, "descriptor": descriptor}
                for offset, word in enumerate(descriptor):
                    cpu.write(payload + offset, word)
            static_binding = self._validate_static_binding()
            self.runtime._call(0x4ee6a, static_binding["nativeTask"], ah=source)
            pending = self._pending_records(source=source)
            if (cpu.reg["AL"] != 1 or cpu.read(0xe2d0) != static_binding["nativeTask"]
                    or cpu.read(0xe8e8) != 1
                    or pending is None):
                raise ValueError("static ADC fresh request did not retain its original pending work")
            row = {"guestTask": task, "source": source, "nativeTask": static_binding["nativeTask"],
                "nativeEntryWord": 0x4ee6a, "stage": "original-request-returned",
                "originalFunctionReturned": True, "returnedBoolean": 1,
                "abiRegisters": {"AL": 1, "AH": 0}, "pendingTask": static_binding["nativeTask"],
                "pendingFlag": 1, "pendingRecords": pending,
                "hardwareConversionExecuted": False, "adcResultMessagesGenerated": 0,
                "nativeInstructions": cpu.steps - start, "staticGuestTask": True}
            self.requests.append(row)
            return deepcopy(row)
        records = self._pending_records(static_busy=True)
        if len(self.requests) >= self.request_limit:
            raise ValueError("native ADC request history budget exhausted")
        if cpu.read(0xe2d0) != owner or cpu.read(0xe8e8) != 1 or not records:
            raise ValueError("static ADC request requires a live outstanding conversion")
        start = len(cpu.instruction_words)
        self.runtime._call(0x4ee6a, task, ah=source)
        if (cpu.reg["AL"] != 0 or cpu.read(0xe2d0) != owner or cpu.read(0xe8e8) != 1
                or self._pending_records(static_busy=True) != records
                or cpu.instruction_words[start:][-4:] != [0x4ee74, 0x4ee76, 0x4ee8a, 0x4ee8b]):
            raise ValueError("original ADC request did not return through its busy branch")
        row = {"guestTask": task, "source": source, "nativeEntryWord": 0x4ee6a,
            "stage": "original-busy-return", "originalFunctionReturned": True,
            "returnedBoolean": cpu.reg["AL"], "abiRegisters": {"AL": cpu.reg["AL"], "AH": 0},
            "pendingTask": owner, "hardwareConversionExecuted": False, "adcResultMessagesGenerated": 0}
        if "queuedTail" in records or "selectedBySlotPlanner" in records:
            row["pendingRecords"] = records
        self.requests.append(row)
        return deepcopy(row)

    def snapshot(self):
        return deepcopy({"kind": "ORIGINAL_NATIVE_ADC_REQUEST_ACCEPTANCE",
            "binding": self.binding, "staticBinding": self.static_binding,
            "bindingAttempted": self.binding_attempted,
            "descriptorSynchronizations": self.descriptor_syncs,
            "compactedRequests": self.compacted_requests,
            "acceptedSource4": self.accepted_source4,
            "acceptedSource4Receipt": self.accepted_source4_receipt,
            "requests": self.requests,
            "pendingTask": self.runtime.cpu.read(0xe2d0), "pendingFlag": self.runtime.cpu.read(0xe8e8),
            "sampleSupplied": False, "hardwareConversionExecuted": False,
            "adcResultMessagesGenerated": 0, "physicalADCAccess": False,
            "fullSharedNativeHeap": False, "completeBoot": False, "peripheralReady": False})
