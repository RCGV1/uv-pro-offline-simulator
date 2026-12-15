"""Bounded original ATT initialization and one stack-backed register request.

Host-selected reference startup only: no task dispatch, registration, delivery,
confirmation synthesis, or complete native boot is implemented here.
"""
from copy import deepcopy


_SCOPE = {"hostSelectedInitialization": True, "oneRegisterRequestOnly": True,
    "fullWrapperExecuted": False, "nativeResetExecuted": False,
    "completeBoot": False, "bleReady": False, "displayReady": False,
    "peripheralReady": False, "confirmationGenerated": False,
    "confirmationGenerationScope": "initializer and sender only; task dispatch is tracked by runtime"}


class NativeATTStartup:
    def __init__(self, runtime):
        self.runtime = runtime
        self.initialization = None
        self.requests = []

    def _clean_cpu(self):
        cpu = self.runtime.cpu
        if cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words:
            raise ValueError("ATT startup requires a clean returned CPU state")
        if cpu.steps + 20002 > cpu.max_steps:
            raise ValueError("ATT startup requires a bounded native instruction budget")

    def _queued(self, address):
        """Observe live nodes; allocation padding is not a primitive field."""
        runtime, cpu = self.runtime, self.runtime.cpu
        head, nodes, seen = cpu.read(address), [], set()
        pointer = head
        while pointer:
            if pointer in seen or len(nodes) >= 64:
                raise ValueError("ATT startup queue exceeds the bounded acyclic scope")
            seen.add(pointer)
            if runtime.live_pool_allocation_words(pointer) < 5:
                raise ValueError("ATT startup queue requires a live scheduler node")
            words = tuple(cpu.read(pointer + n) for n in range(5))
            payload = words[2]
            capacity = runtime.live_pool_allocation_words(payload)
            if not 1 <= capacity <= 256:
                raise ValueError("ATT startup queue payload exceeds the bounded scope")
            nodes.append({"nativeQueueNode": pointer, "nodeWords": words,
                "messageID": words[1], "nativePayload": payload,
                "liveAllocationWords": capacity,
                "allocationWords": tuple(cpu.read(payload + n) for n in range(capacity))})
            pointer = words[0]
        return {"queueWord": address, "nativeQueueHead": head, "nodes": nodes}

    def initialize(self):
        runtime, cpu = self.runtime, self.runtime.cpu
        self._clean_cpu()
        if (self.initialization is not None or self.requests
                or any(pc in cpu.instruction_words for pc in (0x4d8e5, 0x4f939, 0x4d9d0))):
            raise ValueError("ATT initialization requires unused original ATT state")
        if (not runtime.rom_defaults_only or not runtime.onchip_hci_client
                or not runtime.experimental_rfcomm_tasks or not runtime.native_buffer_startup
                or runtime.mmu_page_input is None or cpu.mmu_pages is None
                or runtime.clock_random_input is None or runtime.crt_startup is None
                or tuple(row["entryWord"] for row in runtime.startup_calls)
                    != (0x2e700, 0x239ab, 0x1d3e1, 0x1e124, 0x606c7, 0x2928c)
                or tuple(row["entryWord"] for row in runtime.protocol_startup_calls)
                    != (0x4c324, 0x4d55d)):
            raise ValueError("ATT initialization requires original controller/protocol startup and explicit reference MMU/clock profile")
        if any(cpu.read(address) for address in (0xe8a0, 0xe8a1, 0xeb2e, 0xeb2f, 0xeb30, 0xeb31)):
            raise ValueError("ATT initialization requires clean cold ATT queues/state")
        before = self._queued(0xe89c)
        start = cpu.steps
        runtime._call(0x4d8e5, 0)
        self._clean_cpu()
        queued = self._queued(0xe89c)
        if not queued["nodes"] or cpu.read(0xe8a0) or cpu.read(0xe8a1):
            raise ValueError("original ATT initializer did not retain its L2CAP queued work")
        self.initialization = {**_SCOPE, "entryWord": 0x4d8e5,
            "nativeInstructions": cpu.steps - start, "originalInitializerReturned": True,
            "l2capQueueBefore": before,
            "l2capQueueAfter": queued, "attQueueWords": (cpu.read(0xe8a0), cpu.read(0xe8a1))}
        return deepcopy(self.initialization)

    def send(self, logical_pointer, words):
        runtime, cpu = self.runtime, self.runtime.cpu
        self._clean_cpu()
        if self.initialization is None:
            raise ValueError("ATT send requires initialized original ATT startup")
        if self.requests or 0x4f939 in cpu.instruction_words:
            raise ValueError("ATT startup supports only one first register request")
        if (type(words) is not tuple or len(words) != 2
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or words[0] != 0x0900):
            raise ValueError("ATT startup admits only an exact two-uint16 tuple of type 0x0900")
        if any(cpu.read(address) for address in (0xe8a0, 0xe8a1, 0xeb2e, 0xeb2f, 0xeb30, 0xeb31)):
            raise ValueError("ATT send requires unused clean register state and queues")
        # The shared helper owns pointer/span preflight and the original stack
        # copy. In particular, do not normalize the caller's second word here.
        result = runtime._send_primitive(0x4f939, 0xe8a0, self.requests, logical_pointer, words)
        queued = self._queued(0xe8a0)
        if len(queued["nodes"]) != 1:
            raise ValueError("original ATT sender did not queue exactly one request")
        node = queued["nodes"][0]
        copied = node["allocationWords"][:2]
        source = 0x9000 + logical_pointer - 0x100
        if (node["messageID"] != 0x12 or node["liveAllocationWords"] < 2
                or copied != (0x0900, 0x10)
                or tuple(cpu.read(source + n) for n in range(2)) != words
                or cpu.read(source - 1) != 2):
            raise ValueError("original ATT queue/copy/phandle contract changed")
        result.update(_SCOPE)
        result.update(entryWord=0x4f939, nativeQueueNode=node["nativeQueueNode"],
            nativePayload=node["nativePayload"], messageID=node["messageID"],
            liveAllocationWords=node["liveAllocationWords"], copiedNativeWords=copied,
            nativePhandle=copied[1], originalCallerWords=words,
            confirmationGenerated=False)
        self.requests[-1] = deepcopy(result)
        return deepcopy(result)

    def snapshot(self):
        return deepcopy({**_SCOPE, "kind": "BOUNDED_ORIGINAL_NATIVE_ATT_STARTUP",
            "initialization": self.initialization, "requests": self.requests})
