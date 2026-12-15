"""Bounded original DM sync-registration confirmation and request provenance."""
from copy import deepcopy


def confirmation(runtime, payload):
    cpu, bridge = runtime.cpu, runtime.vm_messages
    startup = runtime.baseband_startup
    if (startup is None or startup.initialization is None or cpu.baseband_startup_contract is not True
            or bridge is None or type(payload) is not int):
        raise ValueError("sync-register confirmation requires original baseband startup")
    head = cpu.read(0xe8af)
    if (not head or cpu.read(head + 1) != 4 or cpu.read(head + 2) != payload
            or not bridge.task or cpu.read(0xe2cb) != bridge.task
            or cpu.read(0xdd92) != 0x10 or runtime.live_pool_allocation_words(payload) != 4):
        raise ValueError("sync-register confirmation lacks its original queue, recipient or extent")
    words = tuple(cpu.read(payload + n) for n in range(3))
    stores = cpu.sync_register_producers
    lifetime = cpu.pool_lifetimes.get(payload, {})
    matches = [(index, row) for index, row in enumerate(stores)
        if row["nativePayload"] == payload
        and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
    requests = [row for row in runtime.requests if row["words"][0] == 0x280]
    used = [row.get("nativeProducerStore", {}).get("nativeStep") for row in bridge.transfers
        if row.get("primitiveType") == 0x2c0]
    if len(matches) != 1:
        raise ValueError("sync-register confirmation has no unique current original producer")
    index, store = matches[0]
    if (index >= len(requests) or index >= len(cpu.sync_register_ingress)
            or index >= len(cpu.sync_register_lowerings)
            or index >= len(cpu.sync_register_completions) or index != len(used)
            or any(type(value) is not int for value in (
                store.get("nativeStep"), store.get("nativeAllocationStep"),
                lifetime.get("allocatedStep")))
            or used != [row["nativeStep"] for row in stores[:index]]
            or store["nativeStep"] in used or store["storeWord"] != 0x36d48
            or store["primitiveType"] != 0x2c0
            or lifetime.get("freedStep") is not None):
        raise ValueError("sync-register confirmation lacks a unique live producer generation")
    request = requests[index]
    ingress = cpu.sync_register_ingress[index]
    lowering = cpu.sync_register_lowerings[index]
    completed = cpu.sync_register_completions[index]
    source = request["words"]
    expected_native = (0x280, 0x10, *source[2:])
    if (len(source) != 6 or source[:2] != (0x280, 0)
            or words != (0x2c0, 0x10, source[2])
            or ingress["returnWord"] != 0x4f46d or ingress["words"] != expected_native
            or lowering["storeWord"] != 0x4e295 or lowering["words"] != expected_native
            or ingress["nativePayload"] != lowering["nativePayload"]
            or ingress["nativeAllocationStep"] != lowering["nativeAllocationStep"]
            or not ingress["nativeAllocationStep"] < lowering["nativeStep"]
                < ingress["nativeStep"] < request["nativeStepsAfterSend"]
                < lifetime["allocatedStep"] <= store["nativeStep"]
                < completed["nativeStep"] < cpu.steps
            or completed["storeWord"] != 0x36d4c or completed["words"] != words
            or completed["nativePayload"] != payload
            or completed["nativeAllocationStep"] != lifetime["allocatedStep"]
            or completed["producerStep"] != store["nativeStep"]):
        raise ValueError("sync-register confirmation lacks its ordered original request and body stores")
    return {"nativeProducerStore": deepcopy(store),
        "nativeSyncRegisterRequest": deepcopy(request),
        "nativeSyncRegisterIngress": deepcopy(ingress),
        "nativeSyncRegisterLowering": deepcopy(lowering),
        "nativeSyncRegisterCompletedStore": deepcopy(completed),
        "nativeAllocationStep": lifetime["allocatedStep"]}


def validate_release(runtime, row, transfer):
    cpu, payload = runtime.cpu, row["nativePayload"]
    lifetime = cpu.pool_lifetimes.get(payload, {})
    logical = row.get("nativeLogicalPayload", row["logicalPayload"])
    if (row != transfer or row["messageID"] != 0x8004
            or row["primitiveWordCount"] != 3 or row["words"] != 4
            or runtime.live_pool_allocation_words(payload) != 4
            or tuple(cpu.read(payload + n) for n in range(3)) != row["deliveredWords"]
            or lifetime.get("allocatedStep") != row["nativeProducerStore"]["nativeAllocationStep"]
            or lifetime.get("freedStep") is not None
            or row["nativeProducerStore"] not in cpu.sync_register_producers
            or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))):
        raise ValueError("sync-register MessageFree requires its unchanged original allocation generation")
