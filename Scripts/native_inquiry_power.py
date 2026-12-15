"""Bounded original inquiry configuration replies, never generated HCI data."""
from copy import deepcopy
from types import MappingProxyType


# Only these audited startup request bodies are admitted. Capture their first
# parameter loads, before validation, so failures retain request evidence.
QUERY_CONTRACTS = MappingProxyType({
    0xc59: ("power", (0,), 0x6637d),
    0xc45: ("mode", (2,), 0x665d1),
    0xc1c: ("scan_activity", (0x800, 0x12), 0x66968),
    0xc58: ("scan_type", (), 0x6639e),
})
TRACE_STAGES = ("producers", "requests", "clones", "completions", "lowerings", "ingress")


def trace_log(cpu, command, stage):
    if type(command) is not int or command not in QUERY_CONTRACTS or stage not in TRACE_STAGES:
        raise ValueError("unsupported inquiry configuration trace")
    return getattr(cpu, f"inquiry_{QUERY_CONTRACTS[command][0]}_{stage}")


def provenance_stem(command):
    return ("nativePageScanActivity" if command == 0xc1c
        else "nativeInquiryScanType" if command == 0xc58
        else "nativeInquiry" + QUERY_CONTRACTS[command][0].title())


def enabled(runtime):
    startup = getattr(runtime, "baseband_startup", None)
    return (startup is not None and startup.initialization is not None
        and runtime.cpu.baseband_startup_contract is True)


def confirmation(runtime, payload, *, command=0xc59):
    """Preflight the current task16 queue head without consuming any ownership."""
    if (not enabled(runtime) or type(payload) is not int
            or type(command) is not int or command not in QUERY_CONTRACTS):
        raise ValueError("native inquiry-power confirmation requires whole original baseband initialization")
    name, parameters, handler = QUERY_CONTRACTS[command]
    request_words = 2 + len(parameters)
    reply_type = command ^ 0x200
    cpu, bridge = runtime.cpu, runtime.vm_messages
    head = cpu.read(0xe8af)
    if (bridge is None or not head or cpu.read(head + 1) != 4 or cpu.read(head + 2) != payload
            or not bridge.task or cpu.read(0xe2cb) != bridge.task
            or tuple(cpu.read(payload + n) for n in range(2)) != (reply_type, 0x10)
            or cpu.read(0xdd92) != 0x10 or runtime.live_pool_allocation_words(payload) != 4):
        raise ValueError("native inquiry-power confirmation lacks its original queue, recipient or extent")
    stores = trace_log(cpu, command, "producers")
    lifetime = cpu.pool_lifetimes.get(payload, {})
    matches = [(index, store) for index, store in enumerate(stores)
        if store["nativePayload"] == payload
        and store["nativeAllocationStep"] == lifetime.get("allocatedStep")]
    requests = [row for row in runtime.requests if row["words"][0] == command]
    used = [row["nativeProducerStore"]["nativeStep"] for row in bridge.transfers
        if row.get("primitiveType") == reply_type]
    if len(matches) != 1:
        raise ValueError("native inquiry-power confirmation has no unique current original producer")
    index, store = matches[0]
    loads = trace_log(cpu, command, "requests")
    clones = trace_log(cpu, command, "clones")
    lowerings = trace_log(cpu, command, "lowerings")
    ingress = trace_log(cpu, command, "ingress")
    completions = [row for row in trace_log(cpu, command, "completions")
        if row["producerStep"] == store["nativeStep"]
        and row["nativePayload"] == payload and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
    if (index >= len(requests) or index >= len(loads) or index >= len(clones)
            or index >= len(lowerings) or index >= len(ingress) or index != len(used)
            or used != [item["nativeStep"] for item in stores[:index]] or len(set(used)) != len(used)
            or store["nativeStep"] in used or store["storeWord"] != 0x60bca
            or store["primitiveType"] != reply_type or lifetime.get("freedStep") is not None
            or type(lifetime.get("allocatedStep")) is not int
            or lifetime["allocatedStep"] > store["nativeStep"]
            or store["nativeStep"] >= cpu.steps
            or requests[index]["words"] != (command, request_words, *parameters)
            or store["nativeStep"] <= requests[index]["nativeStepsAfterSend"]
            or loads[index]["words"] != (command, 0, *parameters)
            or loads[index]["loadWord"] != handler
            or not requests[index]["nativeStepsAfterSend"] < loads[index]["nativeStep"] < store["nativeStep"]
            or clones[index]["copyWord"] != 0x2b1a4
            or clones[index]["copyWords"] != (2 if command == 0xc58 else 4)
            or clones[index]["words"] != (command, 0, *parameters)
            or lowerings[index]["words"] != (command, 1, *parameters)
            or ingress[index]["words"] != requests[index]["words"]
            or not clones[index]["sourceAllocationStep"] < ingress[index]["nativeStep"] < requests[index]["nativeStepsAfterSend"]
            or (ingress[index]["nativePayload"], ingress[index]["nativeAllocationStep"])
                != (lowerings[index]["nativePayload"], lowerings[index]["nativeAllocationStep"])
            or lowerings[index]["storeWord"] != 0x1d7a8
            or (clones[index]["sourcePayload"], clones[index]["sourceAllocationStep"])
                != (lowerings[index]["nativePayload"], lowerings[index]["nativeAllocationStep"])
            or not requests[index]["nativeStepsAfterSend"] < lowerings[index]["nativeStep"] < clones[index]["nativeStep"]
            or (clones[index]["nativePayload"], clones[index]["nativeAllocationStep"])
                != (loads[index]["nativePayload"], loads[index]["nativeAllocationStep"])
            or not requests[index]["nativeStepsAfterSend"] - requests[index]["nativeInstructions"]
                <= clones[index]["sourceAllocationStep"] < requests[index]["nativeStepsAfterSend"]
            or not requests[index]["nativeStepsAfterSend"] < clones[index]["nativeAllocationStep"]
                <= clones[index]["nativeStep"] < loads[index]["nativeStep"]
            or loads[index]["nativeStep"] >= lifetime["allocatedStep"]
            or len(completions) != 1
            or not store["nativeStep"] < completions[0]["nativeStep"] < cpu.steps
            or completions[0]["words"] != tuple(cpu.read(payload + n) for n in range(3))
            or (index + 1 < len(requests)
                and requests[index + 1]["nativeStepsAfterSend"] <= store["nativeStep"])):
        raise ValueError("native inquiry-power confirmation lacks ordered request/allocation provenance")
    stem = provenance_stem(command)
    return {"nativeProducerStore": deepcopy(store),
        stem + "Request": deepcopy(requests[index]),
        stem + "RequestLoad": deepcopy(loads[index]),
        stem + "Clone": deepcopy(clones[index]),
        stem + "Ingress": deepcopy(ingress[index]),
        "nativeAllocationStep": lifetime["allocatedStep"]}


def validate_release(runtime, row, transfer):
    """Require unchanged semantic data and the exact originally delivered epoch."""
    cpu, payload = runtime.cpu, row["nativePayload"]
    kind = row.get("primitiveType")
    if type(kind) is not int or kind ^ 0x200 not in QUERY_CONTRACTS:
        raise ValueError("native inquiry MessageFree has no admitted original primitive")
    command = kind ^ 0x200
    store = row.get("nativeProducerStore", {})
    lifetime = cpu.pool_lifetimes.get(payload, {})
    logical = row.get("nativeLogicalPayload", row["logicalPayload"])
    if (not enabled(runtime) or row != transfer or row["messageID"] != 0x8004
            or row["words"] != 4 or row.get("primitiveWordCount") != 3
            or runtime.live_pool_allocation_words(payload) != 4
            or tuple(cpu.read(payload + n) for n in range(3)) != row["deliveredWords"]
            or row["deliveredWords"][:2] != (kind, 0x10)
            or lifetime.get("allocatedStep") != store.get("nativeAllocationStep")
            or lifetime.get("freedStep") is not None
            or store not in trace_log(cpu, command, "producers")
            or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))):
        raise ValueError("native inquiry-power MessageFree requires its immutable original allocation generation")
