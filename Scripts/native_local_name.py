"""Bounded original local-name confirmation with a separately owned name chunk."""
from copy import deepcopy


def confirmation(runtime, payload):
    cpu, bridge = runtime.cpu, runtime.vm_messages
    startup = runtime.baseband_startup
    if (startup is None or startup.initialization is None or cpu.baseband_startup_contract is not True
            or bridge is None or type(payload) is not int):
        raise ValueError("local-name confirmation requires original baseband startup")
    head = cpu.read(0xe8af)
    if (not head or cpu.read(head + 1) != 4 or cpu.read(head + 2) != payload
            or not bridge.task or cpu.read(0xe2cb) != bridge.task
            or cpu.read(0xdd92) != 0x10 or runtime.live_pool_allocation_words(payload) != 16):
        raise ValueError("local-name confirmation lacks its original queue, recipient or outer extent")
    words = tuple(cpu.read(payload + offset) for offset in range(11))
    if words[:3] != (0xe14, 0x10, 0) or not words[3] or any(words[4:]):
        raise ValueError("local-name confirmation is outside the observed one-chunk original shape")
    chunk = words[3]
    outer_life = cpu.pool_lifetimes.get(payload, {})
    chunk_life = cpu.pool_lifetimes.get(chunk, {})
    stores = cpu.local_name_producers
    matches = [(index, row) for index, row in enumerate(stores)
        if row["nativePayload"] == payload
        and row["nativeAllocationStep"] == outer_life.get("allocatedStep")]
    requests = [row for row in runtime.requests if row["words"][0] == 0xc14]
    used = [row.get("nativeProducerStore", {}).get("nativeStep") for row in bridge.transfers
        if row.get("primitiveType") == 0xe14]
    if len(matches) != 1:
        raise ValueError("local-name confirmation has no unique current original producer")
    index, store = matches[0]
    if (index >= len(requests) or index != len(used)
            or any(type(value) is not int for value in (
                store.get("nativeStep"), store.get("nativeAllocationStep"),
                outer_life.get("allocatedStep"), chunk_life.get("allocatedStep")))
            or used != [row["nativeStep"] for row in stores[:index]]
            or store["nativeStep"] in used or store["storeWord"] != 0x370b7
            or store["primitiveType"] != 0xe14
            or requests[index]["words"] != (0xc14, 2)
            or not requests[index]["nativeStepsAfterSend"] < chunk_life.get("allocatedStep", -1)
                < outer_life.get("allocatedStep", -1) <= store["nativeStep"] < cpu.steps
            or outer_life.get("freedStep") is not None or chunk_life.get("freedStep") is not None
            or not (chunk + 32 <= payload or payload + 16 <= chunk)
            or runtime.live_pool_allocation_words(chunk) != 32):
        raise ValueError("local-name confirmation lacks ordered outer/chunk allocation provenance")
    octets = tuple(cpu.read(chunk + offset) for offset in range(32))
    if (any(type(value) is not int or not 0 <= value <= 255 for value in octets)
            or 0 not in octets or octets[0] == 0):
        raise ValueError("local-name chunk is not a bounded original octet string")
    return {"nativeProducerStore": deepcopy(store),
        "nativeLocalNameRequest": deepcopy(requests[index]),
        "nativeLocalNameChunk": {"nativePayload": chunk,
            "nativeAllocationStep": chunk_life["allocatedStep"],
            "allocationWords": 32, "octetsBeforeNUL": octets.index(0)},
        "nativeAllocationStep": outer_life["allocatedStep"]}


def validate_release(runtime, row, transfer):
    cpu, bridge = runtime.cpu, runtime.vm_messages
    outer, chunk = row["nativePayload"], row["nativeLocalNameChunk"]
    outer_life = cpu.pool_lifetimes.get(outer, {})
    chunk_life = cpu.pool_lifetimes.get(chunk["nativePayload"], {})
    matching_frees = [item for item in bridge.freed_chunks
        if item["nativePayload"] == chunk["nativePayload"]
        and item["nativeAllocationStep"] == chunk["nativeAllocationStep"]
        and item["outerGuestPayload"] == row["logicalPayload"]]
    if (row != transfer or row["messageID"] != 0x8004
            or row["primitiveWordCount"] != 11 or row["words"] != 16
            or not row["nativeNameChunkImported"] or not row["nativeNameChunkReleased"]
            or len(matching_frees) != 1 or matching_frees[0]["originalFreeEntryWord"] != 0x4f1ec
            or any(item["nativePayload"] == chunk["nativePayload"]
                for item in bridge.imported_chunks.values())
            or runtime.live_pool_allocation_words(outer) != 16
            or tuple(cpu.read(outer + n) for n in range(11)) != row["deliveredWords"]
            or outer_life.get("allocatedStep") != row["nativeProducerStore"]["nativeAllocationStep"]
            or outer_life.get("freedStep") is not None
            or row["nativeProducerStore"] not in cpu.local_name_producers
            or chunk_life.get("allocatedStep") != chunk["nativeAllocationStep"]
            or chunk_life.get("freeStoreWord") != 0x1486f
            or type(chunk_life.get("freedStep")) is not int):
        raise ValueError("local-name MessageFree requires the independently freed original chunk generation")
