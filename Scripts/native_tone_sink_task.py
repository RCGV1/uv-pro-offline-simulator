"""Original SDK19.9 task-slot exchange for the stock guest's connected tone sinks."""
from copy import deepcopy

from vm_isa_model import UnsupportedInstruction


TASK = 0xcbfd
HANDLER = 0x327a6
SET_ENTRY = 0x1d182
GET_ENTRY = 0x1d17b


def _active_list(runtime, head, link):
    """Both native lists use eight-bit object IDs; reject cyclic or oversized lists."""
    cpu = runtime.cpu
    nodes = []
    node = cpu.read(head)
    while node:
        if node in nodes or len(nodes) == 256 or runtime.live_pool_allocation_words(node) <= link:
            raise ValueError("invalid native tone route list")
        nodes.append(node)
        node = cpu.read(node + link)
    return nodes


def _slots(machine, sink):
    runtime = machine.native_controller
    if (type(sink) is not int or runtime is None or runtime.vm_image_diagnostic is None
            or runtime.guest_clock_diagnostic is None
            or runtime.guest_clock_diagnostic["machine"] is not machine
            or runtime.cpu._fault is not None or runtime.cpu.frame_stack
            or tuple(runtime.data.read(i) for i in range(0x528d, 0x5291))
                != (0x0301, 0xd182, 0x0101, 0xd17b)):
        raise ValueError("tone task exchange requires the pinned guest and native task entries")
    if (not machine.rom_start <= TASK < TASK + 2 <= machine.rom_end
            or (machine.read(TASK), machine.read(TASK + 1)) != (HANDLER >> 16, HANDLER & 0xffff)):
        raise ValueError("changed linked tone TaskData")

    cpu = runtime.cpu
    connections = [r for r in runtime.reference_stream_setup_calls if r.get("stockRingtoneConnection")]
    if (len(connections) != 2 or [r["channel"] for r in connections] != [0, 1]
            or not all(r["originalFunctionReturned"] and r["returnedNativeAL"] for r in connections)):
        raise ValueError("tone task exchange requires both original connections")
    transforms = _active_list(runtime, 0xe2e7, 3)
    endpoints = _active_list(runtime, 0xe280, 6)
    slots = {}
    for row in connections:
        source, speaker = row["arguments"]
        transform, output = row["nativeTransform"], row["nativeOutputTransform"]
        if (speaker in slots or speaker not in runtime._reference_audio_sinks
                or transform not in transforms or output not in transforms
                or runtime.live_pool_allocation_words(transform) < 5
                or runtime.live_pool_allocation_words(output) < 4
                or cpu.read(transform + 4) != output or cpu.read(transform + 1) != cpu.read(output)
                or ((cpu.read(transform + 2) >> 8) ^ 0x1c1e) != row["returnedNativeAL"]
                or cpu.read(transform) not in endpoints
                or ((cpu.read(cpu.read(transform) + 2) >> 8) ^ 0x2ea1) != source):
            raise ValueError("stale native tone connection")
        endpoint = cpu.read(output + 1)
        # 1a785 -> 1a70c resolves the first active endpoint with this encoded ID.
        resolved = next((p for p in endpoints if ((cpu.read(p + 2) >> 8) ^ 0xba5e) == speaker), None)
        if (endpoint != resolved or runtime.live_pool_allocation_words(endpoint) < 8
                or cpu.read(endpoint) != 0x048e or cpu.read(endpoint + 1) != 0x300 + row["channel"]):
            raise ValueError("tone task exchange requires the connected speaker endpoint")
        slots[speaker] = endpoint + 7
    if sink not in slots or any(cpu.read(slot) not in (0, TASK) for slot in slots.values()):
        raise ValueError("unknown connected tone sink or previous task")
    return slots


def message_stock_tone_sink_task(machine):
    """Selector 61: admit only the guest's linked set and clear helpers."""
    frames = machine.frame_entry_words[-3:]
    if (machine.pc != 0x289 or machine.reg["X"] != 61 or len(frames) != 3
            or frames[1:] != [0x3d5e2, 0xca] or frames[0] not in (0x32c62, 0x32c69)):
        raise UnsupportedInstruction("MessageSinkTask requires the stock tone set/clear caller")
    registering = frames[0] == 0x32c62
    sink, task = machine.reg["AL"], machine.reg["AH"]
    (caller, size), (wrapper, wrapper_size) = machine.frame_stack[-2:]
    if (type(task) is not int or task != (TASK if registering else 0) or (size, wrapper_size) != (2, 3)
            or (machine.read(caller - 1), machine.read(caller - 2)) != (3, 0x2c68 if registering else 0x2c6e)
            or (machine.read(wrapper - 1), machine.read(wrapper - 2)) != (3, 0xd5e6)):
        raise UnsupportedInstruction("MessageSinkTask requires the linked task argument and return sites")

    runtime = machine.native_controller
    slots = _slots(machine, sink)
    cpu = runtime.cpu
    previous = {speaker: cpu.read(slot) for speaker, slot in slots.items()}
    if len(runtime.reference_stream_setup_calls) >= 512:
        raise ValueError("tone task exchange exceeds native stream trace budget")
    start, trace = cpu.steps, len(cpu.instruction_words)
    runtime._call(SET_ENTRY, sink, ah=task, max_steps=2000)
    executed = cpu.instruction_words[trace:]
    returned = cpu.reg["AL"]
    if (not all(pc in executed for pc in (0x1525d, 0x15274, 0x1a785, 0x307e7, 0x3219f, 0x1d197))
            or returned != previous[sink] or any(cpu.read(slot) != (task if speaker == sink else previous[speaker])
                for speaker, slot in slots.items())):
        raise ValueError("native MessageSinkTask did not exchange only the selected slot")
    row = {"selector": 61, "nativeEntryWord": SET_ENTRY, "arguments": [sink, task],
        "returnedNativeAL": returned, "previousTask": returned, "task": task,
        "nativeTaskSlot": slots[sink], "nativeInstructions": cpu.steps - start,
        "stockToneSinkTask": True, "originalFunctionReturned": True, "nativeTaskBindingCreated": False,
        "guestMessagesDelivered": 0, "physicalAudioOutput": False}
    runtime.reference_stream_setup_calls.append(row)
    return deepcopy(row)


def diagnose_stock_tone_sink_task(machine, sink):
    """Host-selected SDK MessageSinkGetTask readback. Does not register or deliver."""
    slots = _slots(machine, sink)
    runtime = machine.native_controller
    cpu = runtime.cpu
    before = tuple(cpu.read(slot) for slot in slots.values())
    start, trace = cpu.steps, len(cpu.instruction_words)
    runtime._call(GET_ENTRY, sink, max_steps=2000)
    if (0x307e7 not in cpu.instruction_words[trace:] or cpu.reg["AL"] != cpu.read(slots[sink])
            or before != tuple(cpu.read(slot) for slot in slots.values())):
        raise ValueError("native MessageSinkGetTask did not read the connected speaker task")
    return {"selector": 62, "nativeEntryWord": GET_ENTRY, "sink": sink,
        "returnedNativeAL": cpu.reg["AL"], "nativeTaskSlot": slots[sink],
        "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
        "hostSelectedDiagnostic": True, "guestMessagesDelivered": 0}
