"""Offline, host-scheduled replay of captured DSP events through the reference XAP."""
from kalsim_ready_capture import validate_ready_boundary_capture
from recover_dsp_ready_route import pinned_reference_ready_route


def _preflight(runtime):
    cpu = runtime.cpu
    route = pinned_reference_ready_route(runtime.code, runtime.data)
    forward = tuple(runtime.data.read(a) for a in range(0x50bd, 0x50c0))
    if (forward != (2, 0x5d8f, 0xe8b2)
            or cpu.dsp_event_gate is None or cpu.dsp_event_gate.word != 0
            or cpu.read(0xe162) or cpu.read(0xe8b2)
            or (cpu.read(0x1542), cpu.read(0x1543)) != (3, 0x5ed1)):
        raise ValueError("READY delivery requires an initialized idle reference wakeup table")
    return forward, route


def _deliver(runtime, capture, forward, route, index, mailbox=None):
    cpu = runtime.cpu
    previous_task = cpu.read(0xe259)
    start = cpu.steps
    irq = runtime.diagnose_reference_kalsim_ready_irq_candidate(capture, event_index=index)
    node = irq["deferredNode"]
    payload = cpu.read(node + 2)
    if mailbox is not None and (runtime.live_pool_allocation_words(payload) != 4
            or tuple(cpu.read(payload + i) for i in range(4)) != mailbox):
        raise ValueError("original IRQ payload does not match the supplied mailbox sample")
    runtime._call(0x140bf, 0, max_steps=50000)
    wake = cpu.read(0xe8b2)
    if (not wake or wake == node or cpu.read(0xe162) or cpu.read(0xe83a) != node
            or cpu.read(0xe83c) != 1 or cpu.read(0xe8b3)):
        raise ValueError("reference poller did not wake the deferred dispatcher")

    # Select the same current-task slot and argument as the scheduler at 0x1a122.
    # The message nodes themselves are never created, moved or freed by this adapter.
    cpu.write(0xe259, 19)
    runtime._call((forward[0] << 16) | forward[1], 0xe25a + 19, max_steps=50000)
    if (any(cpu.read(a) for a in (0xe8b2, 0xe83a, 0xe83b, 0xe83c))
            or cpu.read(0xe8b3) != node or cpu.read(node + 1) != irq["observedKalsimEventID"]):
        raise ValueError("reference task 19 did not forward the original READY allocation")
    cpu.write(0xe259, 20)
    runtime._call(route["candidateCallbackEntryWord"], 0xe25a + 20, max_steps=50000)
    life = cpu.pool_lifetimes[node]
    if (cpu.read(0xe8b3) or cpu.read(0xe8b4) or cpu.dsp_event_gate.word != index
            or life["freedStep"] is None or life["freedStep"] <= life["allocatedStep"]):
        raise ValueError("reference task 20 did not consume and release READY")
    cpu.write(0xe259, previous_task)
    return {"kind": "CAPTURED_DSP_EVENT_REFERENCE_TASK_DELIVERY", "irq": irq,
        "observedKalsimEventID": irq["observedKalsimEventID"], "deferredNode": node,
        "nativeIRQStatusSample": irq["nativeIRQStatusSample"], "hardwareIRQDelivered": False,
        "mailboxInput": mailbox, "nativePayload": payload, "nodeAllocatedStep": life["allocatedStep"],
        "nodeFreedStep": life["freedStep"],
        "wakeNode": wake, "forwardedNode": node, "task20Consumed": True,
        "readyGateAfter": cpu.dsp_event_gate.word, "nativeLoaderStatus": cpu.read(0xddbe),
        "nativeDispatchInstructions": cpu.steps - start,
        "hostSelectedTaskOrder": [19, 20], "liveDSPCoupled": False}


def deliver_ready(runtime, capture):
    forward, route = _preflight(runtime)
    return _deliver(runtime, capture, forward, route, 1)


def replay_pending_capture(runtime, capture):
    events = validate_ready_boundary_capture(capture)["events"]
    forward, route = _preflight(runtime)
    cpu = runtime.cpu
    regs = cpu.dsp_control_registers
    if (regs is None or regs.words.get(0xfb06) != 7 or cpu._fault is not None or cpu.frame_stack
            or tuple(cpu.read(a) for a in (0xdd84, 0xe820, 0xddbe, 0xe83c, 0xe8b3)) != (2, 1, 0, 0, 0)):
        raise ValueError("mailbox replay requires the uncompleted original reference loader")
    delivered = []
    for index, event in enumerate(events):
        # External samples, not host-created queue nodes, callbacks or success values.
        regs.words[0xfae0] = event["id"]
        mailbox = tuple(event["before"]["payload"])
        for offset, value in enumerate(mailbox):
            cpu.write(0xde6a + offset, value)
        row = _deliver(runtime, capture, forward, route, index, mailbox)
        row["loaderStateAfter"] = tuple(cpu.read(a) for a in (0xdd84, 0xe820, 0xddbe))
        delivered.append(row)
    return delivered
