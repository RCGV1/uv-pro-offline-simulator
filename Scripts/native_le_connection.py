"""Offline, single-peer LE connection completion on the SDK19.9 reference stack."""

from native_xap_execution import ConstantAlias


# HCI subevent 01, successful peripheral-role connection to a static random peer.
# The builder reads SDK HCI_EV_ULP_CONNECTION_COMPLETE_T parameters after its header.
PEER_FIELDS = (0, 0x0040, 1, 1, 0x0045, 0x6789, 0x0023, 0xc201, 24, 0, 200, 0)


def link_indication(runtime, payload, kind):
    """Check the original allocation and meaningful words, never size-class padding."""
    cpu = runtime.cpu
    store = cpu.le_indications.get(kind)
    if kind == 0x347:
        producer, extent = 0x325fa, 16
        expected = (kind, 0x10, *PEER_FIELDS[3:8], 9, 0, 0, 0, *PEER_FIELDS[8:])
    elif kind == 0x35d:
        producer, extent = 0x1d996, 10
        expected = (kind, 0x10, *PEER_FIELDS[3:8], 1, 0)
    else:
        raise ValueError("unknown LE indication")
    acl = cpu.read(0xe8eb)
    life = cpu.pool_lifetimes.get(payload, {})
    if (not runtime.native_le_connection or not store or store["nativePayload"] != payload
            or store.get("storeWord") != producer
            or store["nativeAllocationStep"] != life.get("allocatedStep")
            or life.get("freedStep") is not None or life.get("allocationStoreWord") != 0x1478e
            or runtime.live_pool_allocation_words(payload) != extent
            or not acl or acl != store["acl"] or runtime.live_pool_allocation_words(acl) != 64
            or cpu.pool_lifetimes.get(acl, {}).get("allocatedStep") != store["aclAllocationStep"]
            or tuple(cpu.read(acl + i) for i in range(1, 7)) != (PEER_FIELDS[1], *PEER_FIELDS[3:8])):
        raise ValueError("LE opened indication does not belong to the live original peer and allocation")
    if (store.get("completedStoreWord") != 0x323bd or store.get("completedStep", -1) <= store["nativeStep"]
            or store.get("words") != expected
            or tuple(cpu.read(payload + i) for i in range(len(expected))) != store["words"]):
        raise ValueError("LE indication differs from the original peripheral-role connection")
    return store


def connection_aliases(data):
    def words(start, count):
        return tuple(data.read(start + i) for i in range(count))

    if (words(0x44b2, 2) != (0x0101, 0xe020) or words(0x44be, 4) != (0x1401, 0xd986, 0, 0)
            or words(0x630e, 3) != (0x2311, 0x2b5f, 0x2b69)
            or words(0x6311, 7) != (0x2318, 0x231c, 0x2320, 0x2325, 0x2327, 0x232f, 0x2330)
            or words(0x5560, 2) != (3, 0x5c72)
            or words(0x4257, 2) != (0, 0)
            or words(0x45ae, 36) != (0xffff,) * 13 + (3, 3) + (0,) * 6 + (0xffff,) * 2 + (0,) * 13
            or words(0x63cc, 5) != (0x5e86, 0xfffb, 0xffff, 0xffff, 0xffff)
            or words(0x79a5, 8) != (0x39aa, 7, 0x260a, 7, 0x2610, 0x39ad, 0x39b7, 0x39c7)
            or words(0x7902, 6) != (0x3907, 7, 0x2597, 7, 0x25ad, 0x3912) or data.read(0x7911) != 0x3946
            or words(0x6b69, 5) != (0x0303,) * 5
            or words(0x573d, 3) != (5, 6, 7)
            or words(0x5159, 16) != (2,) * 10 + (6,) * 4 + (10,) * 2
            or words(0x5538, 2) != (3, 0x59dd)
            or words(0x5a01, 2) != (4, 0x329e)):
        raise ValueError("reference LE dispatch or ACL state-machine descriptor differs")
    return (ConstantAlias(0x44b3, 0x04b3, 15, "remainder of LE subevent dispatch table including terminator"),
            ConstantAlias(0x630e, 0x230e, 0x22, "ACL FSM descriptor, state boundaries and packed transitions"),
            ConstantAlias(0x6b5f, 0x2b5f, 15, "ACL FSM ten action entry words and five packed code-bank words"),
            ConstantAlias(0x5560, 0x1560, 2, "task 4 type 0x21 completion handler vector"),
            ConstantAlias(0x63cc, 0x23cc, 5, "five feature masks in the lower connection initializer"),
            ConstantAlias(0x79a5, 0x39a5, 34, "two-state controller link-change descriptor and transitions"),
            ConstantAlias(0x7902, 0x3902, 68, "peripheral link procedure descriptor and ten state rows"),
            ConstantAlias(0x573d, 0x173d, 3, "three reference controller channel indices"),
            ConstantAlias(0x5159, 0x1159, 16, "reference controller channel-class lookup"),
            ConstantAlias(0x5538, 0x1538, 2, "task-4 type-0x0d handler vector"),
            ConstantAlias(0x5a01, 0x1a01, 2, "link state callback vector, XDV table index 17"),
            ConstantAlias(0x4257, 0x0257, 2, "initial slot optional release vector"),
            ConstantAlias(0x45ae, 0x05ae, 36, "baseband slot scheduler stack template"))


def queue_connection_complete(runtime):
    """Supply the lower-controller input, not an ACL, ATT record or host-side response."""
    cpu = runtime.cpu
    if (not runtime.native_le_connection or runtime.att_database is None or not runtime.att_database.retentions
            or cpu._fault or cpu.frame_stack or cpu.read(0xe2ee) != 1
            or any(cpu.read(a) for a in (0xe899, 0xe89b, 0xeabc, 0xeabd, 0xeabe, 0xeabf, 0xe8eb))):
        raise ValueError("LE completion requires a registered, idle single-peer reference checkpoint")
    runtime._call(0x1cacf, 14)
    source = cpu.reg["AL"]
    if not source or runtime.live_pool_allocation_words(source) < 14:
        raise ValueError("reference HCI input allocation failed")
    for offset, value in enumerate(PEER_FIELDS, 1):
        cpu.write(source + offset, value)
    start = len(cpu.instruction_words)
    runtime._call(0x46004, source)
    node = cpu.read(0xe89b)
    if (not node or (cpu.read(node), cpu.read(node + 1)) != (0, 3)
            or 0x49208 not in cpu.instruction_words[start:]):
        raise ValueError("reference HCI event builder did not deliver to task 7")
    event = cpu.read(node + 2)
    if (event == source or runtime.live_pool_allocation_words(event) < 15
            or tuple(cpu.read(event + i) for i in range(15)) != (0x3e, 19, 1, *PEER_FIELDS)):
        raise ValueError("unexpected ROM-owned HCI completion")
    runtime._call(0x1480d, source)
    return event


def queue_advertising_enable(runtime):
    """Submit a normal LE Set Advertise Enable command to the offline task-5 queue."""
    cpu = runtime.cpu
    if (not runtime.native_le_connection or not runtime.att_database or not runtime.att_database.retentions
            or cpu.le_pending_store is not None or cpu._fault or cpu.frame_stack
            or cpu.read(0xe2ee) != 1 or cpu.read(0xeaac) & 0x4000
            or any(cpu.read(a) for a in (0xe899, 0xe89b, 0xeabc, 0xeabd, 0xeabe, 0xeabf, 0xe8eb))):
        raise ValueError("advertising enable requires the idle single-peer controller checkpoint")
    runtime._call(0x1cacf, 3)
    command = cpu.reg["AL"]
    if not command or runtime.live_pool_allocation_words(command) < 3:
        raise ValueError("cannot allocate the controller command")
    for i, word in enumerate((0x200a, 1, 1)):
        cpu.write(command + i, word)
    runtime._call(0x1a086, 5, ah=0, stack_words=(command,))
    node = cpu.read(0xe899)
    if not node or tuple(cpu.read(node + i) for i in range(3)) != (0, 0, command):
        raise ValueError("original scheduler failed to enqueue advertising enable")
    return command  # Ownership transferred to the original controller task.


def queue_lower_completion(runtime):
    """Supply the normal peripheral completion at the radio-driver notification boundary."""
    cpu = runtime.cpu
    pending = cpu.read(0xeabd)
    if (not runtime.native_le_connection or cpu._fault or cpu.frame_stack or not pending
            or cpu.le_pending_store != (pending, cpu.pool_lifetimes.get(pending, {}).get("allocatedStep"))
            or runtime.live_pool_allocation_words(pending) < 33 or not cpu.read(0xeaac) & 0x4000
            or any(cpu.read(a) for a in (0xe897, 0xe898, 0xe899, 0xe89b, 0xeabe, 0xeabf, 0xe8eb))):
        raise ValueError("lower LE completion requires the original pending advertising allocation")
    # Three packed address words, zero role selector (peripheral), channel selection algorithm #1.
    runtime._call(0x42baa, 0, ah=PEER_FIELDS[1],
                  stack_words=(0, 1, 0x8967, 0x4523, 0x01c2, *PEER_FIELDS[8:], 0))
    head = cpu.read(0xe897)
    if not head or (cpu.read(head), cpu.read(head + 1)) != (0, 1):
        raise ValueError("original completion producer did not enqueue ordinary task 4")
    event = cpu.read(head + 2)
    if (runtime.live_pool_allocation_words(event) < 15
            or tuple(cpu.read(event + i) for i in range(14)) != (0x21, *PEER_FIELDS, 0)):
        raise ValueError("unexpected link-manager completion payload")
    return event


def schedule_advertising_slot(runtime):
    """Run one original slot selection for the pending advertising wake, not an RF IRQ."""
    cpu = runtime.cpu
    if not runtime.native_le_connection or cpu._fault or cpu.frame_stack or not cpu.le_pending_store:
        raise ValueError("slot selection requires an idle original advertising reservation")
    pending, generation = cpu.le_pending_store
    slot = cpu.read(0xded8)
    # 0x12f6c..0x12f77 install the initial slot pair. The driver, not this
    # entry point, must have reserved the context and requested a reschedule.
    context = cpu.read(0xe5d2)
    if (slot != 0xdeda or cpu.read(0xded9) != 0xdfaa or cpu.read(slot) != 0x241
            or cpu.read(0xe07d) != 11 or cpu.read(0xe101) != 1
            or not cpu.read(0xe812) & 0x400 or cpu.read(0xe5c6) != 1
            or not context or cpu.read(0xe5ff) != context or cpu.read(context + 1) != 1
            or cpu.read(0xeabd) != pending or cpu.read(0xeabf)
            or cpu.pool_lifetimes.get(pending, {}).get("allocatedStep") != generation
            or runtime.live_pool_allocation_words(pending) < 33):
        raise ValueError("slot selection requires the first pending baseband wake")
    descriptor = cpu.read(context + 0x38)
    start = len(cpu.instruction_words)
    # Same RTC + 0x212 deadline, slot and null prior slot as 0x12d79..0x12d86.
    runtime._call(0x123bd, slot, ah=0)
    trace = cpu.instruction_words[start:]
    if 0x1f406 not in trace or 0x1f3fe not in trace:
        raise ValueError("original scheduler did not initialize and return from slot selection")
    return {"slot": slot, "descriptor": cpu.read(slot), "context": context,
            "reservedHandle": cpu.read(descriptor) if descriptor else None,
            "driverState": cpu.read(context + 1), "schedulerFlags": cpu.read(0xe4a2),
            "advertisingBuilderRan": 0x38e93 in trace}
