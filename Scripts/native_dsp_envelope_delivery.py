"""Opt-in delivery of the captured CVSD 0x8024, backed by its native pool."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy

from native_kalimba_task_backing import TASK


MESSAGE_ID = 0x8024
WORDS = (0x1000, 3, 0x27aa, 0x49fd, 0x0234)
_PRODUCER = (0x4f4ee, 0x31a54, 0x10dcd, 0x1bc92, 0x1b9c2, 0x1b96b)
_MISSING = object()


class NativeDSPEnvelopeDelivery:
    """One captured load and one native-owned message, never a guest queue producer."""

    def __init__(self, runtime, guest):
        cpu, bridge = runtime.cpu, runtime.vm_messages
        if (bridge is None or not bridge.payload_aliases or not cpu.pool_lifetime_contract
                or getattr(guest, "native_controller", None) is not runtime
                or (runtime.guest_clock_diagnostic or {}).get("machine") is not guest
                or guest._captured_kalimba_inputs is None or runtime.reference_dsp_load_attempted
                or cpu._fault or cpu.frame_stack or cpu.frame_entry_words or cpu.read(0xe2ca)):
            raise ValueError("DSP envelope delivery requires the unused captured stock load and native alias profile")
        self.native, self.guest, self.cpu, self.bridge = runtime, guest, cpu, bridge
        self._trace_start = len(cpu.instruction_words)
        self._step_start = cpu.steps
        self._otherwise_write_native = cpu.write
        self._otherwise_confirm = runtime.primitive_confirmation
        self._otherwise_take = bridge.take_confirmation
        self._otherwise_release = bridge.release
        self._otherwise_read = bridge.read
        self._otherwise_write = bridge.write
        self._pending = self._owned = self._released = None
        self._rebinding = None

    def _recipient(self):
        registered = self.cpu.read(0xe2cf)
        # Changing the recipient for future notifications does not retarget an
        # already-owned queue element. Accept only the observed original swap.
        rebound = (self._pending is not None and self._rebinding is not None
                   and registered == self._rebinding["newTask"]
                   and self._pending["envelopeGeneration"] == self._rebinding["envelopeGeneration"]
                   and (self.guest.read(registered), self.guest.read(registered+1)) == (0, 0xdacd))
        if ((registered != TASK and not rebound) or self.cpu.read(0xe188) & 8
                or (self.guest.read(TASK), self.guest.read(TASK + 1)) != (2, 0x369b)):
            raise ValueError("DSP envelope requires its unchanged live stock task registration")

    def _live_generation(self, pointer):
        row = self.cpu.pool_lifetimes.get(pointer, {})
        generation = row.get("allocatedStep")
        if (type(generation) is not int or not self._step_start <= generation < self.cpu.steps
                or row.get("allocationStoreWord") != 0x1478e or row.get("freedStep") is not None):
            raise ValueError("DSP envelope requires its live original native pool generation")
        return generation

    def observe_native_write(self, address, value):
        cpu = self.cpu
        if address == 0xe2cf:
            self._rebinding = None
            if (self._pending is not None and cpu.read(address) == TASK and value == 0x05df
                    and cpu._executing and cpu.pc == 0x4f4bd and cpu.frame_entry_words == [0x4f4b1]
                    and self.guest.pc == 0x289 and self.guest.reg["X"] == 140
                    and self.guest.frame_entry_words[-2:] == [0xda39, 0x1b1]):
                self._rebinding = {"previousTask": TASK, "newTask": value, "nativeStore": cpu.pc,
                                   "envelopeGeneration": self._pending["envelopeGeneration"]}
        result = self._otherwise_write_native(address, value)
        if (address != 0xe2ca or cpu.pc != 0x1b9af or not cpu._executing
                or tuple(cpu.frame_entry_words) != _PRODUCER):
            return result
        if self._pending is not None or self._owned is not None or self._released is not None:
            raise ValueError("only the single captured DSP envelope is supported")
        self._recipient()
        envelope = value
        if not envelope or self.native.live_pool_allocation_words(envelope) < 7:
            raise ValueError("original DSP sender did not allocate an envelope")
        header = tuple(cpu.read(envelope + i) for i in range(7))
        payload = header[3]
        if header[:3] != (0, TASK, MESSAGE_ID) or header[4] or not payload or payload == envelope:
            raise ValueError("unexpected original captured DSP envelope header")
        capacity = self.native.live_pool_allocation_words(payload)
        if (capacity < len(WORDS) or tuple(cpu.read(payload + i) for i in range(len(WORDS))) != WORDS
                or 0x11029 not in cpu.instruction_words[self._trace_start:]
                or not cpu._copy_events or
                (cpu._copy_events[-1]["word"], cpu._copy_events[-1]["destinationWord"],
                 cpu._copy_events[-1]["words"]) != (0x1102e, payload + 1, 4)):
            raise ValueError("DSP envelope lacks the original captured task-20 payload stores")
        envelope_generation = self._live_generation(envelope)
        payload_generation = self._live_generation(payload)
        if payload_generation >= envelope_generation:
            raise ValueError("original DSP payload was not allocated before its envelope")
        self._pending = {"task": TASK, "nativeTask": TASK, "messageID": MESSAGE_ID,
            "envelope": envelope, "header": header, "envelopeGeneration": envelope_generation,
            "nativePayload": payload, "payloadGeneration": payload_generation, "nativeAllocationWords": capacity,
            "words": len(WORDS), "deliveredWords": WORDS, "nativeProducerStore": 0x1b9af,
            "nativeProducerStep": cpu.steps}
        return result

    def _validate_payload(self, row):
        pointer = row["nativePayload"]
        if (self._live_generation(pointer) != row["payloadGeneration"]
                or self.native.live_pool_allocation_words(pointer) != row["nativeAllocationWords"]
                or tuple(self.cpu.read(pointer + i) for i in range(len(WORDS))) != row["deliveredWords"]):
            raise ValueError("original DSP payload changed allocation generation or words")

    def primitive_confirmation(self):
        if self._pending is None:
            return self._otherwise_confirm()
        cpu, row = self.cpu, self._pending
        envelope = row["envelope"]
        self._recipient()
        if (not self.native.reference_dsp_captured_load_success
                or cpu._fault or cpu.frame_stack or cpu.frame_entry_words
                or cpu.read(0xe2ca) != envelope
                or self._live_generation(envelope) != row["envelopeGeneration"]
                or tuple(cpu.read(envelope + i) for i in range(1, 7)) != row["header"][1:]):
            raise ValueError("captured DSP envelope is no longer the live native VM queue head")
        self._validate_payload(row)
        successor = cpu.read(envelope)
        if successor and (successor in (envelope, row["nativePayload"])
                          or self.native.live_pool_allocation_words(successor) < 7):
            raise ValueError("DSP envelope has an invalid native queue successor")
        return dict(deepcopy(row), nativeQueueSuccessor=successor)

    def take_confirmation(self, consumer, *, now_ms):
        if self._pending is None:
            return self._otherwise_take(consumer, now_ms=now_ms)
        native, cpu = self.native, self.cpu
        native.validate_message_time(now_ms)
        if type(consumer) is not int or not 0x100 <= consumer <= 0x4fd:
            raise ValueError("DSP transfer requires a complete three-word VM consumer")
        row = self.primitive_confirmation()
        exposed = self.bridge._next_guest_payload(row["words"])
        start = cpu.steps
        native._call(0x4f116, consumer)
        target = 0x9000 + consumer - 0x100
        task, message_id, logical = (cpu.read(target + i) for i in range(3))
        life = cpu.pool_lifetimes.get(row["envelope"], {})
        freed_step = life.get("freedStep")
        if (cpu.reg["AL"] or cpu.reg["AH"] or cpu.read(0xe2ca) != row["nativeQueueSuccessor"]
                or (task, message_id) != (TASK, MESSAGE_ID) or logical & 255 or not 0x900 <= logical < 0x4000
                or life.get("allocatedStep") != row["envelopeGeneration"] or life.get("freeStoreWord") != 0x1486f
                or type(freed_step) is not int or not start <= freed_step < cpu.steps):
            raise ValueError("original native MessageWait did not dequeue the captured DSP envelope")
        delivery = dict(row, logicalPayload=exposed, nativeLogicalPayload=logical,
            consumer=consumer, nativeMessageWaitExecuted=True, payloadCopied=False, released=False)
        self._validate_handle(delivery)
        # The shared dispatcher posts the message. This isn't a startup DM confirmation.
        self.bridge.owned[exposed] = deepcopy(delivery)
        self._pending, self._owned = None, delivery
        return deepcopy(delivery)

    def _validate_handle(self, row):
        cpu = self.cpu
        page = row["nativeLogicalPayload"] >> 8
        slot = 0xe18e + 2 * page
        if ((cpu.read(slot), cpu.read(slot + 1)) != (row["nativePayload"], row["nativeAllocationWords"])
                or not cpu.read(0xe20e + (page >> 4)) & (1 << (page & 15))):
            raise ValueError("DSP payload lost its original native VM handle")
        self._validate_payload(row)

    def _owns(self, pointer):
        row = self._owned
        return (row is not None and type(pointer) is int
                and row["logicalPayload"] <= pointer < row["logicalPayload"] + row["words"])

    def late_primitive_owners(self):
        owners = self.bridge.owned
        row = self._owned
        if row is None:
            return owners
        pointer = row["logicalPayload"]
        if owners.get(pointer) != row:
            raise ValueError("DSP alias missing from native ownership ledger")
        self._validate_handle(row)
        # This borrow is not a Bluetooth primitive. Keep its allocation and
        # alias live in the full ledger for all collision, read and free checks.
        return {k: v for k, v in owners.items() if k != pointer}

    def read(self, pointer):
        if self._owns(pointer):
            row = self._owned
            if self.bridge.owned.get(row["logicalPayload"]) != row:
                raise ValueError("DSP payload lost its guest alias ownership")
            self._validate_handle(row)
        return self._otherwise_read(pointer)

    def write(self, pointer, value):
        if self._owns(pointer):
            raise ValueError("captured DSP message alias is read-only")
        return self._otherwise_write(pointer, value)

    def release(self, message_id, pointer):
        row = self._owned
        if row is None or pointer != row["logicalPayload"]:
            return self._otherwise_release(message_id, pointer)
        if (message_id != MESSAGE_ID or self.bridge.owned.get(pointer) != row
                or (message_id, pointer) not in self.guest.delivered_messages):
            raise ValueError("DSP release requires the exact delivered guest message and allocation")
        self._validate_handle(row)
        cpu, logical = self.cpu, row["nativeLogicalPayload"]
        start = cpu.steps
        self.native._call(0x4f0c8, message_id, ah=logical)
        page = logical >> 8
        slot = 0xe18e + 2 * page
        life = cpu.pool_lifetimes.get(row["nativePayload"], {})
        freed_step = life.get("freedStep")
        if (cpu.read(slot) or cpu.read(slot + 1) or cpu.read(0xe20e + (page >> 4)) & (1 << (page & 15))
                or life.get("allocatedStep") != row["payloadGeneration"] or life.get("freeStoreWord") != 0x1486f
                or type(freed_step) is not int or not start <= freed_step < cpu.steps):
            raise ValueError("original MessageFree did not release the exact DSP allocation")
        self._released = dict(row, released=True, nativeMessageFreeExecuted=True)
        del self.bridge.owned[pointer]
        self.bridge.freed.append(deepcopy(self._released))
        self._owned = None
        return deepcopy(self._released)

    def snapshot(self):
        return deepcopy({"pending": self._pending, "owned": self._owned, "released": self._released,
                         "registrationSwap": self._rebinding})


@contextmanager
def _method(obj, name, replacement):
    previous = vars(obj).get(name, _MISSING)
    setattr(obj, name, replacement)
    try:
        yield
    finally:
        if previous is _MISSING:
            delattr(obj, name)
        else:
            setattr(obj, name, previous)


@contextmanager
def captured_dsp_envelope_delivery(runtime, guest):
    """Enter before the captured load; keep installed through the guest's MessageFree."""
    if isinstance(getattr(runtime.primitive_confirmation, "__self__", None), NativeDSPEnvelopeDelivery):
        raise ValueError("captured DSP envelope delivery is already installed")
    adapter = NativeDSPEnvelopeDelivery(runtime, guest)
    with ExitStack() as stack:
        for obj, name, method in ((adapter.cpu, "write", adapter.observe_native_write),
                (runtime, "primitive_confirmation", adapter.primitive_confirmation),
                (adapter.bridge, "take_confirmation", adapter.take_confirmation),
                (adapter.bridge, "release", adapter.release), (adapter.bridge, "read", adapter.read),
                (adapter.bridge, "write", adapter.write),
                (adapter.bridge, "_late_primitive_owners", adapter.late_primitive_owners)):
            stack.enter_context(_method(obj, name, method))
        yield adapter
