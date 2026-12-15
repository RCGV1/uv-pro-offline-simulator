"""Opt-in admission of ROM-produced source 4 and its optional source-6 followup to the VM message bridge."""

from copy import deepcopy

from native_queued_adc_input import NativeQueuedADCInput
from native_source_one_adc_input import NativeSourceOneADCInput


class NativeADCResultDelivery:
    MESSAGE_ID = 0x8025

    def __init__(self, runtime):
        bridge = runtime.vm_messages
        if (runtime.adc_requests is None or bridge is None or not bridge.payload_aliases
                or not runtime.cpu.pool_lifetime_contract):
            raise ValueError("ADC delivery requires native ADC, payload aliases and original pool lifetime tracking")
        self.runtime, self.bridge = runtime, bridge
        self._otherwise_confirm = runtime.primitive_confirmation
        self._otherwise_take = bridge.take_confirmation
        self._otherwise_release = bridge.release
        self.pending = self.delivery = self.released = None
        self.release_history = []
        self._source_one_release_cursor = 0

    def _source_one_predecessor(self, source):
        for index in range(self._source_one_release_cursor, len(self.release_history)):
            row = self.release_history[index]
            if row["deliveredWords"][0] == source:
                return index, row
        return None, None

    def publish(self, request, *, scheduler_context, drain_output):
        """Run the original completion scheduler and drain; do not read or post a guest message."""
        native, cpu = self.runtime, self.runtime.cpu
        native.adc_requests._clean_cpu()
        binding = native.adc_requests._validate_binding()
        approved = [row for row in native.adc_requests.requests
                    if row.get("stage") == "original-request-returned" and row.get("returnedBoolean") == 1]
        if (self.pending is not None or self.delivery is not None or approved != [request]
                or request["source"] != 4 or request["guestTask"] != binding["guestTask"]
                or request["nativeTask"] != binding["nativeTask"]):
            raise ValueError("ADC delivery requires its single original accepted source-4 request")
        completion = request["pendingRecords"]["completion"]["nativePayload"]
        callback = request["pendingRecords"]["context"]["nativePayload"]
        if (cpu.read(0xe3ca) != 0xffff or cpu.read(0xe3d3) != completion
                or cpu.read(0xe2d0) != binding["nativeTask"] or cpu.read(0xe8e8) != 1
                or any(cpu.read(word) for word in (0xe662, 0xe663, 0xe660, 0xe661, 0xe65f, 0xe2ca))
                or native.live_pool_allocation_words(completion) < 9
                or native.live_pool_allocation_words(callback) < 3
                or (cpu.read(completion + 1), cpu.read(completion + 3)) != (23, callback)
                or tuple(cpu.read(callback + n) for n in range(3)) != (4, 1, 0x4e59)):
            raise ValueError("ADC delivery requires the live converted record and uncontended native queues")
        raw = cpu.read(completion + 2)
        if (not 0 <= raw <= 1023 or scheduler_context != cpu.read(0xded8)
                or not 0x9000 <= drain_output <= 0x93fe):
            raise ValueError("ADC delivery requires the original converted word and bounded scheduler arguments")
        native._call(0x123bd, scheduler_context, ah=0)
        if cpu.read(0xe660) != completion or cpu.read(completion) or cpu.read(0xe3d3):
            raise ValueError("original scheduler did not publish the exact ADC completion")
        step, trace = cpu.steps, len(cpu.instruction_words)
        native._call(0x24f41, drain_output)
        path = cpu.instruction_words[trace:]
        if (any(pc not in path for pc in (0x43210, 0x309db, 0x14e59, 0x1ba50, 0x1ba57, 0x1b97a))
                or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe660, 0xe661, 0xe65f))):
            raise ValueError("original ADC callback did not complete")
        return self._admit(binding, step, 4, raw)

    def publish_inline_six(self, adc):
        """Run one inline AdcRequest with the probe's source-6 MMIO installed."""
        native, cpu = self.runtime, self.runtime.cpu
        native.adc_requests._clean_cpu()
        binding = native.adc_requests._validate_binding()
        if (self.pending is not None or self.released is None
                or self.released["deliveredWords"][0] != 4
                or self.released["nativeTask"] != binding["nativeTask"]
                or adc.control_address != 0xf3b1 or adc.accesses or adc.phase != "idle"
                or cpu.read(0x11d8) != 0xc001
                or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe3d3, 0xe2ca))):
            raise ValueError("inline source 6 requires the released source-4 result and idle queues")
        step, trace = cpu.steps, len(cpu.instruction_words)
        native._call(0x4ee6a, binding["nativeTask"], ah=6, max_steps=2000)
        path = cpu.instruction_words[trace:]
        if (cpu.reg["AL"] != 1 or adc.phase != "complete" or any(adc.latches.values())
                or cpu.read(0xe2d0) or cpu.read(0xe8e8)
                or any(pc not in path for pc in (0x21155, 0x2127a, 0x2130b, 0x21177, 0x1fc5d,
                                                  0x14e59, 0x1ba50, 0x309a8, 0x1ba57, 0x1b97a))):
            raise ValueError("original inline ADC conversion and callback did not complete")
        # ROM 309a8 transforms the raw word before the store at 1ba57.
        # Observe the original payload rather than deriving a battery voltage.
        result = self._admit(binding, step, 6)
        self.delivery = self.released = None
        return result

    def publish_inline_seven(self, adc):
        """Run the later inline source-7 conversion through the original driver and callback."""
        native, cpu = self.runtime, self.runtime.cpu
        native.adc_requests._clean_cpu()
        binding = native.adc_requests._validate_binding()
        checks = {
            "noPendingEnvelope": self.pending is None,
            "freshInput": type(adc) is NativeQueuedADCInput and adc.control_address == 0xf3b1
                and not adc.accesses and adc.phase == "idle",
            "hardwareSelector": cpu.read(0x11d9) == 0xc00a,
            "idleQueues": not any(cpu.read(word) for word in
                (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe3d3, 0xe2ca)),
            "noOwnedADC": not any(row.get("messageID") == self.MESSAGE_ID
                                  for row in self.bridge.owned.values()),
        }
        failed = [name for name, passed in checks.items() if not passed]
        if failed:
            raise ValueError("inline source 7 requires idle ADC queues and its explicit register input: "
                             + ", ".join(failed))
        self.delivery = self.released = None
        step, trace = cpu.steps, len(cpu.instruction_words)
        native._call(0x4ee6a, binding["nativeTask"], ah=7, max_steps=2000)
        path = cpu.instruction_words[trace:]
        if (cpu.reg["AL"] != 1 or adc.phase != "complete" or any(adc.latches.values())
                or cpu.read(0xe2d0) or cpu.read(0xe8e8)
                or any(pc not in path for pc in (0x21155, 0x2127a, 0x2130b, 0x21177, 0x1fc5d,
                                                  0x14e59, 0x1ba50, 0x309a8, 0x1ba57, 0x1b97a))):
            raise ValueError("original inline source-7 conversion and callback did not complete")
        return self._admit(binding, step, 7)

    def publish_queued_one(self, request, adc, *, scheduler_context, drain_output):
        """Run the original queued source-1 scheduler, converter and callback."""
        native, cpu = self.runtime, self.runtime.cpu
        native.adc_requests._clean_cpu()
        binding = native.adc_requests._validate_binding()
        approved = [row for row in native.adc_requests.requests
                    if row.get("source") == 1 and row.get("stage") == "original-request-returned"
                    and row.get("returnedBoolean") == 1]
        predecessor_index, predecessor = self._source_one_predecessor(6)
        if (self.pending is not None or predecessor is None
                or not predecessor.get("nativeMessageFreeExecuted") or self.bridge.owned
                or approved != [request] or request["guestTask"] != binding["guestTask"]
                or request["nativeTask"] != binding["nativeTask"]
                or type(adc) is not NativeSourceOneADCInput or adc.accesses or adc.phase != "idle"
                or scheduler_context != cpu.read(0xded8) or not 0x9000 <= drain_output <= 0x93fe
                or native.adc_requests._pending_records(source=1) != request["pendingRecords"]
                or cpu.read(0xe2d0) != binding["nativeTask"] or cpu.read(0xe8e8) != 1
                or cpu.read(0xe2ca) or cpu.read(0xe3d3) or cpu.read(0xe3ca) != 0xffff):
            raise ValueError("queued source 1 requires the released source-6 result and pending original request")

        completion = request["pendingRecords"]["completion"]["nativePayload"]
        callback = request["pendingRecords"]["context"]["nativePayload"]
        native._call(0x123bd, scheduler_context, ah=0)
        if (cpu.read(0xe3ca) != 0x8002 or cpu.read(0xe3d3) != completion
                or cpu.read(completion + 2) != 0xffff
                or any(cpu.read(word) for word in (0xe662, 0xe663))):
            raise ValueError("original scheduler did not select the source-1 conversion")

        native._call(0x1f7f7, 0)
        if (not adc.restored or cpu.read(completion + 2) != adc.raw_sample
                or cpu.read(0xe3ca) != 0xffff or cpu.read(0xe3d3) != completion):
            raise ValueError("original source-1 converter did not restore its analog latches")

        native._call(0x123bd, scheduler_context, ah=0)
        if (cpu.read(0xe660) != completion or cpu.read(completion) or cpu.read(0xe3d3)
                or native.live_pool_allocation_words(completion) < 9
                or native.live_pool_allocation_words(callback) < 3):
            raise ValueError("original scheduler did not publish the source-1 completion")
        step, trace = cpu.steps, len(cpu.instruction_words)
        native._call(0x24f41, drain_output)
        path = cpu.instruction_words[trace:]
        if (any(pc not in path for pc in (0x43210, 0x309db, 0x14e59, 0x1ba50, 0x1ba57, 0x1b97a))
                or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe660, 0xe661, 0xe65f))):
            raise ValueError("original source-1 callback did not complete")
        self.delivery = self.released = None
        result = self._admit(binding, step, 1, adc.raw_sample)
        self._source_one_release_cursor = predecessor_index + 1
        return result

    def publish_static_one(self, request, adc, *, scheduler_context, drain_output):
        """Run a later stock static battery-task source-1 conversion and callback."""
        native, cpu = self.runtime, self.runtime.cpu
        native.adc_requests._clean_cpu()
        native.adc_requests._validate_binding()
        approved = [row for row in native.adc_requests.requests
                    if row.get("source") == 1 and row.get("stage") == "original-request-returned"
                    and row.get("returnedBoolean") == 1 and row.get("staticGuestTask")]
        static_binding = native.adc_requests._validate_static_binding()
        predecessor_index, predecessor = self._source_one_predecessor(1)
        checks = {
            "noPendingEnvelope": self.pending is None,
            "releasedPredecessor": predecessor is not None
                and predecessor.get("nativeMessageFreeExecuted") is True
                and not any(row.get("messageID") == self.MESSAGE_ID for row in self.bridge.owned.values()),
            "latestAcceptedRequest": bool(approved) and approved[-1] is request,
            "staticRecipient": (request.get("guestTask"), request.get("nativeTask"))
                == (0x92d3, static_binding["nativeTask"]),
            "freshInput": type(adc) is NativeSourceOneADCInput and not adc.accesses and adc.phase == "idle",
            "schedulerArguments": scheduler_context == cpu.read(0xded8) and 0x9000 <= drain_output <= 0x93fe,
            "pendingRecords": native.adc_requests._pending_records(source=1) == request["pendingRecords"],
            "pendingState": (cpu.read(0xe2d0), cpu.read(0xe8e8), cpu.read(0xe2ca),
                             cpu.read(0xe3d3), cpu.read(0xe3ca))
                == (static_binding["nativeTask"], 1, 0, 0, 0xffff),
        }
        failed = [name for name, passed in checks.items() if not passed]
        if failed:
            raise ValueError("static source 1 requires its released predecessor and pending original request: "
                             + ", ".join(failed) + f"; delivery={None if self.delivery is None else self.delivery['deliveredWords']}, "
                             f"released={None if self.released is None else self.released['deliveredWords']}, "
                             f"owned={[(key, row.get('messageID'), row.get('deliveredWords')) for key, row in self.bridge.owned.items()]}")
        completion = request["pendingRecords"]["completion"]["nativePayload"]
        callback = request["pendingRecords"]["context"]["nativePayload"]
        native._call(0x123bd, scheduler_context, ah=0)
        if (cpu.read(0xe3ca) != 0x8002 or cpu.read(0xe3d3) != completion
                or cpu.read(completion + 2) != 0xffff
                or any(cpu.read(word) for word in (0xe662, 0xe663))):
            raise ValueError("original scheduler did not select the static source-1 conversion")
        native._call(0x1f7f7, 0)
        if (not adc.restored or cpu.read(completion + 2) != adc.raw_sample
                or cpu.read(0xe3ca) != 0xffff or cpu.read(0xe3d3) != completion):
            raise ValueError("original static source-1 converter did not restore its analog latches")
        native._call(0x123bd, scheduler_context, ah=0)
        if (cpu.read(0xe660) != completion or cpu.read(completion) or cpu.read(0xe3d3)
                or native.live_pool_allocation_words(completion) < 9
                or native.live_pool_allocation_words(callback) < 3):
            raise ValueError("original scheduler did not publish the static source-1 completion")
        step, trace = cpu.steps, len(cpu.instruction_words)
        native._call(0x24f41, drain_output)
        path = cpu.instruction_words[trace:]
        if (any(pc not in path for pc in (0x43210, 0x309db, 0x14e59, 0x1ba50, 0x1ba57, 0x1b97a))
                or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe660, 0xe661, 0xe65f))):
            raise ValueError("original static ADC callback did not complete")
        self.delivery = self.released = None
        result = self._admit_recipient(0x92d3, static_binding["nativeTask"], step, 1, adc.raw_sample)
        self._source_one_release_cursor = predecessor_index + 1
        return result

    def _admit(self, binding, step, source, raw=None):
        return self._admit_recipient(binding["guestTask"], binding["nativeTask"], step, source, raw)

    def _admit_recipient(self, guest_task, native_task, step, source, raw=None):
        native, cpu = self.runtime, self.runtime.cpu
        envelope = cpu.read(0xe2ca)
        capacity = native.live_pool_allocation_words(envelope)
        header = tuple(cpu.read(envelope + i) for i in range(7))
        if capacity < 7 or header[:3] != (0, native_task, self.MESSAGE_ID) or header[4]:
            raise ValueError("original ADC callback did not enqueue its single native envelope")
        payload = header[3]
        words = native.live_pool_allocation_words(payload)
        if words < 2 or payload == envelope or cpu.read(payload) != source:
            raise ValueError("ADC envelope does not own the original two-word result")
        value = cpu.read(payload + 1)
        if raw is not None and value != raw:
            raise ValueError("ADC envelope does not own the original two-word result")
        envelope_generation = self._generation(envelope, step)
        payload_generation = self._generation(payload, step)
        self.pending = {"messageID": header[2], "task": guest_task, "nativeTask": header[1],
            "envelope": envelope, "header": header, "nativePayload": payload, "words": words,
            "deliveredWords": (source, value), "nativeProducerStore": 0x1ba57,
            "envelopeGeneration": envelope_generation, "payloadGeneration": payload_generation}
        return deepcopy(self.pending)

    def _generation(self, pointer, start):
        lifetime = self.runtime.cpu.pool_lifetimes.get(pointer, {})
        generation = lifetime.get("allocatedStep")
        if generation is None or generation < start or lifetime.get("freedStep") is not None:
            raise ValueError("ADC delivery requires the original live pool generation")
        return generation

    def _validate_result(self, row):
        cpu = self.runtime.cpu
        payload = row["nativePayload"]
        if (self._generation(payload, row["payloadGeneration"]) != row["payloadGeneration"]
                or self.runtime.live_pool_allocation_words(payload) != row["words"]
                or tuple(cpu.read(payload + i) for i in range(2)) != row["deliveredWords"]):
            raise ValueError("ADC result no longer matches the original allocation and words")

    def primitive_confirmation(self):
        if self.pending is None:
            return self._otherwise_confirm()
        row, cpu = self.pending, self.runtime.cpu
        envelope = row["envelope"]
        if (cpu.read(0xe2ca) != envelope or tuple(cpu.read(envelope + i) for i in range(7)) != row["header"]
                or self._generation(envelope, row["envelopeGeneration"]) != row["envelopeGeneration"]):
            raise ValueError("original ADC envelope is no longer the native VM queue head")
        self._validate_result(row)
        return deepcopy(row)

    def take_confirmation(self, consumer, *, now_ms):
        if self.pending is None:
            return self._otherwise_take(consumer, now_ms=now_ms)
        native, cpu = self.runtime, self.runtime.cpu
        native.validate_message_time(now_ms)
        if type(consumer) is not int or not 0x100 <= consumer <= 0x4fd:
            raise ValueError("ADC delivery requires a three-word VM consumer")
        row = self.primitive_confirmation()
        exposed = self.bridge._next_guest_payload(row["words"])
        native._call(0x4f116, consumer)
        target = 0x9000 + consumer - 0x100
        task, message_id, logical = (cpu.read(target + n) for n in range(3))
        if (cpu.reg["AL"] or cpu.reg["AH"] or cpu.read(0xe2ca)
                or (task, message_id) != (row["nativeTask"], row["messageID"])
                or logical & 255 or not 0x900 <= logical < 0x4000):
            raise ValueError("original native MessageWait did not dequeue the ADC envelope")
        delivery = dict(row, logicalPayload=exposed, nativeLogicalPayload=logical,
            consumer=consumer, nativeMessageWaitExecuted=True, payloadCopied=False, released=False)
        self._validate_handle(delivery)
        # Keep ADC out of the legacy startup primitive ordering ledger.
        self.bridge.owned[exposed] = deepcopy(delivery)
        self.delivery = delivery
        self.pending = None
        return deepcopy(delivery)

    def _validate_handle(self, row):
        cpu = self.runtime.cpu
        page = row["nativeLogicalPayload"] >> 8
        slot = 0xe18e + 2 * page
        if ((cpu.read(slot), cpu.read(slot + 1)) != (row["nativePayload"], row["words"])
                or not cpu.read(0xe20e + (page >> 4)) & (1 << (page & 15))):
            raise ValueError("ADC result lost its original native VM handle")
        self._validate_result(row)

    def release(self, message_id, pointer):
        row = self.delivery
        if row is None or self.released is not None or pointer != row["logicalPayload"]:
            return self._otherwise_release(message_id, pointer)
        if message_id != self.MESSAGE_ID or self.bridge.owned.get(pointer) != row:
            raise ValueError("ADC release requires the exact live delivered result")
        self._validate_handle(row)
        logical = row["nativeLogicalPayload"]
        self.runtime._call(0x4f0c8, message_id, ah=logical)
        cpu, page = self.runtime.cpu, logical >> 8
        slot = 0xe18e + 2 * page
        lifetime = cpu.pool_lifetimes.get(row["nativePayload"], {})
        if (cpu.read(slot) or cpu.read(slot + 1) or cpu.read(0xe20e + (page >> 4)) & (1 << (page & 15))
                or lifetime.get("allocatedStep") != row["payloadGeneration"]
                or lifetime.get("freedStep") is None):
            raise ValueError("original MessageFree did not release the ADC allocation")
        self.released = dict(row, released=True, nativeMessageFreeExecuted=True)
        del self.bridge.owned[pointer]
        self.bridge.freed.append(deepcopy(self.released))
        self.release_history.append(deepcopy(self.released))
        # MessageFree is the last point at which this request's provenance is
        # live. Bound only the diagnostic tail; if the next conversion has
        # already started, compact_completed proves its receipt remains.
        self.runtime.adc_requests.compact_completed()
        return deepcopy(self.released)
