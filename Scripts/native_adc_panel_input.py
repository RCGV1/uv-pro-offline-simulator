"""Explicit board ADC inputs delivered through the original stock ROM paths.

This adapter supplies only external register samples. The controller scheduler,
conversion routines, callbacks, VM envelopes, guest MessageWait handling and
payload release all remain the original v147/native execution paths.
"""

from contextlib import contextmanager
from copy import deepcopy

from native_adc_result_delivery import NativeADCResultDelivery
from native_queued_adc_input import NativeQueuedADCInput
from native_source_one_adc_input import NativeSourceOneADCInput
from native_xap_execution import ConstantAlias


def _map_constants(native, logical, count, *, expected=None):
    cpu = native.cpu
    original = logical + 0x4000
    words = tuple(native.data.read(original + offset) for offset in range(count))
    mappings = {logical + offset: original + offset for offset in range(count)}
    existing = {word: cpu._alias_words[word] for word in mappings if word in cpu._alias_words}
    if expected is not None and words != expected:
        raise ValueError("VREF input requires a pristine pinned ROM constant window")
    if (any(actual != mappings[word] for word, actual in existing.items())
            or any(cpu._is_ram(word) for word in mappings)):
        raise ValueError("VREF input requires a pristine pinned ROM constant window")
    missing = [word for word in mappings if word not in existing]
    while missing:
        start = missing[0]
        end = start + 1
        while end in mappings and end not in existing:
            end += 1
        cpu._aliases += (ConstantAlias(start + 0x4000, start, end - start,
            "Pinned VREF diagnostic constants"),)
        for word in range(start, end):
            cpu._alias_words[word] = mappings[word]
        missing = [word for word in missing if word >= end]


@contextmanager
def _replace(target, name, value):
    original = getattr(target, name)
    setattr(target, name, value)
    try:
        yield
    finally:
        setattr(target, name, original)


@contextmanager
def _adc_registers(native, adc):
    cpu = native.cpu
    original_read, original_write = cpu.read, cpu.write

    def context():
        return (cpu.pc, cpu.frame_entry_words, cpu._executing,
                native.clock_random_input.raw_counter(cpu.steps))

    def read(address):
        return adc.read(address, *context()) if adc.handles(address) else original_read(address)

    def write(address, value):
        return adc.write(address, value, *context()) if adc.handles(address) else original_write(address, value)

    with _replace(cpu, "read", read), _replace(cpu, "write", write):
        yield


def _complete_vref(native, request, adc):
    cpu = native.cpu
    if (cpu.instruction_words.count(0x12f52) != 1
            or not all(pc in cpu.instruction_words for pc in (0x224d4, 0x2af19, 0x23bb3, 0x23bd5))):
        raise ValueError("VREF input requires the existing original scheduler initialization")
    # The original CRT zeroes this declared BSS span. Preserve every live word.
    for address in range(0xded8, 0xe100):
        if cpu._is_ram(address) and address not in cpu._alias_words:
            cpu._ram.setdefault(address, 0)
    for logical, length in ((0x05ae, 36), (0x0241, 27), (0x025c, 27), (0x1695, 0x58)):
        _map_constants(native, logical, length)
    _map_constants(native, 0x1740, 3, expected=(0xf02a, 0xfa1e, 0xf3b1))
    _map_constants(native, 0x1a0d, 2, expected=(4, 0x3210))

    completion = request["pendingRecords"]["completion"]["nativePayload"]
    if (native.adc_requests._pending_records() != request["pendingRecords"]
            or cpu.read(0xe2d0) != request["nativeTask"] or cpu.read(0xe8e8) != 1
            or cpu.read(0xe2ca) or cpu.read(0xe3d3) or cpu.read(0xe665)):
        raise ValueError("VREF input requires its untouched original pending source-4 request")
    native._call(0x123bd, cpu.read(0xded8), ah=0)
    if (cpu.read(0xe3ca), cpu.read(0xe3d3), cpu.read(completion + 2)) != (0, completion, 0xffff):
        raise ValueError("original scheduler did not select the unconverted VREF request")

    with _adc_registers(native, adc):
        native._call(0x211a3, 0)
        native._call(0x1f7f7, 0)
    if (adc.phase != "complete"
            or (cpu.read(0xe3ca), cpu.read(0xe3d3), cpu.read(completion + 2))
                != (0xffff, completion, adc.raw_sample)):
        raise ValueError("original converter did not store the VREF sample")


@contextmanager
def queued_vref(session, *, raw_sample, source_six_sample=None, source_one_sample=None,
                source_seven_sample=None, vref_constant_mv=None):
    """Supply the three observed startup conversions to original ROM code."""
    if (type(raw_sample) is not int or not 0 <= raw_sample <= 1023
            or any(value is not None and (type(value) is not int or not 0 <= value <= 1023)
                   for value in (source_six_sample, source_one_sample, source_seven_sample))):
        raise ValueError("stock panel ADC inputs must be explicit 10-bit integers")
    if ((source_one_sample is None) != (vref_constant_mv is None)
            or vref_constant_mv is not None
            and (type(vref_constant_mv) is not int or not 1 <= vref_constant_mv <= 0xffff)):
        raise ValueError("stock panel chip Vref must be explicit positive millivolts")
    guest = session.model
    native = guest.native_controller
    bridge = native.vm_messages
    adc = NativeQueuedADCInput(raw_sample, "synthetic emulated-board VREF; not readback",
                               rise_ticks=2, fall_ticks=2, f80c=0x1234, f99a=0x2222)
    followup = None if source_six_sample is None else NativeQueuedADCInput(source_six_sample,
        "synthetic source 6; no voltage calibration", rise_ticks=2, fall_ticks=2,
        f80c=0, f99a=0, control_address=0xf3b1)
    source_seven = None if source_seven_sample is None else NativeQueuedADCInput(source_seven_sample,
        "synthetic source 7; no voltage calibration", rise_ticks=2, fall_ticks=2,
        f80c=0, f99a=0, control_address=0xf3b1, inline_control=0x023a)
    def new_source_one(label="synthetic source 1; no voltage calibration"):
        return NativeSourceOneADCInput(source_one_sample, label, rise_ticks=2, fall_ticks=2,
            f80c=0x1234, f99f=0xf36e, f027=0x9876, f1af=0xefcd,
            f430=0xffff, f997=0x1023)
    adapter = NativeADCResultDelivery(native)
    requests = [row for row in native.adc_requests.requests if row["source"] == 4]
    if len(requests) != 1 or requests[0]["guestTask"] != 0x15e0:
        raise ValueError("VREF input requires one original stock source-4 request")
    request, = requests
    task = request["guestTask"]
    if guest.read(0x08b2) != task or guest.read(task + 3) >> 8 != 4 or guest.read(task + 0x22) & 0x0800:
        raise ValueError("stock guest is not waiting for the first VREF sample")
    trace = {"syntheticRawSample": raw_sample, "nativeConversions": 0, "readyWrite": None,
             "followup": None, "sourceOne": None, "sourceOnePeriodic": [], "sourceSeven": None,
             "productionSources": [], "releaseSources": [],
             "nativeMessagesProduced": 0,
             "nativeMessagesReleased": 0}
    original_pump, original_write = native.pump_controller, guest.write
    original_request = native.adc_requests.request
    original_static_request = native.adc_requests.request_while_busy
    strobe_count = len(native.cpu.baseband_registers.software_writes)
    attempted = False
    processed_source_one = 0
    accepted_source_one = []
    release_trace_cursor = 0

    def record_production(source):
        trace["productionSources"].append(source)
        trace["nativeConversions"] = len(trace["productionSources"])
        trace["nativeMessagesProduced"] = len(trace["productionSources"])

    def finish_delivery(row, released):
        row.update(nativeMessageWaitExecuted=released["nativeMessageWaitExecuted"],
                   payloadCopied=released["payloadCopied"], pendingInGuestQueue=False,
                   released=released["nativeMessageFreeExecuted"])

    def refresh_released():
        nonlocal release_trace_cursor
        while release_trace_cursor < len(adapter.release_history):
            released = adapter.release_history[release_trace_cursor]
            release_trace_cursor += 1
            trace["releaseSources"].append(released["deliveredWords"][0])
            trace["nativeMessagesReleased"] = len(trace["releaseSources"])
            source = released["deliveredWords"][0]
            if source == 6 and trace["followup"] is not None and "released" not in trace["followup"]:
                finish_delivery(trace["followup"], released)
            elif source == 7 and trace["sourceSeven"] is not None and "released" not in trace["sourceSeven"]:
                finish_delivery(trace["sourceSeven"], released)
            elif source == 1:
                rows = ([trace["sourceOne"]] if trace["sourceOne"] is not None else []) + trace["sourceOnePeriodic"]
                pending_rows = [row for row in rows if "released" not in row]
                if pending_rows:
                    finish_delivery(pending_rows[0], released)

    def pump():
        nonlocal attempted, processed_source_one
        result = original_pump()
        refresh_released()
        if not attempted:
            attempted = True
            _complete_vref(native, request, adc)
            row = adapter.publish(request, scheduler_context=native.cpu.read(0xded8), drain_output=0x93f0)
            record_production(4)
            trace.update(payload=list(row["deliveredWords"]),
                         nativeTask=row["nativeTask"], guestTask=task, messageID=row["messageID"],
                         producerGuestStep=guest.steps, producerNativeStep=native.cpu.steps)
        elif source_one_sample is not None:
            if accepted_source_one:
                first = processed_source_one == 0
                expected_previous = 6 if first else 1
                predecessor_count = sum(
                    row["deliveredWords"][0] == expected_previous
                    for row in adapter.release_history)
                required_count = 1 if first else processed_source_one
                if predecessor_count < required_count:
                    return result
                if first and trace["followup"] is None:
                    raise ValueError("source-1 input requires the released source-6 result")
                input_adc = new_source_one("synthetic source 1; no voltage calibration" if first else
                    "repeated synthetic source 1; no voltage calibration")
                with _adc_registers(native, input_adc):
                    if first:
                        produced = adapter.publish_queued_one(
                            accepted_source_one[0], input_adc,
                            scheduler_context=native.cpu.read(0xded8), drain_output=0x93f0)
                    else:
                        produced = adapter.publish_static_one(
                            accepted_source_one[0], input_adc,
                            scheduler_context=native.cpu.read(0xded8), drain_output=0x93f0)
                row = {
                    "source": 1, "syntheticRawSample": input_adc.raw_sample,
                    "payload": list(produced["deliveredWords"]), "messageID": produced["messageID"],
                    "vrefConstantMillivolts": vref_constant_mv,
                    "analogLatchesRestored": input_adc.restored,
                    "registerAccessCount": len(input_adc.accesses),
                    "nativeTask": produced["nativeTask"], "guestTask": produced["task"],
                    "producerGuestStep": guest.steps, "producerNativeStep": native.cpu.steps,
                }
                if first:
                    trace["sourceOne"] = row
                else:
                    trace["sourceOnePeriodic"].append(row)
                processed_source_one += 1
                accepted_source_one.pop(0)
                record_production(1)
        return result

    def write(address, value):
        previous = original_write(address, value)
        if address == task + 0x22 and guest.pc == 0x27efd and value & 0x0800:
            if adapter.delivery is None or trace["readyWrite"] is not None:
                raise ValueError("unexpected stock VREF-ready write")
            trace["readyWrite"] = {"pc": guest.pc, "address": address, "word": value,
                                   "guestStep": guest.steps, "virtualMilliseconds": guest.messages.now_ms}
        return previous

    def request_adc(pointer, source, words, owner):
        if pointer == task and source == 7 and source_seven is not None:
            cpu = native.cpu
            native.adc_requests._clean_cpu()
            binding = native.adc_requests._validate_binding()
            if (trace["sourceSeven"] is not None
                    or (words, owner) != (binding["copiedDescriptor"], binding["guestOwner"])
                    or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe2ca))):
                raise ValueError("source-7 input requires its original stock ADC call and idle queue")
            with _adc_registers(native, source_seven):
                produced = adapter.publish_inline_seven(source_seven)
            trace["sourceSeven"] = {"source": 7, "syntheticRawSample": source_seven.raw_sample,
                "payload": list(produced["deliveredWords"]), "messageID": produced["messageID"],
                "registerAccessCount": len(source_seven.accesses), "nativeTask": produced["nativeTask"],
                "guestTask": produced["task"], "producerGuestStep": guest.steps,
                "producerNativeStep": native.cpu.steps}
            record_production(7)
            return dict(source=source, guestTask=pointer, nativeTask=binding["nativeTask"],
                        nativeEntryWord=0x4ee6a, returnedBoolean=cpu.reg["AL"],
                        originalFunctionReturned=True, hardwareConversionExecuted=True,
                        adcResultMessagesGenerated=1, abiRegisters={"AL": cpu.reg["AL"], "AH": 0})
        if ((pointer, source) != (task, 6)
                or not any(row["deliveredWords"][0] == 4 for row in adapter.release_history)
                or trace["readyWrite"] is None):
            result = original_request(pointer, source, words, owner)
            if (source == 1 and result.get("returnedBoolean") == 1
                    and result.get("stage") == "original-request-returned"):
                recorded = native.adc_requests.requests[-1]
                if recorded != result:
                    raise ValueError("source-1 request receipt differs from recorded native acceptance")
                accepted_source_one.append(recorded)
            return result
        cpu = native.cpu
        native.adc_requests._clean_cpu()
        binding = native.adc_requests._validate_binding()
        if (trace["followup"] is not None or guest.frame_entry_words[-3:] != [0x27e66, 0x27e19, 0xa6]
                or (words, owner) != (binding["copiedDescriptor"], binding["guestOwner"])
                or cpu.read(0x11d2 + source) != 0xc001
                or any(cpu.read(word) for word in (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe2ca))):
            raise ValueError("source-6 input requires the next original stock ADC call and idle queue")
        row = {"source": source, "guestTask": pointer, "nativeTask": binding["nativeTask"],
               "hardwareSource": 0xc001, "entryWord": 0x4ee6a, "guestStep": guest.steps,
               "sampleSupplied": False, "nativeReturn": None}
        trace["followup"] = row
        if followup is not None:
            with _adc_registers(native, followup):
                produced = adapter.publish_inline_six(followup)
            row.update(sampleSupplied=True, syntheticRawSample=followup.raw_sample,
                       nativeReturn=cpu.reg["AL"], payload=list(produced["deliveredWords"]),
                       registerAccesses=followup.accesses, messageID=produced["messageID"],
                       pendingRecipient=cpu.read(0xe2d0))
            record_production(6)
            return dict(source=source, guestTask=pointer, nativeTask=binding["nativeTask"],
                        nativeEntryWord=0x4ee6a, returnedBoolean=cpu.reg["AL"],
                        originalFunctionReturned=True, hardwareConversionExecuted=True,
                        adcResultMessagesGenerated=1, abiRegisters={"AL": cpu.reg["AL"], "AH": 0})
        try:
            native._call(0x4ee6a, binding["nativeTask"], ah=source, max_steps=2000)
        finally:
            row.update(nativePC=cpu.pc, nativeFrames=list(cpu.frame_entry_words),
                       nativeFault=deepcopy(cpu._fault), pendingRecipient=cpu.read(0xe2d0))
        row["nativeReturn"] = cpu.reg["AL"]
        raise ValueError("source-6 input unexpectedly completed without an explicit sample")

    def request_static_adc(pointer, source, words):
        result = original_static_request(pointer, source, words)
        if (source == 1 and result.get("returnedBoolean") == 1
                and result.get("stage") == "original-request-returned"):
            recorded = native.adc_requests.requests[-1]
            if recorded != result:
                raise ValueError("static source-1 receipt differs from recorded native acceptance")
            accepted_source_one.append(recorded)
        return result

    with (_replace(native, "pump_controller", pump),
          _replace(native, "primitive_confirmation", adapter.primitive_confirmation),
          _replace(bridge, "take_confirmation", adapter.take_confirmation),
          _replace(bridge, "release", adapter.release),
          _replace(native.adc_requests, "request", request_adc),
          _replace(native.adc_requests, "request_while_busy", request_static_adc),
          _replace(guest, "write", write)):
        yield trace
    events = [row for row in guest.hle_calls if row.get("messageID") == 0x8025]
    refresh_released()
    if trace["nativeConversions"] >= 2 and "released" not in trace["followup"]:
        delivery = adapter.delivery
        trace["followup"].update(
            nativeMessageWaitExecuted=delivery is not None and delivery["nativeMessageWaitExecuted"],
            payloadCopied=delivery["payloadCopied"] if delivery else None,
            pendingInGuestQueue=delivery is not None and any(
                (msg.task, msg.message_id, msg.payload) == (task, 0x8025, delivery["logicalPayload"])
                for msg in guest.messages.pending),
            released=adapter.released is not None)
    if trace["sourceOne"] is not None:
        delivery = adapter.delivery
        trace["sourceOne"].update(
            nativeMessageWaitExecuted=delivery is not None and delivery["deliveredWords"][0] == 1
                and delivery["nativeMessageWaitExecuted"],
            payloadCopied=delivery["payloadCopied"] if delivery is not None
                and delivery["deliveredWords"][0] == 1 else None,
            released=adapter.released is not None and adapter.released["deliveredWords"][0] == 1)
    trace.update(
        releaseSources=[row["deliveredWords"][0] for row in adapter.release_history],
        registerAccesses=len(adc.accesses),
        nativeMessagesReleased=sum(row["selector"] == 20 and row.get("nativePayloadReleased") is True
                                   for row in events),
        guestDeliveries=sum(row["selector"] == 18 and row.get("task") == task for row in events),
        readyAtStop=bool(guest.read(task + 0x22) & 0x0800),
        extraSchedulerStrobes=len(native.cpu.baseband_registers.software_writes) - strobe_count,
        nativePending={f"{word:04x}": native.cpu.read(word)
                       for word in (0xe2d0, 0xe8e8, 0xe662, 0xe663, 0xe3ca, 0xe3d3)},
        requests=[{key: row[key] for key in ("guestTask", "source", "stage", "returnedBoolean") if key in row}
                  for row in native.adc_requests.requests],
    )
