"""Validate the offline Kalsim READY-boundary record before controller use."""

import json


READY_IDS = (0x1000, 0x8000)
BOUNDARY_WORDS = frozenset(("0x22d2", "0xff7b73", "0xff7d2d"))
RECORD_FIELDS = frozenset(("kind", "events", "pausePC", "dataWords",
    "controllerDeliveryObserved", "physicalRadioObserved",
    "kapHashCheckedByProbe", "dspBootComplete"))
MAILBOX_FIELDS = frozenset(("ackFromMCU", "ackFromDSP", "payload"))


def _word(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def validate_ready_boundary_capture(record):
    if (type(record) is not dict or set(record) != RECORD_FIELDS or
            record.get("kind") != "referenceKalsimReadyBoundary"):
        raise ValueError("not a reference Kalsim READY-boundary record")
    if (record.get("pausePC") != 0x17a2 or
            any(record.get(flag) is not False for flag in (
                "controllerDeliveryObserved", "physicalRadioObserved",
                "kapHashCheckedByProbe", "dspBootComplete"))):
        raise ValueError("READY boundary has unsupported provenance or pause point")
    words = record.get("dataWords")
    if (type(words) is not dict or set(words) != BOUNDARY_WORDS or
            any(not _word(value, 0xffffff) for value in words.values())):
        raise ValueError("READY boundary has invalid DSP data words")
    events = record.get("events")
    if type(events) is not list or len(events) != 2:
        raise ValueError("READY boundary requires two original DSP events")
    prior_ack = None
    for event, expected_id in zip(events, READY_IDS):
        if (type(event) is not dict or set(event) != {"id", "before", "after"} or
                event.get("id") != expected_id):
            raise ValueError("READY boundary has unexpected DSP event order")
        before, after = event.get("before"), event.get("after")
        if (type(before) is not dict or type(after) is not dict or
                set(before) != MAILBOX_FIELDS or set(after) != MAILBOX_FIELDS):
            raise ValueError("READY boundary is missing mailbox snapshots")
        for snapshot in (before, after):
            payload = snapshot.get("payload")
            if (not _word(snapshot.get("ackFromMCU"), 0xffff) or
                    not _word(snapshot.get("ackFromDSP"), 0xffff) or
                    type(payload) is not list or len(payload) != 4 or
                    any(not _word(value, 0xffff) for value in payload)):
                raise ValueError("READY boundary has invalid mailbox words")
        if (before["ackFromDSP"] != 0 or after["ackFromDSP"] != 0 or
                after["ackFromMCU"] != before["ackFromMCU"] + 1 or
                before["payload"] != after["payload"] or
                prior_ack is not None and before["ackFromMCU"] != prior_ack):
            raise ValueError("READY boundary has inconsistent mailbox transition")
        prior_ack = after["ackFromMCU"]
    return record


def parse_ready_boundary_output(output):
    if type(output) is not str:
        raise ValueError("Kalsim output must be text")
    lines = [line.strip() for line in output.splitlines() if line.strip().startswith("{")]
    if len(lines) != 1:
        raise ValueError("Kalsim output must contain one READY-boundary JSON record")
    try:
        record = json.loads(lines[0])
    except ValueError as error:
        raise ValueError("Kalsim READY-boundary JSON is invalid") from error
    return validate_ready_boundary_capture(record)
