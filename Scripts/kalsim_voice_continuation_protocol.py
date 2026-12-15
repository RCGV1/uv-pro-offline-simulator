"""Opt-in, measured CVSD connector/rate exchange. SDK Python 2 and host Python 3."""

from kalsim_postload_protocol import _validate_store, validate_ack, word


FRAMES = ((0x2001, (0, 0x790c, 2, 0)), (0x1026, (0, 0, 0, 0)),
          (0x8001, (0x10, 0xf18e, 0xf18a, 0)), (0x1070, (0xc80, 0xc80, 0, 0)))
HANDLERS = {2: (0x05c6, 0xf3d00000), 3: (0x206a, 0x8133ffff)}
EVENT_PC, EVENT_OP, EVENT_REGISTER = 0x075a, 0x1920fe1b, 0xfffe1b
FAULT_PC, FAULT_OP, FAULT_ADDRESS = 0x0bdd, 0xd042000f, 0xfdf26d
KIND = "stockCVSDVoiceContinuationACK"
try:
    INTEGER_TYPES = (int, long)  # SDK Python 2 represents high PM opcodes as long.
except NameError:
    INTEGER_TYPES = (int,)


def request(obj, ordinal):
    if (type(ordinal) is not int or not 0 <= ordinal < len(FRAMES) or type(obj) is not dict
            or set(obj) != {"id", "payload"} or not word(obj["id"])
            or type(obj["payload"]) is not list or len(obj["payload"]) != 4
            or not all(word(v) for v in obj["payload"])
            or (obj["id"], tuple(obj["payload"])) != FRAMES[ordinal]):
        raise ValueError("expected the next measured connector/rate request and its four words")
    return obj


def _ints_equal(values, expected):
    return (type(values) is list and all(type(v) in INTEGER_TYPES for v in values)
            and values == list(expected))


def _outgoing(events, count):
    if type(events) is not list or len(events) > 2:
        raise ValueError("invalid bounded outgoing-event sequence")
    for e in events:
        if (type(e) is not dict or set(e) != {"pc", "opcode", "id", "registerAfter", "payload",
                "ackBefore", "ackAfter", "nextPC"} or not word(e["id"])
                or not _ints_equal([e["pc"], e["opcode"], e["registerAfter"], e["nextPC"]],
                                   (EVENT_PC, EVENT_OP, e["id"], EVENT_PC + 1))
                or not _ints_equal([e["ackBefore"], e["ackAfter"]], (count, (count + 1) & 0xffff))
                or type(e["payload"]) is not list or len(e["payload"]) != 4
                or not all(word(v) for v in e["payload"])):
            raise ValueError("outgoing event lacks the original store or peer ACK increment")
        count = e["ackAfter"]
    return count


def validate_voice_ack(row, sent, ordinal, prior_after=None, prior_out=None):
    request(sent, ordinal)
    if ordinal < 2:
        return validate_ack(row, sent, ordinal, prior_after)
    if type(row) is not dict or "observation" not in row or not word(prior_after) or prior_after != ordinal + 1:
        raise ValueError("missing preceding DSP ACK or continuation observation")
    base = dict(row)
    obs = base.pop("observation")
    _validate_store(base, sent, ordinal, prior_after, KIND, 0x04ef)
    if (type(obs) is not dict or set(obs) != {"handlerPC", "handlerOpcode", "handlerWords",
            "outgoingAckBefore", "outgoingAckAfter", "eventsBeforeACK", "eventsAfterACK", "stop"}
            or not _ints_equal([obs["handlerPC"], obs["handlerOpcode"]], HANDLERS[ordinal])
            or not _ints_equal(obs["handlerWords"], [sent["id"]] + sent["payload"])
            or not word(prior_out) or (ordinal == 2 and prior_out != 3)
            or not word(obs["outgoingAckBefore"]) or obs["outgoingAckBefore"] != prior_out):
        raise ValueError("unexpected handler, mailbox or outgoing epoch")
    end = _outgoing(obs["eventsAfterACK"], _outgoing(obs["eventsBeforeACK"], prior_out))
    if not word(obs["outgoingAckAfter"]) or obs["outgoingAckAfter"] != end:
        raise ValueError("unaccounted DSP-to-MCU event")
    stop = obs["stop"]
    if ordinal == 2:
        if stop is not None:
            raise ValueError("premature terminal boundary")
    elif (type(stop) is not dict or set(stop) != {"kind", "pc", "opcode", "r0", "r8", "ackFromDSP", "ackFromMCU"}
          or stop["kind"] != "pausedBeforeKnownUnmappedRead"
          or not _ints_equal([stop[k] for k in ("pc", "opcode", "r0", "r8", "ackFromDSP", "ackFromMCU")],
                             (FAULT_PC, FAULT_OP, FAULT_ADDRESS, 0xff7d2d, row["ackAfter"], end))):
        raise ValueError("unverified post-rate stop")
    return row
