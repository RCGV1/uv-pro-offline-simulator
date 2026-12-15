"""Bounded JSON-lines contract shared by SDK Python 2 and the host Python 3."""

import json

from probe_kalsim_boot_store import BINARY_SHA, SIM_SHA, TEXT_SHA


IDS = (0x2001, 0x1026)
SITES = (0x04ef, 0x04dc)
OPCODE, ACK, MAILBOX = 0x1970e001, 0xffe001, 0xffe006


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate message field")
        result[key] = value
    return result


def parse_line(line):
    if not line or len(line) > 2048 or not line.endswith(b"\n"):
        raise ValueError("missing or oversized JSON line")
    return json.loads(line.decode("ascii"), object_pairs_hook=_unique)


def word(v):
    return type(v) is int and 0 <= v <= 0xffff


def request(obj, ordinal):
    if (type(ordinal) is not int or not 0 <= ordinal < len(IDS) or type(obj) is not dict
            or set(obj) != {"id", "payload"} or not word(obj["id"]) or obj["id"] != IDS[ordinal]
            or type(obj["payload"]) is not list or len(obj["payload"]) != 4
            or not all(word(v) for v in obj["payload"])):
        raise ValueError("expected the next postload ID and four uint16 mailbox words")
    return obj


def validate_ack(obj, sent, ordinal, prior_after=None):
    request(sent, ordinal)
    return _validate_store(obj, sent, ordinal, prior_after, "stockCVSDPostloadACK", SITES[ordinal])


def _validate_store(obj, sent, ordinal, prior_after, kind, site):
    # Profile-specific request/order validation precedes this common DSP evidence check.
    fields = {"kind", "ordinal", "id", "payload", "eventR0", "mailboxAddress", "storePC",
              "storeOpcode", "nextPC", "ackAddress", "ackBefore", "ackAfter", "binaryKapSHA256",
              "textKapSHA256", "simulatorSHA256", "controllerReceivedACK", "physicalRadioObserved"}
    if type(obj) is not dict or set(obj) != fields:
        raise ValueError("invalid Kalsim postload ACK schema")
    if (not word(obj["id"]) or obj["id"] != sent["id"] or type(obj["payload"]) is not list
            or not all(word(v) for v in obj["payload"])):
        raise ValueError("invalid DSP receive-window evidence")
    nums = ("ordinal", "eventR0", "mailboxAddress", "storePC", "storeOpcode", "nextPC", "ackAddress")
    if (not all(type(obj[k]) is int for k in nums) or obj["kind"] != kind
            or obj["ordinal"] != ordinal or obj["eventR0"] != sent["id"] or obj["payload"] != sent["payload"]
            or (obj["storePC"], obj["storeOpcode"], obj["nextPC"]) !=
               (site, OPCODE, site + 1)
            or (obj["mailboxAddress"], obj["ackAddress"]) != (MAILBOX, ACK)
            or (obj["binaryKapSHA256"], obj["textKapSHA256"], obj["simulatorSHA256"]) !=
               (BINARY_SHA, TEXT_SHA, SIM_SHA)
            or obj["controllerReceivedACK"] is not False or obj["physicalRadioObserved"] is not False):
        raise ValueError("ACK does not match the stock store, event, mailbox or provenance")
    before, after = obj["ackBefore"], obj["ackAfter"]
    if (not word(before) or not word(after) or after != (before + 1) & 0xffff
            or (ordinal == 0 and (prior_after is not None or before != 1))
            or (ordinal != 0 and (not word(prior_after) or before != prior_after))):
        raise ValueError("DSP ACK is not the next observed counter transition")
    return obj
