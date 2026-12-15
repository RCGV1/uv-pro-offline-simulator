"""Correlate the stock port-4 and voice-rate sends with two observed DSP stores."""
from copy import deepcopy

from kalsim_voice_continuation_protocol import FRAMES, validate_voice_ack
from native_dsp_envelope_delivery import MESSAGE_ID, TASK, WORDS
from native_voice_stream import _peer_owned


ENTRY = 0x4f4d4
SIGNAL = (0xfaff, 0x10bdb)
PORT4 = ((0xfae9, 0x1b20a, 0), (0xfad4, 0x1b20d, 0x63), (0xfae9, 0x1b213, 0x10))


def _sequence(cpu):
    return cpu.read(0xde69), cpu.read(0xde88)


def _mailbox(cpu):
    return tuple(cpu.read(0xde6e + i) for i in range(4))


def _pending(native):
    # Read the original queue head directly; a confirmation getter may consume it.
    cpu = native.cpu
    head = cpu.read(0xe2ca)
    if not head or native.live_pool_allocation_words(head) < 7:
        raise ValueError("voice rate requires the pending native DSP envelope")
    header = tuple(cpu.read(head + i) for i in range(7))
    payload = header[3]
    if (header[:3] != (0, TASK, MESSAGE_ID) or not payload or payload == head
            or native.live_pool_allocation_words(payload) < len(WORDS)):
        raise ValueError("voice rate requires the original pending 0x8024")
    words = tuple(cpu.read(payload + i) for i in range(len(WORDS)))
    if words != WORDS:
        raise ValueError("unexpected pending 0x8024 payload")
    return dict(envelope=head, header=header, task=header[1], messageID=header[2],
        nativePayload=payload, words=words)


def _arguments(machine):
    native = machine.native_controller
    if (machine.pc != 0x289 or machine.reg["X"] != 138
            or machine.frame_entry_words[-2:] != [0x23469, 0x1a7] or len(machine.frame_stack) < 2
            or native.cpu.frame_stack or native.cpu._fault or getattr(machine, "_voice_rate_result", None) is not None):
        raise ValueError("voice rate requires the stock 0x1070 call site")
    (caller, size), (top, wrapper) = machine.frame_stack[-2:]
    if (size, wrapper, caller-size, machine.reg["Y"], machine.read(top-1), machine.read(top-2)) != (
            17, 3, top, top-3, 2, 0x35b4):
        raise ValueError("unexpected voice rate guest return site")
    args = (machine.reg["AL"], machine.reg["AH"], *(machine.read(top+i) for i in range(3)))
    if (args != (FRAMES[3][0], *FRAMES[3][1]) or
            (native.data.read(0x5327), native.data.read(0x5328)) != (0x1104, ENTRY & 0xffff)):
        raise ValueError("unexpected voice rate arguments or SDK19.9 send entry")
    prior = machine.hle_calls[-1] if machine.hle_calls else {}
    if (prior.get("voiceRouteBasis") != "stock-voice-no-link" or prior.get("guestReturnWord") != 0x23591
            or prior.get("selector") != 75 or not prior.get("originalFunctionReturned")
            or prior.get("returnedNativeAL") != 0):
        raise ValueError("voice rate requires the completed stock no-link route")
    return args


def _match(native, peer_send, ordinal, prior_after, prior_out, pending):
    cpu = native.cpu
    writes = cpu.dsp_control_registers.writes
    count = len(writes)
    # Read the native data, not the fixture, to form the peer request.
    signal = next((w for w in reversed(writes) if w[:2] == SIGNAL), None)
    words, before = _mailbox(cpu), _sequence(cpu)
    if (not signal or (signal[2], words) != FRAMES[ordinal] or before != (ordinal, ordinal+1)
            or _pending(native) != pending):
        raise ValueError("no matching outstanding native voice event")
    mid = signal[2]
    record = validate_voice_ack(peer_send(mid, words), {"id": mid, "payload": list(words)},
        ordinal, prior_after, prior_out)
    if (_sequence(cpu) != before or _mailbox(cpu) != words or len(writes) != count
            or _pending(native) != pending):
        raise ValueError("native voice state changed during peer exchange")
    # The validator proved one contiguous DSP increment. Acknowledge only
    # this outstanding native generation, never the peer's absolute epoch.
    cpu.write(0xde69, before[1])
    return {"messageID": mid, "nativeEventWrite": signal, "nativeMailboxWords": words,
        "nativeSequenceWordsBefore": before, "nativeSequenceWordsAfter": _sequence(cpu),
        "peerRecord": deepcopy(record)}


def run_voice_rate_exchange(machine, peer_send):
    """Handle exactly the 0x235b4 return site. Caller owns the guest ABI return."""
    args = _arguments(machine)
    native, cpu = machine.native_controller, machine.native_controller.cpu
    if not callable(peer_send):
        raise ValueError("voice rate requires an explicit continuation peer")
    _peer_owned(machine)
    writes = cpu.dsp_control_registers.writes
    port_signal = (*SIGNAL, FRAMES[2][0])
    sites = [i for i, w in enumerate(writes) if w == port_signal]
    if (len(sites) != 1 or tuple(writes[sites[0]-3:sites[0]]) != PORT4
            or not native.reference_dsp_stream_sinks or native.reference_dsp_stream_sinks[0]["port"] != 4):
        raise ValueError("voice rate requires the original port-4 signal")
    pending = _pending(native)
    # The outbound (DSP-to-MCU) epoch is distinct from both send counters.
    port_ack = _match(native, peer_send, 2, native.reference_dsp_peer_acks[-1]["dspAckAfter"], 3, pending)
    before, count, start = _sequence(cpu), len(writes), cpu.steps
    native._call(ENTRY, args[0], ah=args[1], stack_words=args[2:], max_steps=50000)
    after, words, value = _sequence(cpu), _mailbox(cpu), cpu.reg["AL"]
    events = writes[count:]
    if cpu.frame_stack or cpu._fault or value not in (0, 1) or _pending(native) != pending:
        raise ValueError("unexpected native voice rate send return or pending envelope")
    acks = [port_ack]
    if value:
        if events != [(*SIGNAL, args[0])] or words != args[1:] or after != (before[0], before[1]+1):
            raise ValueError("returned voice rate send lacks the matching native signal, words or generation")
        prior = port_ack["peerRecord"]
        acks.append(_match(native, peer_send, 3, prior["ackAfter"], prior["observation"]["outgoingAckAfter"], pending))
    elif events or after != before or words != port_ack["nativeMailboxWords"]:
        raise ValueError("refused native voice rate send changed the mailbox or signalled")
    return {"selector": 138, "guestReturnWord": 0x235b4, "arguments": args, "nativeEntryWord": ENTRY,
        "returnedNativeAL": value, "originalFunctionReturned": True, "nativeInstructions": cpu.steps-start,
        "nativeDSPMessageSendExecuted": True, "nativeMailboxWords": words if value else None,
        "nativeEventWrite": events[0] if value else None, "nativeSequenceWordsBefore": before,
        "nativeSequenceWordsAfter": after, "nativeSequenceWordsAfterExchange": _sequence(cpu),
        "peerACKs": acks, "pendingNativeMessage": pending, "guestRepliesInjected": 0,
        "hardwareTimingVerified": False}
