"""Original SDK19.9 controller continuation with 0004 outstanding and the DSP paused.

One opt-in NativeVoicePostRate per VM, called before generic trap dispatch.
No peer callable, incoming ACK, guest reply or cross-processor clock is supplied.
"""
from contextlib import contextmanager, nullcontext

from kalsim_voice_continuation_protocol import FRAMES, validate_voice_ack
from native_voice_rate_exchange import SIGNAL, _mailbox, _pending, _sequence


BASIS = "ORIGINAL_POST_RATE_CONTROLLER_NO_PEER_STEP"
# Selector, return site, caller chain before wrapper, caller frame size, guest arguments.
_SPEAKER = (0x233e0, 0x235e7, 0x3d5a0)
_MIC = (0x235e7, 0x235ca, 0x3856e)
_STEPS = (
    (138, 0x23416, (0x23469, 0x233e0), 7, (4, 0, 0, 0, 0)),
    (80, 0x3d5c5, _SPEAKER, 7, ("sink0", 0x303, 0, 15)),
    (84, 0x3d5c9, _SPEAKER, 7, ("sink0",)),
    (80, 0x3d5dd, _SPEAKER, 7, ("sink1", 0x303, 0, 15)),
    (84, 0x3d5e1, _SPEAKER, 7, ("sink1",)),
    (79, 0x38583, _MIC, 5, ("mic1", 0x302, 0, 14)),
    (79, 0x3858d, _MIC, 5, ("mic1", 0x309, 0, 0)),
    (79, 0x38583, _MIC, 5, ("mic0", 0x302, 0, 16)),
    (79, 0x3858d, _MIC, 5, ("mic0", 0x309, 0, 1)),
    (140, 0xda3f, (0x23703, 0xda39), 2, (0x05df,)),
    (138, 0xda32, (0xda39, 0xda1b), 5, (0x103, 3, 3, 0, 0)),
    (138, 0x18624, (0x1862e, 0x18610), 5, (0x103, 1, 13, 0, 0)),
)
_SITES = frozenset(s[1] for s in _STEPS)
_SDK = {138: (0x1a7, 0x1104, 0x4f4d4), 80: (0x106, 0xf01, 0x1d0fe),
    84: (0x116, 0x101, 0x1d095), 79: (0x102, 0xf01, 0x1d10d), 140: (0x1b1, 0x104, 0x4f4b1)}


def _rate_basis(m):
    n, rate = m.native_controller, m._voice_rate_result
    if (not rate or rate.get("returnedNativeAL") != 1 or not rate.get("originalFunctionReturned")
            or rate.get("nativeEntryWord") != 0x4f4d4 or rate.get("guestReturnWord") != 0x235b4
            or rate.get("nativeEventWrite") != (*SIGNAL, 0x1070)
            or rate.get("nativeSequenceWordsAfterExchange") != (4, 4)
            or not n.reference_dsp_captured_load_success or n.reference_dsp_host_ready_success
            or n.reference_dsp_host_selected_ack or len(n.reference_dsp_peer_acks) != 2
            or len(rate.get("peerACKs", ())) != 2 or len(m.hle_calls) < 2):
        raise ValueError("post-rate requires the completed captured 1070 exchange")
    sent, check = m.hle_calls[-2:]
    if (sent.get("guestReturnWord") != 0x235b4 or sent.get("peerACKs") != rate["peerACKs"]
            or sent.get("returnedNativeAL") != 1 or check.get("selector") != 7
            or check.get("returnedPointer") != 1 or check.get("panicCondition") is not False):
        raise ValueError("post-rate requires the guest's successful 1070 return and PanicNull")
    prior, out = n.reference_dsp_peer_acks[-1]["dspAckAfter"], 3
    for ordinal, ack in enumerate(rate["peerACKs"], 2):
        mid, words = FRAMES[ordinal]
        observed = validate_voice_ack(ack["peerRecord"], {"id": mid, "payload": list(words)}, ordinal, prior, out)
        if (ack["nativeEventWrite"] != (*SIGNAL, mid) or ack["nativeMailboxWords"] != words
                or ack["nativeSequenceWordsBefore"] != (ordinal, ordinal+1)
                or ack["nativeSequenceWordsAfter"] != (ordinal+1, ordinal+1)):
            raise ValueError("unmatched prior native voice ACK")
        prior, out = observed["ackAfter"], observed["observation"]["outgoingAckAfter"]
    return rate["pendingNativeMessage"]


@contextmanager
def _previous_mic_latch(m, row):
    # Reuse only the value actually left by the original final mic connector.
    # This is the same LD / masked ST pair, not a new board default.
    prior = next((r for r in reversed(m.hle_calls) if r.get("syntheticMicLatches")), {})
    addr = 0xf20b
    saved = prior.get("micLatchFinal", {}).get(addr)
    log = [v for v in prior.get("micLatchAccesses", ()) if v[1] == addr]
    audio = m.native_controller.cpu.audio_control_registers
    if (prior.get("guestReturnWord") != 0x23556 or not prior.get("originalFunctionReturned")
            or not prior.get("returnedNativeAL") or not log or type(saved) is not int
            or log[-1] != ("write", addr, 0x4eabe, saved) or audio.handles(addr)):
        raise ValueError("mic gain requires the preceding connector's F20B store")
    reads, masks = audio.READ_PCS, audio.WRITE_MASKS
    ri, wi = len(audio.reads), len(audio.writes)
    audio.words[addr] = saved
    audio.READ_PCS = {**reads, addr: (0x4eab6,)}
    audio.WRITE_MASKS = {**masks, (addr, 0x4eabe): 0x81ff}
    try:
        yield
        rd = [v for v in audio.reads[ri:] if v[0] == addr]
        wr = [v for v in audio.writes[wi:] if v[0] == addr]
        if rd != [(addr, 0x4eab6, saved)] or wr != [(addr, 0x4eabe, audio.words[addr])]:
            raise ValueError("incomplete original mic gain latch update")
        row.update(previousSyntheticMicLatchRead=rd[0], nativeMicLatchWrite=wr[0])
    finally:
        audio.READ_PCS, audio.WRITE_MASKS = reads, masks
        audio.words.pop(addr, None)


class NativeVoicePostRate:
    """try_call() returns None for other sites or a row; caller projects AL / zero AH."""

    def __init__(self, machine):
        self._m = machine
        self._index = 0
        self._pending = None
        self._failed = False
        self._busy_calls = 0
        self._tone = None

    def _endpoint(self, key):
        m, n = self._m, self._m.native_controller
        mic, channel = key.startswith("mic"), int(key[-1])
        selector, entry = (107, 0x4f2a3) if mic else (108, 0x4f2af)
        opened = next((r for r in reversed(m.hle_calls) if r.get("selector") == selector), {})
        handle = opened.get("returnedAL")
        if (not opened.get("originalFunctionReturned") or opened.get("nativeEntryWord") != entry
                or opened.get("arguments") != [3, 0, channel]
                or handle not in (n._reference_audio_live if mic else n._reference_audio_sinks)):
            raise ValueError("post-rate gain requires the guest's most recently opened live endpoint")
        return handle

    def try_call(self):
        m = self._m
        if m.pc != 0x289 or len(m.frame_stack) < 2:
            return None
        if self._index == len(_STEPS):
            if 0x23433 in m.frame_entry_words:
                if self._tone is None:
                    from native_voice_tone import NativeVoiceTone
                    self._tone = NativeVoiceTone(m)
                return self._tone.try_call()
            return self._send_while_paused() if m.reg["X"] == 138 else None
        (outer, size), (top, wrapper_size) = m.frame_stack[-2:]
        site = (m.read(top-1) << 16) | m.read(top-2)
        if site not in _SITES or self._index == 0 and site != 0x23416:
            return None
        selector, expected_site, chain, expected_size, pattern = _STEPS[self._index]
        wrapper, high, entry = _SDK[selector]
        if (self._failed or site != expected_site or m.reg["X"] != selector
                or m.frame_entry_words[-len(chain)-1:] != [*chain, wrapper]
                or (size, wrapper_size, top, m.reg["Y"]) != (expected_size, 3, outer-size, top-3)):
            raise ValueError("out-of-order or foreign post-rate voice call")
        n, cpu = m.native_controller, m.native_controller.cpu
        slot = 0x5213 + selector*2
        if (cpu.frame_stack or cpu._fault or (n.data.read(slot), n.data.read(slot+1)) != (high, entry & 0xffff)):
            raise ValueError("post-rate voice requires clean original SDK19.9 entry")
        args = tuple(self._endpoint(v) if isinstance(v, str) else v for v in pattern)
        actual = (m.reg["AL"], m.reg["AH"], *(m.read(top+i) for i in range(len(args)-2)))
        if actual != (args if len(args) >= 2 else (*args, 0)):
            raise ValueError("post-rate guest argument mismatch")
        first = self._index == 0
        if first:
            self._pending = _rate_basis(m)
        before, words = _sequence(cpu), _mailbox(cpu)
        writes = cpu.dsp_control_registers.writes
        if (before != ((4, 4) if first else (4, 5))
                or words != (FRAMES[3][1] if first else (0,)*4)
                or next((w for w in reversed(writes) if w[:2] == SIGNAL), None)
                    != (*SIGNAL, 0x1070 if first else 4)
                or _pending(n) != self._pending):
            raise ValueError("post-rate native mailbox, generation or queued 8024 changed")
        if selector == 140 and (cpu.read(0xe2cf), m.read(args[0]), m.read(args[0]+1)) != (0xb966, 0, 0xdacd):
            raise ValueError("unexpected prior registration or new stock TaskData")
        row = {"voiceRouteBasis": BASIS, "selector": selector, "guestReturnWord": site,
            "nativeEntryWord": entry, "arguments": args, "peerStepped": False, "incomingACKApplied": False,
            "sharedDSPClockVerified": False, "nativeSequenceWordsBefore": before}
        start, wr, trace_start = cpu.steps, len(writes), len(cpu.instruction_words)
        self._failed = True
        with _previous_mic_latch(m, row) if self._index == 5 else nullcontext():
            n._call(entry, actual[0], ah=actual[1], stack_words=actual[2:], max_steps=50000)
        value, after, mailbox = cpu.reg["AL"], _sequence(cpu), _mailbox(cpu)
        events = writes[wr:]
        submitted = first and value == 1
        if (cpu._fault or cpu.frame_stack or _pending(n) != self._pending
                or after != ((4, 5) if submitted else before)
                or mailbox != ((0,)*4 if submitted else words)
                or events != ([(*SIGNAL, 4)] if submitted else [])
                or selector == 138 and (value not in (0, 1) or not first and value != 0)
                or selector == 140 and (value, cpu.read(0xe2cf)) != (0xb966, args[0])):
            raise ValueError("post-rate ROM changed an unobserved mailbox or queue state")
        if selector == 84 and value:
            n._reference_audio_sinks.remove(args[0])
        row.update(originalFunctionReturned=True, returnedNativeAL=value, nativeInstructions=cpu.steps-start,
            nativeSequenceWordsAfter=after, nativeMailboxWords=mailbox,
            nativeEventWrite=events[0] if events else None, outstandingMessageID=4 if after == (4, 5) else None)
        if selector == 138:
            trace = cpu.instruction_words[trace_start:]
            row.update(nativeMailboxPolls=trace.count(0x10bb2),
                nativeMailboxTimedOut=0x10be2 in trace and (0x10bc7 in trace or 0x10bc2 in trace))
        self._index = len(_STEPS) if first and not value else self._index+1
        self._failed = False
        return row

    def _send_while_paused(self):
        """Firmware may retry from unrelated tasks while the one hardware slot is occupied."""
        m, n = self._m, self._m.native_controller
        cpu = n.cpu
        top, size = m.frame_stack[-1]
        entry = _SDK[138][2]
        writes = cpu.dsp_control_registers.writes
        if (self._failed or self._busy_calls >= 64 or cpu._fault or cpu.frame_stack
                or m.frame_entry_words[-1] != 0x1a7 or (size, m.reg["Y"]) != (3, top-3)
                or (n.data.read(0x5327), n.data.read(0x5328)) != (0x1104, entry & 0xffff)
                or _sequence(cpu) != (4, 5) or _mailbox(cpu) != (0,)*4
                or next((w for w in reversed(writes) if w[:2] == SIGNAL), None) != (*SIGNAL, 4)):
            raise ValueError("later voice send lacks the original outstanding 0004 generation")
        site = m.read(top-1) << 16 | m.read(top-2)
        args = (m.reg["AL"], m.reg["AH"], *(m.read(top+i) for i in range(3)))
        wr, start, trace = len(writes), cpu.steps, len(cpu.instruction_words)
        self._failed = True
        n._call(entry, args[0], ah=args[1], stack_words=args[2:], max_steps=50000)
        path = cpu.instruction_words[trace:]
        if (cpu._fault or cpu.frame_stack or cpu.reg["AL"] != 0 or len(writes) != wr
                or _sequence(cpu) != (4, 5) or _mailbox(cpu) != (0,)*4
                or path.count(0x10bb2) < 2 or 0x10be2 not in path):
            raise ValueError("native send did not time out on the existing port message")
        self._busy_calls += 1
        self._failed = False
        return {"voiceRouteBasis": BASIS, "selector": 138, "guestReturnWord": site,
            "nativeEntryWord": entry, "arguments": args, "returnedNativeAL": cpu.reg["AL"],
            "nativeInstructions": cpu.steps-start, "nativeMailboxPolls": path.count(0x10bb2),
            "nativeMailboxTimedOut": True, "nativeEventWrite": None, "outstandingMessageID": 4,
            "nativeSequenceWordsAfter": _sequence(cpu), "originalFunctionReturned": True,
            "peerStepped": False, "incomingACKApplied": False}
