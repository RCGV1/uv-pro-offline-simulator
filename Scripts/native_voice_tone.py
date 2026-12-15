"""Bounded original SDK19.9 stream operations for v147's 0x7008 voice tone."""
from contextlib import ExitStack

from native_ringtone_connector import _tone_rom
from native_ringtone_source import ENTRY as SCORE_ENTRY, TONE, _open_linked_stock_score
from native_tone_sink_task import SET_ENTRY, _active_list
from native_voice_rate_exchange import SIGNAL, _mailbox, _sequence
from native_voice_stream import PORT_WRITES, STROBE, _port, _transform


BASIS = "stock-voice-ringtone-port3"
GUEST_TASK, MESSAGE_ID = 0x05df, 0x7008
VOICE_TASK, SCORE_TASK = 0xb966, 0xd3a9
_ROOT = (0xdacd, 0x2369b, 0x23703, 0x23433)
_ROOT_SIZES = (5, 3, 11, 5)
_ROOT_RETURNS = (0xdae2, 0x236a6, 0x237bd)
# selector, guest wrapper, native table high word, native body, caller suffix,
# frame sizes, and additional guest returns below the root.
_SITES = {
    0x2344a: (135, 0x198, 0x104, 0x4f51a, (), (), ()),
    0x3d5e6: (61, 0xca, 0x301, SET_ENTRY, (0x3d5e2,), (2,), (0x2344f,)),
    0x23453: (106, 0x142, 0x104, SCORE_ENTRY, (), (), ()),
    0x3de1c: (82, 0x10e, 0x101, 0x1d0d1, (0x3d901, 0x3de14), (2, 5), (0x23457, 0x3d904)),
    0x3de22: (61, 0xca, 0x301, SET_ENTRY, (0x3d901, 0x3de14), (2, 5), (0x23457, 0x3d904)),
    0x3de27: (75, 0xf2, 0x301, 0x1d234, (0x3d901, 0x3de14), (2, 5), (0x23457, 0x3d904)),
    0x3de30: (61, 0xca, 0x301, SET_ENTRY, (0x3d901, 0x3de14), (2, 5), (0x23457, 0x3d904)),
    0x3de34: (76, 0xf6, 0x101, 0x1d0e6, (0x3d901, 0x3de14), (2, 5), (0x23457, 0x3d904)),
}
_ORDER = tuple(_SITES)


def _return_word(m, top):
    return m.read(top - 1) << 16 | m.read(top - 2)


def _mailbox_state(cpu):
    return _sequence(cpu), _mailbox(cpu), cpu.read(0xe2ca), cpu.read(0xe2cb)


def _allocation(n, node, words):
    life = n.cpu.pool_lifetimes.get(node, {})
    generation = life.get("allocatedStep")
    if (n.live_pool_allocation_words(node) < words or type(generation) is not int or generation <= 0
            or life.get("allocationStoreWord") != 0x1478e or life.get("freedStep") is not None):
        raise ValueError("voice tone object lacks a live allocation generation")
    return node, generation


def _endpoint(n, handle, key, descriptor, instance, words):
    cpu = n.cpu
    node = next((p for p in _active_list(n, 0xe280, 6) if (cpu.read(p + 2) >> 8) ^ key == handle), None)
    if not handle or node is None or (cpu.read(node), cpu.read(node + 1)) != (descriptor, instance):
        raise ValueError("voice tone handle does not resolve to its expected live native endpoint")
    return _allocation(n, node, words)


def _dispose_stock_score(n, source, ah, endpoint_life, parser_life):
    cpu = n.cpu
    if (_endpoint(n, source, 0x2ea1, 0x2a6c, 0, 14) != endpoint_life
            or cpu.read(endpoint_life[0] + 7) != 0
            or cpu.read(endpoint_life[0] + 8) != parser_life[0]
            or _allocation(n, parser_life[0], 12) != parser_life):
        raise ValueError("voice tone dispose requires the cleared, live source and parser")
    start = cpu.steps
    with _tone_rom(n):
        n._call(0x1d0e6, source, ah=ah, max_steps=2000)
    value = cpu.reg["AL"]
    if value not in (0, 1):
        raise ValueError("voice tone dispose did not return a native Boolean")
    freed = []
    if value:
        if endpoint_life[0] in _active_list(n, 0xe280, 6):
            raise ValueError("voice tone dispose left the source linked")
        for node, generation in (endpoint_life, parser_life):
            life = cpu.pool_lifetimes.get(node, {})
            step = life.get("freedStep")
            if (life.get("allocatedStep") != generation or life.get("freeStoreWord") != 0x1486f
                    or type(step) is not int or not start <= step < cpu.steps):
                raise ValueError("voice tone dispose did not free its original allocation")
            freed.append(node)
    return tuple(freed)


class NativeVoiceTone:
    """One opt-in instance per VM; caller projects returnedNativeAL and clears AH.

    A native fault is terminal for this route. Never return an intermediate AL
    to the guest or perform guest cleanup before the original branch executes.
    """

    def __init__(self, machine):
        self._m = machine
        self._index = 0
        self._failed = False
        self._port = self._source = self._source_sink = None
        self._port_life = self._source_life = self._parser_life = None

    def _guest(self, site):
        m = self._m
        selector, wrapper, high, entry, suffix, sizes, returns = _SITES[site]
        frames = _ROOT + suffix + (wrapper,)
        expected_sizes = _ROOT_SIZES + sizes + (3,)
        branch = m.wrapper_branches.get(m.previous_instruction, {})
        if (m.reg["X"] != selector or m.frame_entry_words[-len(frames):] != list(frames)
                or (branch.get("selector"), branch.get("entryWord")) != (selector, wrapper)
                or len(m.frame_stack) != len(m.frame_entry_words)):
            raise ValueError("voice tone requires the original stock guest frame chain")
        stack = m.frame_stack[-len(frames):]
        if (tuple(size for _, size in stack) != expected_sizes
                or any(outer - size != top for (outer, size), (top, _) in zip(stack, stack[1:]))
                or m.reg["Y"] != stack[-1][0] - 3
                or tuple(_return_word(m, top) for top, _ in stack[1:]) != _ROOT_RETURNS + returns + (site,)):
            raise ValueError("voice tone requires the original stock guest stack and return words")
        wait = next((r for r in reversed(m.hle_calls) if r.get("selector") == 18), {})
        ptr = m.read(stack[2][0])  # 23703 reads its third argument at Y+11.
        if ((wait.get("task"), wait.get("messageID"), wait.get("payload")) != (GUEST_TASK, MESSAGE_ID, ptr)
                or (MESSAGE_ID, ptr) not in m.delivered_messages
                or m.heap.blocks.get(ptr) != 4 or m.read(ptr) != TONE
                or (m.read(GUEST_TASK), m.read(GUEST_TASK + 1)) != (0, _ROOT[0])
                or (m.read(SCORE_TASK), m.read(SCORE_TASK + 1)) != (3, 0xddff)
                or tuple(m.read(stack[3][0] - 5 + i) for i in range(2)) != (VOICE_TASK, TONE)):
            raise ValueError("voice tone requires the delivered stock 05df/7008 task and score")
        return selector, high, entry

    def _native(self, selector, high, entry):
        m, n = self._m, self._m.native_controller
        if n is None:
            raise ValueError("voice tone requires the reference SDK controller")
        cpu = n.cpu
        slot = 0x5213 + selector * 2
        controls = cpu.dsp_control_registers
        if (cpu._fault or cpu.frame_stack or controls is None
                or (n.data.read(slot), n.data.read(slot + 1)) != (high, entry & 0xffff)
                or n.vm_image_diagnostic is None or n.guest_clock_diagnostic is None
                or n.guest_clock_diagnostic["machine"] is not m
                or m.dsp_load_diagnostic_enabled or not n.reference_dsp_captured_load_success
                or not n.reference_dsp_stream_ports_initialized
                or not n.reference_stream_connection_initialized or n.reference_dsp_host_ready_success
                or n.reference_dsp_host_selected_ack or len(n.reference_dsp_peer_acks) != 2
                or cpu.read(0xe2e5) != 11
                or _sequence(cpu) != (4, 5) or _mailbox(cpu) != (0,) * 4
                or next((w for w in reversed(controls.writes) if w[:2] == SIGNAL), None) != (*SIGNAL, 4)):
            raise ValueError("voice tone requires the original SDK entry and outstanding voice message 0004")
        return n, cpu

    def _arguments(self, site, n):
        m, cpu = self._m, n.cpu
        al, ah = m.reg["AL"], m.reg["AH"]
        if self._port is not None and _endpoint(n, self._port, 0xba5e, 0x0444, 3, 8) != self._port_life:
            raise ValueError("voice tone port allocation changed")
        if self._source is not None and _endpoint(n, self._source, 0x2ea1, 0x2a6c, 0, 14) != self._source_life:
            raise ValueError("voice tone source allocation changed")
        if self._parser_life is not None and (
                cpu.read(self._source_life[0] + 8) != self._parser_life[0]
                or _allocation(n, self._parser_life[0], 12) != self._parser_life):
            raise ValueError("voice tone parser allocation changed")
        expected = {
            0x2344a: (3, TONE), 0x3d5e6: (self._port, VOICE_TASK),
            0x23453: (TONE, 0), 0x3de1c: (self._source, self._port),
            0x3de22: (self._source_sink, SCORE_TASK), 0x3de27: (self._source, self._port),
            0x3de30: (self._source_sink, 0), 0x3de34: (self._source, 0),
        }
        if ((al, ah) != expected[site] or self._port_life is not None and site != 0x3d5e6
                and cpu.read(self._port_life[0] + 7) != VOICE_TASK
                or self._source_life is not None and site in (0x3de27, 0x3de30, 0x3de34)
                and cpu.read(self._source_life[0] + 7) != (0 if site == 0x3de34 else SCORE_TASK)):
            raise ValueError("voice tone arguments or native tasks do not match the owned route")
        return al, ah

    def try_call(self):
        m = self._m
        if m.pc != 0x289 or not m.frame_stack or 0x23433 not in m.frame_entry_words:
            return None
        site = _return_word(m, m.frame_stack[-1][0])
        if site not in _SITES:
            return None  # Ordinary guest traps, including Panic, remain in force.
        if self._failed or self._index >= len(_ORDER) or site != _ORDER[self._index]:
            raise ValueError("out-of-order or unsupported stock voice tone call")
        selector, high, entry = self._guest(site)
        n, cpu = self._native(selector, high, entry)
        al, ah = self._arguments(site, n)
        before = _mailbox_state(cpu)
        writes = len(cpu.dsp_control_registers.writes)
        start, head = cpu.steps, cpu.read(0xe2e7)
        slot = (self._port_life[0] + 7 if site == 0x3d5e6 else
                self._source_life[0] + 7 if site in (0x3de22, 0x3de30) else None)
        previous = cpu.read(slot) if slot is not None else None
        if ((site == 0x3d5e6 and previous not in (0, VOICE_TASK))
                or (site == 0x3de22 and previous != 0)):
            raise ValueError("voice tone will not replace a foreign task binding")

        row = dict(selector=selector, guestReturnWord=site, nativeEntryWord=entry,
                   arguments=(al, ah) if selector in (61, 75, 106) else (al,),
                   incomingGuestAH=ah, voiceRouteBasis=BASIS, peerStepped=False,
                   incomingACKApplied=False, guestRepliesInjected=0, audioSamplesExchanged=False,
                   physicalAudioOutput=False, installedV147ROMVerified=False)
        self._failed = True
        if selector == 106:
            row.update(_open_linked_stock_score(m))
        elif selector == 76:
            row["nativeFreedAllocations"] = _dispose_stock_score(n, al, ah, self._source_life, self._parser_life)
        else:
            with ExitStack() as scope:
                if selector == 75:
                    scope.enter_context(_tone_rom(n))
                    scope.enter_context(_port(cpu, 3, row))
                n._call(entry, al, ah=ah, max_steps=50000 if selector == 75 else 2000)
        value = cpu.reg["AL"]
        if (cpu.frame_stack or cpu._fault or _mailbox_state(cpu) != before
                or any(w[:2] == SIGNAL for w in cpu.dsp_control_registers.writes[writes:])
                or selector != 75 and len(cpu.dsp_control_registers.writes) != writes):
            raise ValueError("voice tone SDK call did not return with the original pending mailbox and queue")
        if slot is not None:
            if value != previous or cpu.read(slot) != ah:
                raise ValueError("voice tone MessageSinkTask did not exchange its native task slot")
            row.update(nativeTaskSlot=slot, previousTask=previous, task=ah)
        if selector == 135:
            self._port_life = _endpoint(n, value, 0xba5e, 0x0444, 3, 8)
            if self._port_life[1] <= start:
                raise ValueError("voice tone port was not allocated by the original sink open")
            self._port = value
            row.update(port=3, nativeEndpoint=self._port_life[0], nativeEndpointAllocationStep=self._port_life[1])
        elif selector == 106 and value:
            self._source_life = _endpoint(n, value, 0x2ea1, 0x2a6c, 0, 14)
            self._parser_life = _allocation(n, row["nativeParser"], 12)
            if (self._source_life[0] != row["nativeEndpoint"]
                    or min(self._source_life[1], self._parser_life[1]) <= start):
                raise ValueError("voice tone source and parser were not allocated by the original constructor")
            self._source = value
            row["nativeEndpointAllocationStep"] = self._source_life[1]
        elif selector == 82:
            if _endpoint(n, value, 0xba5e, 0x2a6c, 0, 14) != self._source_life:
                raise ValueError("voice tone StreamSinkFromSource did not return its source's sink")
            self._source_sink = value
        elif selector == 75 and value:
            if tuple(row["portWrites"]) != PORT_WRITES[3] or tuple(row["irqWrites"]) != STROBE:
                raise ValueError("voice tone connector did not execute the original port-3 stores and IRQ strobe")
            row.update(_transform(n, head, al, ah, (0x2a6c, 0, 0x0444, 3)))
        if (selector == 106 and not value) or (selector == 75 and value):
            self._index = len(_ORDER)
        else:
            self._index += 1
        self._failed = False
        row.update(returnedNativeAL=value, originalFunctionReturned=True,
                   nativeInstructions=cpu.steps - start, nativeSequenceWordsAfter=before[0])
        return row
