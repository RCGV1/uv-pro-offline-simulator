"""Bounded SDK19.9 voice route after the captured load and matched DSP peer ACKs."""
from contextlib import contextmanager, ExitStack

from native_dsp_control_registers import NativeDSPControlRegisters
from native_ringtone_connector import _StereoLatches
from native_voice_mic_latches import voice_mic_latches
from native_xap_execution import NativeExecutionError


PEER_TAG = "CAPTURED_LOAD_PEER_ACK_VOICE_STREAM"
# Selector, guest return PC, expected arguments, name for the original return.
# Strings refer only to handles opened by this guest on this native CPU.
ROUTE = (
    (87, 0x2351b, ("mic1", "mic0"), None),
    (135, 0x2351f, (2,), "port2"),
    (75, 0x23524, ("mic0", "port2"), None),
    (108, 0x2352d, (3, 0, 1), "speaker1"),
    (80, 0x2353a, ("speaker1", 0x301, 0, 32000), "configured"),
    (7, 0x2353d, ("configured",), None),
    (86, 0x23542, ("speaker0", "speaker1"), None),
    (135, 0x23546, (5,), "port5"),
    (81, 0x23549, ("port5",), "source5"),
    (75, 0x2354d, ("source5", "speaker1"), None),
    (135, 0x23551, (0,), "port0"),
    (75, 0x23556, ("mic1", "port0"), None),
)
# Guest wrapper, SDK table high word (includes calling class), SDK ROM body.
ENTRIES = {7: (0x42, 0x104, 0x4ee59), 87: (0x11e, 0x301, 0x1d06a), 135: (0x198, 0x104, 0x4f51a),
    75: (0xf2, 0x301, 0x1d234), 108: (0x14a, 0x404, 0x4f2af),
    80: (0x106, 0xf01, 0x1d0fe), 86: (0x11a, 0x301, 0x1d079),
    81: (0x10a, 0x101, 0x1d21a)}
STROBE = ((0x52, 0x1a3cf, 0), (0x52, 0x1a3d1, 0x20), (0x52, 0x1a3d2, 0))
PORT_WRITES = {
    2: ((0xfae9, 0x1b20a, 0x10), (0xfae2, 0x1b20d, 0x60), (0xfae9, 0x1b213, 0x410)),
    3: ((0xfae9, 0x1b20a, 0x530), (0xfae1, 0x1b20d, 0x5b), (0xfae9, 0x1b213, 0xd30)),
    5: ((0xfae9, 0x1b20a, 0x410), (0xfad5, 0x1b20d, 0x5f), (0xfae9, 0x1b213, 0x430))}


class _PortWrites(NativeDSPControlRegisters):
    def __init__(self, original, port):
        self.input, self.words = original.input, original.words
        self.reads, self.writes = original.reads, original.writes
        self.start, self.sequence = len(self.writes), PORT_WRITES[port]
        mask = {2: 0x400, 3: 0x800, 5: 0x20}[port]
        self.WRITE_ONLY_PCS = {**original.WRITE_ONLY_PCS, self.sequence[1][0]: (0x1b20d,)}
        self.WRITE_MASKS = {**original.WRITE_MASKS,
            (0xfae9, 0x1b20a): mask, (0xfae9, 0x1b213): mask}

    def write(self, address, value, pc, executing):
        index = len(self.writes) - self.start
        if index >= len(self.sequence) or (address, pc, value) != self.sequence[index]:
            raise NativeExecutionError("voice-port-unexpected-store", address)
        super().write(address, value, pc, executing)


class _IRQTrace:
    def __init__(self, original, cpu):
        self.original, self.cpu = original, cpu
        self.start = len(original._writes)

    def __getattr__(self, name):
        return getattr(self.original, name)

    def write(self, address, value, pc, executing, **kwargs):
        irq = self.original
        if pc not in (0x1a3cf, 0x1a3d1, 0x1a3d2):
            return irq.write(address, value, pc, executing, **kwargs)
        irq._access(address, pc, executing)
        index = len(irq._writes) - self.start
        if (not irq.initialized or len(irq._writes) >= irq.MAX_EVENTS
                or self.cpu.frame_entry_words != [0x1d234, 0x1a8cb, 0x1ccd3, 0x1cc42, 0x31cbc, 0x1a3c4]
                or index >= len(STROBE) or (address, pc, value) != STROBE[index]):
            raise NativeExecutionError("voice-irq-unexpected-strobe", address)
        irq._words[address] = value
        irq._writes.append((address, pc, value))


@contextmanager
def _port(cpu, port, row):
    dsp, irq = cpu.dsp_control_registers, cpu.irq_registers
    view = _PortWrites(dsp, port)
    cpu.dsp_control_registers = view
    if port in (2, 3):
        cpu.irq_registers = _IRQTrace(irq, cpu)
    irq_start = len(irq._writes)
    try:
        yield
    finally:
        row["portWrites"] = dsp.writes[view.start:]
        row["irqWrites"] = irq._writes[irq_start:]
        dsp.words = view.words
        cpu.dsp_control_registers, cpu.irq_registers = dsp, irq


class _VoiceSpeaker(_StereoLatches):
    SAVE_RESTORE = {0xf1fa: (0x4e791, 0x4e795, 0x4e816)}

    def __init__(self, backing):
        super().__init__(backing)
        # Keep the original 64-access bounds for this call; retain its separate
        # trace instead of clearing the startup/first connector evidence.
        self.reads, self.writes, self.read_start = [], [], 0
        for address, pcs in {0xf1fa: (0x4e791,), 0xfa02: (0x4e797,),
                0xf207: (0x4e79c, 0x4e7bd, 0x4e7c2, 0x4e7d1, 0x4e7d7),
                0xf1f8: (0x4e7f8,)}.items():
            self.READ_PCS[address] = self.READ_PCS[address].union(pcs)
        self.WRITE_MASKS.update({(0xfa02, 0x4e79a): 0x40, (0xf207, 0x4e7a0): 0x2000,
            (0xf207, 0x4e7c7): 3, (0xf207, 0x4e7d5): 0x2000,
            (0xf207, 0x4e7dd): 3, (0xf1f8, 0x4e7fc): 0x200})


@contextmanager
def _speaker(cpu, row):
    backing, mic = cpu.audio_control_registers, cpu.micbias_registers
    view = _VoiceSpeaker(backing)
    reads, masks = mic._read_pcs, mic._write_masks
    mic._read_pcs = {**reads, 0xf433: reads[0xf433].union((0x4e7b7, 0x4e7df))}
    mic._write_masks = {**masks, 0x4e7bb: (0xf433, 0xc0), 0x4e7e4: (0xf433, 0xc0)}
    cpu.audio_control_registers = view
    try:
        yield
    finally:
        row["audioReads"], row["audioWrites"] = view.reads, view.writes
        backing.words = view.words
        cpu.audio_control_registers = backing
        mic._read_pcs, mic._write_masks = reads, masks


def _peer_owned(machine):
    n = machine.native_controller
    sends, acks = n.reference_dsp_send_messages, n.reference_dsp_peer_acks
    # The first connector signalled 0x8001 after the two startup ACKs. Its
    # outstanding generation is not an ACK and must stay outstanding here.
    if (machine.dsp_load_diagnostic_enabled or not n.reference_dsp_captured_load_success
            or n.reference_dsp_host_ready_success or n.reference_dsp_host_selected_ack
            or len(sends) != 2 or len(acks) != 2
            or (n.cpu.read(0xde69), n.cpu.read(0xde88)) != (2, 3)
            or [v for a, pc, v in n.cpu.dsp_control_registers.writes
                if (a, pc) == (0xfaff, 0x10bdb)][-3:] != [0x2001, 0x1026, 0x8001]):
        raise ValueError("voice route requires the captured load and two matched peer ACKs")
    for i, (mid, pc, payload) in enumerate(((0x2001, 0x04ef, (0, 0x790c, 2, 0)),
                                            (0x1026, 0x04dc, (0, 0, 0, 0)))):
        send, ack = sends[i], acks[i]
        if (not send["capturedInflightLoad"] or not send["originalFunctionReturned"]
                or send["returnedNativeAL"] != 1 or send["hostSelectedACKBeforeSend"]
                or send["hostSelectedPostloadReady"] or send["nativeEntryWord"] != 0x4f4d4
                or send["nativeEventWrite"] != (0xfaff, 0x10bdb, mid)
                or send["nativeMailboxWords"] != payload or ack["payload"] != payload
                or send["nativeSequenceWordsBefore"] != (i, i)
                or send["nativeSequenceWordsAfter"] != (i, i+1)
                or (ack["messageID"], ack["dspStorePC"], ack["nativeAckBefore"],
                    ack["nativeAckAfter"]) != (mid, pc, i, i+1)
                or ack["dspAckAfter"] != (ack["dspAckBefore"] + 1) & 0xffff
                or i and ack["dspAckBefore"] != acks[i-1]["dspAckAfter"]):
            raise ValueError("voice route peer ACK does not match the original native send")
    return _endpoints(machine, host_selected=False)


def _endpoints(machine, *, host_selected):
    native = machine.native_controller
    connects = [r for r in machine.hle_calls if r.get("selector") == 75
        and r.get("hostSelectedACKBeforeConnect") is host_selected]
    if (len(connects) != 1 or connects[0]["selector"] != 75 or connects[0]["nativeEntryWord"] != 0x1d234
            or connects[0]["hostSelectedReadyPriorToGuestCall"] is not host_selected
            or not connects[0]["originalFunctionReturned"] or not connects[0]["returnedNativeAL"]):
        raise ValueError("requires the returned first voice connection")
    first = connects[0]
    handles = {"speaker0": first["arguments"][1]}
    if handles["speaker0"] not in native._reference_audio_sinks:
        raise ValueError("first voice speaker is not live")
    for ch in (0, 1):
        source = next((r["returnedAL"] for r in reversed(machine.hle_calls)
            if r["selector"] == 107 and r["originalFunctionReturned"]
            and r["arguments"] == [3, 0, ch]), None)
        if source not in native._reference_audio_live:
            raise ValueError("requires the live original microphone source")
        handles[f"mic{ch}"] = source
    if handles["mic0"] == handles["mic1"]:
        raise ValueError("requires distinct microphone channels")
    return handles


def _callsite(machine, selector, pc, args):
    wrapper, high, entry = ENTRIES[selector]
    data = machine.native_controller.data
    slot = 0x5213 + selector * 2
    if (data.read(slot), data.read(slot + 1)) != (high, entry & 0xffff):
        raise ValueError("SDK19.9 table entry mismatch")
    if (machine.pc != 0x289 or machine.reg["X"] != selector
            or machine.frame_entry_words[-2:] != [0x23469, wrapper]):
        raise ValueError("unexpected stock voice wrapper")
    (outer, n), (top, size) = machine.frame_stack[-2:]
    if (n, size, top, machine.reg["Y"], machine.read(top-1), machine.read(top-2)) != (
            17, 3, outer - n, top - size, pc >> 16, pc & 0xffff):
        raise ValueError("unexpected stock voice return site")
    actual = (machine.reg["AL"], machine.reg["AH"],
        *(machine.read(machine.reg["Y"] + 3 + i) for i in range(max(0, len(args)-2))))
    if actual != (args if len(args) >= 2 else (*args, 0)):
        raise ValueError("guest arguments do not match the owned voice route")
    return entry, actual


def _transform(native, old_head, source, sink, expected):
    cpu = native.cpu
    output = cpu.read(0xe2e7)
    native.live_pool_allocation_words(output)
    x = cpu.read(output + 3)
    native.live_pool_allocation_words(x)
    src, dst = cpu.read(x), cpu.read(output + 1)
    for endpoint in (src, dst):
        native.live_pool_allocation_words(endpoint)
    if (cpu.reg["X"] != x or cpu.read(x+3) != old_head or cpu.read(x+4) != output
            or cpu.read(x+1) != cpu.read(output)
            or (cpu.read(x+2) >> 8) ^ 0x1c1e != cpu.reg["AL"]
            or (cpu.read(src+2) >> 8) ^ 0x2ea1 != source
            or (cpu.read(dst+2) >> 8) ^ 0xba5e != sink
            or (cpu.read(src), cpu.read(src+1), cpu.read(dst), cpu.read(dst+1)) != expected):
        raise ValueError("returned native transform did not link the requested endpoints")
    return {"transform": x, "outputTransform": output, "sourceEndpoint": src, "sinkEndpoint": dst}


@contextmanager
def _final_mic(native, row):
    cpu = native.cpu
    before = (cpu.read(0xde69), cpu.read(0xde88))
    if before != (2, 3) or len(native.reference_dsp_peer_acks) != 2:
        raise ValueError("final voice connector requires the outstanding 0x8001 event")
    row.update(syntheticMicLatches=True, nativeSequenceWordsBefore=before)
    with voice_mic_latches(cpu, row):
        yield
    after = (cpu.read(0xde69), cpu.read(0xde88))
    if after != before or len(native.reference_dsp_peer_acks) != 2:
        raise ValueError("final voice connector changed the outstanding DSP generation")
    row["nativeSequenceWordsAfter"] = after


def _execute(machine, step, handles, row, *, synthetic_mic_latches=False):
    native, cpu = machine.native_controller, machine.native_controller.cpu
    selector, pc, pattern, name = step
    args = tuple(handles[v] if isinstance(v, str) else v for v in pattern)
    if any(not value for key, value in zip(pattern, args) if isinstance(key, str) and key != "configured"):
        raise ValueError("guest requested a voice endpoint that was not opened")
    entry, actual = _callsite(machine, selector, pc, args)
    row.update(selector=selector, guestReturnWord=pc, nativeEntryWord=entry,
        arguments=args, originalFunctionReturned=False)
    start, head = cpu.steps, cpu.read(0xe2e7)
    try:
        with ExitStack() as ctx:
            if pc in (0x23524, 0x2354d):
                ctx.enter_context(_port(cpu, 2 if pc == 0x23524 else 5, row))
            if pc == 0x2354d:
                ctx.enter_context(_speaker(cpu, row))
            if pc == 0x23556 and synthetic_mic_latches:
                ctx.enter_context(_final_mic(native, row))
            native._call(entry, actual[0], ah=actual[1], stack_words=actual[2:], max_steps=50000)
    finally:
        row["nativeInstructions"] = cpu.steps - start
    value = cpu.reg["AL"]
    if selector == 75 and value:
        endpoints = {0x23524: (0x48e, 0x300, 0x444, 2), 0x2354d: (0x444, 5, 0x48e, 0x301),
            0x23556: (0x48e, 0x301, 0x444, 0)}
        row.update(_transform(native, head, *args, endpoints[pc]))
    row.update(originalFunctionReturned=True, returnedNativeAL=value)
    if name:
        handles[name] = value
    return row


class NativeVoiceStreamRoute:
    """One opt-in instance per VM. Caller projects AL/zero AH and returns the wrapper."""

    def __init__(self, machine, *, synthetic_mic_latches=False):
        if type(synthetic_mic_latches) is not bool:
            raise ValueError("synthetic_mic_latches requires an explicit Boolean")
        self._synthetic_mic_latches = synthetic_mic_latches
        self._machine = machine
        self._index = 0
        self._handles = None
        self._failed = False

    def try_call(self):
        """None for unrelated sites; matched calls return a row or raise, never fall back."""
        m = self._machine
        if m.pc != 0x289 or m.frame_entry_words[-2:-1] != [0x23469]:
            return None
        top, _ = m.frame_stack[-1]
        pc = (m.read(top-1) << 16) | m.read(top-2)
        if not any(pc == site for _, site, _, _ in ROUTE):
            return None
        if self._failed or self._index >= len(ROUTE) or pc != ROUTE[self._index][1]:
            raise ValueError("out-of-order or repeated native voice route call")
        if self._handles is None:
            self._handles = _peer_owned(m)
        row = {"voiceRouteBasis": PEER_TAG, "syntheticRegisterSamples": True,
            "installedV147ROMVerified": False, "physicalStreamConnected": False,
            "audioSamplesExchanged": False}
        self._failed = True
        _execute(m, ROUTE[self._index], self._handles, row,
            synthetic_mic_latches=self._synthetic_mic_latches)
        self._index += 1
        self._failed = False
        return row
