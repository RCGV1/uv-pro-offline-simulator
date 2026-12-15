"""SDK19.9 StreamConnect for the two stock reset tone outputs, not playback on hardware."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy

from native_audio_control_registers import NativeAudioControlRegisters
from native_ringtone_source import TONE
from native_xap_execution import NativeExecutionError
from vm_isa_model import UnsupportedInstruction


ENTRY = 0x1d234
# Source descriptor and callback vectors; 7290b indexes 33 packed waveform words.
ROM_SPANS = ((0x2a6c, 0x2a85), (0x114b, 0x1159), (0x3e20, 0x3e41))


@contextmanager
def _tone_rom(runtime):
    cpu = runtime.cpu
    previous = cpu._alias_words
    aliases = {a: a + 0x4000 for start, end in ROM_SPANS for a in range(start, end)}
    if any(cpu._is_ram(a) or previous.get(a, src) != src
           or src not in runtime.data.words for a, src in aliases.items()):
        raise ValueError("ringtone connector constant view overlaps storage or lacks pinned XDV words")
    cpu._alias_words = {**previous, **aliases}
    try:
        yield
    finally:
        cpu._alias_words = previous


class _StereoLatches(NativeAudioControlRegisters):
    READS = {0xf1e6: (0x30ac6,), 0xf1e9: (0x30ac9, 0x30b3d),
        0xf1f6: (0x31253, 0x3125b, 0x30bc7, 0x30bd0),
        0xf1f9: (0x4e81e,), 0xf1fa: (0x4e821,), 0xfa02: (0x4e829,),
        0xf207: (0x4e82e, 0x4e85a, 0x4e867, 0x4e86d), 0xf1f8: (0x4e834, 0x4e88b),
        0xf1e1: (0x2e4b5,), 0xf1f4: (0x4e972, 0x4e978, 0x4e97e, 0x4e989)}
    MASKS = {(0xf1f6, 0x31259): 0x40, (0xf1f6, 0x31262): 0x80,
        (0xf1f6, 0x30bce): 0x100, (0xf1f6, 0x30bd7): 0x200,
        (0xfa02, 0x4e82c): 0x50, (0xf207, 0x4e832): 0x3000,
        (0xf207, 0x4e85d): 3, (0xf207, 0x4e86b): 0x3000, (0xf207, 0x4e870): 3,
        (0xf1f8, 0x4e838): 0x200, (0xf1f8, 0x4e88f): 0x200, (0xf1e1, 0x2e4bc): 0xff00,
        (0xf1f4, 0x4e976): 0x100, (0xf1f4, 0x4e97c): 0x400,
        (0xf1f4, 0x4e982): 0x200, (0xf1f4, 0x4e9a4): 0x800}
    # Both full-word latches were initialized by original startup stores.
    SAVE_RESTORE = {0xf1f9: (0x4e81e, 0x4e825, 0x4e8aa), 0xf1fa: (0x4e821, 0x4e827, 0x4e8ad)}

    def __init__(self, backing):
        if not backing.input.connector_words:
            raise ValueError("stereo latches require the explicit connector samples")
        super().__init__(backing.input)
        self.words, self.reads, self.writes = backing.words, backing.reads, backing.writes
        self.read_start = len(self.reads)
        for a, pcs in self.READS.items():
            self.READ_PCS[a] = self.READ_PCS.get(a, frozenset()).union(pcs)
        self.WRITE_MASKS.update(self.MASKS)
        for a, (_, clear, restore) in self.SAVE_RESTORE.items():
            self.WRITE_MASKS[a, clear] = self.WRITE_MASKS[a, restore] = 0xffff
        self.WRITE_ONLY_PCS.update({0xf20d: (0x311ef,), 0xf206: (0x311f2,)})

    def write(self, address, value, pc, executing):
        if address in self.SAVE_RESTORE:
            read, clear, restore = self.SAVE_RESTORE[address]
            if pc in (clear, restore):
                saved = next((v for a, p, v in reversed(self.reads[self.read_start:])
                              if (a, p) == (address, read)), None)
                if saved is None or value != (0 if pc == clear else saved):
                    raise NativeExecutionError("stereo-latch-save-restore-mismatch", address)
        if (address, pc) == (0xf1e9, 0x30b48):
            # Same store, two paths: only the nibble selected by the last load.
            last = self.reads[-1][:2] if len(self.reads) > self.read_start else None
            if last not in ((address, 0x30b20), (address, 0x30b3d)):
                raise NativeExecutionError("stereo-latch-missing-channel-read", address)
            self.WRITE_MASKS[address, pc] = 0x0f00 if last[1] == 0x30b20 else 0xf000
        return super().write(address, value, pc, executing)


@contextmanager
def _stereo_controls(cpu):
    audio, mic = cpu.audio_control_registers, cpu.micbias_registers
    stereo = _StereoLatches(audio)
    reads, writes = mic._read_pcs, mic._write_masks
    mic._read_pcs = {**reads, 0xf433: reads[0xf433].union((0x4e854, 0x4e872))}
    mic._write_masks = {**writes, 0x4e858: (0xf433, 0xc0), 0x4e877: (0xf433, 0xc0)}
    cpu.audio_control_registers = stereo
    try:
        yield
    finally:
        # Instruction rollback can replace the words dict; keep its actual state.
        audio.words = stereo.words
        cpu.audio_control_registers = audio
        mic._read_pcs, mic._write_masks = reads, writes


def _route(machine):
    if (machine.pc != 0x289 or machine.reg["X"] != 75
            or machine.frame_entry_words[-2:] != [0x3cf8e, 0xf2]):
        raise UnsupportedInstruction("tone StreamConnect requires the stock output loop and wrapper")
    (top, size), (wrapper, wrapper_size) = machine.frame_stack[-2:]
    if (size, wrapper_size, machine.read(wrapper - 1), machine.read(wrapper - 2)) != (7, 3, 3, 0xcfec):
        raise UnsupportedInstruction("tone StreamConnect requires the original return site")
    channel, source, sink = machine.read(top - size + 2), machine.reg["AL"], machine.reg["AH"]
    runtime = machine.native_controller
    calls = runtime.reference_stream_setup_calls
    previous = [r for r in calls if r.get("stockRingtoneConnection")]
    tones = [r for r in machine.hle_calls if r["selector"] == 106]
    sync = next((r for r in reversed(calls) if r["selector"] == 86), None)
    if (channel not in (0, 1) or len(previous) != channel
            or previous and not previous[0]["returnedNativeAL"]
            or runtime.vm_image_diagnostic is None or len(tones) != 2 or len(calls) >= 512
            or sync is None or sync["returnedNativeAL"] != 1 or len(set(sync["arguments"])) != 2
            or sync["arguments"][channel] != sink or sink not in runtime._reference_audio_sinks
            or calls[-1]["selector"] != 108 or calls[-1]["arguments"] != [3, 0, channel]
            or calls[-1]["returnedAL"] != sink or machine.read(top - size + 3) != sink
            or machine.read(machine.read(0x8f1) + channel) != source
            or tones[0]["returnedNativeAL"] == tones[1]["returnedNativeAL"]):
        raise ValueError("tone StreamConnect requires the matching synchronised channel and live endpoints")
    tone = tones[channel]
    endpoint, cpu = tone["nativeEndpoint"], runtime.cpu
    if (not source or tone["returnedNativeAL"] != source or tone["guestTonePointer"] != TONE
            or runtime.live_pool_allocation_words(endpoint) < 14 or cpu.read(endpoint) != 0x2a6c
            or (cpu.read(endpoint + 2) >> 8) ^ 0x2ea1 != source
            or cpu.read(endpoint + 8) != tone["nativeParser"]):
        raise ValueError("tone StreamConnect requires the original ringtone Source and parser")
    return channel, source, sink, endpoint


def connect_stock_ringtone(machine):
    """Invoke for guest 75 at 3cfe9; only the shared dispatcher projects AL/clears AH."""
    channel, source, sink, endpoint = _route(machine)
    runtime, cpu = machine.native_controller, machine.native_controller.cpu
    if (runtime.data.read(0x52a9), runtime.data.read(0x52aa)) != (0x0301, 0xd234):
        raise ValueError("SDK19.9 StreamConnect entry mismatch")
    start, old_head = cpu.steps, cpu.read(0xe2e7)
    with ExitStack() as scope:
        scope.enter_context(_tone_rom(runtime))
        if channel == 1 and runtime.first_stream_connect_enabled:
            scope.enter_context(_stereo_controls(cpu))
        runtime._call(ENTRY, source, ah=sink, max_steps=50000)
    handle = cpu.reg["AL"]
    transform = output = None
    if handle:
        # The list now starts with output transform -> input transform -> old head.
        output = cpu.read(0xe2e7)
        runtime.live_pool_allocation_words(output)
        transform = cpu.read(output + 3)
        runtime.live_pool_allocation_words(transform)
        speaker = cpu.read(output + 1)
        runtime.live_pool_allocation_words(speaker)
        if (cpu.read(transform) != endpoint or cpu.read(transform + 1) != cpu.read(output)
                or cpu.read(transform + 3) != old_head or cpu.read(transform + 4) != output
                or (cpu.read(transform + 2) >> 8) ^ 0x1c1e != handle
                or cpu.read(speaker) != 0x048e or cpu.read(speaker + 1) != 0x300 + channel
                or (cpu.read(speaker + 2) >> 8) ^ 0xba5e != sink):
            raise ValueError("original tone transform did not link its own Source and speaker")
    result = {"selector": 75, "nativeEntryWord": ENTRY, "arguments": [source, sink], "channel": channel,
        "returnedNativeAL": handle, "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
        "stockRingtoneConnection": True, "nativeTransform": transform, "nativeOutputTransform": output,
        "physicalAudioOutput": False, "installedV147ROMVerified": False}
    runtime.reference_stream_setup_calls.append(result)
    return deepcopy(result)
