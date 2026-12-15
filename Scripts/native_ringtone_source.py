"""Original SDK19.9 StreamRingtoneSource on the stock v147 reset tone only."""
from native_xap_execution import NativeExecutionError
from vm_isa_model import UnsupportedInstruction


ENTRY = 0x4f2c3
TONE = 0x89af
LINKED_WORDS = (0x9190, 0xa0ff, 0xb000, 0x1c04, 0x3fa0, 0x1f84,
                0x3fa0, 0x2204, 0x3fa0, 0x2404, 0x3f90, 0x8000)
READER_FRAMES = (ENTRY, 0x6dad0, 0x72080, 0x71faf, 0x4a36a, 0x27aff)


class _LinkedToneWindow:
    """Borrow this constant at the reference profile's zero VM image base."""
    def __init__(self, cpu, words):
        self.cpu, self.words, self.reads = cpu, words, []

    def handles_bank(self, bank):
        return bank == 0x2010 or self.cpu.pc == 0x27b0d

    def read_word(self, bank, address):
        cpu = self.cpu
        # 27aff selected bank 2000 + 2 * page, with the page at 4000..4fff.
        guest_word = (TONE & 0xf000) + address - 0x4000
        if (bank != 0x2010 or not cpu._executing or cpu.pc != 0x27b0d
                or tuple(cpu.frame_entry_words) != READER_FRAMES
                or cpu.scratch.get(0xfff9) != guest_word
                or not TONE <= guest_word < TONE + len(self.words)
                or len(self.reads) >= len(self.words)):
            raise NativeExecutionError("outside-linked-ringtone-reader", address)
        self.reads.append(guest_word)
        return self.words[guest_word - TONE]


def open_stock_ringtone(machine):
    if (machine.frame_entry_words[-2:] != [0x3289d, 0x142]
            or (machine.reg["AL"], machine.reg["AH"]) != (TONE, 8000)):
        raise UnsupportedInstruction("StreamRingtoneSource requires the stock reset caller and tone")
    top, _ = machine.frame_stack[-1]
    if (machine.read(top - 1), machine.read(top - 2)) != (3, 0x28a1):
        raise UnsupportedInstruction("StreamRingtoneSource requires the original guest return site")
    return _open_linked_stock_score(machine)


def _open_linked_stock_score(machine):
    """Original constructor for the pinned score; the caller owns guest-site checks."""
    runtime = machine.native_controller
    cpu = runtime.cpu
    if (machine.reg["AL"] != TONE or runtime.vm_image_diagnostic is None
            or runtime.guest_clock_diagnostic is None
            or runtime.guest_clock_diagnostic["machine"] is not machine
            or cpu.vm_image_view is not None or cpu._fault is not None or cpu.frame_stack
            or (cpu.read(0xe846), cpu.read(0xe847)) != (0, 0)
            or not machine.rom_start <= TONE < TONE + len(LINKED_WORDS) <= machine.rom_end
            or (runtime.data.read(0x52e7), runtime.data.read(0x52e8)) != (0x0104, 0xf2c3)):
        raise ValueError("ringtone requires the pinned guest image and SDK19.9 class-1 entry")
    words = tuple(machine.read(TONE + i) for i in range(len(LINKED_WORDS)))
    if words != LINKED_WORDS:
        raise ValueError("changed linked stock ringtone")

    view = _LinkedToneWindow(cpu, words)
    start = cpu.steps
    cpu.vm_image_view = view
    try:
        # Class 1 takes the pointer in AL. 6dae0 loads 8000 itself; the
        # observed incoming AH is not a host-supplied sample rate.
        runtime._call(ENTRY, TONE, ah=machine.reg["AH"], max_steps=20000)
    finally:
        cpu.vm_image_view = None

    handle, endpoint, parser = cpu.reg["AL"], None, None
    if handle:
        # The constructor links its new endpoint at E280; the ROM encoder
        # takes the source ID from its flags. Do not use either to invent AL.
        endpoint = cpu.read(0xe280)
        if runtime.live_pool_allocation_words(endpoint) < 14 or cpu.read(endpoint) != 0x2a6c:
            raise ValueError("native ringtone Source is not a live ringtone endpoint")
        parser = cpu.read(endpoint + 8)
        if (runtime.live_pool_allocation_words(parser) < 12
                or handle != ((cpu.read(endpoint + 2) >> 8) ^ 0x2ea1)
                or cpu.read(endpoint + 10) != 8000
                or view.reads != list(range(TONE, TONE + 4))
                or cpu.read(parser + 9) != TONE - 0x3400 + 4):
            raise ValueError("native ringtone Source lacks the linked first note or its encoded handle")
    return {"nativeEntryWord": ENTRY, "returnedNativeAL": handle, "nativeInstructions": cpu.steps - start,
        "originalFunctionReturned": True, "guestTonePointer": TONE, "linkedToneReads": tuple(view.reads),
        "nativeEndpoint": endpoint, "nativeParser": parser,
        "audioSamplesExchanged": False, "physicalAudioModeled": False, "installedV147ROMVerified": False}
