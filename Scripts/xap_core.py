"""Optional Rust execution slices for the frozen assisted guest only."""
from array import array
import ctypes as c
from pathlib import Path
from struct import Struct
import sys


LIBRARY = Path(__file__).resolve().parents[1] / ".local" / (
    "xap_core.dylib" if sys.platform == "darwin" else "xap_core.so")
_REGISTERS = ("AH", "AL", "XH", "X", "Y")
# Native alignment must match the Rust repr(C) state and ring entries.
_HEADER = Struct("@I5HHIIIIHHIII")
_ENTRY = Struct("@I5HI")
_FRAME = Struct("@IHH")
_CAPACITY = 64
_FRAMES_OFFSET = _HEADER.size + _CAPACITY * _ENTRY.size
_HEAP_OFFSET = _FRAMES_OFFSET + 1024 * _FRAME.size
_STATE_BYTES = _HEAP_OFFSET + 0x3000


class _InitializedWords:
    """The set operations used by the HLE, backed by one shared byte per word."""

    def __init__(self, addresses):
        self.bits = bytearray(65536)
        self.update(addresses)

    def __contains__(self, address):
        return 0 <= address < 65536 and bool(self.bits[address])

    def __iter__(self):
        return (address for address, bit in enumerate(self.bits) if bit)

    def add(self, address):
        self.bits[address] = 1

    def update(self, addresses):
        for address in addresses:
            self.bits[address] = 1

    def difference_update(self, addresses):
        for address in addresses:
            self.bits[address] = 0


class _ExecutionTail:
    """Share one chronological ring, including Python services and failed steps."""

    def __init__(self, state):
        self.state = state
        self.cursor = 0

    def record(self, pc, r, steps):
        _ENTRY.pack_into(self.state, _HEADER.size + self.cursor % _CAPACITY * _ENTRY.size,
                         pc, r["AH"], r["AL"], r["XH"], r["X"], r["Y"], steps)
        self.cursor += 1

    def __iter__(self):
        for i in range(max(0, self.cursor - _CAPACITY), self.cursor):
            pc, *registers, step = _ENTRY.unpack_from(
                self.state, _HEADER.size + i % _CAPACITY * _ENTRY.size)
            yield {"word": pc, "guestStep": step,
                   "kind": "assisted-HLE-boundary" if pc == 0x289 else "guest-instruction",
                   "registers": dict(zip(_REGISTERS, registers))}


class XAPUnavailable(RuntimeError):
    """Raised before any guest state is shared with the native engine."""


def _load_runner():
    try:
        if LIBRARY.stat().st_mtime_ns < Path(__file__).with_suffix(".rs").stat().st_mtime_ns:
            raise XAPUnavailable("Stale Rust XAP engine. Rebuild with bash Scripts/build-xap.sh")
        # Hold the GIL while Rust borrows the mutable guest state.
        lib = c.PyDLL(str(LIBRARY))
        lib.xap_state_size.restype = c.c_uint32
        if lib.xap_state_size() != _STATE_BYTES:
            raise XAPUnavailable("XAP ABI mismatch. Rebuild with bash Scripts/build-xap.sh")
        run = lib.xap_run
    except (OSError, AttributeError) as error:
        raise XAPUnavailable("Build the Rust XAP engine with bash Scripts/build-xap.sh") from error
    run.argtypes = [c.c_void_p, c.c_void_p, c.c_uint32, c.c_void_p, c.c_void_p, c.c_uint32]
    run.restype = c.c_uint32
    return run


class RustXAP:
    def __init__(self, session):
        model = session.model
        if (model.words is not getattr(model, "_frozen_program", None)
                or len(model.memory) != 65536):
            raise ValueError("Rust XAP requires a frozen assisted session")
        self._run = _load_runner()
        self.state = (c.c_uint32 * (_STATE_BYTES // 4))()
        self._heap_owned = memoryview(self.state).cast("B")[_HEAP_OFFSET:]
        self._heap_stamp = None
        self.tail = _ExecutionTail(self.state)
        for row in session.execution_tail:
            self.tail.record(row["word"], row["registers"], row["guestStep"])
        self.words = model.words
        self.program = array("H", self.words)
        model.memory = array("H", model.memory)
        model.initialized_data = _InitializedWords(model.initialized_data)
        # Export buffers once. Python services and Rust see the same memory
        # without copying the entire address space at every service boundary.
        self._args = (self.state, (c.c_uint16 * len(self.words)).from_buffer(self.program),
                      len(self.words), (c.c_uint16 * 65536).from_buffer(model.memory),
                      (c.c_uint8 * 65536).from_buffer(model.initialized_data.bits))
        session.execution_tail = self.tail
        self.executed = 0
        self.depth = 0

    def _sync_heap(self, model):
        # Allocation serial increases on every allocation, including reuse.
        # Frees decrease the block count. SDP exports are append-only and
        # can quarantine an owner without changing the allocation itself.
        heap = model.heap
        sdp = getattr(model.native_controller, "sdp_startup", None)
        # The panel ADC input observes the guest's ready-bit store through
        # an instance write hook. Keep observed heap accesses on that bus.
        observed = "write" in vars(model) or "read" in vars(model)
        stamp = (heap, heap.allocation_serial, len(heap.blocks), observed, sdp,
                 len(sdp.exports) if sdp is not None else 0)
        if stamp == self._heap_stamp:
            return
        owned = self._heap_owned
        owned[:] = bytes(len(owned))
        if not observed:
            excluded = sdp.quarantined_owners(model) if sdp is not None else ()
            for pointer, count in heap.blocks.items():
                if pointer not in excluded:
                    start = pointer - 0x1000
                    owned[start:start + count] = b"\x01" * count
        self._heap_stamp = stamp

    def _sync_frames(self, model, unchanged, depth, operations):
        # Services inspect both lists and can pop a wrapper on assisted return.
        # Copy only the suffix that changed since the previous Python boundary.
        del model.frame_stack[unchanged:]
        del model.frame_entry_words[unchanged:]
        for i in range(unchanged, depth):
            entry, top, size = _FRAME.unpack_from(self.state, _FRAMES_OFFSET + i * _FRAME.size)
            model.frame_stack.append((top, size))
            model.frame_entry_words.append(entry)
        self.depth = depth
        model.frames_lowered += operations
        model.lowering_steps += 3 * operations

    def run(self, model, limit):
        if model.words is not self.words:
            raise RuntimeError("Rust XAP guest program changed during execution")
        self._sync_heap(model)
        r, f = model.reg, model.flags
        depth = len(model.frame_stack)
        if depth > self.depth:
            for i in range(self.depth, depth):
                _FRAME.pack_into(self.state, _FRAMES_OFFSET + i * _FRAME.size,
                                 model.frame_entry_words[i], *model.frame_stack[i])
        self.depth = depth
        # Python records the first 128 frame events in full.
        upper = model.stack_upper_bound if len(model.frame_events) >= 128 else 0
        flags = model.flag_control | f["Z"] | f["N"] << 1 | f["S"] << 2 | f["C"] << 3
        _HEADER.pack_into(self.state, 0, model.pc, r["AH"], r["AL"], r["XH"], r["X"], r["Y"],
                          flags, model.rom_start, model.rom_end, model.steps, self.tail.cursor,
                          model.stack_lower_bound, upper, depth, depth, 0)
        count = self._run(*self._args, limit)
        if count:
            (model.pc, r["AH"], r["AL"], r["XH"], r["X"], r["Y"], flags, _, _,
             model.steps, self.tail.cursor, _, _, depth, unchanged, operations) = _HEADER.unpack_from(self.state)
            if operations:
                self._sync_frames(model, unchanged, depth, operations)
            model.flag_control = flags & 0xf0
            f["Z"], f["N"], f["S"], f["C"] = bool(flags & 1), bool(flags & 2), bool(flags & 4), bool(flags & 8)
            model.previous_instruction = self.state[(_HEADER.size + (self.tail.cursor - 1) % _CAPACITY * _ENTRY.size) // 4]
            self.executed += count
        return count
