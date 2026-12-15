"""Opt-in backing for a stock TaskData read during captured KalimbaLoad."""

from contextlib import contextmanager

from native_vm_image_diagnostic import NativeVMImageDiagnostic
from native_xap_execution import NativeExecutionError


TASK = 0xb966
_VALIDATOR = (0x4f4ee, 0x31a54, 0x10dcd, 0x1bc92, 0x1b9c2, 0x1b96b,
              0x1553f, 0x15529, 0x15492, 0x152d2)
_SITES = (
    (0x27b2d, (0x27b2c,)),
    (0x27b0d, (0x27b2c, 0x27b12, 0x27aff)),
    (0x153e0, ()),
    (0x153e2, ()),
    (0x2618c, (0x26172,)),
)


class _TaskBacking:
    def __init__(self, runtime, guest):
        self.native, self.guest, self.cpu = runtime, guest, runtime.cpu
        self.original_read = self.cpu.read
        self.image = runtime.vm_image_diagnostic
        self.accesses = []
        if (type(self.image) is not NativeVMImageDiagnostic
                or runtime.guest_clock_diagnostic is None
                or runtime.guest_clock_diagnostic["machine"] is not guest
                or guest.native_controller is not runtime or self.image.dsp_file_index != 100
                or self.cpu._fault is not None or self.cpu.frame_stack or self.cpu.vm_image_view is not None
                or runtime.reference_dsp_load_attempted or self.original_read(0xe2cf) != TASK
                or (guest.read(TASK), guest.read(TASK + 1)) != (2, 0x369b)):
            raise ValueError("Kalimba task backing requires the pinned stock load, guest and original registration")

    def _begin(self):
        cpu, guest, read = self.cpu, self.guest, self.original_read
        y = cpu.reg["Y"] + 2  # 0x27b2c has a two-word frame below 0x152d2.
        if (guest.pc != 0x289 or guest.reg["X"] != 136 or not self.native.reference_dsp_load_attempted
                or read(0xe2cf) != TASK or read(0xe188) & 8 or read(0xddcd)
                or any(read(a) for a in (0xe841, 0xe842, 0xe843, 0xe846, 0xe847))
                or (read(y + 15), read(y + 16), read(y + 22), read(y + 23)) != (TASK, 0, 0xe18d, 1)):
            return False
        envelope = read(0xe2ca)
        if not envelope or tuple(read(envelope + n) for n in range(3)) != (0, TASK, 0x8024):
            return False
        payload = read(envelope + 3)
        return (self.native.live_pool_allocation_words(envelope) >= 7
                and self.native.live_pool_allocation_words(payload) >= 5
                and tuple(read(payload + n) for n in range(5)) == (0x1000, 3, 0x27aa, 0x49fd, 0x234))

    def read(self, address):
        cpu = self.cpu
        if not cpu._executing or tuple(cpu.frame_entry_words[:len(_VALIDATOR)]) != _VALIDATOR:
            return self.original_read(address)
        site = (cpu.pc, tuple(cpu.frame_entry_words[len(_VALIDATOR):]))
        if site not in _SITES:
            return self.original_read(address)
        index = _SITES.index(site)
        base = self.image.constant_flash_base
        offset = base + TASK
        addresses = (0xe841, 0x4007, 0xe847, 0xe846, 0x4000 + offset % 0x1000)
        if (address != addresses[index] or (index and not self.accesses)
                or (index == 0 and not self._begin())):
            return self.original_read(address)
        if index != len(self.accesses):
            raise NativeExecutionError("out-of-sequence-kalimba-task-backing", address)
        if index in (1, 4):
            expected_bank = 0x2000 if index == 1 else 0x2000 + 2 * (offset // 0x1000)
            if cpu.flash_bank != expected_bank or (index == 4 and
                    (cpu.reg["AL"], cpu.reg["X"], cpu.reg["AH"]) != (1, address, 0xe18d)):
                raise NativeExecutionError("unexpected-kalimba-task-backing-window", address)
            value = self.image.read_word(cpu.flash_bank, address)
        else:
            value = {0: 1, 2: base & 0xffff, 3: base >> 16}[index]
        self.accesses.append((cpu.pc, address, value))
        return value


@contextmanager
def captured_kalimba_task_backing(runtime, guest):
    """Expose only the original recipient validator's pinned image inputs."""
    if isinstance(getattr(runtime.cpu.read, "__self__", None), _TaskBacking):
        raise ValueError("Kalimba task backing is already active")
    backing = _TaskBacking(runtime, guest)
    cpu = backing.cpu
    previous = vars(cpu).get("read")
    cpu.read = backing.read
    try:
        yield backing
    finally:
        if previous is None:
            del cpu.read
        else:
            cpu.read = previous
