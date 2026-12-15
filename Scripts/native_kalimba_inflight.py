"""One stock CVSD KalimbaLoad with host-scheduled, captured DSP inputs.

No HLE installation, hardware IRQ, concurrent DSP execution or guest return
injection. A failed dispatch is not retryable on the partially advanced CPU.
"""

from hashlib import sha256

from kalsim_ready_capture import validate_ready_boundary_capture
from native_dsp_ready_dispatch import _preflight
from probe_kalsim_boot_store import BINARY_SHA, record_digest
from probe_native_dm import RETURN_FIXTURE


ENTRY, STATUS_READ = 0x4f4ee, 0x27c49
OUTER_DIGEST = "0befe1ff66a641fe13ed866f90ec42dde6396d365ee6ff9859158ece4d8652fa"


def captured_inputs(outer, nested):
    if type(outer) is not dict or record_digest(outer) != OUTER_DIGEST:
        raise ValueError("not the pinned outer Kalsim boot store")
    validate_ready_boundary_capture(nested)
    if record_digest(nested) != outer["nestedRecordSHA256"]:
        raise ValueError("nested events do not match the same stock capture")
    return tuple((e["id"], tuple(e["before"]["payload"])) for e in (
        {"id": outer["registerAfter"], "before": outer["before"]}, *nested["events"]))


def _stock_index(runtime, index):
    fs = runtime.filesystem_input
    if (type(index) is not int or index != 100 or fs is None
            or fs is not runtime.cpu.filesystem_input or runtime.vm_image_diagnostic is None
            or runtime.vm_image_diagnostic.dsp_file_index != index):
        raise ValueError("requires the original stock CVSD FileFind result")
    entry = fs.filesystem.entries[index - 1]
    if (entry.size != 46310 or sha256(fs.filesystem.image_bytes[
            entry.offset:entry.offset + entry.size]).hexdigest() != BINARY_SHA):
        raise ValueError("reference filesystem does not contain the captured KAP at that index")


def _state(cpu):
    return tuple(cpu.read(a) for a in (0xdd84, 0xdd85, 0xe820, 0xddbe))


def _last_kap_read(runtime, index, offset, value):
    fs = runtime.filesystem_input
    page, word = divmod(fs.resource_start + (fs.filesystem.entries[index - 1].offset + offset) // 2, 0x1000)
    return runtime.cpu.flash_reads[-1:] == [{"word": 0x22deb, "bank": 0x3000 + page * 2,
                                            "address": 0x4000 + word, "value": value}]


def _enter(cpu, pc, al, top):
    cpu.pc = pc
    for address, word in ((0xffe1, al), (0xffe4, top), (0xffe3, RETURN_FIXTURE & 0xffff),
                          (0xffe2, RETURN_FIXTURE >> 16)):
        cpu.write(address, word)


def _until(cpu, target, budget, trace):
    for _ in range(budget):
        if cpu.pc == target:
            return
        if cpu.pc == RETURN_FIXTURE:
            break
        pc = cpu.pc
        if pc in (ENTRY, 0x4f4ff, 0x27c6d, STATUS_READ):
            trace.append((pc, cpu.reg["AL"], cpu.read(0xddbe)))
        cpu.step()
    if cpu.pc != target:
        raise ValueError(f"native call stopped at {cpu.pc:#x}, expected {target:#x}")


def _deliver(runtime, event, forward, task20, call):
    cpu = runtime.cpu
    message, mailbox = event
    regs = cpu.dsp_control_registers
    if (regs.words.get(0xfb06) != 7 or any(cpu.read(a) for a in
            (0xe162, 0xe83a, 0xe83b, 0xe83c, 0xe8b2, 0xe8b3, 0xe8b4))):
        raise ValueError("candidate IRQ needs idle queues and original pending status")
    regs.words[0xfae0] = message
    for i, value in enumerate(mailbox):
        cpu.write(0xde6a + i, value)
    start = len(regs.reads)
    call(0x11090, 0)
    node = cpu.read(0xe83a)
    if (not node or node != cpu.read(0xe83b) or cpu.read(0xe83c) != 1
            or cpu.read(node + 1) != message or cpu.read(node + 4) != 20
            or regs.reads[start:] != [(0xfb06, 0x11091, 7), (0xfae0, 0x11096, message)]):
        raise ValueError("original IRQ did not allocate the captured event")
    payload = cpu.read(node + 2)
    if (runtime.live_pool_allocation_words(payload) != 4
            or tuple(cpu.read(payload + i) for i in range(4)) != mailbox):
        raise ValueError("native payload does not match the captured allocation")
    call(0x140bf, 0)
    wake = cpu.read(0xe8b2)
    if (not wake or wake == node or cpu.read(0xe162) or cpu.read(0xe83a) != node
            or cpu.read(0xe83c) != 1 or cpu.read(0xe8b3)):
        raise ValueError("original poller did not wake the deferred dispatcher")
    cpu.write(0xe259, 19)
    call(forward, 0xe25a + 19)
    if (any(cpu.read(a) for a in (0xe8b2, 0xe83a, 0xe83b, 0xe83c))
            or cpu.read(0xe8b3) != node or cpu.read(node + 1) != message):
        raise ValueError("task 19 lost the original queue node")
    cpu.write(0xe259, 20)
    call(task20, 0xe25a + 20)
    life = cpu.pool_lifetimes[node]
    data_life = cpu.pool_lifetimes[payload]
    if (cpu.read(0xe8b3) or cpu.read(0xe8b4) or life["freedStep"] is None
            or life["freedStep"] <= life["allocatedStep"] or data_life["freedStep"] is None
            or data_life["freedStep"] <= data_life["allocatedStep"]):
        raise ValueError("task 20 did not release the original node and mailbox allocation")
    return {"id": message, "mailbox": mailbox, "node": node, "payload": payload,
            "allocatedStep": life["allocatedStep"], "freedStep": life["freedStep"],
            "loaderState": _state(cpu)}


def dispatch_at_status_read(runtime, file_index, outer, nested):
    """Deliver once at the unexecuted original status read, leaving its PC/AL intact."""
    events = captured_inputs(outer, nested)
    _stock_index(runtime, file_index)
    cpu = runtime.cpu
    forward, route = _preflight(runtime)
    top = runtime._call_stack_top
    y = top - 6
    links = (0xf4fe, 4, 0xf4ff, file_index, RETURN_FIXTURE & 0xffff, RETURN_FIXTURE >> 16)
    frames = [(top, 4), (top - 4, 2)]
    entries = [ENTRY, 0x31a54]
    if (cpu.pc != STATUS_READ or cpu.reg["Y"] != y or cpu.reg["AL"] != 1 or cpu._fault or cpu._executing
            or cpu.frame_stack != frames or cpu.frame_entry_words != entries
            or (cpu.reg["XH"], cpu.reg["X"]) != (3, 0x1a58)
            or tuple(cpu.read(a) for a in range(y, top)) != links
            or _state(cpu) != (2, 0, 1, 0) or cpu.banked_registers is not None
            or cpu.vm_program_memory is not None or cpu.dsp_control_registers is None
            or not _last_kap_read(runtime, file_index, 0xa8e6, 0x0800)):
        raise ValueError("requires the live original KalimbaLoad status-read frame")
    saved_regs, saved_flags = cpu.reg.copy(), cpu.flags.copy()
    saved_unknown = (cpu._unknown_registers.copy(), cpu._unknown_flags.copy())
    saved_scratch, saved_control = cpu.scratch.copy(), cpu.flag_control
    owner = cpu.read(0xe259)
    bounds = (cpu.stack_lower_bound, cpu.stack_upper_bound)
    trace, rows = [], []

    def call(entry, al):
        # Descending frames start below the suspended Y. The caller's two
        # frames stay on the model's real frame stack throughout dispatch.
        _enter(cpu, entry, al, y)
        _until(cpu, RETURN_FIXTURE, 50000, trace)
        if (cpu.reg["Y"] != y or cpu.frame_stack != frames or cpu.frame_entry_words != entries
                or tuple(cpu.read(a) for a in range(y, top)) != links):
            raise ValueError("dispatch changed suspended frame ownership or return links")

    try:
        cpu.stack_lower_bound = max(bounds[0], runtime._call_stack_start)
        cpu.stack_upper_bound = y
        for event in events:
            rows.append(_deliver(runtime, event, (forward[0] << 16) | forward[1],
                                 route["candidateCallbackEntryWord"], call))
            cpu.write(0xe259, owner)
    finally:
        cpu.stack_lower_bound, cpu.stack_upper_bound = bounds
    # No RAM rollback: allocator, queues, callbacks and status retain only their
    # actual native effects. Restore the suspended architectural context only.
    cpu.reg.update(saved_regs)
    cpu.flags.update(saved_flags)
    cpu._unknown_registers, cpu._unknown_flags = saved_unknown
    cpu.scratch, cpu.flag_control, cpu.pc = saved_scratch, saved_control, STATUS_READ
    if ([r["loaderState"] for r in rows] != [(1, 0, 0, 0), (1, 0, 0, 0), (1, 0, 0, 1)]
            or not _last_kap_read(runtime, file_index, 0xb4e4, 0)
            or [(pc, al) for pc, al, _ in trace] != [(0x4f4ff, 5), (0x4f4ff, 1), (0x27c6d, 1)]):
        raise ValueError("unexpected original completion callbacks or status write")
    return rows


def run_captured_kalimba_load(runtime, file_index, outer, nested):
    """Call once from the isolated native service ABI; return measured AL, not a VM reply."""
    captured_inputs(outer, nested)
    _stock_index(runtime, file_index)
    _preflight(runtime)
    cpu = runtime.cpu
    if (runtime.reference_dsp_load_attempted or cpu._fault or cpu._executing or cpu.frame_stack
            or cpu.frame_entry_words or cpu.banked_registers is not None or cpu.vm_program_memory is not None
            or cpu.pc != RETURN_FIXTURE or cpu.dsp_control_registers is None or _state(cpu) != (1, 0, 0, 0)):
        raise ValueError("requires the first original native load on an idle service context")
    runtime.reference_dsp_load_attempted = True
    trace = []
    _enter(cpu, ENTRY, file_index, runtime._call_stack_top)
    _until(cpu, STATUS_READ, 100000, trace)
    if [(pc, al) for pc, al, _ in trace] != [(ENTRY, file_index), (0x4f4ff, 3)]:
        raise ValueError("first original load did not stop after its initial callback")
    events = dispatch_at_status_read(runtime, file_index, outer, nested)
    _until(cpu, RETURN_FIXTURE, 32, trace)
    if ([(pc, al) for pc, al, _ in trace] != [(ENTRY, file_index), (0x4f4ff, 3), (STATUS_READ, 1)]
            or cpu.frame_stack or cpu.frame_entry_words or cpu.reg["Y"] != runtime._call_stack_top):
        raise ValueError("original wrapper did not return through the same status-read frame")
    runtime.reference_dsp_captured_load_success = cpu.reg["AL"] == 1
    return {"nativeEntryWord": ENTRY, "returnedNativeAL": cpu.reg["AL"], "originalFunctionReturned": True,
            "statusReadWord": STATUS_READ, "statusAtRead": trace[-1][2], "events": events,
            "hostScheduledInterleave": True, "hardwareIRQDelivered": False,
            "liveDSPCoupled": False, "installedV147ROMVerified": False}
