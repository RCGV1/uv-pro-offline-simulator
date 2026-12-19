"""Time physical taps and emit deterministic stock-firmware checkpoints as JSONL."""
import argparse
from array import array
from contextlib import closing
from hashlib import sha256
import json
import os
import sys
from time import monotonic

from emulate_native_boot import FLASH_BASE, IMAGE_BYTES, IMAGE_SHA256, RAM_BASE, RAM_BYTES
from stock_panel_session import IMAGE, StockPanelSession
from xap2_trace import VM_HASH, load_vm


def stock_checkpoint(live, png):
    """Compare the running programs with the pinned images, outside the timer."""
    vm, mcu = live.vm, live.mcu
    raw = IMAGE.read_bytes()
    if sha256(raw).hexdigest() != VM_HASH:
        raise ValueError("Expected the pinned v147 VM")
    words, _ = load_vm(raw)
    engine = live.session._xap
    if tuple(words) != vm.words or (engine is not None and engine.program != array("H", words)):
        raise ValueError("Running XAP program differs from the stock VM")
    constants = array("H", vm.memory[vm.rom_start:vm.rom_end])
    if sys.byteorder == "little":
        constants.byteswap()
    if constants.tobytes() != raw[48 + len(words) * 2:]:
        raise ValueError("VM constants differ from the stock VM")
    flash = mcu.mu.mem_read(FLASH_BASE, IMAGE_BYTES)
    if sha256(flash).hexdigest() != IMAGE_SHA256 or mcu.admission is not None:
        raise ValueError("Running display MCU flash differs from stock v147")
    if not vm.steps or not mcu.count or not mcu.board.panel_bytes or png != mcu.panel.png(logical=True):
        raise ValueError("Expected the executed MCU's live LCD output")
    return {
        "vmSHA256": VM_HASH, "mcuSHA256": IMAGE_SHA256,
        "guestUART": vm.uart.snapshot()["captureSHA256"],
        "mcuUART": sha256(bytes(mcu.board.tx[0x40004800])).hexdigest(),
        "panelBytes": mcu.board.panel_bytes, "pixelWrites": mcu.panel.pixel_writes,
        "exceptionEntries": mcu.exceptions.entries, "exceptionReturns": mcu.exceptions.returns,
        "coreCycles": mcu.core.cycles, "assistedReturns": vm.synthetic_returns,
    }


def vm_checkpoint(session):
    vm = session.model
    return {
        "pc": vm.pc, "previous": vm.previous_instruction, "steps": vm.steps,
        "registers": vm.reg, "flags": vm.flags_word(), "frames": vm.frame_stack,
        "entries": vm.frame_entry_words, "framesLowered": vm.frames_lowered,
        "loweringSteps": vm.lowering_steps, "tail": list(session.execution_tail),
        "memory": sha256(array("H", vm.memory)).hexdigest(),
        "initialized": sha256(array("H", sorted(vm.initialized_data))).hexdigest(),
    }


def controller_checkpoint(live):
    """Compare the native controller and the display MCU beyond visible output."""
    cpu, mcu = live.native.cpu, live.mcu
    pcs = array("I", cpu.instruction_words)
    if sys.byteorder != "little":
        pcs.byteswap()
    # Include addresses because the controller's RAM is sparse.
    ram = json.dumps(sorted(cpu.memory.items()), separators=(",", ":")).encode()
    return {
        "nativePC": cpu.pc, "nativeSteps": cpu.steps,
        "nativePCs": sha256(pcs).hexdigest(), "nativeRam": sha256(ram).hexdigest(),
        "registers": cpu.reg, "flags": cpu.flags, "flagControl": cpu.flag_control,
        "unknownRegisters": sorted(cpu._unknown_registers), "unknownFlags": sorted(cpu._unknown_flags),
        "frames": cpu.frame_stack, "entries": cpu.frame_entry_words,
        "mcuPC": mcu.mu.reg_read(mcu.r.UC_ARM_REG_PC), "mcuRecent": list(mcu.recent),
        "mcuRam": sha256(mcu.mu.mem_read(RAM_BASE, RAM_BYTES)).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--vm-state", action="store_true",
                        help="Include registers, frame state, instruction tail and guest memory hashes")
    parser.add_argument("--controller-state", action="store_true",
                        help="Include native controller execution history hash, registers and both RAM hashes")
    parser.add_argument("--verify-stock", action="store_true",
                        help="Verify the running VM, MCU flash and LCD, and record UART and execution counters")
    args = parser.parse_args()
    os.environ["UVPRO_PANEL_RF_PIO"] = "1"
    with closing(StockPanelSession("auto-none", native_le_connection=True,
                                  native_guest_entry_replay=True)) as session:
        keys = ("boot",) + ("menu", "down", "up", "back") * args.cycles
        for key in keys:
            started = monotonic()
            png = session.boot() if key == "boot" else session.press_raw(key)
            elapsed = monotonic() - started
            state = session.state()
            trace = [
                key, state, session._last_command, session._live.mcu.count,
                sha256(png).hexdigest(),
            ]
            if args.vm_state:
                guest = session._live.session
                trace.append(vm_checkpoint(guest))
                if guest._xap is not None:
                    print(f"Rust guest instructions so far: {guest._xap.executed:,}", file=sys.stderr)
            if args.verify_stock:
                trace.append(stock_checkpoint(session._live, png))
            if args.controller_state:
                trace.append(controller_checkpoint(session._live))
            print(json.dumps(trace, sort_keys=True), flush=True)
            print(f"{key:>4}  {elapsed:6.2f} s  {state['phase']}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
