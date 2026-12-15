"""Execute pinned stock MCU instructions from its OTA vector, stopping on unknown hardware.

No function is replaced and no screen is invented. This is an execution harness,
not a complete UV-Pro board emulator or evidence that the radio boots.
"""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys
import time

IMAGE_SHA256 = "088004bfd0494d405354ed8a4ce31ed6349f52d48dd71906a0e7b40d55cbba00"
IMAGE_BYTES = 114900
FLASH_BASE = 0x08002800
RAM_BASE = 0x20000000
RAM_BYTES = 0x5000  # Harness policy from vector/static span, not verified chip capacity.
MAX_INSTRUCTIONS = 2_000_000
MAX_TIMEOUT_US = 10_000_000


def validate_image(image):
    if type(image) is not bytes or len(image) != IMAGE_BYTES or hashlib.sha256(image).hexdigest() != IMAGE_SHA256:
        raise ValueError("requires the pinned normalized v147 MCU image")
    stack = int.from_bytes(image[:4], "little")
    entry = int.from_bytes(image[4:8], "little")
    if stack != 0x20004F90 or entry != 0x08002EB5:
        raise ValueError("unexpected stock OTA application vector")
    return stack, entry


def execute(image, *, profile="strict", svc_frame=False, clock_ready=False,
            max_instructions=200_000, timeout_us=3_000_000):
    stack, entry = validate_image(image)
    if type(max_instructions) is not int or not 1 <= max_instructions <= MAX_INSTRUCTIONS:
        raise ValueError("instruction budget must be 1..2000000")
    if type(timeout_us) is not int or not 1 <= timeout_us <= MAX_TIMEOUT_US:
        raise ValueError("timeout must be 1..10000000 microseconds")
    if profile not in {"strict", "startup-registers", "hal-registers"}:
        raise ValueError("unknown peripheral profile")
    if type(svc_frame) is not bool or type(clock_ready) is not bool:
        raise ValueError("exception/clock model flags must be booleans")
    if (svc_frame or clock_ready) and profile != "hal-registers":
        raise ValueError("exception/clock models require hal-registers")
    if clock_ready and not svc_frame:
        raise ValueError("clock-ready requires the explicit basic SVC frame model")
    from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                         UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
                         UC_MEM_READ,
                         UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
                         UC_MEM_READ_PROT, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT)
    from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_R0,
        UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12,
        UC_ARM_REG_LR, UC_ARM_REG_XPSR, UC_ARM_REG_CONTROL,
        UC_ARM_REG_PRIMASK, UC_ARM_REG_BASEPRI)

    machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    mapped_start = FLASH_BASE & ~0xFFF
    mapped_size = ((FLASH_BASE + len(image) + 0xFFF) & ~0xFFF) - mapped_start
    machine.mem_map(mapped_start, mapped_size, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_write(FLASH_BASE, image)
    machine.mem_map(RAM_BASE, RAM_BYTES, UC_PROT_READ | UC_PROT_WRITE)
    machine.reg_write(UC_ARM_REG_SP, stack)
    machine.reg_write(UC_ARM_REG_XPSR, 1 << 24)
    for register in (UC_ARM_REG_CONTROL, UC_ARM_REG_PRIMASK, UC_ARM_REG_BASEPRI):
        machine.reg_write(register, 0)
    recent = deque(maxlen=64)
    visited = set()
    reached = []
    milestones = {0x08002EB4: "OTA_Reset_Handler", 0x0800BC5C: "Startup_InitTarget",
                  0x080028EC: "Runtime_Entry", 0x080039F0: "Scatter_Loader",
                  0x08014F9C: "MCU_Application", 0x08018840: "GUI_Thread",
                  0x080132F0: "Drawing_Dispatcher", 0x08006FC4: "GUI_Bitmap",
                  0x08002E20: "SVC_Handler", 0x08017C54: "RTX_Tick_Getter"}
    count = 0
    stop = None
    # Base SystemInit register fixtures. Further HAL/clock behavior is opt-in;
    # it never replaces a firmware function or reports a completed boot.
    registers = {0x40021000: 0x83, 0x40021004: 0, 0x40021008: 0,
                 0xE000ED08: 0} if profile != "strict" else {}
    if profile == "hal-registers":
        registers.update({0x40021018: 0, 0x4002101C: 0, 0x40022000: 0,
                          0x40010004: 0, 0xE000ED0C: 0xFA050000,
                          0xE000E010: 0, 0xE000E014: 0, 0xE000E018: 0, 0xE000ED23: 0})
    write_only = {0x40021008, 0xE000ED08, 0xE000E010, 0xE000E014, 0xE000E018, 0xE000ED23}
    pll_alias = 0x42420060
    mmio = []
    action = None
    frame_sp = None
    svc_count = 0
    svc_returns = 0
    exception_events = []
    wait_hits = {}
    frame_registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                       UC_ARM_REG_R12, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_XPSR)
    invalid_kinds = {UC_MEM_READ_UNMAPPED: "unmapped-read", UC_MEM_WRITE_UNMAPPED: "unmapped-write",
                     UC_MEM_FETCH_UNMAPPED: "unmapped-fetch", UC_MEM_READ_PROT: "protected-read",
                     UC_MEM_WRITE_PROT: "protected-write", UC_MEM_FETCH_PROT: "protected-fetch"}

    def fail(reason, **details):
        nonlocal stop
        if stop is None:
            stop = {"reason": reason, "pc": f"0x{machine.reg_read(UC_ARM_REG_PC):08x}", **details}
        machine.emu_stop()

    def code(mu, address, size, _):
        nonlocal count
        if not FLASH_BASE <= address <= FLASH_BASE + len(image) - size:
            fail("instruction-outside-supplied-image", address=f"0x{address:08x}")
            return
        count += 1
        recent.append(f"0x{address:08x}")
        visited.add(address)
        if address in {0x080093DA, 0x080096A6, 0x080096F8, 0x08009204}:
            wait_hits[address] = wait_hits.get(address, 0) + 1
            if wait_hits[address] > 256:
                fail("clock-wait-without-timer-progress", address=f"0x{address:08x}")
                return
        if address in milestones and milestones[address] not in reached:
            reached.append(milestones[address])

    def invalid(mu, access, address, size, value, _):
        region = "unmodeled-address"
        if 0x40000000 <= address < 0x60000000 or 0xE0000000 <= address < 0xE0100000:
            region = "unmodeled-MMIO"
        elif 0x08000000 <= address < FLASH_BASE:
            region = "missing-lower-MCU-flash"
        fail(region, operation=invalid_kinds.get(access, "invalid-memory"), address=f"0x{address:08x}", bytes=size)
        return False

    def flash_access(mu, access, address, size, value, _):
        if not FLASH_BASE <= address <= FLASH_BASE + len(image) - size:
            fail("read-outside-supplied-image", address=f"0x{address:08x}", bytes=size)

    def register_access(mu, access, address, size, value, _):
        reading = access == UC_MEM_READ
        if address == pll_alias and clock_ready and not reading and size == 4 and value in (0, 1):
            registers[0x40021000] = (registers[0x40021000] & ~0x01000000) | value << 24
        elif address not in registers or size != (1 if address == 0xE000ED23 else 4):
            fail("unmodeled-MMIO", operation="read" if access == UC_MEM_READ else "write",
                 address=f"0x{address:08x}", bytes=size)
            return
        elif reading:
            if profile == "hal-registers" and address in write_only:
                fail("unsupported-register-read", address=f"0x{address:08x}", bytes=size)
                return
            if clock_ready:
                settle_clocks()
            value = registers[address]
            mu.mem_write(address, value.to_bytes(size, "little"))
        else:
            if profile == "hal-registers" and address == 0xE000ED0C:
                if value != 0x05FA0300:
                    fail("unsupported-AIRCR-write", value=f"0x{value:08x}")
                    return
                registers[address] = 0xFA050300
            elif profile == "hal-registers" and address == 0x40021008:
                if value != 0x009F0000:
                    fail("unsupported-RCC-CIR-write", value=f"0x{value:08x}")
                    return
                registers[address] = 0
            elif clock_ready and address == 0x40021000:
                registers[address] = (value & ~0x02020002) | (registers[address] & 0x02020002)
            elif clock_ready and address == 0x40021004:
                registers[address] = (value & ~0xC) | (registers[address] & 0xC)
            else:
                registers[address] = value & ((1 << (size * 8)) - 1)
        if len(mmio) < 128:
            mmio.append({"pc": f"0x{mu.reg_read(UC_ARM_REG_PC):08x}",
                         "operation": "read" if access == UC_MEM_READ else "write",
                         "address": f"0x{address:08x}", "value": f"0x{value:08x}"})

    def settle_clocks():
        cr = registers[0x40021000] & ~0x02020002
        if cr & 1:
            cr |= 2
        if cr & 0x10000:
            cr |= 0x20000
        source = 0x20000 if registers[0x40021004] & 0x10000 else 2
        if cr & 0x01000000 and cr & source:
            cr |= 0x02000000
        registers[0x40021000] = cr
        cfgr = registers[0x40021004]
        selected = cfgr & 3
        if selected < 3 and cr & (2, 0x20000, 0x02000000)[selected]:
            registers[0x40021004] = (cfgr & ~0xC) | selected << 2

    def interrupt(mu, number, _):
        nonlocal action
        pc = mu.reg_read(UC_ARM_REG_PC)
        if (svc_frame and frame_sp is not None and number == 8 and pc == 0xFFFFFFF8
                and mu.reg_read(UC_ARM_REG_LR) == 0xFFFFFFF9
                and mu.reg_read(UC_ARM_REG_SP) == frame_sp):
            action = "unstack"
            mu.emu_stop()
        elif (number == 2 and FLASH_BASE + 2 <= pc <= FLASH_BASE + len(image)
              and bytes(mu.mem_read(pc - 2, 2)) == b"\x00\xdf"):
            if svc_frame:
                action = "stack"
                mu.emu_stop()
            else:
                fail("SVC-exception-model-required", address=f"0x{pc - 2:08x}", vector="0x08002e21")
        else:
            fail("unsupported-CPU-exception", exception=number)

    machine.hook_add(UC_HOOK_CODE, code)
    machine.hook_add(UC_HOOK_INTR, interrupt)
    machine.hook_add(UC_HOOK_MEM_INVALID, invalid)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, flash_access,
                     begin=mapped_start, end=mapped_start + mapped_size - 1)
    register_addresses = list(registers) + ([pll_alias] if clock_ready else [])
    for page in sorted({address & ~0xFFF for address in register_addresses}):
        machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, register_access, begin=page, end=page + 0xFFF)
    error = None
    pc = entry
    deadline = time.monotonic() + timeout_us / 1_000_000
    while stop is None and count < max_instructions and time.monotonic() < deadline:
        action = None
        try:
            remaining_us = max(1, int((deadline - time.monotonic()) * 1_000_000))
            machine.emu_start(pc | 1, 0, timeout=remaining_us, count=max_instructions - count)
        except UcError as caught:
            error = str(caught)
            break
        if stop is not None:
            break
        if action == "stack":
            frame = [machine.reg_read(register) for register in frame_registers]
            old_sp = machine.reg_read(UC_ARM_REG_SP)
            if (frame_sp is not None or old_sp & 7 or frame[7] & 0x1FF
                    or machine.reg_read(UC_ARM_REG_CONTROL) & 3
                    or not RAM_BASE + 32 <= old_sp <= RAM_BASE + RAM_BYTES):
                fail("unsupported-SVC-frame-mode-or-alignment")
                break
            frame_sp = old_sp - 32
            machine.mem_write(frame_sp, struct.pack("<8I", *frame))
            machine.reg_write(UC_ARM_REG_SP, frame_sp)
            machine.reg_write(UC_ARM_REG_XPSR, (frame[7] & ~0x1FF) | 11)
            machine.reg_write(UC_ARM_REG_LR, 0xFFFFFFF9)
            vector_base = registers.get(0xE000ED08)
            if vector_base != FLASH_BASE:
                fail("unsupported-SVC-vector-base")
                break
            pc = int.from_bytes(machine.mem_read(vector_base + 44, 4), "little")
            if pc != 0x08002E21:
                fail("unexpected-SVC-vector")
                break
            svc_count += 1
            if len(exception_events) < 64:
                exception_events.append({"entry": f"0x{pc:08x}", "resume": f"0x{frame[6]:08x}"})
        elif action == "unstack":
            frame = struct.unpack("<8I", machine.mem_read(frame_sp, 32))
            if (frame[7] & 0x1FF or not frame[7] & (1 << 24)
                    or not FLASH_BASE <= frame[6] < FLASH_BASE + len(image)):
                fail("unsupported-SVC-return-frame")
                break
            for register, value in zip(frame_registers, frame):
                machine.reg_write(register, value)
            machine.reg_write(UC_ARM_REG_SP, frame_sp + 32)
            frame_sp = None
            svc_returns += 1
            pc = frame[6]
        else:
            break
    if stop is None:
        stop = {"reason": "instruction-budget" if count >= max_instructions else "timeout-or-CPU-stop",
                "pc": f"0x{machine.reg_read(UC_ARM_REG_PC):08x}"}
    return {"schema": 1, "kind": "STOCK_MCU_RESET_EXECUTION_NOT_FULL_RADIO_EMULATION",
            "imageSHA256": IMAGE_SHA256, "entry": f"0x{entry:08x}", "initialSP": f"0x{stack:08x}",
            "profile": profile, "hardwareAccess": False,
            "firmwareModified": False, "mockedFunctions": [], "inventedUI": False,
            "lowerMCUFlashAvailable": False, "bluetoothVMExecuted": False, "dspExecuted": False,
            "nativeBootObserved": False, "screenProduced": False,
            "instructionsAttempted": count, "uniqueInstructionAddresses": len(visited),
            "reached": reached, "stop": stop, "unicornError": error,
            "recentPCs": list(recent),
            "modeledMMIO": mmio,
            "basicSVCFrameModel": svc_frame, "stockSVCEntries": svc_count, "stockSVCReturns": svc_returns,
            "exceptionEvents": exception_events,
            "clockSuccessAssumption": "immediate-source-dependent-ready-and-switch" if clock_ready else "none",
            "registerModel": {f"0x{address:08x}": f"0x{value:08x}" for address, value in registers.items()},
            "limits": ["Entry is the OTA application vector, not the absent chip bootloader.",
                       "RAM begins zeroed as emulator policy, not captured physical reset state.",
                       "RAM span and CPU selection are harness assumptions, not confirmed chip identity.",
                       "Unknown hardware/ROM access stops execution; no function or boot success is fabricated.",
                       "Optional clock-ready explicitly assumes success, with no physical oscillator timing or fault model.",
                       "Optional SVC frame supports aligned privileged thread MSP basic frames only; no NVIC, timer delivery or scheduler model.",
                       "A stopped instruction trace is not a boot or a rendered firmware screen."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("new_report", type=Path)
    parser.add_argument("--max-instructions", type=int, default=200_000)
    parser.add_argument("--profile", choices=["strict", "startup-registers", "hal-registers"], default="strict")
    parser.add_argument("--basic-svc-frame", action="store_true")
    parser.add_argument("--clock-ready", action="store_true", help="explicitly assume immediate successful clocks; not physical timing")
    args = parser.parse_args()
    if args.new_report.exists():
        parser.error("report must be new")
    if not stat.S_ISREG(args.image.stat().st_mode) or args.image.stat().st_size != IMAGE_BYTES:
        parser.error("requires a regular pinned MCU image file")
    with args.image.open("rb") as source:
        image = source.read(IMAGE_BYTES + 1)
    result = execute(image, profile=args.profile, svc_frame=args.basic_svc_frame,
                     clock_ready=args.clock_ready, max_instructions=args.max_instructions)
    with args.new_report.open("x", encoding="ascii") as target:
        json.dump(result, target, indent=2)
        target.write("\n")
    print(json.dumps({key: value for key, value in result.items() if key not in {"recentPCs", "limits", "modeledMMIO", "exceptionEvents", "registerModel"}}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ImportError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2)
