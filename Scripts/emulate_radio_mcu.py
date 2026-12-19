"""Run UV-Pro MCU code with explicit Cortex-M/board device models.

No host GUI, firmware function replacement, artificial RTX tick write or hardware
access. Stock bytes are required by default; candidates need explicit admission.
Captured panel pixels, if any, originate only in emulated firmware GPIO writes.
"""
import argparse
from collections import Counter, deque
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

from emulate_native_boot import validate_image, FLASH_BASE, RAM_BASE, RAM_BYTES
from mcu_elapsed_timing import GuestElapsedTiming
from radio_mcu_devices import RadioMCUDevices

RAM_HASH = "8f5a4a1d2ef449492dc1273b82ccfe00490f47f21180eb62b641fd61b6a45c94"
RETURN = 0x10000000
MILESTONES = {0x08002EB4: "OTA_Reset_Handler", 0x08014F9C: "MCU_Application",
    0x080151F0: "Kernel_Initialize_Wrapper", 0x0801522C: "Kernel_Start_Wrapper",
    0x08015E4C: "Thread_New_Wrapper", 0x08002E20: "SVC_Handler",
    0x08002E8C: "PendSV_Handler", 0x08002E9C: "SysTick_Handler",
    0x08015C44: "RTX_Tick_Handler", 0x08018840: "GUI_Thread",
    0x08007830: "GUI_Initialize", 0x080132F0: "Drawing_Dispatcher",
    0x080166B4: "Link_Frame_Parser", 0x080170F8: "Link_Command_Dispatcher",
    0x08018894: "Native_UART_Callback", 0x08018AF8: "Native_RX_Collector",
    0x08012E2C: "Bitmap_Helper", 0x08006FC4: "GUI_Bitmap",
    0x0800EA24: "Vendor_Bitmap_Rasterizer", 0x0800E228: "Vendor_1BPP_Row"}


def read_regular(path, maximum):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("input must be a bounded offline regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("input must remain a bounded regular file")
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("input exceeds policy")
    return data


# The demonstrated v147 application change is limited to the MADCTL table.
DISPLAY_PALETTE_ADDRESS = 0x08010DA1
DISPLAY_PALETTE_BGR = 0x68


class RadioMCURunner:
    """Execute stock bytes, or an explicitly admitted offline candidate.

    Candidate baseline and manifest_json inputs are immutable bytes, not paths.
    Admission does not verify runtime compatibility or recovered stock ABI use.
    """

    LIVE_RESUMABLE_STOPS = frozenset(("instruction-budget", "timing-budget"))

    def __init__(self, image, *, initial_ram=None, mode="reset", cycles_per_instruction=16,
                 instruction_limit=8_000_000, seconds=60, stop_at_ready=True,
                 uart_replay_json=None, uart_rx_cycles_per_byte=6000, live_uart=False,
                 baseline=None, manifest_json=None, experimental_code=False):
        self.admission = None
        if baseline is None and manifest_json is None and experimental_code is False:
            stack, entry = validate_image(image)
        else:
            from firmware_candidate import admit_image
            self.admission = admit_image(image, "mcu", baseline=baseline,
                manifest_json=manifest_json, experimental_code=experimental_code)
            image = self.admission.image
            # Admission preserves all core vectors; never validate a candidate
            # by weakening the stock-only loader's hash check.
            stack = int.from_bytes(image[:4], "little")
            entry = int.from_bytes(image[4:8], "little")
        if mode not in ("reset", "gui"):
            raise ValueError("mode must be reset or gui")
        if type(cycles_per_instruction) is not int or not 1 <= cycles_per_instruction <= 256:
            raise ValueError("cycles per instruction must be 1..256 (an abstract timebase)")
        maximum_instructions = 100_000_000 if live_uart is True else 50_000_000
        if type(instruction_limit) is not int or not 1 <= instruction_limit <= maximum_instructions:
            raise ValueError(f"instruction limit must be 1..{maximum_instructions}")
        if type(seconds) is not int or not 1 <= seconds <= 300:
            raise ValueError("wall budget must be 1..300 seconds")
        if type(stop_at_ready) is not bool:
            raise ValueError("stop_at_ready must be a boolean")
        if type(live_uart) is not bool or live_uart and (uart_replay_json is not None or mode != "reset"):
            raise ValueError("live UART requires reset mode without a fixed replay")
        if mode == "gui" and (type(initial_ram) is not bytes or len(initial_ram) != 20368
                or hashlib.sha256(initial_ram).hexdigest() != RAM_HASH):
            raise ValueError("gui mode needs the pinned reconstructed RAM initializer")
        from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB,
                             UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_INVALID,
                             UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE,
                             UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
        from unicorn import arm_const as r
        from cortex_m_exceptions import CortexMExceptions
        from cortex_m_devices import CortexMDevices
        from firmware_panel import FirmwarePanel
        self.r = r
        self._read_access, self._write_access = UC_MEM_READ, UC_MEM_WRITE
        self.image, self.mode = image, mode
        self.image_sha256 = hashlib.sha256(image).hexdigest()
        self.image_end = FLASH_BASE + len(image)
        self.wfi_addresses = frozenset(FLASH_BASE + offset for offset in range(0, len(image) - 1, 2)
                                       if image[offset:offset + 2] == b"\x30\xbf")
        self.stop_at_ready = stop_at_ready
        self.replay = None
        self.live_uart = live_uart
        self._live_wire_bytes = 0
        if live_uart:
            from firmware_link import Replay
            self.replay = Replay(frames=(), provenance={"kind": "synthetic-fixture",
                "label": "Executed guest frames queued during offline emulation"})
            self.replay_hashes = []
            self.replay_opcodes = []
            self.stop_at_ready = False
        elif uart_replay_json is not None:
            if mode != "reset":
                if self.admission is not None and self.admission.mode == "audited-candidate":
                    raise ValueError("UART replay requires reset execution, not GUI call fixtures")
                raise ValueError("UART replay requires unmodified reset execution, not GUI call fixtures")
            from firmware_link import parse_replay, LinkStreamDecoder
            self.replay = parse_replay(uart_replay_json)
            self.replay_hashes = []
            self.replay_opcodes = []
            for frame in self.replay.frames:
                payload = LinkStreamDecoder().feed(frame)[0].payload
                self.replay_hashes.append(hashlib.sha256(payload).hexdigest())
                self.replay_opcodes.append(payload[0] if payload else None)
            self.stop_at_ready = False
        self.replay_sent = 0
        self.replay_accepted = 0
        self.replay_completed = False
        self.command_pending = []
        self.command_returns = []
        self.command_retries = 0
        self.cpi, self.limit, self.seconds = cycles_per_instruction, instruction_limit, seconds
        self.live_total_limit = instruction_limit if live_uart else None
        self.initial_stack = stack
        self.stage = "Reset" if mode == "reset" else "Board_GPIO_Initialize"
        self.calls = []
        self.bitmap_fixture = None
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        flash_start = FLASH_BASE & ~0xFFF
        flash_end = (FLASH_BASE + len(image) + 0xFFF) & ~0xFFF
        self.mu.mem_map(flash_start, flash_end - flash_start, UC_PROT_READ | UC_PROT_EXEC)
        self.mu.mem_write(FLASH_BASE, image)
        self.mu.mem_map(RAM_BASE, RAM_BYTES, UC_PROT_READ | UC_PROT_WRITE)
        if mode == "gui":
            self.mu.mem_write(RAM_BASE, initial_ram)
            self.mu.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
        self.mu.reg_write(r.UC_ARM_REG_SP, stack)
        self.mu.reg_write(r.UC_ARM_REG_XPSR, 1 << 24)
        for register in (r.UC_ARM_REG_CONTROL, r.UC_ARM_REG_PRIMASK, r.UC_ARM_REG_BASEPRI, r.UC_ARM_REG_FAULTMASK):
            self.mu.reg_write(register, 0)
        self.core = CortexMDevices()
        self.panel = FirmwarePanel()
        self.board = RadioMCUDevices(panel=self.panel, pend=self.core.pend,
            memory_read=self.mu.mem_read, memory_write=self.mu.mem_write,
            uart_rx_cycles_per_byte=uart_rx_cycles_per_byte)
        self.exceptions = CortexMExceptions(self.mu, vector_base=lambda: self.core.vtor,
            valid_code=lambda address: FLASH_BASE <= (address & ~1) < FLASH_BASE + len(image),
            ram_start=RAM_BASE, ram_end=RAM_BASE + RAM_BYTES)
        if mode == "gui":
            # Function-call fixture, not reset-observed configuration or a booted RTX.
            self.core.write(0xE000ED08, 4, FLASH_BASE)
            self.core.write(0xE000ED23, 1, 0xF0)
            self.core.write(0xE000E014, 4, 71999)
            self.core.write(0xE000E018, 4, 0)
            self.core.write(0xE000E010, 4, 7)
            entry = 0x0800B5E5
            self.mu.reg_write(r.UC_ARM_REG_LR, RETURN | 1)
        self.mu.reg_write(r.UC_ARM_REG_PC, entry)
        self.count = 0
        self._host_clock_check_at = 0
        self.recent = deque(maxlen=96)
        self.hits = Counter()
        self.stop = None
        self.action = None
        self.idle_cycles = 0
        self._waiting_for_interrupt = False
        self._guest_timing = None
        self.mmio_failure = None
        self.contexts = Counter()
        self.thread_transitions = []
        self.last_thread = None
        self.gui_tcb = None
        self.gui_return = None
        self.gui_initialized = False
        self.gui_wait_requested = False
        self._quiet_gate = None
        self._code_hook = self.mu.hook_add(UC_HOOK_CODE, self.code)
        self.mu.hook_add(UC_HOOK_INTR, self.interrupt)
        self.mu.hook_add(UC_HOOK_MEM_INVALID, self.invalid)
        self._flash_hook = self.mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.flash_access,
                                            begin=flash_start, end=flash_end - 1)
        for begin, end in ((0x40000000, 0x40024000), (0x42420000, 0x42421000), (0xE000E000, 0xE000F000)):
            self.mu.mem_map(begin, end - begin, UC_PROT_READ | UC_PROT_WRITE)
            hook = self.mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.mmio, begin=begin, end=end - 1)
            if begin == 0x40000000:
                self._peripheral_hook = hook

    def fail(self, reason, **details):
        if self._quiet_gate is not None:
            self._quiet_gate.flush()
        if self.stop is None:
            self.stop = {"reason": reason, "pc": f"0x{self.mu.reg_read(self.r.UC_ARM_REG_PC):08x}", **details}
        self.mu.emu_stop()

    def next_pending(self):
        # With no latched request, CPU masks cannot change the outcome.
        if not self.core.has_pending:
            return None
        primask, basepri, faultmask = self.exceptions.interrupt_masks()
        return self.core.next_pending(primask=primask, basepri=basepri, faultmask=faultmask,
            active_exception=self.exceptions.active_exception)

    def code(self, mu, address, size, _):
        # The native gate flushes before this hook and never grants more
        # credit than the remaining instruction budget.
        if self.count >= self.limit:
            self.fail("instruction-budget")
            return
        # Unicorn starts a timer thread on every emu_start with a timeout.
        # The MCU resumes very often around interrupts. Enforce the same wall
        # deadline in the existing instruction hook instead, independent of
        # the guest clock. The outer loop checks between those resumptions.
        if self.count >= self._host_clock_check_at:
            if time.monotonic() >= self.deadline:
                self.fail("wall-time-budget")
                return
            self._host_clock_check_at = self.count + 1024
        if address == RETURN and self.mode == "gui":
            if self.stage == "GUI_Initialize":
                self.gui_initialized = True
            self.fail("stock-function-returned", stage=self.stage)
            return
        if not FLASH_BASE <= address <= self.image_end - size:
            self.fail("execution-outside-pinned-image", address=f"0x{address:08x}")
            return
        timing = self._guest_timing
        if timing is not None:
            credit = timing.remaining_cycles(self.core.cycles)
            if credit < 5 * self.cpi:
                cost = self.cpi
                offset = address - FLASH_BASE
                if size == 2 and self.image[offset + 1] == 0xbf:
                    mask = self.image[offset] & 15
                    if mask:
                        # Unicorn can retire a predicated instruction after emu_stop
                        # in its code hook. Yield before IT if its slots may not fit.
                        slots = 5 - (mask & -mask).bit_length()
                        cost += slots * self.cpi
                if credit < cost:
                    self.fail("timing-budget")
                    return
        pending = self.next_pending()
        if pending is not None:
            self.action = ("enter", pending, address)
            mu.emu_stop()
            return
        if (timing is not None and address == 0x08015C44
                and not timing.admits_rtx_entry(self.hits["RTX_Tick_Handler"])):
            # A pre-existing pending tick consumes credit too; leave its handler resumable.
            self.fail("timing-budget")
            return
        self.count += 1
        self.recent.append(address)
        milestone = MILESTONES.get(address)
        if milestone is not None:
            self.hits[milestone] += 1
        active = self.exceptions.active_exception
        if (self.replay is not None and not active and
                (address == 0x080170F8 or self.command_pending
                 and address == self.command_pending[-1]["returnPC"])):
            self.observe_link_command(address)
        if self.mode == "reset":
            if address == 0x08018840:
                self.gui_tcb = int.from_bytes(mu.mem_read(0x20001154, 4), "little")
            elif address == 0x08007830 and self.gui_tcb:
                self.gui_return = mu.reg_read(self.r.UC_ARM_REG_LR) & ~1
                if self._quiet_gate is not None:
                    self._quiet_gate.watch(self.gui_return)
            elif self.gui_return == address and not self.gui_initialized:
                self.gui_initialized = True
                self.hits["GUI_Initialize_Returned"] += 1
                if self.stop_at_ready and self.panel.ready:
                    self.fail("stock-GUI-initializer-returned-from-reset")
                    return
            elif address == 0x08015E00 and self.gui_initialized:
                current = int.from_bytes(mu.mem_read(0x20001154, 4), "little")
                if (current == self.gui_tcb and mu.reg_read(self.r.UC_ARM_REG_R0) == 3
                        and mu.reg_read(self.r.UC_ARM_REG_R2) == 0xFFFFFFFF):
                    self.gui_wait_requested = True
        if self.count % 256 == 0 and not active and self.needs_uart_admission():
            self.advance_replay()
            if self.stop:
                return
        self.contexts[active] += 1
        # The constructor already validates this fixed per-instruction cost.
        # Idle skips and other variable advances still use the checked methods.
        self.board._advance_validated(self.cpi)
        self.core._advance_validated(self.cpi)
        if address == 0x080049F0:
            self.fail("stock-error-handler-reached")
        elif address in self.wfi_addresses:
            self.action = ("wfi", address + 2)
            mu.emu_stop()

    def interrupt(self, mu, number, _):
        if self._quiet_gate is not None:
            self._quiet_gate.flush()
        pc = mu.reg_read(self.r.UC_ARM_REG_PC)
        if number == 2 and FLASH_BASE + 2 <= pc <= FLASH_BASE + len(self.image) and bytes(mu.mem_read(pc - 2, 2)) == b"\x00\xdf":
            if not self.can_activate(11):
                self.fail("masked-SVC-requires-fault-escalation")
                return
            self.action = ("enter", 11, pc)
            mu.emu_stop()
        elif number == 8 and pc in (0xFFFFFFF0, 0xFFFFFFF8, 0xFFFFFFFC) and self.exceptions.active_exception:
            self.action = ("return", pc | 1)
            mu.emu_stop()
        else:
            self.fail("unsupported-CPU-exception", exception=number)

    def invalid(self, mu, access, address, size, value, _):
        self.fail("unmapped-or-protected-memory", access=access, address=f"0x{address:08x}", bytes=size)
        return False

    def can_activate(self, exception):
        primask, basepri, faultmask = self.exceptions.interrupt_masks()
        return self.core.can_activate(exception, primask=primask, basepri=basepri, faultmask=faultmask)

    def flash_access(self, mu, access, address, size, value, _):
        if access == self._write_access or not FLASH_BASE <= address <= self.image_end - size:
            self.fail("invalid-stock-flash-access", address=f"0x{address:08x}", bytes=size)

    def mmio(self, mu, access, address, size, value, _):
        # LCD data/strobe writes consume no modeled timer state and raise no
        # IRQ. Apply each write in bus order without closing a quiet interval.
        if self._quiet_gate is not None:
            lcd_gpio = (access == self._write_access and size == 4 and address in (
                0x4001080C, 0x40010810, 0x40010814,
                0x40010C0C, 0x40010C10, 0x40010C14))
            if not lcd_gpio:
                self._quiet_gate.flush()
        device = self.core if 0xE000E000 <= address < 0xE000F000 else self.board
        try:
            if access == self._read_access:
                value = device.read(address, size)
                mu.mem_write(address, value.to_bytes(size, "little"))
            else:
                # Unicorn reports the full source register even for STRB/STRH.
                device.write(address, size, value & ((1 << (8 * size)) - 1))
        except ValueError as error:
            self.fail("unmodeled-or-invalid-device-access", address=f"0x{address:08x}", bytes=size,
                      operation="read" if access == self._read_access else "write", detail=str(error))

    def observe_threads(self):
        current = int.from_bytes(self.mu.mem_read(0x20001154, 4), "little")
        if current != self.last_thread:
            if len(self.thread_transitions) < 128:
                self.thread_transitions.append({"instruction": self.count, "current": f"0x{current:08x}",
                    "name": self.thread_name(current),
                    "pc": f"0x{self.mu.reg_read(self.r.UC_ARM_REG_PC):08x}"})
            self.last_thread = current
        if self.gui_wait_requested and self.gui_tcb and current != self.gui_tcb:
            state = self.mu.mem_read(self.gui_tcb + 1, 1)[0]
            if state == 0x33 and self.panel.ready:
                self.hits["GUI_Blocked_For_Drawing_Peer"] = 1
                if self.stop_at_ready:
                    self.fail("stock-GUI-initialized-and-blocked-for-drawing-peer")

    def thread_name(self, tcb):
        if not tcb or not RAM_BASE <= tcb <= RAM_BASE + RAM_BYTES - 8:
            return None
        pointer = int.from_bytes(self.mu.mem_read(tcb + 4, 4), "little")
        if not (FLASH_BASE <= pointer < FLASH_BASE + len(self.image) or RAM_BASE <= pointer < RAM_BASE + RAM_BYTES):
            return None
        raw = bytearray()
        for index in range(32):
            address = pointer + index
            if not (FLASH_BASE <= address < FLASH_BASE + len(self.image) or RAM_BASE <= address < RAM_BASE + RAM_BYTES):
                break
            byte = self.mu.mem_read(address, 1)[0]
            if not byte:
                return raw.decode("ascii", errors="replace")
            raw.append(byte)
        return None

    def observe_link_command(self, address):
        if self.command_pending and address == self.command_pending[-1]["returnPC"]:
            command = self.command_pending.pop()
            result = self.mu.reg_read(self.r.UC_ARM_REG_R0)
            command["result"] = result
            if len(self.command_returns) < 128:
                self.command_returns.append(command)
            if self.replay_accepted < self.replay_sent and command["payloadSHA256"] == self.replay_hashes[self.replay_accepted]:
                if result:
                    self.replay_accepted += 1
                else:
                    self.command_retries += 1
        if address == 0x080170F8:
            pointer, length = (self.mu.reg_read(register) for register in (self.r.UC_ARM_REG_R0, self.r.UC_ARM_REG_R1))
            if not 0 <= length <= 512 or not RAM_BASE <= pointer <= RAM_BASE + RAM_BYTES - length:
                self.fail("invalid-native-command-observation")
                return
            if len(self.command_pending) >= 8:
                self.fail("native-command-observation-depth")
                return
            payload = bytes(self.mu.mem_read(pointer, length))
            return_pc = self.mu.reg_read(self.r.UC_ARM_REG_LR) & ~1
            if self._quiet_gate is not None:
                self._quiet_gate.watch(return_pc)
            self.command_pending.append({"returnPC": return_pc,
                "opcode": payload[0] if payload else None, "sequence": payload[1] if len(payload) > 1 else None,
                "bytes": length, "payloadSHA256": hashlib.sha256(payload).hexdigest()})

    def drawing_buffer_empty(self):
        return self.mu.mem_read(0x200019E8, 8) == b"\x09\x12\x00\x20" * 2

    def needs_uart_admission(self):
        return self.replay is not None and (not self.live_uart or self.replay_sent < len(self.replay.frames))

    def advance_replay(self):
        if not self.gui_initialized or not self.board.uart_receiver_ready(0x40004800):
            return
        if self.board.rx[0x40004800] or self.replay_accepted < self.replay_sent or not self.drawing_buffer_empty():
            return
        if self.replay_sent < len(self.replay.frames):
            if (self.replay_opcodes[self.replay_sent] == 0x0D
                    and self.mu.mem_read(0x20001208, 1)[0] & 0x0C != 0x0C):
                return
            # Native GPIO backpressure is separate from USART receiver enable.
            if not self.mu.mem_read(0x200019E4, 1)[0]:
                return
            self.board.feed_uart(0x40004800, self.replay.frames[self.replay_sent])
            self.replay_sent += 1
        elif not self.live_uart and self.gui_tcb and self.mu.mem_read(self.gui_tcb + 1, 1)[0] == 0x33:
            self.replay_completed = True
            self.fail("native-UART-replay-consumed-and-GUI-waiting")

    def queue_live_uart_frame(self, frame):
        if not self.live_uart or self.stop and self.stop["reason"] not in self.LIVE_RESUMABLE_STOPS:
            raise ValueError("live UART frame requires a resumable live MCU runner")
        from firmware_link import LinkStreamDecoder, Replay, MAX_REPLAY_FRAMES, MAX_REPLAY_WIRE_BYTES
        if type(frame) is not bytes or not 4 <= len(frame) <= 516:
            raise ValueError("live UART frame must be bounded bytes")
        decoder = LinkStreamDecoder()
        decoded = decoder.feed(frame)
        decoder.finish()
        if len(decoded) != 1 or len(frame) != len(decoded[0].payload) + 4:
            raise ValueError("live UART frame must be one complete frame")
        if (len(self.replay.frames) >= MAX_REPLAY_FRAMES
                or self._live_wire_bytes + len(frame) > MAX_REPLAY_WIRE_BYTES):
            raise ValueError("live UART replay budget exhausted")
        self.replay = Replay(frames=self.replay.frames + (frame,), provenance=self.replay.provenance)
        self._live_wire_bytes += len(frame)
        payload = decoded[0].payload
        self.replay_hashes.append(hashlib.sha256(payload).hexdigest())
        self.replay_opcodes.append(payload[0] if payload else None)

    def enable_guest_elapsed_timing(self, *, experimental_candidate=False):
        """Anchor a synthetic clock at a verified paused live reset checkpoint."""
        if type(experimental_candidate) is not bool or experimental_candidate and (
                self.admission is None or self.admission.mode != "audited-candidate"):
            raise ValueError("experimental guest elapsed timing requires an audited MCU candidate")
        systick = self.core.snapshot()["systick"]
        if (not self.live_uart or (self.admission is not None and not experimental_candidate)
                or self._guest_timing is not None
                or not self.gui_initialized or self.stop is None
                or self.stop["reason"] != "instruction-budget" or self.count >= self.live_total_limit
                or 15 in self.core.active or systick["control"] != 7
                or systick["reload"] + 1 != GuestElapsedTiming.CYCLES_PER_TICK):
            profile = "audited candidate" if experimental_candidate else "stock"
            raise ValueError(f"guest elapsed timing requires a paused {profile} live MCU with initialized SysTick")
        self._guest_timing = GuestElapsedTiming(self.core.cycles, self.hits["RTX_Tick_Handler"])

    def enable_quiet_gate(self, library):
        """Defer bookkeeping between event boundaries of a running stock MCU."""
        if (self._quiet_gate is not None or self.admission is not None
                or not self.live_uart or (self.count and self._guest_timing is None)):
            raise ValueError("MCU quiet filter requires a stock panel runner at reset or under guest timing")
        from mcu_quiet_gate import MCUQuietGate
        special = set(MILESTONES) | self.wfi_addresses | {0x08015E00, 0x080049F0}
        self._quiet_gate = MCUQuietGate(self, library, FLASH_BASE, special)

    def supports_v147_keypad(self):
        """Use stock contact addresses only for stock or the exact palette edit."""
        if self.admission is None:
            return True
        offset = DISPLAY_PALETTE_ADDRESS - FLASH_BASE
        spans = self.admission.changed_ranges
        return (self.admission.mode == "audited-candidate" and len(spans) == 1
                and (spans[0].start, spans[0].end) == (offset, offset + 1)
                and self.image[offset] == DISPLAY_PALETTE_BGR)

    def _set_guest_elapsed_ticks(self, ticks):
        if self._guest_timing is not None:
            self._guest_timing.set_elapsed_ticks(ticks)
        elif ticks is not None:
            raise ValueError("enable guest elapsed timing before specifying elapsed ticks")

    def advance_live(self, instructions, *, guest_elapsed_ticks=None, include_diagnostics=True):
        """Resume with an instruction cap and, if enabled, cumulative guest ticks since binding."""
        if not self.live_uart or type(instructions) is not int or not 1 <= instructions <= 8_000_000:
            raise ValueError("live MCU slice requires 1..8000000 instructions")
        if self.stop is not None and (
                self.stop["reason"] not in self.LIVE_RESUMABLE_STOPS or self.count >= self.live_total_limit):
            return self.report() if include_diagnostics else self.panel_checkpoint()
        self._set_guest_elapsed_ticks(guest_elapsed_ticks)
        self.stop = None
        self.limit = min(self.live_total_limit, self.count + instructions)
        self.deadline = time.monotonic() + self.seconds
        return self.run(include_diagnostics=include_diagnostics)

    def finish_live_replay(self, *, guest_elapsed_ticks=None):
        """Seal input and drain the stock GUI; a timed drain needs an explicit ceiling."""
        resuming_drain = (not self.live_uart and self._guest_timing is not None
                          and self.stop is not None and self.stop["reason"] == "timing-budget")
        if (not (self.live_uart or resuming_drain) or self.stop is None
                or self.stop["reason"] not in self.LIVE_RESUMABLE_STOPS):
            raise ValueError("sealing requires a resumable live MCU or timed drain")
        self._set_guest_elapsed_ticks(guest_elapsed_ticks)
        self.live_uart = False
        self.stop = None
        self.limit = self.live_total_limit
        self.deadline = time.monotonic() + self.seconds
        return self.run()

    def run(self, *, include_diagnostics=True):
        if self._quiet_gate is not None:
            # Stock MCU hooks never remap memory within one slice. Refresh on
            # every resume, and keep reading live vectors, stack and registers.
            with self.exceptions.fixed_memory_map():
                return self._run_slice(include_diagnostics)
        return self._run_slice(include_diagnostics)

    def _run_slice(self, include_diagnostics):
        from unicorn import UcError
        if not hasattr(self, "deadline"):
            self.deadline = time.monotonic() + self.seconds
        deadline = self.deadline
        self._host_clock_check_at = self.count
        started = self.count
        while self.stop is None and self.count < self.limit and time.monotonic() < deadline:
            self.action = None
            if self._waiting_for_interrupt:
                try:
                    self.wake_from_idle()
                except ValueError as error:
                    self.fail("exception-or-device-model-boundary", detail=str(error))
                if self.stop:
                    break
            try:
                # A positive count installs a second per-instruction Unicorn
                # hook. The stock gate already counts and stops at this limit.
                self.mu.emu_start(self.mu.reg_read(self.r.UC_ARM_REG_PC) | 1, 0,
                    count=0 if self._quiet_gate is not None else self.limit - self.count)
                if self._quiet_gate is not None and self._quiet_gate.exception is not None:
                    raise self._quiet_gate.exception
            except UcError as error:
                if self.stop is None:
                    self.fail("unicorn-execution-error", detail=str(error))
                break
            finally:
                if self._quiet_gate is not None:
                    self._quiet_gate.flush()
            if self.stop:
                break
            try:
                if self.action and self.action[0] == "enter":
                    _, exception, resume = self.action
                    if not self.can_activate(exception):
                        raise ValueError("exception cannot activate at current priority/mask")
                    self.exceptions.enter(exception, return_pc=resume)
                    self.core.accept(exception)
                elif self.action and self.action[0] == "return":
                    previous = self.exceptions.active_exception
                    self.exceptions.return_from_exception(self.action[1])
                    self.core.complete(previous)
                    self.observe_threads()
                elif self.action and self.action[0] == "wfi":
                    self.mu.reg_write(self.r.UC_ARM_REG_PC, self.action[1] | 1)
                    self._waiting_for_interrupt = True
                    self.wake_from_idle()
                else:
                    self.fail("instruction-budget" if self.count >= self.limit else
                              "wall-time-budget" if time.monotonic() >= deadline else "CPU-stop")
            except ValueError as error:
                self.fail("exception-or-device-model-boundary", detail=str(error))
        if self.stop is None:
            self.fail("instruction-budget" if self.count >= self.limit else "wall-time-budget")
        if self.mode == "gui":
            self.calls.append({"stage": self.stage, "returned": self.stop["reason"] == "stock-function-returned",
                               "instructions": self.count - started})
            if self.stage == "Board_GPIO_Initialize" and self.stop["reason"] == "stock-function-returned":
                return self.call_stock("GUI_Initialize", 0x08007830)
        return self.report() if include_diagnostics else self.panel_checkpoint()

    def wake_from_idle(self):
        # A wire byte can advance DMA without waking the core. Keep sleeping
        # through those events until a real enabled IRQ is pending.
        for _ in range(4096):
            if self.next_pending() is not None:
                self._waiting_for_interrupt = False
                return
            if hasattr(self, "deadline") and time.monotonic() >= self.deadline:
                self.fail("wall-time-budget")
                return
            timing = self._guest_timing
            available = None if timing is None else timing.remaining_cycles(self.core.cycles)
            if available is not None and available <= 0:
                self.fail("timing-budget")
                return
            deadlines = [value for value in (self.core.cycles_until_event(), self.board.cycles_until_event()) if value is not None]
            if not deadlines:
                self.fail("WFI-without-modeled-wakeup")
                return
            remaining = min(deadlines)
            if available is not None:
                remaining = min(remaining, available)
            while remaining:
                step = min(remaining, 1_000_000_000)
                self.core.advance(step)
                self.board.advance(step)
                self.idle_cycles += step
                remaining -= step
        self.fail("WFI-event-budget-without-eligible-interrupt")

    def call_stock(self, stage, address, args=()):
        if (self.mode != "gui" or not self.stop or self.stop["reason"] != "stock-function-returned"
                or self.exceptions.active_exception or self.core.active):
            raise ValueError("stock routine fixtures require a successful GUI-mode thread return")
        if address not in (0x08007830, 0x0800807C, 0x08008092, 0x08007810, 0x08012E2C):
            raise ValueError("unsupported stock drawing fixture entry")
        self.stop = None
        self.stage = stage
        for register, value in zip((self.r.UC_ARM_REG_R0, self.r.UC_ARM_REG_R1, self.r.UC_ARM_REG_R2, self.r.UC_ARM_REG_R3),
                                   tuple(args) + (0,) * (4 - len(args))):
            self.mu.reg_write(register, value)
        self.mu.reg_write(self.r.UC_ARM_REG_SP, self.initial_stack)
        self.mu.reg_write(self.r.UC_ARM_REG_LR, RETURN | 1)
        self.mu.reg_write(self.r.UC_ARM_REG_PC, address | 1)
        return self.run()

    def draw_bitmap(self, pbm, *, x=13, y=30):
        if self.mode != "gui" or not self.gui_initialized:
            raise ValueError("bitmap routine fixtures require completed GUI-mode initialization")
        from build_boot_bitmap import parse_p1
        width, height, packed = parse_p1(pbm)
        if type(x) is not int or type(y) is not int or x < 0 or y < 0 or x + width > 155 or y + height > 124:
            raise ValueError("bitmap fixture must fit the conservative logical canvas")
        self.bitmap_fixture = {"inputSHA256": hashlib.sha256(pbm).hexdigest(), "width": width, "height": height,
            "x": x, "y": y, "bootInvocationProven": False,
            "scope": "Explicit stock-routine input fixture after GUI init, not an observed startup scene, UART strip replay or firmware hook.",
            "inputRAMFixture": "Separate 4-KiB input-only emulation mapping at 0x21000000, not a claim of physical radio RAM."}
        self.call_stock("GUI_SetBkColor_black", 0x0800807C, (0,))
        if self.stop["reason"] != "stock-function-returned":
            return self.report()
        self.call_stock("GUI_SetColor_white", 0x08008092, (0xFFFFFF,))
        if self.stop["reason"] != "stock-function-returned":
            return self.report()
        self.call_stock("GUI_SetCursor", 0x08007810, (x, y))
        if self.stop["reason"] != "stock-function-returned":
            return self.report()
        # Separate bounded caller input avoids corrupting stock static/heap/stack RAM.
        from unicorn import UC_PROT_READ, UC_PROT_WRITE
        self.mu.mem_map(0x21000000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.mem_write(0x21000000, bytes([width, height]) + packed)
        self.call_stock("Stock_Bitmap_Helper", 0x08012E2C, (0x21000000,))
        return self.report()

    def _native_uart_state(self):
        return {"guiFlags": self.mu.mem_read(0x20001208, 1)[0],
                "softwareRXEnabled": self.mu.mem_read(0x200019E4, 1)[0],
                "drawingBufferEmpty": self.drawing_buffer_empty(),
                "parserErrors": int.from_bytes(self.mu.mem_read(0x200019BA, 2), "little"),
                "drawingSequenceGaps": self.mu.mem_read(0x200019DA, 1)[0]}

    def panel_checkpoint(self):
        """Sample the display and UART checks the interactive panel needs per slice."""
        return {"stop": self.stop, "panel": self.panel.snapshot(),
                "uartReplay": {"nativeState": self._native_uart_state()}}

    def report(self):
        tick = int.from_bytes(self.mu.mem_read(0x2000114C, 4), "little")
        modified = self.admission is not None and self.admission.mode == "audited-candidate"
        report = {"schema": 1, "kind": "CANDIDATE_MCU_WITH_EXPLICIT_DEVICE_MODELS" if modified else
                  "UNCHANGED_STOCK_MCU_WITH_EXPLICIT_DEVICE_MODELS",
            "mode": self.mode, "hardwareAccess": False, "firmwareModified": modified,
            "mockedFunctions": [], "hostUIOrRasterizerUsed": False, "fullRadioBootProven": False,
            "imageSHA256": self.image_sha256,
            "instructionsAttempted": self.count, "abstractCyclesPerInstruction": self.cpi,
            "idleFastForwardCycles": self.idle_cycles, "stop": self.stop,
            "milestones": dict(self.hits), "instructionExceptionContexts": dict(self.contexts),
            "stockRTXTick": tick, "exceptionEntries": self.exceptions.entries,
            "exceptionReturns": self.exceptions.returns, "exceptionEvents": self.exceptions.events,
            "threadTransitions": self.thread_transitions, "core": self.core.snapshot(),
            "stockRoutineCalls": self.calls, "bitmapInputFixture": self.bitmap_fixture,
            "uartReplay": None if self.replay is None else {
                "deliveryMode": ("live-opt-in" if self.live_uart else
                    "sealed-live" if self.live_total_limit is not None else "fixed-replay"),
                "provenance": self.replay.provenance, "provenanceAuthenticated": False,
                "frameSHA256": [hashlib.sha256(frame).hexdigest() for frame in self.replay.frames],
                "bluetoothVMExecuted": False, "frames": len(self.replay.frames), "queuedFrames": self.replay_sent,
                "nativeAcceptedFrames": self.replay_accepted, "nativeBusyRetries": self.command_retries,
                "complete": self.replay_completed, "commandReturns": self.command_returns,
                "nativeState": self._native_uart_state()},
            "stockGUIInitializerReturned": self.gui_initialized,
            "stockGUIBlockedForDrawingPeer": bool(self.hits["GUI_Blocked_For_Drawing_Peer"]),
            "guiWaitRequested": self.gui_wait_requested,
            "board": self.board.snapshot(), "panel": self.panel.snapshot(),
            "recentPCs": [f"0x{address:08x}" for address in self.recent],
            "limitations": ["CPI is an abstract deterministic timebase, not cycle-accurate silicon timing.",
                "Board clock/input/UART/watchdog assumptions are reported separately.",
                "Only the supplied OTA MCU executes; missing lower flash, Bluetooth VM/ROM and DSP are not supplied.",
                "GUI mode is a direct stock initializer call with configured SysTick and reconstructed RAM, not reset/RTX startup.",
                "A panel clear or routine fixture is not a complete radio screen or full firmware boot."]}
        if self.admission is not None:
            report["imageAdmission"] = self.admission.to_report()
        if self._guest_timing is not None:
            report["guestElapsedTiming"] = self._guest_timing.report(self.core.cycles,
                self.hits["RTX_Tick_Handler"], sleeping=self._waiting_for_interrupt)
        if modified:
            report["limitations"][3] = "GUI mode is a direct baseline-address initializer call with configured SysTick and reconstructed RAM, not reset/RTX startup."
            report["limitations"].extend([
                "Candidate admission does not verify runtime compatibility or preservation of the recovered ABI.",
                "Milestones, fixtures, readiness predicates and stock-prefixed fields/stop labels use baseline addresses and layouts; candidate semantics are unverified."])
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--mode", choices=("reset", "gui"), default="reset")
    parser.add_argument("--initial-ram", type=Path)
    parser.add_argument("--cycles-per-instruction", type=int, default=16)
    parser.add_argument("--max-instructions", type=int, default=8_000_000)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--run-beyond-display-ready", action="store_true")
    parser.add_argument("--bitmap-pbm", type=Path, help="gui-mode stock rasterizer input fixture, NOT startup emulation")
    parser.add_argument("--uart-replay", type=Path, help="tagged internal UART input replay, NOT a Bluetooth VM implementation")
    parser.add_argument("--uart-rx-byte-cycles", type=int, default=6000)
    parser.add_argument("--candidate-baseline", type=Path, help="pinned normalized stock MCU bytes for offline candidate admission")
    parser.add_argument("--candidate-manifest", type=Path, help="exact candidate audit manifest (UTF-8 JSON, at most 64KiB)")
    parser.add_argument("--experimental-code", action="store_true", help="explicitly allow unverified candidate MCU code/data changes")
    args = parser.parse_args()
    if args.new_directory.exists():
        parser.error("output directory must be new")
    if args.bitmap_pbm and args.mode != "gui":
        parser.error("bitmap input fixtures require --mode gui; reset mode is not modified")
    if args.uart_replay and args.mode != "reset":
        parser.error("UART replay requires reset mode")
    if bool(args.candidate_baseline) != bool(args.candidate_manifest):
        parser.error("candidate admission requires both --candidate-baseline and --candidate-manifest")
    if args.experimental_code and not args.candidate_manifest:
        parser.error("--experimental-code requires candidate baseline and manifest inputs")
    image = read_regular(args.image, 114900)
    ram = read_regular(args.initial_ram, 20368) if args.initial_ram else None
    runner = RadioMCURunner(image, initial_ram=ram, mode=args.mode,
        cycles_per_instruction=args.cycles_per_instruction, instruction_limit=args.max_instructions, seconds=args.seconds,
        stop_at_ready=not args.run_beyond_display_ready,
        uart_replay_json=read_regular(args.uart_replay, 1 << 20) if args.uart_replay else None,
        uart_rx_cycles_per_byte=args.uart_rx_byte_cycles,
        baseline=read_regular(args.candidate_baseline, 114900) if args.candidate_baseline else None,
        manifest_json=read_regular(args.candidate_manifest, 64 * 1024) if args.candidate_manifest else None,
        experimental_code=args.experimental_code)
    report = runner.run()
    if args.bitmap_pbm and report["stop"]["reason"] == "stock-function-returned":
        report = runner.draw_bitmap(read_regular(args.bitmap_pbm, 128 * 1024))
    args.new_directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    (args.new_directory / "execution.json").write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    for base, data in runner.board.tx.items():
        if data:
            (args.new_directory / f"native-uart-tx-{base:08x}.bin").write_bytes(bytes(data))
    if runner.panel.pixel_writes:
        (args.new_directory / "observed-panel.png").write_bytes(runner.panel.png())
        if report["panel"]["madctl"] is not None:
            (args.new_directory / "observed-addressing-view.png").write_bytes(runner.panel.png(logical=True))
    summary = {key: report[key] for key in ("mode", "instructionsAttempted", "stop", "milestones",
        "stockRTXTick", "exceptionEntries", "exceptionReturns")}
    summary["panel"] = {key: report["panel"][key] for key in
        ("commands", "pixelWrites", "validPixels", "nonBlackPixels", "errorCount")}
    if "imageAdmission" in report:
        summary.update({key: report[key] for key in ("kind", "firmwareModified", "imageAdmission")})
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ImportError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2)
