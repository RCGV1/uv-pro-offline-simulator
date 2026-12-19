"""Experimental assisted SDK VM HLE, NOT full or native UV-Pro emulation.

Requires explicit opt-in to SDK19.5 contracts with unverified v147 compatibility.
Guest memory is finite and word-addressed. Persistent/PIO/boot inputs require
explicit fixtures. No controller events, device transports or executable
images are invented. Application messages come only from guest sends.
"""
import argparse
from bisect import bisect_left, bisect_right, insort
from collections import deque
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from probe_vm_boot import pinned_sections
from recover_rom_services import find_wrappers
from recover_vm_boot_contracts import SOURCES, MAX_SOURCE_BYTES, build_audit, read_regular
from recover_vm_host_contract import HOST_SOURCES, build_host_contract
from vm_compiler_model import CompilerFrameVM
from vm_isa_model import UnsupportedInstruction
from xap2_trace import VM_HASH, decode, load_vm


_ASSISTED_RETURN_WORDS = (0xfd0f,)
_ASSISTED_RETURN = decode(_ASSISTED_RETURN_WORDS, 0)


class PersistentInput:
    def __init__(self, raw, *, namespace="vm"):
        if namespace not in ("vm", "csr"):
            raise ValueError("persistent namespace must be vm or csr")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate persistent input field")
                result[key] = value
            return result
        if type(raw) is not bytes or len(raw) > 1 << 20:
            raise ValueError("persistent input must be at most 1 MiB")
        try:
            spec = json.loads(raw, object_pairs_hook=unique)
        except (ValueError, RecursionError) as error:
            raise ValueError("invalid persistent input JSON") from error
        if (type(spec) is not dict or set(spec) != {"kind", "schema", "complete", "records", "provenance"}
                or spec["kind"] != {"vm": "UVPRO_OFFLINE_PERSISTENT_INPUT",
                    "csr": "UVPRO_OFFLINE_CSR_PERSISTENT_INPUT"}[namespace] or type(spec["schema"]) is not int
                or spec["schema"] != 1 or type(spec["complete"]) is not bool):
            raise ValueError("requires tagged persistent input schema1 with explicit completeness")
        provenance = spec["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] not in ("captured-persistent-store", "synthetic-fixture")
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or not 1 <= len(provenance["label"]) <= 128
                or any(not 32 <= ord(character) <= 126 for character in provenance["label"])):
            raise ValueError("requires bounded explicit persistent input provenance")
        records = spec["records"]
        if type(records) is not dict or len(records) > 512:
            raise ValueError("persistent input must contain at most 512 records")
        self.records, total = {}, 0
        for key, values in records.items():
            if (not re.fullmatch(r"0|[1-9][0-9]{0,4}", key) or int(key) > 65535
                    or type(values) is not list or len(values) > 4096
                    or any(type(word) is not int or not 0 <= word <= 65535 for word in values)):
                raise ValueError("invalid persistent word record")
            total += len(values)
            if total > 32768:
                raise ValueError("persistent input exceeds 32768-word policy")
            self.records[int(key)] = tuple(values)
        self.complete, self.provenance, self.namespace = spec["complete"], provenance, namespace

    def record(self, key):
        if key not in self.records and not self.complete:
            raise UnsupportedInstruction(f"persistent record {key} is unknown in the supplied partial input")
        return self.records.get(key, ())


class VMHeap:
    def __init__(self, start=0x1000, end=0x4000):
        if type(start) is not int or type(end) is not int or not 0x900 <= start < end <= 0x4000:
            raise ValueError("heap must fit ordinary RAM below the reserved stack")
        self.free_spans, self.blocks = [(start, end)], {}
        self._allocated_starts = []
        self.generations, self.allocation_serial = {}, 0

    def allocate(self, words):
        if type(words) is not int or not 1 <= words <= 65535:
            raise UnsupportedInstruction("zero/invalid-size allocation behavior is not supplied")
        for index, (start, end) in enumerate(self.free_spans):
            if end - start >= words:
                self.blocks[start] = words
                insort(self._allocated_starts, start)
                self.allocation_serial += 1
                self.generations[start] = self.allocation_serial
                self.free_spans[index:index + 1] = [(start + words, end)] if start + words < end else []
                return start
        return 0

    def release(self, pointer):
        if type(pointer) is not int:
            raise UnsupportedInstruction("heap pointer must be an integer word address")
        if pointer == 0:
            return 0
        if pointer not in self.blocks:
            raise UnsupportedInstruction("invalid/double/interior heap free")
        words = self.blocks.pop(pointer)
        del self._allocated_starts[bisect_left(self._allocated_starts, pointer)]
        self.generations.pop(pointer)
        spans = sorted(self.free_spans + [(pointer, pointer + words)])
        self.free_spans = []
        for start, end in spans:
            if self.free_spans and self.free_spans[-1][1] == start:
                self.free_spans[-1] = (self.free_spans[-1][0], end)
            else:
                self.free_spans.append((start, end))
        return words

    def contains(self, pointer, words):
        index = bisect_right(self._allocated_starts, pointer)
        if not index:
            return False
        start = self._allocated_starts[index - 1]
        return pointer + words <= start + self.blocks[start]


class AssistedMemoryVM(CompilerFrameVM):
    MAX_HLE_CALLS = 32768
    MAX_PS_RECORD_WORDS = 4096
    PS_OVERLAY_WORDS = 32768
    IMPLEMENTED = {0: "malloc", 1: "free", 2: "realloc", 3: "memmove", 6: "Panic", 7: "PanicNull", 8: "PanicNotNull",
        9: "PanicUnlessMalloc", 23: "PsStore", 24: "PsRetrieve", 27: "PsFullRetrieve",
        49: "PioDebounce32", 50: "PioGet32", 51: "PioSet32", 53: "PioSetDir32", 57: "PioSetMapPins32"}

    QUEUE_APIS = {16: "MessageSendLater", 17: "MessageCancelFirst", 18: "MessageWait",
        19: "MessageSendConditionally", 20: "MessageFree", 21: "MessageFlushTask"}
    HOST_TASK_KEYS = ("bccmdTask", "bluestackTask", "pioTask", "chargerTask", "systemTask", "attTask")

    def __init__(self, words, constants, api_names, globals_end=0x8f7, persistent_input=None, volatile_ps_writes=False,
                 pio=None, virtual_scheduler=False, boot_mode=None, bccmd_contract=None, csr_persistent_input=None,
                 reference_board=None, stack_message_contract=False, logical_stack_contract=False, monitor_storage=False,
                 native_controller=None, heap_input=None, uart_input=None, queue_message_limit=4096):
        if type(volatile_ps_writes) is not bool:
            raise ValueError("volatile PS overlay option must be boolean")
        if type(monitor_storage) is not bool:
            raise ValueError("storage monitor option must be boolean")
        if any(api_names.get(selector) != name for selector, name in self.IMPLEMENTED.items()):
            raise ValueError("requires the explicit original assisted SDK memory bindings")
        super().__init__(words, constants)
        self.api_names, self.heap = dict(api_names), VMHeap()
        self.globals_end, self.stack_lower_bound = globals_end, 0x4000
        if type(logical_stack_contract) is not bool:
            raise ValueError("logical-stack contract option must be boolean")
        self.logical_stack_contract, self.stack_top = logical_stack_contract, 0x7000
        self.native_controller = native_controller
        self._native_ui_resources = None
        self._vref_constant_input = None
        self._native_guest_wait_timer_input = None
        self._native_guest_wait_timer_events = []
        self.upgrade_flash = None
        self.native_clock_sync_error = None
        self.i2c_no_peer_diagnostic_enabled = False
        self.i2c_no_peer_diagnostic_calls = []
        self.i2c_eeprom_diagnostic = None
        self.i2c_eeprom_input_sha256 = None
        self.i2c_eeprom_diagnostic_calls = []
        self.uart_rx_diagnostic_enabled = False
        self.uart_rx_notification_pending = False
        self.uart_rx_system_payloads = set()
        self.dsp_load_diagnostic_enabled = False
        self._captured_kalimba_inputs = None
        self._back_captured_voice_task = False
        self._native_voice_route = None
        self._voice_no_link = None
        self._voice_rate_peer = self._voice_rate_result = None
        self._post_rate = None
        if native_controller is not None:
            from native_controller_runtime import NativeControllerRuntime
            if type(native_controller) is not NativeControllerRuntime or not logical_stack_contract:
                raise ValueError("native DM execution requires an explicit native controller and logical-stack profile")
            window = native_controller.vm_messages.payload_window() if native_controller.vm_messages is not None else None
            if window is not None and (self.rom_start < window[1] and window[0] < self.rom_end
                    or 0x500 < window[1] and window[0] < globals_end):
                raise ValueError("native guest payload alias window cannot shadow constant ROM or guest globals")
        if logical_stack_contract:
            self.reg["Y"] = self.stack_top = self.stack_upper_bound = 0x500
            self.stack_lower_bound = 0x100
        if heap_input is not None:
            from vm_heap_input import AssistedHeapInput
            if type(heap_input) is not AssistedHeapInput or not logical_stack_contract:
                raise ValueError("assisted heap backing requires validated input and the logical-stack profile")
            self.memory[0x1000:0x4000] = [heap_input.fill_word] * 0x3000
        self.heap_input = heap_input
        self.uart = None
        if uart_input is not None:
            from vm_uart_stream import VirtualUARTInput, VirtualUARTStream
            if type(uart_input) is not VirtualUARTInput or not logical_stack_contract:
                raise ValueError("virtual UART requires validated input and the logical-stack profile")
            if self.rom_start < 0xd800 and 0xd400 < self.rom_end:
                raise ValueError("virtual UART byte window cannot shadow constant ROM")
            if self.rom_start < 0xe800 and 0xe400 < self.rom_end:
                raise ValueError("virtual UART source window cannot shadow constant ROM")
            self.uart = VirtualUARTStream(uart_input)
        self.wrapper_branches = {row["branchWord"]: row for row in find_wrappers(words)}
        self.previous_instruction = None
        self.hle_calls = []
        self.synthetic_returns = 0
        self.pending_trap = None
        self.controller_boundary = None
        self.att_boundary = None
        for value, namespace in ((persistent_input, "vm"), (csr_persistent_input, "csr")):
            if value is not None and (not isinstance(value, PersistentInput) or value.namespace != namespace):
                raise ValueError("persistent input has the wrong explicit namespace: " + namespace)
        self.persistent_input, self.csr_persistent_input = persistent_input, csr_persistent_input
        self.volatile_ps_writes = volatile_ps_writes
        self.ps_overlay = {}
        self.storage_ps_events = None
        self.storage_ps_writes = None
        if monitor_storage:
            from stock_panel_storage import HISTORY_LIMIT
            self.storage_ps_events = deque(maxlen=HISTORY_LIMIT)
            self.storage_ps_writes = deque(maxlen=HISTORY_LIMIT)
        self.pio = pio
        if type(virtual_scheduler) is not bool or (boot_mode is not None and
                (type(boot_mode) is not int or not 0 <= boot_mode <= 65535)):
            raise ValueError("invalid virtual scheduler/boot-mode input")
        from vm_message_queue import VMMessageQueue
        self.messages = VMMessageQueue(max_messages=queue_message_limit) if virtual_scheduler else None
        self.boot_mode = boot_mode
        self.reference_board = reference_board
        if type(stack_message_contract) is not bool:
            raise ValueError("stack-message contract option must be boolean")
        self.stack_message_contract = stack_message_contract
        self.queued_payloads = set()
        self.delivered_messages = []
        self.bccmd_contract = bccmd_contract
        self.host_tasks = None
        if bccmd_contract is not None:
            if (type(bccmd_contract) is not dict
                    or bccmd_contract.get("kind") != "V147_BCCMD_APPLICATION_SOURCE_CONTRACT"
                    or bccmd_contract.get("imageSHA256") != VM_HASH
                    or bccmd_contract.get("sourceCorrespondenceVerified") is not True
                    or bccmd_contract.get("numericStubVerified") is not False
                    or self.api_names.get(245) != "MessageHostBccmdTask"):
                raise ValueError("requires the explicit pinned BCCMD application-source contract")
            from vm_host_tasks import VMHostTasks
            self.host_tasks = VMHostTasks(read_word=self.read, buffer_valid=self.buffer_valid,
                code_words=len(self.words))
        if self.reference_board is not None and self.host_tasks is None:
            from vm_host_tasks import VMHostTasks
            self.host_tasks = VMHostTasks(read_word=self.read, buffer_valid=self.buffer_valid,
                code_words=len(self.words))

    def read(self, address):
        pointer = address & 65535
        # Globals below the native handle window and ordinary stack/ROM
        # above the guest heap cannot alias a device window. The compiler
        # model still checks initialization and constant ROM permissions.
        if pointer < 0x900 or 0x4000 <= pointer < 0xd400:
            return super().read(pointer)
        resources = self._native_ui_resources
        if resources is not None and resources.reserves(pointer):
            return resources.read(pointer)
        sdp = getattr(self.native_controller, "sdp_startup", None)
        if sdp is not None and sdp.quarantine_contains(self, pointer):
            raise UnsupportedInstruction("read from a quarantined native SDP source")
        if self.upgrade_flash is not None and self.upgrade_flash.reserves(pointer):
            return self.upgrade_flash.read(pointer)
        if self.uart is not None and self.uart.is_reserved_word(pointer):
            return self.uart.read(pointer)
        if self.uart is not None and self.uart.rx_is_reserved_word(pointer):
            return self.uart.rx_read(pointer)
        bridge = self.native_controller.vm_messages if self.native_controller is not None else None
        if bridge is not None and bridge.is_reserved_word(pointer):
            if bridge.contains(pointer):
                return bridge.read(pointer)
            if bridge.is_released_word(pointer):
                raise UnsupportedInstruction("read from a freed native VM payload")
            raise UnsupportedInstruction("read from an unowned native VM handle word")
        if 0x1000 <= pointer < 0x4000 and not self.heap.contains(pointer, 1):
            raise UnsupportedInstruction("read from unowned assisted heap memory")
        if 0x1000 <= pointer < 0x4000 and self.heap_input is not None and pointer not in self.initialized_data:
            return self.memory[pointer]
        return super().read(address)

    def write(self, address, value):
        pointer = address & 65535
        if pointer < 0x900 or 0x4000 <= pointer < 0xd400:
            super().write(pointer, value)
            return
        resources = self._native_ui_resources
        if resources is not None and resources.reserves(pointer):
            raise UnsupportedInstruction("native UI resource window is read-only")
        sdp = getattr(self.native_controller, "sdp_startup", None)
        if sdp is not None and sdp.quarantine_contains(self, pointer):
            raise UnsupportedInstruction("write to a quarantined native SDP source")
        if self.upgrade_flash is not None and self.upgrade_flash.reserves(pointer):
            self.upgrade_flash.write(pointer, value)
            return
        if self.uart is not None and self.uart.is_reserved_word(pointer):
            # The stock meter's first glyph starts at x=-2 in a byte-wide UART field.
            if (resources is not None and self.pc == 0x1e634 and value == 0xfffe
                    and self.frame_entry_words[-2:] == [0x11435, 0x1e622]
                    and self.uart.contains(pointer, writing=True)):
                value = 0xfe
            self.uart.write(pointer, value)
            return
        if self.uart is not None and self.uart.rx_is_reserved_word(pointer):
            raise UnsupportedInstruction("UART SourceMap receive bytes are read-only")
        bridge = self.native_controller.vm_messages if self.native_controller is not None else None
        if bridge is not None and bridge.is_reserved_word(pointer):
            if bridge.contains(pointer):
                bridge.write(pointer, value)
                return
            if bridge.is_released_word(pointer):
                raise UnsupportedInstruction("write to a freed native VM payload")
            raise UnsupportedInstruction("write to an unowned native VM handle word")
        if 0x1000 <= pointer < 0x4000 and not self.heap.contains(pointer, 1):
            raise UnsupportedInstruction("write to unowned assisted heap memory")
        super().write(address, value)

    def buffer_valid(self, pointer, count, *, writing=False):
        if type(pointer) is not int or type(count) is not int or count < 0 or not 0 <= pointer <= pointer + count <= 65536:
            return False
        if not count:
            return True
        resources = self._native_ui_resources
        if resources is not None and resources.overlaps(pointer, count):
            return not writing and resources.contains(pointer, count)
        if (self.uart is not None and self.uart.rx_is_reserved_word(pointer)
                or self.uart is not None and self.uart.rx_is_reserved_word(pointer + count - 1)):
            return not writing and self.uart.rx_contains(pointer, count)
        sdp = getattr(self.native_controller, "sdp_startup", None)
        if sdp is not None and sdp.quarantine_contains(self, pointer, count):
            return False
        if self.upgrade_flash is not None and self.upgrade_flash.reserves(pointer, count):
            return self.upgrade_flash.contains(pointer, count)
        if self.uart is not None and pointer < 0xd800 and 0xd400 < pointer + count:
            return self.uart.contains(pointer, count, writing=writing)
        bridge = self.native_controller.vm_messages if self.native_controller is not None else None
        if bridge is not None and bridge.contains(pointer, count):
            return True
        return (self.heap.contains(pointer, count) or
                0x500 <= pointer <= pointer + count <= self.globals_end or
                self.reg["Y"] <= pointer <= pointer + count <= self.stack_top or
                not writing and self.rom_start <= pointer <= pointer + count <= self.rom_end)

    def assisted_return(self):
        # Explicit synthetic ABI return; never presented as a ROM instruction.
        # After the diagnostic trace fills, lower the three-word logical
        # wrapper directly. Keep the full expansion for faults and tracing.
        top = self.reg["Y"] + 3
        if (self.logical_stack_contract and len(self.frame_events) >= 128
                and self.frame_events[-1]["word"] != 0
                and self.stack_lower_bound <= top - 3 and top <= self.stack_upper_bound <= 0x900
                and top <= self.rom_start and self.frame_stack and self.frame_stack[-1] == (top, 3)
                and top - 1 in self.initialized_data and top - 2 in self.initialized_data):
            # ADD Y,3 clears C/S/N/Z in this range. LD XH and BRA preserve them.
            self.reg["Y"] = top
            self.flags["C"] = self.flags["S"] = self.flags["N"] = self.flags["Z"] = False
            self.reg["XH"] = self.memory[top - 1] & 255
            self.pc = (self.reg["XH"] << 16) | self.memory[top - 2]
            self.frame_stack.pop()
            self.frame_entry_words.pop()
            self.frames_lowered += 1
            self.lowering_steps += 3
            self.synthetic_returns += 1
            return
        words, pc, steps = self.words, self.pc, self.steps
        try:
            self.words, self.pc = _ASSISTED_RETURN_WORDS, 0
            self._execute_frame(_ASSISTED_RETURN)
            target = self.pc
        finally:
            self.words, self.pc, self.steps = words, pc, steps
        self.pc = target
        self.synthetic_returns += 1
        if self.frame_events and self.frame_events[-1]["word"] == 0:
            self.frame_events[-1].update(word=0x289, syntheticHLEReturn=True)

    def caller_u32(self, offset=0):
        address = self.reg["Y"] + 3 + offset
        return (self.read(address) << 16) | self.read(address + 1)

    def return_u32(self, value):
        self.reg["AH"], self.reg["AL"] = (value >> 16) & 65535, value & 65535

    def _record_ps_access(self, namespace, operation, key, count, **details):
        if self.storage_ps_events is not None:
            event = {"store": f"{namespace}-ps", "operation": operation,
                "key": key, "words": count, "guestStep": self.steps,
                "guestMilliseconds": self.messages.now_ms if self.messages is not None else 0, **details}
            self.storage_ps_events.append(event)
            if operation == "write" and self.storage_ps_writes is not None:
                self.storage_ps_writes.append(event)

    def release_message(self, payload):
        if payload:
            count = self.heap.release(payload)
            self.initialized_data.difference_update(range(payload, payload + count))

    def registered_tasks(self):
        tasks = (() if self.host_tasks is None else
            tuple(self.host_tasks.snapshot().get(key, 0) for key in self.HOST_TASK_KEYS))
        if self.uart is not None:
            tasks += (self.uart.snapshot()["task"],)
        adc = getattr(self.native_controller, "adc_requests", None)
        if adc is not None:
            tasks += adc.protected_guest_tasks()
        sdp = getattr(self.native_controller, "sdp_startup", None)
        if sdp is not None:
            tasks += sdp.quarantined_owners(self)
        return tasks

    def reallocate(self, pointer, count):
        """Positive-size assisted allocator contract, not the native allocator."""
        if (type(pointer) is not int or not 0 <= pointer <= 65535 or
                type(count) is not int or not 1 <= count <= 65535):
            raise UnsupportedInstruction("zero/invalid-size realloc behavior is not supplied")
        if not pointer:
            return self.heap.allocate(count)
        if pointer not in self.heap.blocks:
            raise UnsupportedInstruction("realloc requires an exact live assisted heap block")
        if pointer in self.queued_payloads or any(row[1] == pointer for row in self.delivered_messages):
            raise UnsupportedInstruction("realloc cannot move a queue-owned payload")
        old_count = self.heap.blocks[pointer]
        registered = self.registered_tasks()
        if any(pointer <= task < pointer + old_count for task in registered):
            raise UnsupportedInstruction("realloc cannot move a registered task descriptor")
        if count == old_count:
            return pointer
        destination = self.heap.allocate(count)
        if not destination:
            return 0
        copied = min(old_count, count)
        # Preserve uninitialized storage without treating the copy as guest writes.
        self.memory[destination:destination + copied] = self.memory[pointer:pointer + copied]
        initialized = {destination + offset for offset in range(copied)
            if pointer + offset in self.initialized_data}
        self.initialized_data.difference_update(range(destination, destination + count))
        self.initialized_data.update(initialized)
        self.heap.release(pointer)
        self.initialized_data.difference_update(range(pointer, pointer + old_count))
        return destination

    def copy_stack_message(self, pointer):
        if not self.stack_message_contract:
            raise UnsupportedInstruction("message needs unique owned heap/null payload; stack MESSAGE_MAKE is not modeled")
        words = self.stack_message_words(pointer)
        copied = self.heap.allocate(len(words))
        if not copied:
            raise UnsupportedInstruction("MESSAGE_MAKE copy exhausted the virtual word heap")
        for offset, value in enumerate(words):
            self.write(copied + offset, value)
        return copied, len(words)

    def stack_message_words(self, pointer):
        """Read initialized live locals without transferring/copying ownership."""
        if not self.reg["Y"] + 3 <= pointer - 1 < pointer <= self.stack_top:
            raise UnsupportedInstruction("MESSAGE_MAKE header must be in a live caller frame")
        words = self.read(pointer - 1)
        if not 1 <= words < 20 or not any(
                top - size <= pointer - 1 and pointer + words <= top - 2
                for top, size in self.frame_stack[:-1]):
            raise UnsupportedInstruction("MESSAGE_MAKE payload/header exceeds an active caller's local frame")
        return tuple(self.read(pointer + offset) for offset in range(words))

    def observe_dm_boundary(self, pointer):
        """Record the request only; no admission, native dispatch or confirmation."""
        if type(pointer) is not int or not 1 <= pointer <= 65535:
            raise UnsupportedInstruction("controller primitive needs a nonnull uint16 word pointer")
        if pointer in self.heap.blocks:
            count = self.heap.blocks[pointer]
            if count > 4096:
                raise UnsupportedInstruction("controller primitive observation exceeds word budget")
            values = tuple(self.read(pointer + offset) for offset in range(count))
            region = "owned-heap"
        elif self.stack_message_contract:
            values = self.stack_message_words(pointer)
            region = "live-caller-stack-with-size-header"
        else:
            raise UnsupportedInstruction("controller primitive needs explicit initialized storage/stack contract")
        self.controller_boundary = {"apiName": "VmSendDmPrim", "selector": 118,
            "pointer": pointer, "storage": region, "words": list(values),
            "wordInitializationBasis": "prior writes to these addresses; not proof of field initialization in the current producer",
            "primitiveType": values[0], "status": "observed-not-consumed",
            "primitiveNameCandidate": "DM_AM_REGISTER_REQ" if values[0] == 0x300 else None,
            "nativeControllerExecuted": False, "confirmationGenerated": False,
            "abiCompatibilityVerified": False}

    def synchronize_native_clock(self):
        native = self.native_controller
        if native is None or native.clock_random_input is None:
            return
        if self.messages is None:
            raise UnsupportedInstruction("native clock synchronization requires the virtual scheduler")
        now = native.virtual_milliseconds()
        if not self.messages.now_ms <= now <= 600000:
            raise UnsupportedInstruction("native clock cannot reverse or exceed the guest virtual-time budget")
        self.messages.advance_to(now)
        if self.reference_board is not None:
            self.reference_board.observe_time(now)

    def enable_native_ui_resources(self):
        """Opt in after binding the native VM image diagnostic."""
        from ui_scene_resources import NativeUIResources
        if self._native_ui_resources is not None:
            raise ValueError("native UI resources already bound")
        self._native_ui_resources = NativeUIResources(self)
        self.api_names[70] = "SourceMap"

    def enable_vref_constant_input(self, millivolts, provenance):
        """Bind one explicit chip Vref constant; never infer it from an ADC sample."""
        if (self._vref_constant_input is not None or type(millivolts) is not int
                or not 1 <= millivolts <= 0xffff or type(provenance) is not str
                or not provenance.strip() or len(provenance) > 256
                or self.api_names.get(45) != "VmReadVrefConstant"):
            raise ValueError("Vref constant input requires an explicit millivolt value and SDK binding")
        self._vref_constant_input = {"millivolts": millivolts, "provenance": provenance}

    def enable_native_guest_wait_timer_input(self, provenance):
        """Allow bounded VM timer expiry while the retained native controller is exactly idle."""
        native = self.native_controller
        if (self._native_guest_wait_timer_input is not None or type(provenance) is not str
                or not provenance.strip() or len(provenance) > 256 or native is None
                or native.guest_clock_diagnostic is None
                or native.guest_clock_diagnostic.get("machine") is not self):
            raise ValueError("native guest-wait timer input requires the paused shared-clock profile")
        self._native_guest_wait_timer_input = provenance

    def _advance_native_guest_wait_timer(self, milliseconds, dispatch):
        native = self.native_controller
        cpu = native.cpu
        diagnostic = native.guest_clock_diagnostic
        target = self.messages.now_ms + milliseconds
        pending_adc = native.adc_requests
        if (self._native_guest_wait_timer_input is None or type(milliseconds) is not int
                or milliseconds <= 0 or not self.messages.now_ms < target <= 600000
                or diagnostic is None or diagnostic.get("machine") is not self
                or native.virtual_milliseconds() != self.messages.now_ms
                or dispatch.get("stop") != "queues-idle"
                or cpu._fault is not None or cpu.frame_stack or cpu.pc != 0x7fffff
                or cpu.event_timer_registers is not None or cpu.banked_registers is not None
                or any(cpu.read(word) for word in (0xe897, 0xe898, 0xe899, 0xe89a, 0xe89b,
                                                   0xe89c, 0xe89d, 0xe89e, 0xe89f, 0xe8a0, 0xe8a1))
                or pending_adc is not None and pending_adc._pending_records() is not None
                or native.primitive_confirmation() is not None):
            raise UnsupportedInstruction("native timer/interrupt dispatch is not modeled; no future event invented")
        event = {"fromMilliseconds": self.messages.now_ms, "toMilliseconds": target,
                 "delayMilliseconds": milliseconds, "provenance": self._native_guest_wait_timer_input,
                 "nativeQueuesIdle": True, "nativeROMExecuted": False,
                 "nativeInterruptsGenerated": False, "syntheticTiming": True}
        diagnostic["baseGuestSteps"] = self.steps
        diagnostic["baseMilliseconds"] = target
        self._native_guest_wait_timer_events.append(event)
        return event

    def enable_i2c_no_peer_diagnostic(self):
        native = self.native_controller
        if (self.i2c_no_peer_diagnostic_enabled or native is None
                or native.guest_clock_diagnostic is None or native.guest_clock_diagnostic["machine"] is not self
                or self.api_names.get(149) != "I2cTransfer"
                or self.messages is None or self.messages.now_ms != native.virtual_milliseconds()):
            raise ValueError("I2C no-peer diagnostic requires the paused shared-clock guest profile")
        self.i2c_no_peer_diagnostic_enabled = True

    def enable_i2c_eeprom_diagnostic(self, image):
        native = self.native_controller
        if (self.i2c_eeprom_diagnostic is not None or not self.i2c_no_peer_diagnostic_enabled
                or native is None or native.guest_clock_diagnostic is None
                or native.guest_clock_diagnostic["machine"] is not self
                or type(image) is not bytes or not 8 <= len(image) <= 65536):
            raise ValueError("virtual EEPROM requires one explicit bounded byte image and shared clock")
        self.i2c_eeprom_diagnostic = bytearray(image)
        self.i2c_eeprom_input_sha256 = hashlib.sha256(image).hexdigest()

    def enable_dsp_load_diagnostic(self):
        native = self.native_controller
        if (self.dsp_load_diagnostic_enabled or self._captured_kalimba_inputs is not None or native is None
                or native.guest_clock_diagnostic is None
                or native.guest_clock_diagnostic["machine"] is not self
                or native.vm_image_diagnostic is None
                or native.cpu.dsp_control_registers is not None
                or self.api_names.get(136) != "KalimbaLoad"):
            raise ValueError("DSP load diagnostic requires the pinned guest image and shared clock")
        self.dsp_load_diagnostic_enabled = True

    def enable_captured_kalimba_load(self, outer, nested, *, back_voice_task=False):
        from native_kalimba_inflight import captured_inputs
        if (self._captured_kalimba_inputs is not None or self.dsp_load_diagnostic_enabled
                or self.native_controller is None or self.native_controller.reference_dsp_load_attempted):
            raise ValueError("capture replay requires an unused native loader")
        captured_inputs(outer, nested)
        self._captured_kalimba_inputs = deepcopy((outer, nested))
        self._back_captured_voice_task = back_voice_task

    def enable_uart_rx_diagnostic(self):
        native = self.native_controller
        if (self.uart_rx_diagnostic_enabled or self.uart is None or self.messages is None
                or native is None or native.guest_clock_diagnostic is None
                or native.guest_clock_diagnostic["machine"] is not self
                or self.uart.rx_task != 0xb775
                or (self.read(0xb775), self.read(0xb776)) != (2, 0x1280)
                or self.rom_start < 0x7400):
            raise ValueError("UART RX requires the original registered v147 source task and shared clock")
        self.uart.enable_rx()
        self.uart_rx_diagnostic_enabled = True

    def _queue_uart_rx_notification(self):
        if self.uart_rx_notification_pending or not self.uart.rx_size(self.uart.rx_source):
            return
        self.messages.ensure_capacity()
        if not any(end > start for start, end in self.heap.free_spans):
            raise UnsupportedInstruction("UART RX notification has no owned message storage")
        payload = self.heap.allocate(1)
        self.write(payload, self.uart.rx_source)
        self.messages.send(self.uart.rx_task, 0x8021, payload)
        self.queued_payloads.add(payload)
        self.uart_rx_system_payloads.add(payload)
        self.uart_rx_notification_pending = True

    def feed_uart_rx(self, data):
        if not self.uart_rx_diagnostic_enabled or type(data) is not bytes or not data:
            raise ValueError("UART RX requires explicit nonempty MCU-produced bytes")
        if not self.uart_rx_notification_pending:
            self.messages.ensure_capacity()
            if not any(end > start for start, end in self.heap.free_spans):
                raise UnsupportedInstruction("UART RX notification has no owned message storage")
        self.uart.rx_feed(data)
        self._queue_uart_rx_notification()
        return len(data)

    def queue_service(self, selector, call):
        if self.messages is None:
            raise UnsupportedInstruction("message service requires explicit virtual scheduling")
        task, message_id, stack = self.reg["AL"], self.reg["AH"], self.reg["Y"] + 3
        if selector in (16, 19):
            payload = self.read(stack)
            copied = 0
            if message_id >= 0x8000:
                raise UnsupportedInstruction("system-message payload ownership is not modeled by the application queue")
            if payload in self.queued_payloads or any(delivered[1] == payload and payload for delivered in self.delivered_messages):
                raise UnsupportedInstruction("message payload ownership has already transferred")
            if payload in self.heap.blocks and any(payload <= recipient < payload + self.heap.blocks[payload]
                    for recipient in self.registered_tasks()):
                raise UnsupportedInstruction("message payload cannot consume a registered task descriptor")
            if payload and payload not in self.heap.blocks:
                original = payload
                payload, words = self.copy_stack_message(payload)
                copied = payload
                call.update(originalStackPayload=original, copiedPayload=payload, copiedWords=words,
                    copyContract="SDK MESSAGE_MAKE size word and live compiler-frame locals")
            try:
                if selector == 16:
                    delay = self.caller_u32(1)
                    message = self.messages.send_later(task, message_id, payload, delay)
                    call["delayMilliseconds"] = delay
                else:
                    message = self.messages.send_conditionally(task, message_id, payload, self.read(stack + 1))
            except Exception:
                if copied:
                    self.release_message(copied)
                raise
            if payload:
                self.queued_payloads.add(payload)
            call.update(task=task, messageID=message_id, payload=payload, deadlineMilliseconds=message.due_ms)
        elif selector == 17:
            bridge = self.native_controller.vm_messages if self.native_controller is not None else None
            first = next((message for message in self.messages.pending
                if message.task == task and message.message_id == message_id), None)
            if bridge is not None and first is not None and first.payload in bridge.owned:
                raise UnsupportedInstruction("native system message cancellation is not modeled; ownership preserved")
            removed = self.messages.cancel_first(task, message_id)
            if removed is not None and removed.payload:
                self.queued_payloads.remove(removed.payload)
                self.release_message(removed.payload)
            self.reg["AL"] = int(removed is not None)
            call.update(task=task, messageID=message_id, removed=removed is not None)
        elif selector == 21:
            if type(task) is not int or not 1 <= task <= 65535 or not self.buffer_valid(task, 2):
                raise UnsupportedInstruction("MessageFlushTask requires a complete nonnull application TaskData")
            self.read(task)
            self.read(task + 1)
            bridge = self.native_controller.vm_messages if self.native_controller is not None else None
            registered = self.registered_tasks()
            if task in registered or bridge is not None and task == bridge.task:
                raise UnsupportedInstruction("MessageFlushTask cannot deregister firmware/native recipients; ownership preserved")
            selected = tuple(message for message in self.messages.pending if message.task == task)
            payloads = [message.payload for message in selected if message.payload]
            if (len(set(payloads)) != len(payloads) or any(message.message_id >= 0x8000 for message in selected)
                    or any(payload not in self.heap.blocks or payload not in self.queued_payloads
                        or any(delivered[1] == payload for delivered in self.delivered_messages)
                        or bridge is not None and payload in bridge.owned for payload in payloads)
                    or any(message.payload in payloads for message in self.messages.pending if message.task != task)):
                raise UnsupportedInstruction("MessageFlushTask requires unique queued application payload ownership")
            flushed = self.messages.flush_task(task)
            for message in flushed.messages:
                if message.payload:
                    self.queued_payloads.remove(message.payload)
                    self.release_message(message.payload)
            self.reg["AL"] = flushed.count
            call.update(task=task, removedMessages=flushed.count, taskMemoryFreed=False,
                registrationScope="unregistered application task only", nativeROMBodyExecuted=False)
        elif selector == 18:
            if not self.buffer_valid(task, 3, writing=True):
                raise UnsupportedInstruction("MessageWait needs a writable three-word consumer buffer")
            if self.native_controller is not None:
                if (self.native_controller.att_startup is not None
                        and self.native_controller.vm_messages.att_binding is not None):
                    self.native_controller.vm_messages.sync_att_from_guest(self)
                if (self.native_controller.adc_requests is not None
                        and self.native_controller.adc_requests.binding is not None):
                    self.native_controller.adc_requests.sync_from_guest(self)
                if (self.native_controller.vm_messages is not None and self.native_controller.clock_random_input is None
                        and self.messages.now_ms != 0):
                    raise UnsupportedInstruction("native VM reference dispatch requires explicit virtual time zero")
                self.synchronize_native_clock()
                result = (self.native_controller.pump_controller() if self.native_controller.startup_calls
                    else self.native_controller.dispatch_dm())
                call["nativeDMDispatch"] = result
                self.synchronize_native_clock()
                confirmation = self.native_controller.primitive_confirmation()
                if confirmation is not None:
                    boundary = self.att_boundary if confirmation["messageID"] == 0x12 else self.controller_boundary
                    if boundary is not None:
                        boundary.update(status="native-confirmation-awaiting-vm-transfer",
                            confirmationGenerated=True, confirmationTransferredToVM=False)
                    bridge = self.native_controller.vm_messages
                    if bridge is None:
                        raise UnsupportedInstruction("original native registration confirmation is queued; "
                            "native-to-VM message transfer ABI is not yet modeled")
                    # This model is synchronous: no guest queue mutation occurs
                    # between preflight and admission of the native delivery.
                    self.messages.ensure_capacity()
                    delivery = bridge.take_confirmation(task, now_ms=self.messages.now_ms)
                    self.synchronize_native_clock()
                    self.messages.send(delivery["task"], delivery["messageID"], delivery["logicalPayload"])
                    self.queued_payloads.add(delivery["logicalPayload"])
                    if boundary is not None:
                        boundary.update(status="native-confirmation-transferred-to-vm", confirmationTransferredToVM=True)
                    call["nativeVMTransfer"] = delivery
                if self.native_controller.vm_messages is not None and self.native_controller.cpu.read(0xe89d):
                    raise UnsupportedInstruction("original RFCOMM request is queued; "
                        "native RFCOMM task startup/dispatch is not yet modeled")
            result = self.messages.wait(read_word=self.read)
            if result.reason == "deadline":
                if self.native_controller is not None and self.native_controller.vm_messages is not None:
                    if self.native_controller.clock_random_input is None:
                        raise UnsupportedInstruction("native VM reference timers are frozen at time zero; no future event invented")
                    call["nativeGuestWaitTimerInput"] = self._advance_native_guest_wait_timer(
                        result.sleep_ms, call["nativeDMDispatch"])
                if self.messages.now_ms + result.sleep_ms > 600000:
                    raise UnsupportedInstruction("virtual scheduler time budget")
                if self.reference_board is not None and self.reference_board.watchdog_deadline is not None:
                    deadline = self.reference_board.watchdog_deadline
                    if deadline <= self.messages.now_ms + result.sleep_ms:
                        self.messages.advance_to(deadline)
                        self.reference_board.observe_time(deadline)
                self.messages.advance_by(result.sleep_ms)
                result = self.messages.wait(read_word=self.read)
            if result.delivery is None:
                raise UnsupportedInstruction(f"MessageWait blocked on {result.reason}; no input event invented")
            for offset, word in enumerate(result.consumer_words):
                self.write(task + offset, word)
            message = result.delivery
            if message.payload:
                self.queued_payloads.remove(message.payload)
            self.delivered_messages.append((message.message_id, message.payload))
            if message.message_id == 0x8021 and message.payload in self.uart_rx_system_payloads:
                self.uart_rx_notification_pending = False
            call.update(task=message.task, messageID=message.message_id, payload=message.payload,
                virtualMilliseconds=self.messages.now_ms)
        elif selector == 20:
            identity = (task, message_id)  # Here AL=id, AH=payload, not a task/id pair.
            bridge = self.native_controller.vm_messages if self.native_controller is not None else None
            if bridge is not None and message_id in bridge.owned:
                if identity not in self.delivered_messages:
                    raise UnsupportedInstruction("native MessageFree does not match a delivered owned message")
                bridge.release(task, message_id)
                self.delivered_messages.remove(identity)
                call.update(messageID=task, payload=message_id, nativePayloadReleased=True)
                return
            if task == 0x8021 and message_id in self.uart_rx_system_payloads:
                if identity not in self.delivered_messages:
                    raise UnsupportedInstruction("UART RX MessageFree lacks its delivered owned payload")
                self.release_message(message_id)
                self.delivered_messages.remove(identity)
                self.uart_rx_system_payloads.remove(message_id)
                call.update(messageID=task, payload=message_id, virtualUARTSystemPayloadReleased=True)
                return
            if task >= 0x8000:
                raise UnsupportedInstruction("MessageFree system/controller ownership is not modeled")
            if identity not in self.delivered_messages:
                raise UnsupportedInstruction("MessageFree does not match a delivered owned message")
            self.release_message(message_id)
            self.delivered_messages.remove(identity)
            call.update(messageID=task, payload=message_id)

    def service(self):
        try:
            # Each successful path synchronizes before returning to the guest.
            return self._service()
        except Exception:
            # Successful native instructions consume virtual time even when a
            # later native instruction reaches a terminal unsupported boundary.
            try:
                self.synchronize_native_clock()
            except Exception as error:
                self.native_clock_sync_error = str(error)
            raise

    def _validate_extension(self, selector, upgrade_sink, icon_map):
        # The enabled extensions depend on live controller and device state.
        extra = {28: "BootGetMode", 60: "NativePauseForDebug"}
        if self.reference_board is not None:
            extra.update(self.reference_board.APIS)
            extra[122] = "MessageBlueStackTask"
            extra[118] = "VmSendDmPrim"
        if self.volatile_ps_writes:
            extra[26] = "PsFreeCount"
        if upgrade_sink:
            extra.update({64: "SinkClaim", 65: "SinkMap", 66: "SinkFlush", 84: "SinkClose"})
        if self.upgrade_flash is not None:
            extra.update({206: "PartitionGetInfo", 207: "PartitionSetMessageDigest",
                220: "StreamPartitionResumeSink", 221: "PartitionSinkGetPosition"})
        if self.native_controller is not None:
            if (self.dsp_load_diagnostic_enabled
                    or self.native_controller.cpu.dsp_control_registers is not None):
                extra[136] = "KalimbaLoad"
                extra[138] = "KalimbaSendMessage"
            if self.native_controller.reference_dsp_stream_ports_initialized:
                extra[135] = "StreamKalimbaSink"
            if (self.native_controller.first_stream_connect_enabled
                    or self.native_controller.vm_image_diagnostic is not None
                    and self.frame_entry_words[-2:] == [0x3cf8e, 0xf2]):
                extra[75] = "StreamConnect"
            extra[78] = "StreamConfigure"
            if self.native_controller.vm_messages is not None:
                extra[33] = "VmGetAvailableAllocations"
            if self.native_controller.reset_input is not None:
                extra[180] = "VmGetResetSource"
            if self.native_controller.power_source_startup is not None:
                extra[190] = "VmGetPowerSource"
            if self.native_controller.micbias_input is not None:
                extra[170] = "MicbiasConfigure"
            if self.native_controller.att_startup is not None:
                extra[181] = "VmSendAttPrim"
                extra[184] = "VmAddAdvertisingReportFilter"
            if self.native_controller.adc_requests is not None:
                extra[46] = "AdcRequest"
            if self.native_controller.sdp_startup is not None:
                extra[120] = "VmGetHandleFromPointer"
                extra[119] = "VmSendSdpPrim"
            if (self.native_controller.baseband_startup is not None
                    and self.native_controller.vm_messages is not None):
                extra[121] = "VmGetPointerFromHandle"
            if self.native_controller.power_input is not None:
                extra.update({164: "PsuGetVregEn", 167: "ChargerStatus"})
            if self.native_controller.psu_input is not None:
                extra[165] = "PsuConfigure"
            if self.native_controller.clock_random_input is not None:
                extra[34] = "VmGetClock"
            if self.native_controller.filesystem_input is not None:
                extra[204] = "PartitionMountFilesystem"
                extra[166] = "ChargerConfigure"
            if self.native_controller.vm_messages is not None:
                extra[114] = "VmSendRfcommPrim"
            if self.native_controller.vm_image_diagnostic is not None:
                extra[106] = "StreamRingtoneSource"
                extra[131] = "FileFind"
                extra[134] = "StreamFileSource"
            if (self.native_controller.baseband_startup is not None
                    and self.native_controller.baseband_startup.initialization is not None):
                extra[30] = "BootGetPreservedWord"
                extra[31] = "BootSetPreservedWord"
                extra[29] = "BootSetMode"
            extra[125] = "SinkGetBdAddr"
            extra[140] = "MessageKalimbaTask"
        if self.i2c_no_peer_diagnostic_enabled:
            extra[149] = "I2cTransfer"
        if self.uart is not None:
            extra.update({105: "StreamUartConfigure", 104: "StreamUartSink", 81: "StreamSourceFromSink",
                82: "StreamSinkFromSource", 61: "MessageSinkTask", 63: "SinkSlack", 64: "SinkClaim",
                65: "SinkMap", 66: "SinkFlush", 59: "PioGetCts"})
            if self.uart_rx_diagnostic_enabled:
                extra.update({68: "SourceSize", 70: "SourceMap", 72: "SourceDrop"})
            if self.native_controller is not None and self.native_controller.mmu_page_input is not None:
                extra[107] = "StreamAudioSource"
                extra[108] = "StreamAudioSink"
                extra[83] = "SourceClose"
                extra[84] = "SinkClose"
                if self.native_controller.audio_control_input is not None:
                    extra[79] = "SourceConfigure"
                    extra[80] = "SinkConfigure"
                    extra[86] = "SinkSynchronise"
        if self.host_tasks is not None and self.pio is not None:
            extra[48] = "MessagePioTask"
        if self.host_tasks is not None and self.reference_board is not None:
            extra[168] = "MessageChargerTask"
            extra[22] = "MessageSystemTask"
            extra[197] = "MessageAttTask"
        if self.bccmd_contract is not None:
            extra[245] = "MessageHostBccmdTask"
        if self._vref_constant_input is not None:
            extra[45] = "VmReadVrefConstant"
        if icon_map:
            extra[70] = "SourceMap"
        if selector == 87 and self._native_voice_route is not None:
            extra[87] = "SourceSynchronise"
        if selector not in extra:
            raise UnsupportedInstruction(f"unimplemented assisted service {selector}: {self.api_names.get(selector)}")
        if self.api_names.get(selector) != extra[selector]:
            raise UnsupportedInstruction("assisted extension is not bound to the original SDK name")

    def _service(self):
        selector = self.reg["X"]
        row = self.wrapper_branches.get(self.previous_instruction)
        self.pending_trap = {"selector": selector, "sdkAPIName": self.api_names.get(selector),
            "AL": self.reg["AL"], "AH": self.reg["AH"], "Y": self.reg["Y"]}
        if (row is None or row["selector"] != selector or not self.frame_stack
                or self.frame_stack[-1][1] != 3 or self.frame_entry_words[-1] != row["entryWord"]):
            raise UnsupportedInstruction("HLE entry is not a canonical executed assisted wrapper")
        upgrade_sink = self.upgrade_flash is not None and self.upgrade_flash.owns_sink(self.reg["AL"])
        resources = self._native_ui_resources
        icon_map = (selector == 70 and resources is not None
                    and resources.matches_source(self.reg["AL"]))
        # Base services are bound in __init__. Queue selectors have fixed
        # bindings, so neither needs the dynamic extension table on each call.
        if selector in self.QUEUE_APIS:
            if self.api_names.get(selector) != self.QUEUE_APIS[selector]:
                raise UnsupportedInstruction("assisted extension is not bound to the original SDK name")
        elif selector not in self.IMPLEMENTED:
            self._validate_extension(selector, upgrade_sink, icon_map)
        if len(self.hle_calls) >= self.MAX_HLE_CALLS:
            raise UnsupportedInstruction("HLE service budget")
        call = dict(self.pending_trap)
        pointer = self.reg["AL"]
        self.synchronize_native_clock()
        if self.reference_board is not None and (
                self.native_controller is None or self.native_controller.clock_random_input is None):
            self.reference_board.observe_time(self.messages.now_ms if self.messages is not None else 0)
        voice = self._native_voice_route.try_call() if (self._native_voice_route is not None
            and self.frame_entry_words[-2:-1] == [0x23469]) else None
        if voice is None and self._voice_no_link is not None and self.frame_entry_words[-2:-1] == [0x23469]:
            voice = self._voice_no_link.try_call()
        if voice is None and self._post_rate is not None and self._voice_rate_result is not None:
            voice = self._post_rate.try_call()
        if voice is not None:
            self.reg.update(AL=voice["returnedNativeAL"], AH=0)
            call.update(voice, nativeInstructionModel=True, fullAssistedWrapperExecuted=False)
        elif selector == 87:
            raise UnsupportedInstruction("SourceSynchronise requires its observed stock voice call site")
        elif selector in self.QUEUE_APIS:
            self.queue_service(selector, call)
        elif selector in (49, 50, 51, 53, 57):
            if self.pio is None:
                raise UnsupportedInstruction("PIO service requires an explicit virtual-board input fixture")
            mask = (self.reg["AH"] << 16) | self.reg["AL"]
            if selector == 50:
                result = self.pio.get()
            elif selector == 49:
                result = self.pio.set_debounce(mask, self.read(self.reg["Y"] + 3), self.read(self.reg["Y"] + 4))
            else:
                bits = self.caller_u32()
                if selector == 53:
                    result = self.pio.set_direction(mask, bits)
                elif selector == 51:
                    result = self.pio.set_output(mask, bits)
                else:
                    result = self.pio.set_map(mask, bits)
                call["bits"] = bits
            call.update(mask=mask, returnedMask=result)
            self.return_u32(result)
        elif selector == 114:
            words = self.stack_message_words(pointer)
            result = self.native_controller.send_rfcomm(pointer, words)
            self.reg.update(result["voidABIRegisters"])
            call.update(nativeInstructionModel=True, nativeInstructions=result["nativeInstructions"],
                primitiveWords=words, nativeRFCOMMQueueHead=result["nativeQueueHead"],
                controllerCompletionGenerated=False)
        elif selector == 118:
            security = (self.native_controller.security_heap if self.native_controller is not None else None)
            heap_ingress = security is not None and pointer in self.heap.blocks
            if heap_ingress:
                words, synthetic = security.request_words(self, pointer)
                self.controller_boundary = {"apiName": "VmSendDmPrim", "selector": 118,
                    "pointer": pointer, "storage": "explicit-hle-to-native-owned-heap-marshalling",
                    "words": list(words), "syntheticGuestOffsets": list(synthetic),
                    "wordInitializationBasis": "guest writes plus explicit synthetic heap backing/tail input where supplied",
                    "primitiveType": words[0], "status": "observed-not-consumed",
                    "nativeControllerExecuted": False, "confirmationGenerated": False,
                    "abiCompatibilityVerified": False, "fullNativeVMHeapBackend": False}
            else:
                self.observe_dm_boundary(pointer)
            if self.native_controller is None:
                raise UnsupportedInstruction("DM primitive requires unresolved native controller dispatch; request observed, not consumed")
            self.controller_boundary["status"] = "native-dispatch-incomplete"
            if heap_ingress:
                result = security.send(pointer, words, synthetic)
                count = self.heap.release(pointer)
                self.initialized_data.difference_update(range(pointer, pointer + count))
                security.ingress[-1]["sourceReleased"] = True
                self.controller_boundary.update(sourceReleased=True,
                    nativeLogicalPointer=result["nativeLogicalPointer"], nativePayload=result["nativePayload"])
            else:
                words = tuple(self.controller_boundary["words"])
                eir = self.native_controller.eir_startup
                result = (eir.send(pointer, words) if eir is not None and words[0] == 0x0c52
                    else self.native_controller.send_dm(pointer, words))
            self.reg.update(result["voidABIRegisters"])
            self.controller_boundary.update(status="queued-by-original-native-instructions",
                nativeInstructionModel=True, nativeInstructions=result["nativeInstructions"],
                nativeControllerExecuted=True,
                nativeQueueHead=result["nativeQueueHead"])
            call.update(nativeInstructionModel=True, nativeInstructions=result["nativeInstructions"],
                controllerCompletionGenerated=False)
        elif selector == 22:
            self.reg["AL"] = self.host_tasks.register_system_task(pointer)
            call.update(task=pointer, previousTask=self.reg["AL"], systemEventsGenerated=0,
                nativeROMBodyExecuted=False, virtualRegistrationOnly=True)
        elif selector == 197:
            native_registration = None
            if self.native_controller is not None and self.native_controller.att_startup is not None:
                self.host_tasks._validate_task(pointer, "MessageAttTask", allow_zero_handler=True)
                if pointer not in self.heap.blocks:
                    raise UnsupportedInstruction("native ATT registration requires an owned heap TaskData base")
                native_registration = self.native_controller.vm_messages.register_att(pointer,
                    tuple(self.read(pointer + n) for n in range(2)), (pointer, self.heap.blocks[pointer]))
            self.reg["AL"] = self.host_tasks.register_att_task(pointer)
            if native_registration is not None:
                if native_registration["previousTask"] != self.reg["AL"]:
                    raise UnsupportedInstruction("native and guest ATT recipient history disagree")
                call.update(native_registration, nativeInstructionModel=True)
            call.update(task=pointer, previousTask=self.reg["AL"], attEventsGenerated=0,
                nativeROMBodyExecuted=native_registration is not None,
                virtualRegistrationOnly=native_registration is None, bleConnectionGenerated=False,
                handlerMayBeInitializedLater=True)
        elif selector == 48:
            self.reg["AL"] = self.host_tasks.register_pio_task(pointer)
            call.update(task=pointer, previousTask=self.reg["AL"], pioEventsGenerated=0, nativeROMBodyExecuted=False)
        elif selector == 168:
            self.reg["AL"] = self.host_tasks.register_charger_task(pointer)
            call.update(task=pointer, previousTask=self.reg["AL"], chargerEventsGenerated=0, nativeROMBodyExecuted=False)
        elif (selector == 81 and pointer == 0xffff and self.native_controller is not None
                and self.frame_entry_words[-2:] == [0x230bd, 0x10a]):
            result = self.native_controller.source_from_invalid_sink(pointer)
            self.reg["AL"] = result["returnedSource"]
            call.update(result, nativeInstructionModel=True)
        elif (selector == 81 and self.native_controller is not None
                and len(self.native_controller.reference_dsp_stream_sinks) == 1
                and pointer == self.native_controller.reference_dsp_stream_sinks[0]["returnedNativeAL"]):
            result = self.native_controller.reference_stream_setup(81, pointer)
            self.reg["AL"], self.reg["AH"] = result["returnedAL"], 0
            call.update(result, nativeInstructionModel=True,
                virtualKalimbaSinkSource=True, audioSamplesExchanged=False)
        elif (selector == 61 and self.native_controller is not None
                and pointer in self.native_controller._reference_audio_sinks):
            from native_tone_sink_task import message_stock_tone_sink_task
            result = message_stock_tone_sink_task(self)
            self.reg.update(AL=result["returnedNativeAL"], AH=0)
            call.update(result, nativeInstructionModel=True, fullAssistedWrapperExecuted=False)
        elif icon_map:
            self.reg["AL"] = resources.map_source(pointer)
            call.update(returnedSourceWindow=self.reg["AL"], nativeIconSourceToken=pointer,
                stockUIResourceContract=True, nativeSourceMapExecuted=False, readOnly=True)
        elif upgrade_sink and selector == 84:
            self.reg["AL"] = int(self.upgrade_flash.close())
            call.update(virtualUpgradeSink=True, returnedBoolean=self.reg["AL"],
                stagedReadbackVerified=bool(self.reg["AL"]), bootSelected=False)
        elif upgrade_sink and selector in (64, 65, 66):
            count = self.reg["AH"]
            if selector == 64:
                self.reg["AL"] = self.upgrade_flash.claim(count)
                call.update(claimedOffset=self.reg["AL"], byteCount=count)
            elif selector == 65:
                self.reg["AL"] = self.upgrade_flash.map_sink()
                call.update(returnedByteWindow=self.reg["AL"])
            else:
                self.reg["AL"] = int(self.upgrade_flash.flush(count))
                call.update(returnedBoolean=self.reg["AL"], flushedBytes=count if self.reg["AL"] else 0)
            call["virtualUpgradeSink"] = True
        elif self.uart is not None and selector in (105, 104, 81, 82, 61, 63, 64, 65, 66, 59, 68, 70, 72):
            native_setup = None
            if (selector in (105, 104, 81, 82) and self.native_controller is not None
                    and self.native_controller.mmu_page_input is not None):
                if selector == 105:
                    self.uart.validate_configuration(pointer, self.reg["AH"], self.read(self.reg["Y"] + 3))
                elif selector == 104:
                    self.uart.sink()
                elif selector == 81:
                    self.uart.source_from_sink(pointer)
                else:
                    self.uart.sink_from_source(pointer)
                native_setup = self.native_controller.reference_stream_setup(selector, pointer, self.reg["AH"],
                    self.read(self.reg["Y"] + 3) if selector == 105 else 0)
            if selector == 105:
                configuration = (pointer, self.reg["AH"], self.read(self.reg["Y"] + 3))
                self.uart.configure(*configuration)
                call["configurationWords"] = configuration
            elif selector == 59:
                self.reg["AL"] = self.uart.cts()
                call["returnedCTSWord"] = self.reg["AL"]
            elif selector == 104:
                self.reg["AL"] = self.uart.sink()
                call["returnedSink"] = self.reg["AL"]
            elif selector in (81, 82):
                self.reg["AL"] = (self.uart.source_from_sink(pointer) if selector == 81
                    else self.uart.sink_from_source(pointer))
                call["returnedStream"] = self.reg["AL"]
            elif selector == 61:
                task = self.reg["AH"]
                if not self.buffer_valid(task, 2):
                    raise UnsupportedInstruction("virtual UART task requires complete initialized TaskData")
                handler = (self.read(task) << 16) | self.read(task + 1)
                if not 0 < handler < len(self.words):
                    raise UnsupportedInstruction("virtual UART TaskData handler is outside the supplied guest code")
                self.reg["AL"] = self.uart.register_task(pointer, task)
                call.update(task=task, previousTask=self.reg["AL"], peerMessagesGenerated=0)
            elif selector == 63:
                self.reg["AL"] = self.uart.slack(pointer)
                call["returnedSlack"] = self.reg["AL"]
            elif selector == 68:
                self.reg["AL"] = self.uart.rx_size(pointer)
                call["returnedSourceBytes"] = self.reg["AL"]
            elif selector == 70:
                self.reg["AL"] = self.uart.rx_map(pointer)
                call["returnedSourceWindow"] = self.reg["AL"]
            elif selector == 72:
                count = self.reg["AH"]
                self.uart.rx_drop(pointer, count)
                if count:
                    self._queue_uart_rx_notification()
                call.update(droppedSourceBytes=count, remainingSourceBytes=self.uart.rx_size(pointer))
            elif selector == 65:
                self.reg["AL"] = self.uart.map(pointer)
                call["returnedByteWindow"] = self.reg["AL"]
            elif selector == 64:
                self.reg["AL"] = self.uart.claim(pointer, self.reg["AH"])
                call["claimedOffset"] = self.reg["AL"]
            else:
                count = self.reg["AH"]
                self.reg["AL"] = int(self.uart.flush(pointer, count))
                call.update(returnedBoolean=self.reg["AL"], transmittedBytes=count, peerMessagesGenerated=0)
            call.update(virtualUARTContract=True, nativeUARTInstructionsExecuted=False, physicalUARTAccess=False)
            if native_setup is not None:
                if selector != 105 and self.reg["AL"] != native_setup["returnedAL"]:
                    raise UnsupportedInstruction("original native UART handle disagrees with the explicit HLE capture input")
                call.update(native_setup, nativeInstructionModel=True, nativeUARTInstructionsExecuted=True,
                    nativeUARTDataPlaneExecuted=False)
        elif selector in (107, 83):
            result = self.native_controller.reference_stream_setup(selector, pointer, self.reg["AH"],
                self.read(self.reg["Y"] + 3) if selector == 107 else 0)
            self.reg["AL"] = result["returnedAL"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 106:
            from native_ringtone_source import open_stock_ringtone
            result = open_stock_ringtone(self)
            self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
            call.update(result, nativeInstructionModel=True, fullAssistedWrapperExecuted=False)
        elif selector == 108:
            channel = self.read(self.reg["Y"] + 3)
            observed = ((self.frame_entry_words[-2:], pointer, self.reg["AH"], channel) in
                (([0x2364, 0x14a], 3, 0, 2), ([0x3d5a0, 0x14a], 3, 0, 0),
                 ([0x3d5a0, 0x14a], 3, 0, 1), ([0x23469, 0x14a], 3, 0, 0),
                 ([0x3d07b, 0x14a], 3, 0, 0), ([0x3d07b, 0x14a], 3, 0, 1)))
            if not observed:
                raise UnsupportedInstruction("StreamAudioSink requires the observed startup call site and tuple")
            result = self.native_controller.open_reference_audio_sink(pointer, self.reg["AH"], channel)
            self.reg["AL"], self.reg["AH"] = result["returnedAL"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="SDK19.9 class 4 clears AH; v147 compatibility unverified")
        elif selector == 84:
            if self.frame_entry_words[-2:] not in ([0x2364, 0x116], [0x3d5a0, 0x116]):
                raise UnsupportedInstruction("SinkClose requires the observed audio startup call site")
            result = self.native_controller.close_reference_audio_sink(pointer)
            self.reg["AL"] = result["returnedAL"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 140:
            if (pointer != 0xb966 or self.frame_entry_words[-2:] != [0x230bd, 0x1b1]
                    or not self.buffer_valid(pointer, 2)
                    or (self.read(pointer), self.read(pointer + 1)) != (2, 0x369b)):
                raise UnsupportedInstruction("Kalimba task registration requires the observed guest TaskData")
            result = self.native_controller.register_reference_kalimba_task(pointer)
            self.reg["AL"], self.reg["AH"] = result["previousTask"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="SDK19.9 class 1 clears AH; v147 compatibility unverified")
        elif selector == 136:
            native = self.native_controller
            view = native.vm_image_diagnostic
            if (view is None or pointer != view.dsp_file_index or pointer != 100
                    or self.frame_entry_words[-2:] != [0x230bd, 0x19d]
                    or native.cpu.read(0xe2cf) != 0xb966):
                raise UnsupportedInstruction("DSP diagnostic requires the observed pinned KAP lookup and callback")
            if self._captured_kalimba_inputs is not None:
                from native_kalimba_inflight import run_captured_kalimba_load
                if native.reference_dsp_load_attempted:
                    raise UnsupportedInstruction("captured DSP inputs only describe the first load")
                native._call(0x18838, 0)  # Original deferred-wakeup table initializer.
                if self._back_captured_voice_task:
                    from native_kalimba_task_backing import captured_kalimba_task_backing
                    with captured_kalimba_task_backing(native, self) as backing:
                        result = run_captured_kalimba_load(native, pointer, *self._captured_kalimba_inputs)
                    result["stockTaskValidationReads"] = list(backing.accesses)
                else:
                    result = run_captured_kalimba_load(native, pointer, *self._captured_kalimba_inputs)
                self.reg.update(AL=result["returnedNativeAL"], AH=0)
                call.update(result, nativeInstructionModel=True, capturedKalimbaLoad=True)
            elif self.dsp_load_diagnostic_enabled:
                self.reg["AL"], self.reg["AH"] = 1, 0
                call.update(syntheticDSPResult=True, dspCodeExecuted=False,
                    nativeROMBodyExecuted=False, referenceLoaderCompatibilityVerified=False,
                    guestReturnProjection="explicit synthetic success to inspect subsequent guest code")
            elif native.cpu.dsp_control_registers is not None:
                if native.cpu.dsp_event_gate is not None and native.cpu.read(0xddbe) == 1:
                    result = native.load_reference_kalimba_after_host_selected_ready(pointer)
                else:
                    result = native.load_reference_kalimba_sampled_failure(pointer)
                self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
                call.update(result, nativeInstructionModel=True,
                    guestReturnProjection=("original native success after host-selected reference READY; v147 ABI unverified"
                        if result["returnedNativeAL"] else
                        "original native failure with sampled registers; v147 ABI unverified"))
            else:
                raise UnsupportedInstruction("KalimbaLoad requires modeled DSP hardware")
        elif (selector == 138 and pointer == 0x1070 and self._voice_rate_peer is not None
                and self.frame_entry_words[-2:] == [0x23469, 0x1a7]):
            from native_voice_rate_exchange import run_voice_rate_exchange
            if self._voice_rate_result is not None:
                raise UnsupportedInstruction("voice rate observation only describes the first exchange")
            result = run_voice_rate_exchange(self, self._voice_rate_peer)
            self._voice_rate_result = result
            self.reg.update(AL=result["returnedNativeAL"], AH=0)
            call.update(result, nativeInstructionModel=True)
        elif selector == 138:
            native = self.native_controller
            view = native.vm_image_diagnostic
            if (self._voice_rate_result is not None and self._voice_rate_result["returnedNativeAL"]
                    and pointer == 4 and self.frame_entry_words[-2:] == [0x233e0, 0x1a7]):
                prior = self._voice_rate_result["peerACKs"][-1]["peerRecord"]["observation"]["stop"]
                top, _ = self.frame_stack[-1]
                self.pending_trap.update(arguments=(pointer, self.reg["AH"], *(self.read(top+i) for i in range(3))),
                    priorDSPStop=prior)
                raise UnsupportedInstruction("guest requested DSP message 0x0004 beyond the peer's unmapped read")
            sent = [row["AL"] for row in self.hle_calls
                if row.get("syntheticDSPMessageResult") or row.get("nativeDSPMessageSendExecuted")]
            if (native.reference_dsp_captured_load_success and len(sent) == 2 and pointer == 0x1070
                    and self.frame_entry_words[-2:] == [0x23469, 0x1a7]):
                top, size = self.frame_stack[-1]
                if (size, self.reg["Y"] + size, self.read(top-1), self.read(top-2)) == (3, top, 2, 0x35b4):
                    self.pending_trap.update(arguments=(pointer, self.reg["AH"], *(self.read(top+i) for i in range(3))),
                        nativeMailboxWords=tuple(native.cpu.read(0xde6e+i) for i in range(4)),
                        nativeSequenceWords=tuple(native.cpu.read(i) for i in (0xde69, 0xde88)))
                    raise UnsupportedInstruction("voice configuration 0x1070 needs the post-connection DSP mailbox exchange")
            if (not (self.dsp_load_diagnostic_enabled or native.reference_dsp_host_ready_success
                     or native.reference_dsp_captured_load_success)
                    or view is None
                    or view.dsp_file_index != 100 or len(sent) >= 2
                    or pointer != (0x2001, 0x1026)[len(sent)]
                    or self.frame_entry_words[-2:] != [0x230bd, 0x1a7]
                    or native.cpu.read(0xe2cf) != 0xb966):
                raise UnsupportedInstruction("DSP message diagnostic requires the two observed startup messages")
            # ENTERL reserved three words below the caller's outgoing argument area.
            caller, size = self.frame_stack[-1]
            if size != 3 or caller != self.reg["Y"] + size:
                raise UnsupportedInstruction("DSP send lacks its original wrapper frame")
            arguments = (pointer, self.reg["AH"], *(self.read(caller + n) for n in range(3)))
            if self.dsp_load_diagnostic_enabled:
                self.reg["AL"], self.reg["AH"] = 1, 0
                call.update(syntheticDSPMessageResult=True, arguments=arguments,
                    dspMessageDelivered=False, dspCodeExecuted=False, nativeROMBodyExecuted=False,
                    guestReturnProjection="explicit synthetic success to inspect subsequent guest code")
            else:
                result = native.send_reference_kalimba_message(pointer,
                    self.reg["AH"], arguments[2:])
                if native.postload_peer_send is not None and result["returnedNativeAL"]:
                    from native_voice_ack import exchange_voice_message
                    result["peerACK"] = exchange_voice_message(native, native.postload_peer_send)
                    result["postloadDSPObservationMatched"] = True
                self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
                call.update(result, nativeDSPMessageSendExecuted=True, arguments=arguments,
                    nativeInstructionModel=True,
                    guestReturnProjection="original native send result; installed controller ROM unverified")
        elif selector == 135:
            if (self.frame_entry_words[-2:] != [0x23469, 0x198]
                    or self.dsp_load_diagnostic_enabled):
                raise UnsupportedInstruction("Kalimba Sink requires the observed original guest call site")
            result = self.native_controller.open_reference_kalimba_sink(pointer)
            self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="original reference ROM virtual Sink handle; physical DSP unverified")
        elif selector == 75:
            top, _ = self.frame_stack[-1]
            if self.frame_entry_words[-2:] == [0x3cf8e, 0xf2]:
                from native_ringtone_connector import connect_stock_ringtone
                result = connect_stock_ringtone(self)
            elif (self.dsp_load_diagnostic_enabled or self.frame_entry_words[-2:] != [0x23469, 0xf2]
                    or (self.read(top - 1), self.read(top - 2)) != (2, 0x34e4)):
                raise UnsupportedInstruction("StreamConnect requires the first original guest call site")
            else:
                result = self.native_controller.connect_first_reference_stream(pointer, self.reg["AH"])
            self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
            call.update(result, nativeInstructionModel=True, fullAssistedWrapperExecuted=False)
        elif selector == 79:
            value = (self.read(self.reg["Y"] + 3), self.read(self.reg["Y"] + 4))
            if (self.frame_entry_words[-2:] == [0x230bd, 0x102]
                    and (pointer, self.reg["AH"], *value) == (0, 3, 0, 1)):
                result = self.native_controller.configure_null_audio_source(pointer, 3, 0, 1)
            elif (self.frame_entry_words[-2:] == [0x3d56c, 0x102]
                    and self.reg["AH"] == 0x302 and value == (0, 16)):
                result = self.native_controller.configure_reference_audio_source(pointer, 0x302, 0, 16)
            elif (self.frame_entry_words[-2:] == [0x38557, 0x102]
                    and self.reg["AH"] == 0x300 and value == (0, 32000)):
                result = self.native_controller.configure_reference_audio_source(pointer, 0x300, 0, 32000)
            else:
                raise UnsupportedInstruction("SourceConfigure requires an observed audio call site and value")
            self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="native body AL with zero AH; v147 dispatcher compatibility unverified")
        elif selector == 80:
            value = (self.reg["AH"], self.read(self.reg["Y"] + 3), self.read(self.reg["Y"] + 4))
            observed = ((self.frame_entry_words[-2:], value) in
                (([0x2364, 0x106], (0x30b, 0, 2)),
                 ([0x3d5a0, 0x106], (0x303, 0, 0)),
                 ([0x23469, 0x106], (0x700, 0, 0)),
                 ([0x23469, 0x106], (0x301, 0, 32000)),
                 ([0x3d029, 0x106], (0x301, 0, 8000)), ([0x3d029, 0x106], (0x701, 0, 16))))
            if self.frame_entry_words[-2:] == [0x3d1ec, 0x106] and value in ((0x303, 0, 0), (0x303, 0, 19)):
                observed = any(row.get("stockRingtoneConnection") and row["arguments"][1] == pointer
                    and row["returnedNativeAL"] for row in self.native_controller.reference_stream_setup_calls)
            if (not observed or pointer not in self.native_controller._reference_audio_sinks):
                raise UnsupportedInstruction("SinkConfigure requires the observed audio call site and value")
            result = self.native_controller.configure_reference_audio_sink(pointer, *value)
            self.reg["AL"], self.reg["AH"] = result["returnedNativeAL"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="native body AL with zero AH; v147 dispatcher compatibility unverified")
        elif selector == 86:
            if self.frame_entry_words[-2:] != [0x3cf8e, 0x11a]:
                raise UnsupportedInstruction("SinkSynchronise requires the stock tone output route")
            result = self.native_controller.synchronise_tone_sinks(pointer, self.reg["AH"])
            self.reg.update(AL=result["returnedNativeAL"], AH=0)
            call.update(result, nativeInstructionModel=True)
        elif selector == 30:
            if self.frame_entry_words[-2:] != [0x1ad16, 0x92]:
                raise UnsupportedInstruction("preserved-word getter requires the observed startup call site")
            result = self.native_controller.get_preserved_word()
            self.reg["AL"], self.reg["AH"] = result["returnedWord"], 0
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="SDK19.9 class 7 clears AH; v147 compatibility unverified")
        elif selector == 31:
            if (self.frame_entry_words[-2:] != [0x1a58f, 0x96]
                    or (pointer, self.reg["AH"]) != (1, 1)):
                raise UnsupportedInstruction("preserved-word setter requires the observed shutdown call site")
            result = self.native_controller.set_preserved_word(pointer)
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="void service; v147 guest argument registers left unchanged")
        elif selector == 29:
            if (self.frame_entry_words[-2:] != [0x1a58f, 0x8e]
                    or (pointer, self.reg["AH"], self.boot_mode) != (1, 1, 1)):
                raise UnsupportedInstruction("boot-mode setter requires the observed stock transition")
            result = self.native_controller.set_boot_mode(pointer)
            self.boot_mode = pointer
            call.update(result, nativeInstructionModel=True,
                guestReturnProjection="void service; v147 guest argument registers left unchanged")
        elif selector == 165:
            value = self.read(self.reg["Y"] + 3)
            if (self.frame_entry_words[-2:] != [0x9ee2, 0x1e8]
                    or (pointer, self.reg["AH"], value) != (6, 0, 0)):
                raise UnsupportedInstruction("PsuConfigure requires the observed stock power transition")
            result = self.native_controller.configure_psu(pointer, self.reg["AH"], value)
            self.reg.update(AL=result["returnedBoolean"], AH=0)
            call.update(result, nativeInstructionModel=True)
        elif selector == 125:
            destination = self.reg["AH"]
            observed = ((pointer, self.frame_entry_words[-2:]) in
                ((0, [0x2de53, 0x182]), (0xffff, [0x230bd, 0x182])))
            if (not observed
                    or not self.buffer_valid(destination, 6, writing=True)):
                raise UnsupportedInstruction("SinkGetBdAddr requires an observed unavailable Sink call and writable output")
            result = self.native_controller.get_unavailable_sink_bdaddr(pointer)
            self.reg["AL"] = result["returnedBoolean"]
            call.update(result, nativeInstructionModel=True, output=destination,
                guestReturnProjection="null-Sink Boolean false; v147 dispatcher compatibility unverified")
        elif selector == 166:
            result = self.native_controller.configure_charger(pointer, self.reg["AH"])
            self.reg["AL"] = result["returnedBoolean"]
            call.update(result, nativeInstructionModel=True)
        elif selector in (164, 167):
            result = self.native_controller.query_power(selector)
            self.reg["AL"] = result["returnedValue"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 180:
            result = self.native_controller.query_reset_source()
            self.reg["AL"] = result["returnedResetSource"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 190:
            result = self.native_controller.query_power_source()
            self.reg["AL"] = result["returnedPowerSource"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 170:
            result = self.native_controller.configure_micbias(pointer, self.reg["AH"], self.read(self.reg["Y"] + 3))
            self.reg["AL"] = result["returnedBoolean"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 45:
            if self._vref_constant_input is None or self.frame_entry_words[-1:] != [0xa2]:
                raise UnsupportedInstruction("VmReadVrefConstant requires its explicit input and stock wrapper")
            self.reg["AL"] = self._vref_constant_input["millivolts"]
            call.update(returnedMillivolts=self.reg["AL"], inputProvenance=self._vref_constant_input["provenance"],
                        nativeROMBodyExecuted=False, valueInferredFromADC=False)
        elif selector == 46:
            self.host_tasks._validate_task(pointer, "AdcRequest")
            if pointer in self.queued_payloads or any(row[1] == pointer for row in self.delivered_messages):
                raise UnsupportedInstruction("native ADC TaskData cannot use queue-owned message storage")
            if pointer in self.heap.blocks:
                result = self.native_controller.adc_requests.request(pointer, self.reg["AH"],
                    tuple(self.read(pointer + n) for n in range(2)), (pointer, self.heap.blocks[pointer]))
            elif (pointer == 0x92d3 and self.frame_entry_words[-2:] == [0xff63, 0xa6]
                    and self.rom_start <= pointer < self.rom_end - 1):
                result = self.native_controller.adc_requests.request_while_busy(pointer, self.reg["AH"],
                    (self.read(pointer), self.read(pointer + 1)))
            else:
                raise UnsupportedInstruction("native ADC request requires an owned heap TaskData base")
            self.reg.update(result["abiRegisters"])
            call.update(result, nativeInstructionModel=True)
        elif selector == 121:
            result = self.native_controller.vm_messages.import_local_name_chunk(self, pointer)
            self.reg["AL"] = result["guestPayload"]
            call.update(result, nativeInstructionModel=True, returnedPointer=self.reg["AL"],
                fullAssistedWrapperExecuted=False)
        elif selector == 149:
            length, receive_pointer, receive_length = (self.read(self.reg["Y"] + offset)
                for offset in (3, 4, 5))
            source = self.reg["AH"]
            expected = ((2, (0, 3)), (6, (0, 0, 0, 0, 0, 2)))
            index = len(self.i2c_no_peer_diagnostic_calls)
            if pointer == 0x20:
                if index >= 64:
                    raise UnsupportedInstruction("diagnostic I2C no-peer retry budget")
                expected_call = expected[0 if index == 0 else 1]
                if (self.frame_entry_words[-2:] != [0x1f893, 0x1cf]
                        or pointer != 0x20 or source != self.reg["Y"] + 10
                        or length != expected_call[0]
                        or receive_pointer != 0 or receive_length != 0
                        or not self.buffer_valid(source, length)
                        or any(source + offset not in self.initialized_data for offset in range(length))
                        or tuple(self.read(source + offset) for offset in range(length)) != expected_call[1]):
                    raise UnsupportedInstruction("diagnostic I2C no-peer return requires the observed write-only guest calls")
                row = {"addressArgument": pointer, "source": source, "transmitWords": expected_call[1],
                    "transmitLength": length, "receivePointer": 0, "receiveLength": 0,
                    "returnedCount": 0, "guestStep": self.steps, "virtualMilliseconds": self.messages.now_ms,
                    "syntheticNoPeerFailure": True, "nativeCSRReturnVerified": False,
                    "physicalDeviceAccess": False}
                self.i2c_no_peer_diagnostic_calls.append(row)
                self.reg["AL"] = 0
                call.update(row)
            else:
                image = self.i2c_eeprom_diagnostic
                if (image is None or pointer != 0xa0 or not 2 <= length <= 34
                        or not self.buffer_valid(source, length)
                        or any(source + offset not in self.initialized_data for offset in range(length))
                        or len(self.i2c_eeprom_diagnostic_calls) >= 1024):
                    raise UnsupportedInstruction("virtual EEPROM admits bounded guest buffer transfers only")
                address_words = tuple(self.read(source + offset) for offset in range(length))
                offset = (address_words[0] << 8) | address_words[1]
                reading = (self.frame_entry_words[-2:] == [0x18bdc, 0x1cf]
                    and length == 2 and 1 <= receive_length <= 32
                    and self.buffer_valid(receive_pointer, receive_length, writing=True))
                writing = (self.frame_entry_words[-2:] == [0x18ba1, 0x1cf]
                    and length >= 3 and receive_pointer == 0 and receive_length == 0)
                count = receive_length if reading else length - 2
                if (not (reading or writing) or any(word > 255 for word in address_words)
                        or offset + count > len(image)):
                    raise UnsupportedInstruction("virtual EEPROM transfer exceeds its explicit image or guest helper")
                change = {}
                if reading:
                    for position, value in enumerate(image[offset:offset + count]):
                        self.write(receive_pointer + position, value)
                else:
                    new_bytes = bytes(address_words[2:])
                    if self.storage_ps_events is not None:
                        change = {"beforeHex": image[offset:offset + count].hex(), "afterHex": new_bytes.hex()}
                    image[offset:offset + count] = new_bytes
                row = {"addressArgument": pointer, "source": source,
                    "transmitWords": address_words, "transmitLength": length,
                    "receivePointer": receive_pointer, "receiveLength": receive_length,
                    "eepromOffset": offset, "direction": "read" if reading else "write",
                    "returnedCount": receive_length + 4 if reading else length + 1,
                    "guestStep": self.steps, "virtualMilliseconds": self.messages.now_ms,
                    "syntheticEEPROMImage": True, "nativeCSRReturnVerified": False,
                    "physicalDeviceAccess": False, **change}
                self.i2c_eeprom_diagnostic_calls.append(row)
                self.reg["AL"] = row["returnedCount"]
                call.update(row)
        elif selector == 120:
            database = self.native_controller.att_database
            eir = self.native_controller.eir_startup
            if database is not None and database.handles_guest(pointer):
                result = database.export_database(self, pointer)
            elif eir is not None and eir.handles_guest(self, pointer):
                result = eir.export(self, pointer)
            elif self.native_controller.sdp_startup.handles_constant(pointer):
                result = self.native_controller.sdp_startup.export_constant(self, pointer)
            else:
                result = self.native_controller.sdp_startup.export_record(self, pointer)
            self.reg["AL"] = result["nativeHandle"]
            call.update(result, nativeInstructionModel=True, returnedHandle=self.reg["AL"],
                fullAssistedWrapperExecuted=False)
        elif selector == 119:
            result = self.native_controller.sdp_startup.send_record(
                pointer, self.stack_message_words(pointer), machine=self)
            self.reg.update(result["voidABIRegisters"])
            call.update(result, nativeInstructionModel=True, fullAssistedWrapperExecuted=False)
        elif selector == 181:
            words = self.stack_message_words(pointer)
            self.att_boundary = {"apiName": "VmSendAttPrim", "selector": 181, "pointer": pointer,
                "words": words, "storage": "live-caller-stack-with-size-header", "status": "observed-not-consumed",
                "nativeControllerExecuted": False, "confirmationGenerated": False, "fullNativeHeapBackend": False}
            database = self.native_controller.att_database
            if words[0] == 0x902 and database is not None:
                database.preflight_send(pointer, words)
                sender = database.send
            else:
                if len(words) != 2 or words[0] != 0x900 or self.native_controller.att_startup.requests:
                    raise UnsupportedInstruction("native ATT startup only admits the first register request; indirect database ownership is unresolved")
                sender = self.native_controller.att_startup.send
            self.native_controller.vm_messages.sync_att_from_guest(self)
            result = sender(pointer, words)
            self.reg.update(result["voidABIRegisters"])
            self.att_boundary.update(status="queued-by-original-native-instructions", nativeControllerExecuted=True,
                nativeQueueHead=result["nativeQueueHead"])
            call.update(result, nativeInstructionModel=True, controllerCompletionGenerated=False)
        elif selector == 184:
            interval, count, pattern = tuple(self.read(self.reg["Y"] + n) for n in (3, 4, 5))
            words = self.heap.blocks.get(pattern)
            if words is None or not 1 <= words <= 31 or not 0 <= count <= words or pattern in self.queued_payloads:
                raise UnsupportedInstruction("native advertising filter requires a complete owned bounded pattern allocation")
            registered = self.registered_tasks()
            if (any(row[1] == pattern for row in self.delivered_messages)
                    or any(pattern <= task < pattern + words for task in registered)):
                raise UnsupportedInstruction("native advertising filter cannot consume registered task or message storage")
            contents = tuple(self.read(pattern + n) for n in range(words))
            synthetic = tuple(n for n in range(words) if pattern + n not in self.initialized_data)
            result = self.native_controller.add_advertising_filter(pointer, self.reg["AH"], interval, count, contents)
            self.release_message(pattern)
            self.reg["AL"] = result["returnedBoolean"]
            call.update(result, sourcePatternPointer=pattern, sourcePatternSyntheticOffsets=synthetic,
                sourceReleased=True, nativeInstructionModel=True)
        elif selector == 206:
            # CSR PartitionGetInfo(device, partition, key, uint32 *value).
            partition = self.reg["AH"]
            key = self.read(self.reg["Y"] + 3)
            destination = self.read(self.reg["Y"] + 4)
            properties = self.upgrade_flash.info(pointer, partition)
            value = None
            if properties is not None and key in range(5):
                if key not in properties:
                    raise UnsupportedInstruction("PartitionGetInfo property missing from simulated flash layout")
                value = properties[key]
                if not self.buffer_valid(destination, 2, writing=True):
                    raise UnsupportedInstruction("PartitionGetInfo needs a writable two-word destination")
                self.write(destination, value >> 16)
                self.write(destination + 1, value & 0xffff)
            self.reg["AL"] = int(value is not None)
            call.update(device=pointer, partition=partition, key=key, destination=destination,
                value=value, virtualOnly=True)
        elif selector == 207:
            digest_type = self.reg["AH"]
            digest_pointer = self.read(self.reg["Y"] + 3)
            digest_length = self.read(self.reg["Y"] + 4)
            # Guest-selected digest modes are unsupported. A permitted close
            # independently compares the entire partition with the pinned input.
            self.reg["AL"] = 0
            call.update(sink=pointer, digestType=digest_type, digestPointer=digest_pointer,
                digestLength=digest_length, returnedBoolean=0, virtualOnly=True)
        elif selector == 220:
            partition = self.reg["AH"]
            first_word = self.read(self.reg["Y"] + 3)
            sink = self.upgrade_flash.resume_sink(pointer, partition, first_word)
            self.reg.update(AL=sink, AH=0)
            call.update(device=pointer, partition=partition, firstWord=first_word,
                returnedSink=sink, virtualOnly=True)
        elif selector == 221:
            position = self.upgrade_flash.position(pointer)
            self.reg.update(AL=position & 0xffff, AH=position >> 16)
            call.update(sink=pointer, positionBytes=position, virtualOnly=True)
        elif selector == 204:
            result = self.native_controller.mount_filesystem(pointer, self.reg["AH"], self.read(self.reg["Y"] + 3))
            self.reg["AL"] = result["returnedBoolean"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 33:
            result = self.native_controller.available_allocations()
            self.reg["AL"] = result["returnedFreeSlots"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 131:
            if (self.reg["AH"] == 0xb89e
                    and self.frame_entry_words[-2:] != [0x2302d, 0x18e]):
                raise UnsupportedInstruction("DSP FileFind requires the observed guest call site")
            result = self.native_controller.find_file_diagnostic(
                self, self.reg["AH"], self.read(self.reg["Y"] + 3))
            self.reg["AL"] = result["returnedFileIndex"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 134:
            result = self.native_controller.stream_file_source_diagnostic(pointer)
            self.reg["AL"] = result["returnedSourceToken"]
            call.update(result, nativeInstructionModel=True)
        elif selector == 34:
            result = self.native_controller.get_clock()
            self.reg.update(result["clockRegisters"])
            call.update(result, nativeInstructionModel=True)
        elif selector == 78:
            result = self.native_controller.configure_stream(pointer, self.reg["AH"])
            self.reg["AL"] = result["returnedBoolean"]
            call.update(nativeInstructionModel=True, nativeInstructions=result["nativeInstructions"],
                streamFlags=result["streamFlags"])
        elif selector == 122:
            prior = self.host_tasks.register_bluestack_task(pointer)
            if self.native_controller is not None and self.native_controller.vm_messages is not None:
                native_prior = self.native_controller.vm_messages.register_bluestack(pointer,
                    (self.read(pointer), self.read(pointer + 1)))
                if native_prior != prior:
                    raise UnsupportedInstruction("native and assisted BlueStack task registrations disagree")
                call["nativeRegistrationExecuted"] = True
            self.reg["AL"] = prior
            call.update(task=pointer, previousTask=prior, controllerEventsGenerated=0,
                attRecipient=False, nativeROMBodyExecuted=False)
        elif self.reference_board is not None and selector == 212:
            result = self.reference_board.kick_watchdog(pointer, self.messages.now_ms if self.messages is not None else 0)
            call.update(timeoutSeconds=pointer, kickedOrDisabled=result, virtualOnly=True)
            self.reg["AL"] = int(result)
        elif self.reference_board is not None and selector in (224, 225):
            if selector == 224:
                self.reference_board.set_store(pointer)
            else:
                self.reg["AL"] = self.reference_board.ps_store
            call.update(selectedPSStore=self.reference_board.ps_store, virtualOnly=True)
        elif self.reference_board is not None and selector == 171:
            value = self.read(self.reg["Y"] + 3)
            result = self.reference_board.configure_led(pointer, self.reg["AH"], value)
            call.update(led=pointer, key=self.reg["AH"], value=value, configured=result, virtualOnly=True)
            self.reg["AL"] = int(result)
        elif self.reference_board is not None and selector == 169:
            count, period = self.reg["AH"], self.read(self.reg["Y"] + 3)
            self.reg["AL"] = self.reference_board.configure_charger_debounce(pointer, count, period)
            call.update(enables=pointer, countWord=count, periodWord=period,
                returnedFailureMask=self.reg["AL"], nativeROMBodyExecuted=False,
                virtualConfigurationOnly=True, chargerEventsGenerated=0,
                sourceContract="SDK19.9 API169 04f7a8 -> 0113fa -> 011367 mask validation; no native MMIO execution")
        elif selector == 245:
            prior = self.host_tasks.register_bccmd_task(pointer)
            self.reg["AL"] = prior
            call.update(task=pointer, previousTask=prior, hostEventsGenerated=0,
                bindingEvidence="pinned original-application-source correspondence",
                numericStubVerified=False, nativeROMBodyExecuted=False)
        elif selector in (28, 60):
            if self.boot_mode is None:
                raise UnsupportedInstruction("boot/debug service requires explicit offline boot-mode input")
            if selector == 28:
                self.reg["AL"] = self.boot_mode
                call["returnedBootMode"] = self.boot_mode
            else:
                call.update(debuggerAttached=False, policy="explicit offline runtime without a CSR debugger")
        elif selector in (6, 7, 8):
            if selector == 6 or selector == 7 and not pointer or selector == 8 and pointer:
                raise UnsupportedInstruction(f"guest {self.IMPLEMENTED[selector]} panic condition; native restart is not modeled")
            call.update(panicCondition=False, returnedPointer=pointer if selector == 7 else None,
                nativeRestartGenerated=False)
        elif selector in (0, 9):
            pointer = self.heap.allocate(pointer)
            if not pointer and selector == 9:
                raise UnsupportedInstruction("PanicUnlessMalloc exhausted the finite word heap")
            self.reg["AL"] = pointer
            call["returnedPointer"] = pointer
            # Allocation is not a write or an initialization of guest contents.
        elif selector == 1:
            bridge = self.native_controller.vm_messages if self.native_controller is not None else None
            if bridge is not None and pointer in bridge.imported_chunks:
                result = bridge.release_imported_local_name_chunk(self, pointer)
                call.update(result, nativeInstructionModel=True, nativePayloadReleased=True)
            else:
                if pointer and (pointer in self.queued_payloads or any(delivered[1] == pointer for delivered in self.delivered_messages)):
                    raise UnsupportedInstruction("free cannot release a queue-owned payload")
                if pointer in self.heap.blocks:
                    registered = self.registered_tasks()
                    if any(pointer <= task < pointer + self.heap.blocks[pointer] for task in registered):
                        raise UnsupportedInstruction("free cannot release a registered task descriptor")
                count = self.heap.release(pointer)
                self.initialized_data.difference_update(range(pointer, pointer + count))
                call["releasedWords"] = count
        elif selector == 2:
            count = self.reg["AH"]
            destination = self.reallocate(pointer, count)
            self.reg["AL"] = destination
            call.update(requestedWords=count, returnedPointer=destination,
                allocatorContract="assisted positive-size allocate-copy-release",
                nativeAllocatorExecuted=False)
        elif selector == 3:
            source, count = self.reg["AH"], self.read(self.reg["Y"] + 3)
            if not self.buffer_valid(pointer, count, writing=True) or not self.buffer_valid(source, count):
                raise UnsupportedInstruction("memmove buffer exceeds declared owned RAM/constant bounds")
            values = [self.read(source + offset) for offset in range(count)]
            for offset, value in enumerate(values):
                self.write(pointer + offset, value)
            call.update(source=source, words=count)
        elif selector == 26:
            if self.persistent_input is None or self.reference_board is not None and self.reference_board.ps_store:
                raise UnsupportedInstruction("PsFreeCount requires the default VM persistent store")
            used_words = sum(map(len, self.ps_overlay.values()))
            free_words = self.PS_OVERLAY_WORDS - used_words
            self.reg["AL"] = free_words // pointer if 0 < pointer <= self.MAX_PS_RECORD_WORDS else 0
            call.update(recordWords=pointer, freeOverlayWords=free_words, returnedCount=self.reg["AL"],
                virtualOnly=True)
        elif selector in (23, 24, 27):
            if selector in (23, 24) and self.reference_board is not None and self.reference_board.ps_store:
                raise UnsupportedInstruction("nondefault VM application PS-store mapping is not modeled")
            store = self.csr_persistent_input if selector == 27 else self.persistent_input
            if store is None:
                namespace = "full CSR" if selector == 27 else "VM application"
                raise UnsupportedInstruction(f"persistent service requires explicit {namespace} input; absence is not an empty store")
            key, destination, capacity = pointer, self.reg["AH"], self.read(self.reg["Y"] + 3)
            if selector == 23:
                if not self.volatile_ps_writes:
                    raise UnsupportedInstruction("PsStore requires an explicit volatile overlay; no files or hardware are written")
                if capacity > self.MAX_PS_RECORD_WORDS or not self.buffer_valid(destination, capacity):
                    raise UnsupportedInstruction("PsStore source exceeds bounded initialized input")
                values = tuple(self.read(destination + offset) for offset in range(capacity))
                if (sum(map(len, self.ps_overlay.values())) - len(self.ps_overlay.get(key, ())) + capacity
                        > self.PS_OVERLAY_WORDS):
                    raise UnsupportedInstruction("volatile PS overlay capacity exhausted")
                if self.storage_ps_events is not None:
                    previous = self.ps_overlay.get(key, store.records.get(key))
                    self._record_ps_access("vm", "write", key, capacity,
                        previousWords=None if previous is None else len(previous),
                        beforePreview=None if previous is None else previous[:8], afterPreview=values[:8])
                self.ps_overlay[key] = values
                self.reg["AL"] = capacity
                call.update(key=key, source=destination, writtenWords=capacity, volatileOnly=True)
                self.synchronize_native_clock()
                self.assisted_return()
                self.hle_calls.append(call)
                self.pending_trap = None
                return
            if selector == 27 and self.reference_board is not None:
                if (self.reference_board.ps_store == 0 and key not in store.records and not store.complete
                        and self.native_controller is not None and self.native_controller.native_ps_reads):
                    query = destination == 0 and capacity == 0
                    if not query and (capacity > 64 or not destination or not self.buffer_valid(destination, capacity, writing=True)):
                        raise UnsupportedInstruction("native full PS destination requires an owned bounded 64-word span")
                    result = self.native_controller.retrieve_full_ps(key, capacity, query=query)
                    for offset, value in enumerate(result["words"]):
                        self.write(destination + offset, value)
                    self.reg["AL"] = result["returnedWords"]
                    self._record_ps_access("csr", "read", key, result["returnedWords"], source="native-controller")
                    call.update(result, namespace="csr", destination=destination,
                        selectedPSStore=0, nativeInstructionModel=True)
                    self.synchronize_native_clock()
                    self.assisted_return()
                    self.hle_calls.append(call)
                    self.pending_trap = None
                    return
                values = self.reference_board.full_record(key, store)
                call["selectedPSStore"] = self.reference_board.ps_store
            else:
                values = self.ps_overlay[key] if selector == 24 and key in self.ps_overlay else store.record(key)
            result = len(values)
            if destination or capacity:
                if result > capacity:
                    result = 0
                elif result:
                    if not destination or not self.buffer_valid(destination, result, writing=True):
                        raise UnsupportedInstruction("PsRetrieve destination exceeds owned RAM bounds")
                    for offset, value in enumerate(values):
                        self.write(destination + offset, value)
            self.reg["AL"] = result
            self._record_ps_access(store.namespace, "read", key, result)
            call.update(key=key, namespace=store.namespace, destination=destination,
                capacityWords=capacity, returnedWords=result)
        self.synchronize_native_clock()
        self.assisted_return()
        if icon_map:
            resources.mapped_token = pointer
        self.hle_calls.append(call)
        self.pending_trap = None

    def step(self):
        if self.pc == 0x289:
            self.service()
            return None
        item = super().step()
        self.previous_instruction = item.start
        return item


def create_hle_session(data, audit, *, persistent_input=None, volatile_ps_writes=False,
            pio_fixture=False, virtual_scheduler=False, boot_mode=None, bccmd_sources=None, csr_persistent_input=None,
            reference_board=None, stack_message_contract=False, candidate_manifest=None,
            baseline=None, experimental_code=False, logical_stack_contract=False, native_controller=None, heap_input=None,
            uart_input=None, queue_message_limit=4096, native_guest_entry_replay=False, monitor_storage=False):
    from firmware_candidate import admit_image
    admission = admit_image(data, "vm", baseline=baseline, manifest_json=candidate_manifest,
        experimental_code=experimental_code)
    source_image = data if baseline is None else baseline
    if reference_board is not None:
        from vm_reference_board import ReferenceBoard
        if not isinstance(reference_board, ReferenceBoard) or csr_persistent_input is not None:
            raise ValueError("reference board requires its own separate, explicit CSR fixture")
        csr_persistent_input = PersistentInput(reference_board.csr_document(), namespace="csr")
    baseline_words, _, _ = pinned_sections(source_image)
    words, _ = load_vm(admission.image)
    offset = 48 + 2 * len(words)
    constants = [int.from_bytes(data[i:i + 2], "big") for i in range(offset, len(data), 2)]
    if (words[0x289:0x28e] != baseline_words[0x289:0x28e]
            or find_wrappers(words) != find_wrappers(baseline_words)):
        raise ValueError("candidate changes assisted wrapper/hub bindings; baseline source contracts cannot be reused")
    names = {row["selector"]: row["sdkAPIName"] for row in audit["sourceSupportedAssistedMappings"]}
    bccmd_contract = build_host_contract(source_image, bccmd_sources) if bccmd_sources is not None else None
    if bccmd_contract is not None:
        for rows in bccmd_contract["staticInstructionSlices"].values():
            for row in rows:
                start = row["word"]
                if words[start:start + len(row["rawWords"])] != row["rawWords"]:
                    raise ValueError("candidate changes BCCMD source-correspondence instructions")
        task_offset = offset + 2 * (bccmd_contract["taskDataWord"] - 0x7400)
        if data[task_offset:task_offset + 4] != source_image[task_offset:task_offset + 4]:
            raise ValueError("candidate changes the source-correspondence BCCMD TaskData")
        if 245 in names:
            raise ValueError("BCCMD source correspondence cannot overwrite another SDK namespace")
        names[245] = bccmd_contract["apiName"]
    if type(volatile_ps_writes) is not bool:
        raise ValueError("volatile PS overlay option must be boolean")
    if type(pio_fixture) is not bool:
        raise ValueError("PIO fixture option must be boolean")
    if type(native_guest_entry_replay) is not bool:
        raise ValueError("native guest entry replay option must be boolean")
    if native_guest_entry_replay and (admission.mode != "pinned-baseline" or not logical_stack_contract
            or admission.sha256 != VM_HASH):
        raise ValueError("native guest entry replay requires the pinned stock VM and logical stack contract")
    from vm_pio import CSR8670BGAInputs
    model = AssistedMemoryVM(words, constants, names, persistent_input=persistent_input,
        volatile_ps_writes=volatile_ps_writes, pio=CSR8670BGAInputs() if pio_fixture else None,
        virtual_scheduler=virtual_scheduler, boot_mode=boot_mode, bccmd_contract=bccmd_contract,
        csr_persistent_input=csr_persistent_input, reference_board=reference_board,
        stack_message_contract=stack_message_contract, logical_stack_contract=logical_stack_contract,
        native_controller=native_controller, heap_input=heap_input, uart_input=uart_input,
        queue_message_limit=queue_message_limit, monitor_storage=monitor_storage)
    if native_guest_entry_replay:
        # Captured at the first VM instruction after reference cold reset; the
        # subsequent controller services are still assisted, not native boot.
        model.reg.update({"AL": 0, "AH": 0, "X": 0, "XH": 0, "Y": 0x1ff})
        model.flags.update({key: False for key in model.flags})
        model.flag_control = 0x50
        model.stack_lower_bound = 0
        for address in range(0x100, 0x200):
            model.write(address, 0)
    metadata = {"kind": "EXPERIMENTAL_ASSISTED_SDK_VM_HLE", "schema": 1,
        "imageSHA256": admission.sha256, "sourceEvidence": audit["provenance"],
        "imageAdmission": admission.to_report(),
        "sourceBindingsImageSHA256": admission.source_base_sha256,
        "hardwareAccess": False, "firmwareModified": admission.mode == "audited-candidate", "completeBoot": False,
        "nativeROMExecuted": False, "v147CompatibilityVerified": False,
        "nativeEnhancedFrameOpcodesVerified": False, "producedUARTDrawing": False,
        "nativeGuestEntryReplay": {"enabled": native_guest_entry_replay,
            "basis": "reference cold reset first guest instruction, pinned v147 VM" if native_guest_entry_replay
                else "synthetic assisted guest entry",
            "nativeResetExecutedInThisSession": False,
            "controllerServiceModel": "assisted contracts with selected native controller calls"},
        "scope": "Explicit SDK19.5 memory/storage/PIO/message/boot contracts and compiler-expanded frames; optional source-correspondence BCCMD registration, no controller events invented",
        "heapPolicy": {"startWord": 0x1000, "endWordExclusive": 0x4000,
            "physicalLayoutVerified": False, "allocationInitializesMemory": False,
            "reallocationPolicy": "positive-size allocate-copy-release preserving initialization markers; not native allocation"},
        "assistedHeapBackingInput": None if heap_input is None else heap_input.to_report(),
        "persistentInput": None if persistent_input is None else {"complete": persistent_input.complete,
            "namespace": "vm", "provenance": persistent_input.provenance, "provenanceAuthenticated": False},
        "csrPersistentInput": None if csr_persistent_input is None else {"complete": csr_persistent_input.complete,
            "namespace": "csr", "provenance": csr_persistent_input.provenance, "provenanceAuthenticated": False,
            "romDefaultsProvided": False},
        "virtualBootMode": boot_mode,
        "stackAddressContract": {"logicalStackEnabled": logical_stack_contract,
            "startWord": model.stack_lower_bound, "endWordExclusive": model.stack_top,
            "nativeRAMBaseProvided": False, "physicalMappingVerified": False,
            "basis": "Captured native guest Y and zeroed page one; assisted stack addresses" if native_guest_entry_replay
                else "Explicit SDK-native converter logical stack range; not captured native allocation" if logical_stack_contract
                else "Existing ordinary-RAM compiler-contract fixture"},
        "stackMessageCopyContract": {"enabled": stack_message_contract,
            "nativeOwnershipABIValidated": False, "scope": "SDK MESSAGE_MAKE synchronous copy of live compiler-frame locals"},
        "bccmdBindingEvidence": bccmd_contract,
        "initialization": "CRT word0; original globals initialization; only explicitly supplied persistent input"}
    return HLESession(model, metadata)


class HLESession:
    """Retained guest execution; only instruction-budget yields are resumable.

    Unsupported boundaries are terminal because a partially executed service
    cannot safely be retried. No external input or controller result is inferred.
    """
    MAX_ATTEMPTS = 1000000

    def __init__(self, model, metadata):
        self.model = model
        self._metadata = deepcopy(metadata)
        self.attempts = 0
        self.initial_pc = model.pc
        self._terminal_stop = None
        self._stop = {"reason": "not-started", "word": model.pc}
        self.execution_tail = deque(maxlen=64)
        self._xap = None

    def enable_rust_xap(self):
        from xap_core import RustXAP
        if self._xap is None:
            self._xap = RustXAP(self)

    def enable_guest_clock_diagnostic(self, instructions_per_millisecond):
        if self._terminal_stop is not None or self._stop["reason"] != "instruction-budget":
            raise ValueError("guest clock diagnostic requires a resumable instruction-budget checkpoint")
        native = self.model.native_controller
        if native is None:
            raise ValueError("guest clock diagnostic requires the original native controller")
        return native.enable_guest_clock_diagnostic(self.model, instructions_per_millisecond)

    def enable_vm_image_diagnostic(self, image):
        if self._terminal_stop is not None or self._stop["reason"] != "instruction-budget":
            raise ValueError("VM image diagnostic requires a resumable instruction-budget checkpoint")
        native = self.model.native_controller
        if native is None:
            raise ValueError("VM image diagnostic requires the original native controller")
        return native.enable_vm_image_diagnostic(self.model, image)

    def deliver_mcu_uart_bytes(self, data):
        if self._terminal_stop is not None or self._stop["reason"] != "instruction-budget":
            raise ValueError("MCU UART bytes require a resumable guest instruction checkpoint")
        return self.model.feed_uart_rx(data)

    def advance(self, max_steps=100000, *, stop_before_service=None):
        self.advance_boundary(max_steps, stop_before_service=stop_before_service)
        return self.snapshot()

    def advance_boundary(self, max_steps, *, stop_before_service=None, stop_after_dispatch=None,
                         dispatch_complete=None):
        """Advance exactly as usual without copying the cumulative trace between slices."""
        from vm_message_queue import QueueCapacityExceeded
        if type(max_steps) is not int or not 1 <= max_steps <= self.MAX_ATTEMPTS:
            raise ValueError("step budget must be 1..1000000")
        if stop_before_service is not None and (type(stop_before_service) is not int
                or not 0 <= stop_before_service <= 65535):
            raise ValueError("service checkpoint requires an exact 16-bit API selector")
        if stop_after_dispatch is not None and (type(stop_after_dispatch) is not tuple
                or len(stop_after_dispatch) != 2
                or any(type(x) is not int or not 0 <= x <= 65535 for x in stop_after_dispatch)):
            raise ValueError("dispatch checkpoint requires a task and message ID")
        if dispatch_complete is not None and (stop_after_dispatch is not None or not callable(dispatch_complete)):
            raise ValueError("dispatch completion predicate requires exclusive checkpoint selection")
        if self._terminal_stop is not None:
            return self._stop.copy()
        model = self.model
        checkpoint = None
        end = min(self.attempts + max_steps, self.MAX_ATTEMPTS)
        engine = self._xap
        while self.attempts < end:
            if (stop_before_service is not None and model.pc == 0x289
                    and model.reg["X"] == stop_before_service):
                checkpoint = {"reason": "service-checkpoint", "word": model.pc,
                    "selector": stop_before_service}
                break
            if not 0 <= model.pc < len(model.words):
                self._terminal_stop = {"reason": "outside-supplied-code", "word": model.pc}
                break
            # A batch ends at a dispatch checkpoint or immediately before an
            # instruction requiring the reference model. Never retry a service.
            reached_dispatch = False
            if engine is not None and model.pc != 0x289:
                ran = engine.run(model, end - self.attempts)
                self.attempts += ran
                reached_dispatch = ran > 0 and model.pc == 0x3d8f4
                if not reached_dispatch and (self.attempts == end or model.pc == 0x289
                                             or model.pc >= len(model.words)):
                    continue
            try:
                if not reached_dispatch:
                    self.attempts += 1
                    if engine is None:
                        self.execution_tail.append({"word": model.pc, "guestStep": model.steps,
                            "kind": "assisted-HLE-boundary" if model.pc == 0x289 else "guest-instruction",
                            "registers": model.reg.copy()})
                    else:
                        engine.tail.record(model.pc, model.reg, model.steps)
                    model.step()
                if dispatch_complete is not None and model.pc == 0x3d8f4 and dispatch_complete():
                    checkpoint = {"reason": "message-dispatch-checkpoint", "word": model.pc}
                    break
                if (stop_after_dispatch is not None and model.pc == 0x3d8f4 and model.hle_calls
                        and model.hle_calls[-1]["selector"] == 20
                        and model.hle_calls[-1].get("messageID") == stop_after_dispatch[1]):
                    wait = next((r for r in reversed(model.hle_calls) if r["selector"] == 18), {})
                    if ((wait.get("task"), wait.get("messageID")) == stop_after_dispatch
                            and wait.get("payload") == model.hle_calls[-1].get("payload")):
                        checkpoint = {"reason": "message-dispatch-checkpoint", "word": model.pc,
                            "task": wait["task"], "messageID": wait["messageID"], "payload": wait["payload"]}
                        break
            except (UnsupportedInstruction, ValueError, QueueCapacityExceeded) as error:
                self._terminal_stop = {"reason": "unsupported-runtime-boundary", "word": model.pc,
                    "detail": str(error)}
                break
        if self._terminal_stop is None and self.attempts >= self.MAX_ATTEMPTS:
            self._terminal_stop = {"reason": "session-instruction-budget", "word": model.pc}
        self._stop = self._terminal_stop or checkpoint or {"reason": "instruction-budget", "word": model.pc}
        return self._stop.copy()

    def snapshot(self):
        model = self.model
        return deepcopy({**self._metadata,
            "guestInstructionsModeled": model.steps, "syntheticHLEReturns": model.synthetic_returns,
            "stop": self._stop, "pendingTrap": model.pending_trap, "hleCalls": model.hle_calls,
            "controllerBoundary": model.controller_boundary,
            "attBoundary": model.att_boundary,
            "nativeController": None if model.native_controller is None else model.native_controller.snapshot(),
            "virtualUART": None if model.uart is None else model.uart.snapshot(),
            "producedUARTTraffic": model.uart is not None and bool(model.uart.transmissions),
            "nativeClockSynchronizationError": model.native_clock_sync_error,
            "i2cNoPeerDiagnostic": None if not model.i2c_no_peer_diagnostic_enabled else {
                "kind": "EXPLICIT_I2C_NO_PEER_DIAGNOSTIC", "calls": model.i2c_no_peer_diagnostic_calls,
                "nativeCSRReturnVerified": False, "physicalDeviceAccess": False},
            "i2cEEPROMDiagnostic": None if model.i2c_eeprom_diagnostic is None else {
                "kind": "EXPLICIT_SYNTHETIC_EEPROM_IMAGE", "calls": model.i2c_eeprom_diagnostic_calls,
                "imageBytes": len(model.i2c_eeprom_diagnostic),
                "inputSHA256": model.i2c_eeprom_input_sha256,
                "currentSHA256": hashlib.sha256(model.i2c_eeprom_diagnostic).hexdigest(),
                "nativeCSRReturnVerified": False, "physicalDeviceAccess": False},
            "uartRXDiagnostic": None if not model.uart_rx_diagnostic_enabled else {
                "kind": "EXPLICIT_MCU_UART_RX_BRIDGE", "notificationPending": model.uart_rx_notification_pending,
                "ownedSystemPayloads": sorted(model.uart_rx_system_payloads),
                "peerTimingVerified": False, "hardwareAccess": False},
            "dspLoadDiagnostic": {"enabled": model.dsp_load_diagnostic_enabled,
                "syntheticSuccesses": sum(bool(row.get("syntheticDSPResult")) for row in model.hle_calls),
                "syntheticMessageSuccesses": sum(bool(row.get("syntheticDSPMessageResult"))
                    for row in model.hle_calls),
                "dspCodeExecuted": False, "nativeLoaderCompatibilityVerified": False},
            "session": {"attemptedSteps": self.attempts, "attemptLimit": self.MAX_ATTEMPTS,
                "canResume": self._terminal_stop is None, "peripheralReady": False},
            "executionTail": list(self.execution_tail),
            "activeCompilerFrames": [{"entryWord": entry, "topWord": top, "frameWords": size}
                for entry, (top, size) in list(zip(model.frame_entry_words, model.frame_stack))[-32:]],
            "heapBlocks": [{"pointer": pointer, "words": count} for pointer, count in model.heap.blocks.items()],
            "registers": model.reg, "framesLowered": model.frames_lowered,
            "volatilePSOverlay": {"enabled": model.volatile_ps_writes, "physicalWrites": False,
                "records": [{"key": key, "words": len(values)} for key, values in model.ps_overlay.items()]},
            "pio": None if model.pio is None else model.pio.snapshot(),
            "referenceBoard": None if model.reference_board is None else model.reference_board.snapshot(),
            "hostTasks": None if model.host_tasks is None else dict(model.host_tasks.snapshot()),
            "messageQueue": None if model.messages is None else {"virtualMilliseconds": model.messages.now_ms,
                "pending": len(model.messages.pending), "admitted": model.messages.accepted_messages,
                "undisposedDeliveries": len(model.delivered_messages), "controllerEventsInvented": False}})


def run_hle(data, audit, max_steps=100000, **options):
    return create_hle_session(data, audit, **options).advance(max_steps)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("normalized_vm", type=Path)
    parser.add_argument("evidence_directory", type=Path)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--sdk-19-5-contract", action="store_true", help="explicit experimental compatibility profile, NOT verified v147 ROM")
    parser.add_argument("--max-steps", type=int, default=100000)
    parser.add_argument("--candidate-manifest", type=Path,
        help="exact offline candidate change manifest; requires --baseline, never authorizes flashing")
    parser.add_argument("--baseline", type=Path, help="pinned normalized stock VM for candidate source contracts")
    parser.add_argument("--experimental-code", action="store_true",
        help="allow manifest-declared VM code edits, but never assisted wrapper/hub changes")
    parser.add_argument("--persistent-input", type=Path, help="tagged, bounded read-only PS word records; no defaults are supplied")
    parser.add_argument("--csr-persistent-input", type=Path,
        help="separately tagged full CSR PS keys; never read from the VM application record namespace")
    parser.add_argument("--reference-board", type=Path, metavar="EVIDENCE_DIRECTORY",
        help="explicit SDK-reference identity and virtual LED pads; NOT the physical radio's factory state")
    parser.add_argument("--volatile-ps-writes", action="store_true", help="emulate PS writes in RAM only, preserving the input file")
    parser.add_argument("--csr8670-bga-fixture", action="store_true", help="explicit generic BGA GPIO/high-input fixture, NOT a measured UV-Pro board")
    parser.add_argument("--virtual-scheduler", action="store_true", help="deterministic guest-message scheduler, no controller events supplied")
    parser.add_argument("--stack-message-contract", action="store_true",
        help="explicit compiler MESSAGE_MAKE copy/ownership contract, not verified native ROM implementation")
    parser.add_argument("--logical-stack-contract", action="store_true",
        help="explicit logical 0x0100..0x04ff VM stack; no native RAM allocation or physical mapping supplied")
    parser.add_argument("--native-controller", type=Path, metavar="EVIDENCE_DIRECTORY",
        help="explicit pinned Gordon instruction/pool/queue runtime; NOT native reset or an initialized BLE peripheral")
    parser.add_argument("--compiler-copy-contract", type=Path, metavar="GCC_ARCHIVE",
        help="pinned original compiler archive enabling BC2 data effects with unknown clobbers")
    parser.add_argument("--reference-controller-startup", action="store_true",
        help="explicit empty-NVM/ROM-defaults/internal-HCI reference profile; NOT UV-Pro reset or native-to-VM transfer")
    parser.add_argument("--native-vm-message-contract", action="store_true",
        help="explicit original native registration-message mapping/free at time zero; not a complete native VM backend")
    parser.add_argument("--experimental-rfcomm-tasks", action="store_true",
        help="original reference task8/task9 dispatch with an explicitly inferred BC2 post-AH effect; NOT verified silicon")
    parser.add_argument("--native-version-message-contract", action="store_true",
        help="original native DM1201 delivery/free after RFCOMM initialization, at time zero; not matching v147 ROM proof")
    parser.add_argument("--native-clock-random-input", type=Path,
        help="explicit bounded synthetic native clock/seed/entropy document; not measured radio hardware or secure randomness")
    parser.add_argument("--native-security-heap-input", type=Path,
        help="explicit synthetic tail bytes and owned native heap marshalling for DM0380; NOT a shared native VM heap")
    parser.add_argument("--native-link-policy-contract", action="store_true",
        help="original DM0306/HCI080f link-policy startup under the owned security-heap profile; not BLE readiness")
    parser.add_argument("--assisted-heap-input", type=Path,
        help="explicit synthetic initial logical-heap backing; not malloc zeroing or a physical RAM capture")
    parser.add_argument("--native-filesystem-input", type=Path,
        help="explicit reference flash-bank/partition layout input; not a physical flash capture")
    parser.add_argument("--native-filesystem-image", type=Path,
        help="pinned stock OTA supplying actual read-only filesystem bytes; requires native filesystem layout")
    parser.add_argument("--virtual-uart-input", type=Path,
        help="explicit HLE UART sink capture of actual guest bytes; no incoming packets, peer events, hardware or timing claim")
    parser.add_argument("--native-power-input", type=Path,
        help="explicit synthetic F3C5 register input sampled by original native instructions; no power transitions")
    parser.add_argument("--native-charger-input", type=Path,
        help="explicit synthetic trim/revision/control-register input for original charger initialization; no charging hardware")
    parser.add_argument("--native-psu-input", type=Path,
        help="explicit synthetic supply-pin/control-register input for original PSU initialization; no physical supply state")
    parser.add_argument("--native-ps-read-contract", action="store_true",
        help="original native full-key persistent lookup for unknown partial CSR inputs, with explicit scratch marshalling")
    parser.add_argument("--virtual-boot-mode", type=int, help="explicit uint16 offline mode; no CSR debugger attached")
    parser.add_argument("--bccmd-source-contract", type=Path, metavar="EVIDENCE_DIRECTORY",
        help="explicit experimental v147 BCCMD application-source binding; NOT a verified native numeric table")
    args = parser.parse_args()
    if not args.sdk_19_5_contract:
        parser.error("requires explicit --sdk-19-5-contract experimental opt-in")
    if bool(args.native_controller) != bool(args.compiler_copy_contract):
        parser.error("native controller and original compiler copy contract must be explicitly supplied together")
    if args.reference_controller_startup and not (args.native_controller and args.logical_stack_contract and args.virtual_scheduler):
        parser.error("reference controller startup requires native evidence, logical stack and virtual scheduler opt-ins")
    if args.native_vm_message_contract and not args.reference_controller_startup:
        parser.error("native VM messages require the reference controller startup opt-in")
    if args.experimental_rfcomm_tasks and not args.native_vm_message_contract:
        parser.error("experimental RFCOMM tasks require the native VM-message contract opt-in")
    if args.native_version_message_contract and not args.experimental_rfcomm_tasks:
        parser.error("native version messages require the experimental RFCOMM tasks opt-in")
    if args.native_clock_random_input and not args.native_version_message_contract:
        parser.error("native clock/random input requires the native version-message contract opt-in")
    if args.native_security_heap_input and not args.native_clock_random_input:
        parser.error("native security heap input requires the native clock/random input opt-in")
    if args.native_link_policy_contract and not args.native_security_heap_input:
        parser.error("native link-policy startup requires the native security-heap input opt-in")
    if args.assisted_heap_input and not args.logical_stack_contract:
        parser.error("assisted heap backing input requires the logical-stack contract opt-in")
    if bool(args.native_filesystem_input) != bool(args.native_filesystem_image):
        parser.error("native filesystem layout and stock image must be explicitly supplied together")
    if args.native_filesystem_input and not args.native_link_policy_contract:
        parser.error("native filesystem backing requires the native link-policy contract opt-in")
    if args.virtual_uart_input and not args.logical_stack_contract:
        parser.error("virtual UART input requires the logical-stack contract opt-in")
    if args.native_power_input and not (args.native_controller and args.logical_stack_contract):
        parser.error("native power input requires the native controller and logical-stack contract opt-ins")
    if args.native_charger_input and not (args.native_power_input and args.native_clock_random_input):
        parser.error("native charger input requires explicit native clock and power inputs")
    if bool(args.native_charger_input) != bool(args.native_psu_input):
        parser.error("native charger and PSU inputs must be explicitly supplied together")
    if args.native_ps_read_contract and not args.native_vm_message_contract:
        parser.error("native PS read bridge requires the native VM-message profile")
    if args.new_directory.exists() or args.new_directory.is_symlink():
        parser.error("output directory must be new")
    data = read_regular(args.normalized_vm, 600000)
    baseline = read_regular(args.baseline, 600000) if args.baseline else None
    manifest = read_regular(args.candidate_manifest, 65536) if args.candidate_manifest else None
    sources = {name: read_regular(args.evidence_directory / name, MAX_SOURCE_BYTES) for name in SOURCES}
    audit = build_audit(data if baseline is None else baseline, sources)
    persistent = PersistentInput(read_regular(args.persistent_input, 1 << 20)) if args.persistent_input else None
    csr_persistent = PersistentInput(read_regular(args.csr_persistent_input, 1 << 20), namespace="csr") if args.csr_persistent_input else None
    from vm_reference_board import BOARD_SOURCES, ReferenceBoard
    board = (ReferenceBoard({name: read_regular(args.reference_board / name, 600000) for name in BOARD_SOURCES})
        if args.reference_board else None)
    bccmd_sources = ({name: read_regular(args.bccmd_source_contract / name, 200000)
        for name in HOST_SOURCES} if args.bccmd_source_contract else None)
    native = None
    if args.native_controller:
        from native_copy_contract import CompilerBlockCopyContract
        from native_clock_input import NativeClockRandomInput
        from native_security_heap import NativeSecurityHeapInput
        from native_filesystem import NativeFilesystemInput
        from native_power_input import NativePowerInput
        if args.native_charger_input:
            from native_charger_registers import NativeChargerInput
            from native_psu_registers import NativePSUInput
        from firmware_filesystem import FirmwareFilesystem
        from native_controller_runtime import NativeControllerRuntime
        from probe_native_dm import reference_tables
        code, constants = reference_tables(
            read_regular(args.native_controller / "sdk199-gordon-stack.xpv", 16 << 20),
            read_regular(args.native_controller / "sdk199-gordon-stack.xdv", 16 << 20))
        native = NativeControllerRuntime(code, constants,
            block_copy_contract=CompilerBlockCopyContract(read_regular(args.compiler_copy_contract, 2 << 20)),
            rom_defaults_only=args.reference_controller_startup, onchip_hci_client=args.reference_controller_startup,
            native_vm_messages=args.native_vm_message_contract, experimental_rfcomm_tasks=args.experimental_rfcomm_tasks,
            native_version_messages=args.native_version_message_contract,
            clock_random_input=NativeClockRandomInput(read_regular(args.native_clock_random_input, 32768))
                if args.native_clock_random_input else None,
            security_heap_input=NativeSecurityHeapInput(read_regular(args.native_security_heap_input, 8192))
                if args.native_security_heap_input else None, native_link_policy=args.native_link_policy_contract,
            filesystem_input=NativeFilesystemInput(read_regular(args.native_filesystem_input, 8192),
                FirmwareFilesystem(read_regular(args.native_filesystem_image, 2 << 20)))
                if args.native_filesystem_input else None,
            power_input=NativePowerInput(read_regular(args.native_power_input, 8192))
                if args.native_power_input else None,
            charger_input=NativeChargerInput(read_regular(args.native_charger_input, 8192))
                if args.native_charger_input else None,
            psu_input=NativePSUInput(read_regular(args.native_psu_input, 8192))
                if args.native_psu_input else None, native_ps_reads=args.native_ps_read_contract)
        if args.reference_controller_startup:
            native.initialize_reference_controller()
        if args.experimental_rfcomm_tasks:
            native.initialize_reference_protocols()
        if args.native_charger_input:
            native.initialize_reference_psu()
            native.initialize_reference_charger()
    from vm_heap_input import AssistedHeapInput
    from vm_uart_stream import VirtualUARTInput
    report = run_hle(data, audit, args.max_steps, persistent_input=persistent,
        volatile_ps_writes=args.volatile_ps_writes, pio_fixture=args.csr8670_bga_fixture,
        virtual_scheduler=args.virtual_scheduler, boot_mode=args.virtual_boot_mode, bccmd_sources=bccmd_sources,
        csr_persistent_input=csr_persistent, reference_board=board, stack_message_contract=args.stack_message_contract,
        candidate_manifest=manifest, baseline=baseline, experimental_code=args.experimental_code,
        logical_stack_contract=args.logical_stack_contract, native_controller=native,
        heap_input=AssistedHeapInput(read_regular(args.assisted_heap_input, 8192))
            if args.assisted_heap_input else None,
        uart_input=VirtualUARTInput(read_regular(args.virtual_uart_input, 8192)) if args.virtual_uart_input else None)
    args.new_directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    (args.new_directory / "execution.json").write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    print(json.dumps(report, indent=2))
    return 2  # Diagnostic boundary, never a successful full-emulator launch.


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"error: {error}")
        raise SystemExit(2)
