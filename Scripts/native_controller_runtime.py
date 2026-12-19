"""Retained original native DM send/queue execution under explicit board fixtures.

This is not native reset, RF, a complete controller or an app-ready peripheral.
Only explicit input primitives enter; no completion or ready bits are invented.
"""
from copy import deepcopy
from functools import partial
from operator import itemgetter

from native_xap_execution import ConstantAlias, NativeExecutionError, NativeXAPModel
from probe_native_dm import _DMSlice, _validated_contract, RETURN_FIXTURE


class NativePanicError(NativeExecutionError):
    def __init__(self, code):
        super().__init__("native-panic", 0x21, "pio")
        self.panic_code = code


class _ControllerCPU(_DMSlice):
    MAX_LIBRARY_EFFECTS = 1024
    # Manual frame returns, baseband copy and ROM service sites do extra work
    # outside the instruction decoder. Subclasses can add device observers.
    _DEVICE_SITES = frozenset((0x1ae96, 0x52082, 0x19fdc, 0x1394b, 0x20c5a,
                               0x407bc, 0x4091d, 0x100ff))

    def __init__(self, *args, rom_defaults_only=False, power_input=None, charger_input=None, psu_input=None,
                 uart_input=None, native_buffer_startup=False, mmu_input=None, mmu_page_input=None,
                 reset_input=None, micbias_input=None, audio_control_input=None, dsp_control_input=None,
                 vm_control_input=None,
                 native_irq_configuration=False,
                 baseband_input=None, native_vm_loader_diagnostic=False, **options):
        self.rom_defaults_only = rom_defaults_only
        self.native_vm_loader_diagnostic = native_vm_loader_diagnostic
        self.att_database_view = None
        if type(native_irq_configuration) is not bool:
            raise ValueError("native IRQ configuration must be an explicit boolean")
        self.irq_registers = None
        if native_irq_configuration:
            from native_irq_registers import NativeIRQRegisters
            self.irq_registers = NativeIRQRegisters()
        if type(native_buffer_startup) is not bool:
            raise ValueError("original native buffer startup must be an explicit boolean")
        self.native_buffer_startup = native_buffer_startup
        if (mmu_input is not None or mmu_page_input is not None) and not native_buffer_startup:
            raise ValueError("MMU samples require original buffer startup")
        if mmu_input is not None and mmu_page_input is not None:
            raise ValueError("finite MMU samples and reference page backing are mutually exclusive")
        self.mmu_pages = None
        if mmu_page_input is not None:
            from native_mmu_pages import NativeMMUPages
            self.mmu_pages = NativeMMUPages(mmu_page_input)
        self.buffer_registers = None
        if native_buffer_startup:
            from native_buffer_registers import NativeBufferRegisters
            self.buffer_registers = NativeBufferRegisters(mmu_input, page_model=self.mmu_pages)
        if power_input is not None:
            from native_power_input import NativePowerInput
            if type(power_input) is not NativePowerInput:
                raise ValueError("native power input must be validated")
        self.power_input, self.power_reads = power_input, []
        self.reset_register = None
        if reset_input is not None:
            from native_reset_input import NativeResetRegister
            self.reset_register = NativeResetRegister(reset_input)
        self.micbias_registers = None
        if micbias_input is not None:
            from native_micbias_registers import NativeMicbiasRegisters
            self.micbias_registers = NativeMicbiasRegisters(micbias_input,
                first_stream_connect=bool(audio_control_input and audio_control_input.connector_words))
        self.audio_control_registers = None
        if audio_control_input is not None:
            from native_audio_control_registers import NativeAudioControlRegisters
            self.audio_control_registers = NativeAudioControlRegisters(audio_control_input)
        self.dsp_control_registers = None
        if dsp_control_input is not None:
            from native_dsp_control_registers import NativeDSPControlRegisters
            self.dsp_control_registers = NativeDSPControlRegisters(dsp_control_input)
        self.vm_control_registers = None
        if vm_control_input is not None:
            from native_vm_control_registers import NativeVMControlRegisters
            self.vm_control_registers = NativeVMControlRegisters(vm_control_input)
        self.vm_program_memory = None
        self.flash_control_input = None
        self.flash_erase_input = None
        self.low_clock_input = None
        self.pio_snapshot_input = None
        self.serial_setup_input = None
        self.serial_port_input = None
        self.startup_mmio_input = None
        self.boot_prelude_input = None
        self.boot_audio_mixer = None
        self.cap_sense = None
        self.reference_oscillator = None
        self.radio_calibration = None
        self.dsp_event_gate = None
        self.dsp_readiness_word = None
        self.scheduler_guard = None
        self.event_timer_registers = None
        self.irq_entry_output = None
        self.f940_output = None
        self.irq_controller_diagnostic = None
        self.uart_rx_diagnostic = None
        self.vector_registers = None
        self.banked_registers = None
        self.crt_control_registers = None
        self.charger_registers = None
        if charger_input is not None:
            from native_charger_registers import NativeChargerRegisters
            self.charger_registers = NativeChargerRegisters(charger_input)
        self.psu_registers = None
        if psu_input is not None:
            from native_psu_registers import NativePSURegisters
            self.psu_registers = NativePSURegisters(psu_input)
        self.uart_registers = None
        if uart_input is not None:
            from native_uart_registers import NativeUARTRegisters
            self.uart_registers = NativeUARTRegisters(uart_input,
                vm_loader_diagnostic=native_vm_loader_diagnostic)
        self.library_effects, self.empty_store_reads = [], []
        self.eir_copy_provenance = None
        super().__init__(*args, **options)
        self.baseband_registers = None
        if baseband_input is not None:
            from native_baseband_registers import NativeBasebandRegisters
            self.baseband_registers = NativeBasebandRegisters(baseband_input, self._code)

    def _local_instruction(self):
        """Classify instructions that cannot touch a controller device."""
        pc = self.pc
        if (self._fault is not None or self.steps >= self.max_steps
                or type(pc) is not int or not 0 <= pc < 0xc00000
                or pc in self._DEVICE_SITES
                or self.vm_program_memory is not None and (
                    self.vm_program_memory.active or self.vm_program_memory.is_program_pc(pc))):
            return False
        try:
            item = self._decode_static(pc)
        except ValueError:
            # The checked step owns decode faults and their diagnostics.
            return False
        if item.mnemonic in ("nop", "rts", "brxl"):
            return True
        if item.mnemonic in ("enterl", "leavel"):
            # GCC frame primitives touch only the two saved return words.
            top = self.reg["Y"] if item.mnemonic == "enterl" else self.reg["Y"] - item.operand
            return self.banked_registers is None and 0x8402 <= top <= 0x8c00
        if item.flow in ("branch", "call", "conditional", "indirect-branch",
                         "indirect-call", "indirect-conditional"):
            if item.mode in (0, 2):
                return True
        elif (item.register in ("FLAGS", "UX", "UY", "XH")
              or item.mnemonic not in ("ld", "st", "add", "addc", "sub", "subc", "nadd",
                                       "cmp", "or", "and", "xor", "tst", "smult", "umult",
                                       "sdiv", "udiv", "asl", "asr", "lsl", "lsr", "rol", "ror")):
            return False
        if item.mode == 0:
            return True
        address = self.address(item)
        return 0x8400 <= address < 0x8c00 or 0xffe0 <= address <= 0xffe3

    def step(self):
        # The base model still executes the original instruction and rolls
        # back registers and RAM on error. Only device snapshots are omitted.
        if self._local_instruction():
            return super().step()
        return self._step_with_devices()

    def _step_with_devices(self):
        # Subclasses wrap this method to checkpoint their own devices. Add
        # instruction observers to _DEVICE_SITES even for ordinary RAM stores.
        original_pc = self.pc
        native_stack_lower_bound = getattr(self, "stack_lower_bound", None)
        native_stack_upper_bound = getattr(self, "stack_upper_bound", None)
        if self.vm_program_memory is not None:
            if self.vm_program_memory.is_program_pc(original_pc):
                self.vm_program_memory.active = True
            if self.vm_program_memory.active:
                if native_stack_lower_bound is None or native_stack_upper_bound is None:
                    raise ValueError("VM program requires the original compiler-frame contract")
                self.stack_lower_bound = 0
                self.stack_upper_bound = 0xefe0
        kalimba_manual_return = original_pc == 0x1ae96
        scheduler_manual_return = original_pc == 0x52082
        queue_manual_return = original_pc == 0x19fdc
        clock_math_manual_return = original_pc == 0x1394b
        scratch = dict(self.scratch)
        charger_checkpoint = None if self.charger_registers is None else self.charger_registers.checkpoint()
        psu_checkpoint = None if self.psu_registers is None else self.psu_registers.checkpoint()
        uart_checkpoint = None if self.uart_registers is None else self.uart_registers.checkpoint()
        buffer_checkpoint = None if self.buffer_registers is None else self.buffer_registers.checkpoint()
        page_checkpoint = None if self.mmu_pages is None else self.mmu_pages.checkpoint()
        reset_checkpoint = None if self.reset_register is None else self.reset_register.checkpoint()
        micbias_checkpoint = None if self.micbias_registers is None else self.micbias_registers.checkpoint()
        audio_control_checkpoint = (None if self.audio_control_registers is None
            else self.audio_control_registers.checkpoint())
        dsp_control_checkpoint = (None if self.dsp_control_registers is None
            else self.dsp_control_registers.checkpoint())
        vm_control_checkpoint = (None if self.vm_control_registers is None
            else self.vm_control_registers.checkpoint())
        vm_memory_checkpoint = (None if self.vm_program_memory is None
            else self.vm_program_memory.checkpoint())
        flash_control_checkpoint = (None if self.flash_control_input is None
            else self.flash_control_input.checkpoint())
        flash_erase_checkpoint = (None if self.flash_erase_input is None
            else self.flash_erase_input.checkpoint())
        low_clock_checkpoint = (None if self.low_clock_input is None
            else self.low_clock_input.checkpoint())
        pio_snapshot_checkpoint = (None if self.pio_snapshot_input is None
            else self.pio_snapshot_input.checkpoint())
        serial_setup_checkpoint = (None if self.serial_setup_input is None
            else self.serial_setup_input.checkpoint())
        serial_port_checkpoint = (None if self.serial_port_input is None
            else self.serial_port_input.checkpoint())
        startup_mmio_checkpoint = (None if self.startup_mmio_input is None
            else self.startup_mmio_input.checkpoint())
        boot_prelude_checkpoint = (None if self.boot_prelude_input is None
            else self.boot_prelude_input.checkpoint())
        mixer_checkpoint = (self.boot_audio_mixer.checkpoint() if self.boot_audio_mixer is not None
            and tuple(self.frame_entry_words[:3]) == self.boot_audio_mixer.PREFIX[:3] else None)
        cap_checkpoint = (self.cap_sense.checkpoint() if self.cap_sense is not None
            and tuple(self.frame_entry_words[:2]) == self.cap_sense.ROOT else None)
        dsp_event_checkpoint = (None if self.dsp_event_gate is None
            else self.dsp_event_gate.checkpoint())
        dsp_readiness_checkpoint = (None if self.dsp_readiness_word is None
            else self.dsp_readiness_word.checkpoint())
        scheduler_guard_checkpoint = (None if self.scheduler_guard is None
            else self.scheduler_guard.checkpoint())
        timer_checkpoint = (None if self.event_timer_registers is None
            else self.event_timer_registers.checkpoint())
        irq_entry_output_checkpoint = (None if self.irq_entry_output is None
            else self.irq_entry_output.checkpoint())
        f940_output_checkpoint = (None if self.f940_output is None
            else self.f940_output.checkpoint())
        irq_controller_checkpoint = (None if self.irq_controller_diagnostic is None
            else self.irq_controller_diagnostic.checkpoint())
        uart_rx_checkpoint = (None if self.uart_rx_diagnostic is None
            else self.uart_rx_diagnostic.checkpoint())
        vector_checkpoint = (None if self.vector_registers is None
            else self.vector_registers.checkpoint())
        bank_checkpoint = (None if self.banked_registers is None
            else self.banked_registers.checkpoint())
        crt_control_checkpoint = (None if self.crt_control_registers is None
            else self.crt_control_registers.checkpoint())
        irq_checkpoint = None if self.irq_registers is None else self.irq_registers.checkpoint()
        baseband_checkpoint = None if self.baseband_registers is None else self.baseband_registers.checkpoint()
        att_database_checkpoint = None if self.att_database_view is None else self.att_database_view.checkpoint()
        power_reads = len(self.power_reads)
        baseband_replacement = None
        try:
            if self._fault is not None or self.steps >= self.max_steps:
                return super().step()
            if kalimba_manual_return and (not self.frame_stack
                    or self.frame_entry_words[-1] != 0x1ae59
                    or self.frame_stack[-1] != (self.reg["Y"] - 1, 3)):
                raise NativeExecutionError("kalimba-manual-return-frame-mismatch", original_pc, "program")
            if scheduler_manual_return and (not self.frame_stack
                    or self.frame_entry_words[-1] != 0x52061
                    or self.frame_stack[-1] != (self.reg["Y"] - 1, 9)):
                raise NativeExecutionError("scheduler-manual-return-frame-mismatch", original_pc, "program")
            if queue_manual_return and (not self.frame_stack
                    or self.frame_entry_words[-1] != 0x19fa9
                    or self.frame_stack[-1] != (self.reg["Y"] - 1, 4)):
                raise NativeExecutionError("queue-manual-return-frame-mismatch", original_pc, "program")
            if clock_math_manual_return and (not self.frame_stack
                    or self.frame_entry_words[-1] != 0x13915
                    or self.frame_stack[-1] != (self.reg["Y"] - 1, 7)):
                raise NativeExecutionError("clock-math-manual-return-frame-mismatch", original_pc, "program")
            copy_source = None
            if self.baseband_registers is not None:
                copy_source = self.baseband_registers.prepare_copy(self)
                if self.pc == 0x407bc and getattr(self, "ps_flash_input", None) is None:
                    self.baseband_registers.empty_enumeration(self.reg["AL"], self.frame_entry_words)
                    baseband_replacement = 0x22792
                    self.pc = 0x22792
            if self.rom_defaults_only and self.pc == 0x4091d:
                key = self.read(0xffe1)
                store = getattr(self, "ps_flash_input", None)
                if store is None or not store.has_persistent_key(key):
                    if len(self.empty_store_reads) >= 4096:
                        raise ValueError("explicit empty NVM-store read budget")
                    self.empty_store_reads.append({"key": key, "policy": "explicit complete empty NVM fixture"})
                    # Original leaf LD AL,0; RTS implements the declared absent record.
                    self.pc = 0x22792
            if self.rom_defaults_only and self.pc == 0x100ff:
                return self._memset_contract()
            result = super().step()
            if self.baseband_registers is not None:
                self.baseband_registers.finish_copy(self, copy_source)
            if (kalimba_manual_return or scheduler_manual_return
                    or queue_manual_return or clock_math_manual_return):
                self.frame_stack.pop()
                self.frame_entry_words.pop()
                if len(self.frame_events) < 128:
                    self.frame_events.append({"word": original_pc, "operation": "manual-return",
                        "frameWords": (3 if kalimba_manual_return else
                            9 if scheduler_manual_return else
                            4 if queue_manual_return else 7),
                        "nextWord": self.pc})
            return result
        except ValueError as error:
            self.scratch = scratch
            if charger_checkpoint is not None:
                self.charger_registers.restore(charger_checkpoint)
            if psu_checkpoint is not None:
                self.psu_registers.restore(psu_checkpoint)
            if uart_checkpoint is not None:
                self.uart_registers.restore(uart_checkpoint)
            if buffer_checkpoint is not None:
                self.buffer_registers.restore(buffer_checkpoint)
            if page_checkpoint is not None:
                self.mmu_pages.restore(page_checkpoint)
            if reset_checkpoint is not None:
                self.reset_register.restore(reset_checkpoint)
            if micbias_checkpoint is not None:
                self.micbias_registers.restore(micbias_checkpoint)
            if audio_control_checkpoint is not None:
                self.audio_control_registers.restore(audio_control_checkpoint)
            if dsp_control_checkpoint is not None:
                self.dsp_control_registers.restore(dsp_control_checkpoint)
            if vm_control_checkpoint is not None:
                self.vm_control_registers.restore(vm_control_checkpoint)
            if vm_memory_checkpoint is not None:
                self.vm_program_memory.restore(vm_memory_checkpoint)
            if flash_control_checkpoint is not None:
                self.flash_control_input.restore(flash_control_checkpoint)
            if flash_erase_checkpoint is not None:
                self.flash_erase_input.restore(flash_erase_checkpoint)
            if low_clock_checkpoint is not None:
                self.low_clock_input.restore(low_clock_checkpoint)
            if pio_snapshot_checkpoint is not None:
                self.pio_snapshot_input.restore(pio_snapshot_checkpoint)
            if serial_setup_checkpoint is not None:
                self.serial_setup_input.restore(serial_setup_checkpoint)
            if serial_port_checkpoint is not None:
                self.serial_port_input.restore(serial_port_checkpoint)
            if startup_mmio_checkpoint is not None:
                self.startup_mmio_input.restore(startup_mmio_checkpoint)
            if boot_prelude_checkpoint is not None:
                self.boot_prelude_input.restore(boot_prelude_checkpoint)
            if mixer_checkpoint is not None:
                self.boot_audio_mixer.restore(mixer_checkpoint)
            if cap_checkpoint is not None:
                self.cap_sense.restore(cap_checkpoint)
            if dsp_event_checkpoint is not None:
                self.dsp_event_gate.restore(dsp_event_checkpoint)
            if dsp_readiness_checkpoint is not None:
                self.dsp_readiness_word.restore(dsp_readiness_checkpoint)
            if scheduler_guard_checkpoint is not None:
                self.scheduler_guard.restore(scheduler_guard_checkpoint)
            if timer_checkpoint is not None:
                self.event_timer_registers.restore(timer_checkpoint)
            if irq_entry_output_checkpoint is not None:
                self.irq_entry_output.restore(irq_entry_output_checkpoint)
            if f940_output_checkpoint is not None:
                self.f940_output.restore(f940_output_checkpoint)
            if irq_controller_checkpoint is not None:
                self.irq_controller_diagnostic.restore(irq_controller_checkpoint)
            if uart_rx_checkpoint is not None:
                self.uart_rx_diagnostic.restore(uart_rx_checkpoint)
            if vector_checkpoint is not None:
                self.vector_registers.restore(vector_checkpoint)
            if bank_checkpoint is not None:
                self.banked_registers.restore(bank_checkpoint)
            if crt_control_checkpoint is not None:
                self.crt_control_registers.restore(crt_control_checkpoint)
            if irq_checkpoint is not None:
                self.irq_registers.restore(irq_checkpoint)
            if baseband_checkpoint is not None:
                self.baseband_registers.restore(baseband_checkpoint)
            if att_database_checkpoint is not None:
                self.att_database_view.restore(att_database_checkpoint)
            del self.power_reads[power_reads:]
            if baseband_replacement is not None and self._fault is not None:
                self.pc = original_pc
                self._fault.update(pcWord=original_pc, replacementEntryWord=baseband_replacement)
            if self._fault is None:
                self.pc = original_pc
                self._fault = {"kind": getattr(error, "kind", "native-contract-fault"),
                    "message": str(error), "pcWord": original_pc,
                    "address": getattr(error, "address", None), "space": getattr(error, "space", None)}
                self._stop = {"kind": "fault"}
            if isinstance(error, NativePanicError):
                self._fault["panicCode"] = error.panic_code
            raise
        finally:
            if native_stack_lower_bound is not None:
                self.stack_lower_bound = native_stack_lower_bound
            if native_stack_upper_bound is not None:
                self.stack_upper_bound = native_stack_upper_bound

    def _dynamic_code_word(self, address):
        # The relocated callbacks and flash routines all run in bank 0xc0.
        if self.pc >> 16 != 0xc0:
            return None
        from native_code_rom import (BOOT_PATCH_START, BOOT_PATCH_END,
            PSU_CALLBACK_START, PSU_CALLBACK_END)
        psu_program, psu_ram = 0xc04bee, 0xcbee
        psu_words = PSU_CALLBACK_END - PSU_CALLBACK_START
        psu_copy = [
            {"word": 0x2618c, "sourceWord": 0x4fe5, "destinationWord": 0xcbee,
             "words": 27, "scope": "original compiler data-effect contract, not verified enhanced hardware semantics"},
            {"word": 0x2618c, "sourceWord": 0x4000, "destinationWord": 0xcc09,
             "words": 33, "scope": "original compiler data-effect contract, not verified enhanced hardware semantics"},
        ]
        if (psu_program <= self.pc < psu_program + psu_words
                and self._fault is None
                and self.pc <= address < min(self.pc + 4, psu_program + psu_words)
                and self.frame_entry_words in (
                    [0x4f733, 0x1c0bf, 0x1c096],
                    [0x4f733, 0x1c0bf, 0x1c096, psu_program])
                and self._copy_events[-2:] == psu_copy
                and [row["programWord"] for row in self.code_rom_reads[-psu_words:]]
                    == list(range(PSU_CALLBACK_START, PSU_CALLBACK_END))
                and all(self._ram.get(psu_ram + offset)
                    == self._code.words[PSU_CALLBACK_START + offset]
                    for offset in range(psu_words))):
            return self._ram[psu_ram + address - psu_program]
        patch = next(((program, ram) for program, ram in
            ((0xc0361e, 0xb61e), (0xc03678, 0xb678))
            if program <= self.pc < program + 9), None)
        if (patch is not None and self.native_vm_loader_diagnostic and self._fault is None
                and self.pc <= address < min(self.pc + 4, patch[0] + 9)
                and self.frame_entry_words == [0x13158]
                and self._copy_events[-1:] == [{
                    "word": 0x2618c, "sourceWord": 0x4396,
                    "destinationWord": patch[1], "words": 9,
                    "scope": "original compiler data-effect contract, not verified enhanced hardware semantics"}]
                and [row["programWord"] for row in self.code_rom_reads[-9:]]
                    == list(range(BOOT_PATCH_START, BOOT_PATCH_END))
                and all(self._ram.get(patch[1] + offset)
                    == self._code.words[BOOT_PATCH_START + offset]
                    for offset in range(BOOT_PATCH_END - BOOT_PATCH_START))):
            target = patch[1] + address - patch[0]
            return self._ram[target]
        flash = next(((program, ram) for program, ram in
            ((0xc00004, 0x8004), (0xc053d4, 0xd3d4))
            if program <= self.pc < program + 110), None)
        if (not self.native_vm_loader_diagnostic or self._fault is not None
                or flash is None or not self.pc <= address < min(self.pc + 4, flash[0] + 110)):
            return None
        target = flash[1] + address - flash[0]
        if (flash[0] == 0xc00004 and address in (0xc00004, 0xc00005)
                and self.frame_entry_words[-2:] == [0x409f7, 0x1c752]
                and self._ram.get(0x8004) == 0x0114 and self._ram.get(0x8005) == 0x00e2
                and self._ram.get(0xe2e4) == 1 and len(self.code_rom_reads) >= 2
                and [row["programWord"] for row in self.code_rom_reads[-2:]]
                    == [0x4eac1, 0x4eac2]):
            return self._ram[target]
        from native_code_rom import (FLASH_DRIVER_BODY_START, FLASH_DRIVER_END,
            FLASH_ERASE_START, FLASH_ERASE_END)
        erase_source = FLASH_ERASE_START + address - flash[0]
        if (flash[0] == 0xc00004 and FLASH_ERASE_START <= erase_source < FLASH_ERASE_END
                and (self.frame_entry_words[-2:] == [0x642c7, 0x1c691]
                    or self.frame_entry_words[-3:] == [0x642c7, 0x1c691, 0xc00004])
                and self._ram.get(target) == self._code.words[erase_source]
                and len(self.code_rom_reads) >= FLASH_ERASE_END - FLASH_ERASE_START
                and [row["programWord"] for row in self.code_rom_reads[-(FLASH_ERASE_END - FLASH_ERASE_START):]]
                    == list(range(FLASH_ERASE_START, FLASH_ERASE_END))):
            return self._ram[target]
        source = FLASH_DRIVER_BODY_START + address - flash[0]
        relocated_copy = (flash[0] == 0xc053d4 and self._copy_events[-1:] == [{
            "word": 0x2618c, "sourceWord": 0x4ac3,
            "destinationWord": 0xd3d4, "words": 110,
            "scope": "original compiler data-effect contract, not verified enhanced hardware semantics"}]
            and all(self._ram.get(0xd3d4 + offset)
                == self._code.words[FLASH_DRIVER_BODY_START + offset]
                for offset in range(110)))
        if (not FLASH_DRIVER_BODY_START <= source < FLASH_DRIVER_END
                or flash[0] == 0xc053d4 and not relocated_copy
                or 0x64321 not in self.frame_entry_words[-8:]
                or 0x1c6d8 not in self.frame_entry_words[-8:]
                or self._ram.get(target) != self._code.words[source]
                or len(self.code_rom_reads) < FLASH_DRIVER_END - FLASH_DRIVER_BODY_START
                or [row["programWord"] for row in self.code_rom_reads[-(FLASH_DRIVER_END - FLASH_DRIVER_BODY_START):]]
                    != list(range(FLASH_DRIVER_BODY_START, FLASH_DRIVER_END))):
            return None
        return self._ram[target]

    def _compiler_block_copy(self, item):
        if item.start in (0x20309, 0x20312) and self.radio_calibration is not None:
            rx = self.radio_calibration.rx_calibration
            if rx is not None and rx.empty_table_copy(item):
                return
        if item.start != 0x66510 or self.eir_copy_provenance is None:
            return super()._compiler_block_copy(item)
        destination, count = self.reg["AH"], self.reg["AL"]
        super()._compiler_block_copy(item)
        self.reg["AH"] = destination + count
        self._unknown_registers.discard("AH")
        self._copy_events[-1].update(inferredAHAfter=self.reg["AH"],
            registerEffectEvidence="original EIR destination-cursor loop; silicon unverified")

    def _compiler_bc2_page_destination(self, item, count, source, destination):
        if (item.start == 0x1e064 and self.mmu_pages is not None
                and self.frame_entry_words == [0x1a0bc, 0x4da8b, 0x4db12, 0x2b023, 0x1e04a]):
            offset = destination - self.mmu_pages.input.window_start
            if (not self.mmu_pages.is_bound or count != 4
                    or not 0 <= offset <= (self.mmu_pages.input.window_end
                                            - self.mmu_pages.input.window_start - count)
                    or offset % count):
                raise ValueError("scheduler host message has an unexpected page copy span: "
                    f"bound={self.mmu_pages.is_bound} count={count} destination={destination:#x} "
                    f"window={self.mmu_pages.input.window_start:#x}")
            selector = self.buffer_registers.window_selector()
            if (self.buffer_registers._writes[-2:] != [
                    (0xf8e3, 0x4df04, selector), (0xf8e8, 0x4df14, selector)]
                    or self.instruction_words[-4:] != [0x1e061, 0x1e062, 0x1e063, 0x1e064]):
                raise ValueError("scheduler host message copy did not select its original page")
            _, _, offset = self.mmu_pages._binding(destination)
            source_lifetime = self.pool_lifetimes.get(source)
            if (self.mmu_pages.input.page_words < offset + count
                    or self.mmu_pages._allocation_words(source) < count
                    or source_lifetime is None or source_lifetime.get("freedStep") is not None):
                raise ValueError("scheduler host message lacks a complete live source and page extent")
            return True
        if item.start != 0x66510 or self.mmu_pages is None or self.eir_copy_provenance is None:
            return False
        provenance = self.eir_copy_provenance
        if (count != 32 or destination != 0x6000 or source != provenance["nativeHandle"]
                or not self.mmu_pages.is_bound or self.frame_entry_words[-1:] != [0x664e2]
                or self.buffer_registers._writes[-2:] != [
                    (0xf8e3, 0x4df04, 100), (0xf8e8, 0x4df14, 100)]
                or self.buffer_registers.window_selector() != 100
                or self.mmu_pages.input.window_start != 0x6000
                or self.mmu_pages.input.page_words < count):
            raise ValueError("native EIR BC2 lacks its exact original selector and reference page path")
        source_lifetime = self.pool_lifetimes.get(source)
        if (source_lifetime is None
                or source_lifetime.get("allocatedStep") != provenance["nativeAllocationStep"]
                or source_lifetime.get("freedStep") is not None
                or tuple(self.read(source + n) for n in range(count)) != provenance["words"]):
            raise ValueError("native EIR BC2 source handle changed before retained copy")
        table, owner, offset = self.mmu_pages._binding(destination)
        backing = owner[1]
        backing_lifetime = self.pool_lifetimes.get(backing)
        if (table != 0xae4c or owner != (0xae4c, 0xae4c, 2, 0) or offset != 0
                or self.read(0x8190) != 0x2e4c or self.read(0x8191) != 0x200
                or backing_lifetime is None or backing_lifetime.get("freedStep") is not None):
            raise ValueError("native EIR BC2 destination lacks its live original backing table")
        return True

    def _memset_contract(self):
        destination, value = self.read(0xffe1), self.read(0xffe0)
        count = self.read(self.read(0xffe4))
        target = (self.read(0xffe2) << 16) | self.read(0xffe3)
        original_heap_clear = (self.native_buffer_startup
            and (destination, value, count, target) == (0xabe0, 0, 0x3174, 0x14970)
            and self.frame_entry_words and self.frame_entry_words[-1] == 0x14964)
        if len(self.library_effects) >= self.MAX_LIBRARY_EFFECTS or not (0 <= count <= 4096 or original_heap_clear):
            raise ValueError("bounded native memset contract exceeded")
        if destination + count > 0xf000 or not all(self._is_ram(destination + n)
                and destination + n not in self._alias_words for n in range(count)):
            raise ValueError("native memset requires a complete declared writable RAM span")
        before = {destination + n: self._ram.get(destination + n) for n in range(count)}
        self._write_undo, self._executing = {}, True
        try:
            for offset in range(count):
                self.write(destination + offset, value)
        except ValueError:
            for address, old in before.items():
                if old is None:
                    self._ram.pop(address, None)
                else:
                    self._ram[address] = old
            raise
        finally:
            self._executing = False
        self._unknown_registers.update(("AH", "X"))
        self._unknown_flags.update(self.flags)
        self.pc, self.steps = target, self.steps + 1
        self.library_effects.append({"entryWord": 0x100ff, "contract": "native word memset ABI",
            "destinationWord": destination, "value": value, "words": count,
            "originalFunctionBodyExecuted": False})
        self._stop = {"kind": "stepped", "execution": "native-library-contract", "entryWord": 0x100ff}

    def _write_user_scratch(self, address, value):
        physical = self.banked_registers.user_scratch_address(address)
        if any(physical in (top - 2, top - 1) for top, _ in self.frame_stack):
            raise NativeExecutionError("user-scratch-overlaps-active-return-frame", address)
        return super().write(physical, value)

    def read(self, address):
        # Controller stack RAM and register aliases have no peripheral
        # handlers. Keep the special banked Y read below on its original path.
        if type(address) is int and (0x8400 <= address < 0x8c00 or 0xffe0 <= address <= 0xffe3):
            return super().read(address)
        # Between instructions the pool, allocator metadata and queue heads
        # are ordinary SRAM. Keep the base memory checks on every read.
        if (not self._executing and type(address) is int
                and (0xabe0 <= address < 0xdd54 or 0xe17b <= address <= 0xe2d0
                     or 0xe89a <= address <= 0xe8b4) and self._is_ram(address)):
            return super().read(address)
        if (self._executing and self.pc == 0x1c7da and address == 0xffe4
                and self.banked_registers is not None
                and not self.banked_registers.user_mode
                and self.vm_program_memory is not None
                and self.vm_program_memory.active):
            # This reference-ROM context save needs the suspended user Y,
            # not the currently active interrupt Y.
            return self.banked_registers.store_user(self, "UY")
        if (self._executing and self.banked_registers is not None
                and self.banked_registers.user_mode and address == 0xffff
                and self.vm_program_memory is not None
                and self.vm_program_memory.is_program_pc(self.pc)):
            return super().read(self.banked_registers.user_scratch_address(address))
        if (self.rom_defaults_only and self.banked_registers is not None
                and self.banked_registers.user_mode and address == 0xfffe):
            return super().read(self.banked_registers.user_scratch_address(address))
        if self.cap_sense is not None and self.cap_sense.handles(address):
            return self.cap_sense.read(address)
        if self.boot_audio_mixer is not None and self.boot_audio_mixer.handles(address):
            return self.boot_audio_mixer.read(address)
        if self.radio_calibration is not None and self.radio_calibration.handles(self, address):
            return self.radio_calibration.read(self.pc, address)
        if self.reference_oscillator is not None and self.reference_oscillator.handles(self, address):
            return self.reference_oscillator.read(self.pc, address)
        if self.boot_prelude_input is not None and self.boot_prelude_input.handles(address):
            return self.boot_prelude_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if self.startup_mmio_input is not None and self.startup_mmio_input.handles(address):
            return self.startup_mmio_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if (self.serial_port_input is not None
                and self.serial_port_input.handles_read(address)):
            return self.serial_port_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if self.serial_setup_input is not None and self.serial_setup_input.handles(address):
            return self.serial_setup_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if self.pio_snapshot_input is not None and self.pio_snapshot_input.handles(address):
            return self.pio_snapshot_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if (address == 0xfb86 and self.flash_erase_input is not None
                and self.flash_erase_input.active(self.pc, self.frame_entry_words)):
            return self.flash_erase_input.read(address, self.pc,
                self.frame_entry_words, self._executing)
        if self.low_clock_input is not None and self.low_clock_input.handles(address):
            return self.low_clock_input.read(address, self.pc, self._executing)
        if self.flash_control_input is not None and self.flash_control_input.handles(address):
            return self.flash_control_input.read(address, self.pc, self._executing)
        if self.dsp_readiness_word is not None and self.dsp_readiness_word.handles(address):
            return self.dsp_readiness_word.read(address, self.pc, self._executing)
        if self.baseband_registers is not None and self.baseband_registers.handles(address):
            return self.baseband_registers.read(address, self.pc, self._executing)
        if (self.irq_controller_diagnostic is not None
                and self.irq_controller_diagnostic.handles(address, self.pc)):
            return self.irq_controller_diagnostic.read(address, self.pc, self._executing)
        if (self.uart_rx_diagnostic is not None
                and self.uart_rx_diagnostic.handles(address, self.pc)):
            return self.uart_rx_diagnostic.read(address, self.pc, self._executing)
        if self.irq_registers is not None and self.irq_registers.handles(address):
            source, priority = None, None
            if self.pc == 0x14ad5:
                source, priority = self.scratch.get(0xfff9), self.scratch.get(0xfffb)
            elif self.pc == 0x14aed:
                source = self.scratch.get(0xfff8)
            elif self.pc in (0x14afd, 0x14aff, 0x14b09, 0x14b0b):
                source = self.reg["X"]
            return self.irq_registers.read(address, self.pc, self._executing,
                source=source, priority=priority)
        if self.micbias_registers is not None and self.micbias_registers.handles(address):
            return self.micbias_registers.read(address, self.pc, self._executing)
        if self.audio_control_registers is not None and self.audio_control_registers.handles(address):
            return self.audio_control_registers.read(address, self.pc, self._executing)
        if self.dsp_control_registers is not None and self.dsp_control_registers.handles(address):
            return self.dsp_control_registers.read(address, self.pc, self._executing)
        if self.vm_control_registers is not None and self.vm_control_registers.handles(address):
            return self.vm_control_registers.read(address, self.pc, self._executing)
        if self.dsp_event_gate is not None and self.dsp_event_gate.handles(address):
            return self.dsp_event_gate.read(address, self.pc, self._executing)
        if self.scheduler_guard is not None and self.scheduler_guard.handles(address):
            return self.scheduler_guard.read(address, self.pc, self._executing)
        if self.event_timer_registers is not None and self.event_timer_registers.handles(address):
            return self.event_timer_registers.read(address, self.pc, self._executing)
        if self.irq_entry_output is not None and self.irq_entry_output.handles(address):
            return self.irq_entry_output.read(address, self.pc, self._executing)
        if (self._executing and self.banked_registers is not None
                and self.banked_registers.user_mode
                and (self.pc, address) in ((0x10074, 0xfffd), (0x10078, 0xfffd))):
            return super().read(self.banked_registers.user_scratch_address(address))
        if self.vector_registers is not None and self.vector_registers.handles(address):
            return self.vector_registers.read(address, self.pc, self._executing)
        if self.crt_control_registers is not None and self.crt_control_registers.handles(address):
            return self.crt_control_registers.read(address, self.pc, self._executing)
        if self.reset_register is not None and self.reset_register.handles(address):
            return self.reset_register.read(address, self.pc, self._executing)
        if self.mmu_pages is not None and self.mmu_pages.handles_window(address):
            return self.mmu_pages.read(address)
        if self.buffer_registers is not None and self.buffer_registers.handles(address):
            return self.buffer_registers.read(address, self.pc, self._executing)
        if self.uart_registers is not None and address in (0xfff5, 0xfff7):
            permitted = {0xfff5: 0x73ea6, 0xfff7: 0x73ea3}
            if not self._executing or self.pc != permitted[address]:
                raise NativeExecutionError("uart-division-scratch-outside-original-instruction", address)
            if address not in self.scratch:
                raise NativeExecutionError("uninitialized-uart-division-scratch", address)
            return self.scratch[address]
        if self.uart_registers is not None and self.uart_registers.handles(address):
            return self.uart_registers.read(address, self.pc, self._executing)
        if self.psu_registers is not None and self.psu_registers.handles(address):
            return self.psu_registers.read(address, self.pc, self._executing)
        if self.charger_registers is not None and self.charger_registers.handles(address):
            return self.charger_registers.read(address, self.pc, self._executing)
        if address == 0xf3c5 and self.power_input is not None:
            permitted = (0x41eca, 0x23e60, 0x23e66)
            if self.charger_registers is not None:
                from native_charger_registers import POWER_SAMPLE_PCS
                permitted = (*permitted, *POWER_SAMPLE_PCS)
            if self.psu_registers is not None:
                permitted = (*permitted, 0x13189, 0x1319a)
            if not self._executing or self.pc not in permitted:
                raise NativeExecutionError("power-input-outside-original-sampling-instruction", address)
            if len(self.power_reads) >= 4096:
                raise ValueError("native power input sampling budget")
            self.power_reads.append({"pcWord": self.pc, "value": self.power_input.register_word})
            return self.power_input.register_word
        if address == 0xffe7:
            # Explicit single-thread native scheduler-context fixture.
            return 0xefe0
        if self.rom_defaults_only and address in (0xfff1, 0xfff2, 0xfffe):
            if address not in self.scratch:
                raise NativeExecutionError("uninitialized-scratch-fixture", address)
            return self.scratch[address]
        return super().read(address)

    def write(self, address, value):
        if type(address) is int and (0x8400 <= address < 0x8c00 or 0xffe0 <= address <= 0xffe3):
            return super().write(address, value)
        if (self._executing and self.banked_registers is not None
                and self.banked_registers.user_mode and address == 0xffff
                and self.vm_program_memory is not None
                and self.vm_program_memory.is_program_pc(self.pc)):
            return self._write_user_scratch(address, value)
        if (self.rom_defaults_only and self.banked_registers is not None
                and self.banked_registers.user_mode and address == 0xfffe):
            return self._write_user_scratch(address, value)
        if self.cap_sense is not None and self.cap_sense.handles(address):
            return self.cap_sense.write(address, value)
        if self.boot_audio_mixer is not None and self.boot_audio_mixer.handles(address):
            return self.boot_audio_mixer.write(address, value)
        if self.radio_calibration is not None and self.radio_calibration.handles(self, address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.radio_calibration.write(self.pc, address, value)
        if self.reference_oscillator is not None and self.reference_oscillator.handles(self, address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.reference_oscillator.write(self.pc, address, value)
        if self.boot_prelude_input is not None and self.boot_prelude_input.handles_write(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            if (address, self.pc) == (0xf995, 0x13820) and (
                    tuple(self.frame_entry_words) in (
                        (0x13158, 0x11c09, 0x13808),
                        (0x13158, 0x11c09, 0x11a32, 0x13808))
                    or tuple(self.frame_entry_words[-3:]) ==
                        (0x24582, 0x24505, 0x13808)):
                return self.boot_prelude_input.write(address, value, self.pc, self.frame_entry_words,
                    self._executing, clock_requests=self.read(0xe134))
            return self.boot_prelude_input.write(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if self.startup_mmio_input is not None and self.startup_mmio_input.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.startup_mmio_input.write(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfa72
                and self.pc == 0x24271):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fa72(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfd42
                and self.pc in (0x242ae, 0x244c1)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fd42(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfd44
                and self.pc in (0x242b6, 0x244cb)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fd44(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfd90
                and self.pc in (0x2452c, 0x24545)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fd90(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfa61
                and self.pc in (0x24533, 0x2454f)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fa61(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.pio_snapshot_input is not None and address == 0xfa62
                and self.pc in (0x24533, 0x2454f)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.pio_snapshot_input.write_guest_fa62(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (self.serial_port_input is not None
                and self.serial_port_input.handles_write(address)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.serial_port_input.write(address, value, self.pc,
                self.frame_entry_words, self.reg["AH"], self._executing)
        if self.serial_setup_input is not None and self.serial_setup_input.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.serial_setup_input.write(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if (address == 0xfb86 and self.flash_erase_input is not None
                and self.flash_erase_input.active(self.pc, self.frame_entry_words)):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.flash_erase_input.write(address, value, self.pc,
                self.frame_entry_words, self._executing)
        if self.flash_control_input is not None and self.flash_control_input.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.flash_control_input.write(address, value, self.pc, self._executing)
        if address == 0x21 and self._executing and self.pc == 0x14a9d:
            raise NativePanicError(value)
        if self.dsp_readiness_word is not None and self.dsp_readiness_word.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.dsp_readiness_word.write(address, value, self.pc, self._executing)
        if self.baseband_registers is not None:
            if (self.baseband_registers.handles(address)
                    or self.baseband_registers.handles_software_write(address, self.pc)):
                if self._fault is not None:
                    raise NativeExecutionError("terminal-fault", self.pc, "program")
                if address == 0x52:
                    return self.baseband_registers.software_write(value, self.pc, self._executing,
                        self.frame_entry_words, self.steps, self.irq_registers)
                return self.baseband_registers.write(address, value, self.pc, self._executing)
        if (self.irq_controller_diagnostic is not None
                and self.irq_controller_diagnostic.handles(address, self.pc)):
            return self.irq_controller_diagnostic.write(address, value, self.pc, self._executing)
        if self.irq_registers is not None and self.irq_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.irq_registers.write(address, value, self.pc, self._executing,
                shift=self.scratch.get(0xfff9), priority=self.scratch.get(0xfffb))
        if self.micbias_registers is not None and self.micbias_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.micbias_registers.write(address, value, self.pc, self._executing)
        if self.audio_control_registers is not None and self.audio_control_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.audio_control_registers.write(address, value, self.pc, self._executing)
        if self.dsp_control_registers is not None and self.dsp_control_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.dsp_control_registers.write(address, value, self.pc, self._executing)
        if (self.vm_control_registers is not None and self.native_vm_loader_diagnostic
                and (self.pc, address) in self.vm_control_registers.HOST_DESCRIPTOR):
            return self.vm_control_registers.write_host_descriptor(self, address, value)
        if self.vm_control_registers is not None and self.vm_control_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.vm_control_registers.write(address, value, self.pc, self._executing)
        if self.dsp_event_gate is not None and self.dsp_event_gate.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.dsp_event_gate.write(address, value, self.pc, self._executing)
        if self.scheduler_guard is not None and self.scheduler_guard.handles(address):
            return self.scheduler_guard.write(address, value, self.pc, self._executing)
        if self.event_timer_registers is not None and self.event_timer_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.event_timer_registers.write(address, value, self.pc, self._executing)
        if self.irq_entry_output is not None and self.irq_entry_output.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.irq_entry_output.write(address, value, self.pc, self._executing)
        if self.f940_output is not None and self.f940_output.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.f940_output.write(address, value, self.pc,
                self._executing, self.frame_entry_words)
        if self.vector_registers is not None and self.vector_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.vector_registers.write(address, value, self.pc, self._executing)
        if self.crt_control_registers is not None and self.crt_control_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.crt_control_registers.write(address, value, self.pc, self._executing)
        if self.reset_register is not None and self.reset_register.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.reset_register.write(address, value, self.pc, self._executing)
        if self.mmu_pages is not None:
            if self.mmu_pages.handles_window(address):
                return self.mmu_pages.write(address, value)
            if self.mmu_pages.handles_register(address):
                return self.mmu_pages.write_register(address, value)
        if self.buffer_registers is not None and self.buffer_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.buffer_registers.write(address, value, self.pc, self._executing)
        if self.uart_registers is not None and address in (0xfff5, 0xfff7):
            permitted = {0xfff5: 0x73e9f, 0xfff7: 0x73e99}
            if (self._fault is not None or not self._executing or self.pc != permitted[address]
                    or type(value) is not int or not 0 <= value <= 65535):
                raise NativeExecutionError("uart-division-scratch-outside-original-instruction", address)
            self.scratch[address] = value
            return
        if self.uart_registers is not None and self.uart_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            if (address, self.pc) == (0xf87c, 0x1695f):
                return self.uart_registers.write_host_configuration(self, value)
            return self.uart_registers.write(address, value, self.pc, self._executing)
        if self.psu_registers is not None and self.psu_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.psu_registers.write(address, value, self.pc, self._executing)
        if self.charger_registers is not None and self.charger_registers.handles(address):
            if self._fault is not None:
                raise NativeExecutionError("terminal-fault", self.pc, "program")
            return self.charger_registers.write(address, value, self.pc, self._executing)
        if self.rom_defaults_only and address in (0xfff1, 0xfff2, 0xfffe):
            if type(value) is not int or self._fault is not None:
                raise ValueError("invalid or terminal scratch write")
            self.scratch[address] = value & 65535
            return
        return super().write(address, value)

    def snapshot(self):
        result = super().snapshot()
        result.update(nativeLibraryContracts=deepcopy(self.library_effects),
            basebandRegisters=None if self.baseband_registers is None else self.baseband_registers.snapshot(),
            irqConfigurationRegisters=None if self.irq_registers is None else self.irq_registers.snapshot(),
            irqControllerDiagnostic=(None if self.irq_controller_diagnostic is None
                else self.irq_controller_diagnostic.snapshot()),
            f940Output=None if self.f940_output is None else self.f940_output.snapshot(),
            micbiasRegisters=None if self.micbias_registers is None else self.micbias_registers.snapshot(),
            audioControlRegisters=None if self.audio_control_registers is None else self.audio_control_registers.snapshot(),
            dspControlRegisters=None if self.dsp_control_registers is None else self.dsp_control_registers.snapshot(),
            vmControlRegisters=None if self.vm_control_registers is None else self.vm_control_registers.snapshot(),
            flashControlInput=None if self.flash_control_input is None else self.flash_control_input.to_report(),
            flashEraseInput=None if self.flash_erase_input is None else self.flash_erase_input.to_report(),
            lowClockInput=None if self.low_clock_input is None else self.low_clock_input.to_report(),
            pioSnapshotInput=None if self.pio_snapshot_input is None else self.pio_snapshot_input.to_report(),
            serialSetupInput=None if self.serial_setup_input is None else self.serial_setup_input.to_report(),
            serialPortInput=None if self.serial_port_input is None else self.serial_port_input.to_report(),
            startupMMIOInput=None if self.startup_mmio_input is None else self.startup_mmio_input.to_report(),
            bootPreludeInput=None if self.boot_prelude_input is None else self.boot_prelude_input.to_report(),
            bootAudioMixer=None if self.boot_audio_mixer is None else self.boot_audio_mixer.report(),
            dspEventGate=None if self.dsp_event_gate is None else self.dsp_event_gate.snapshot(),
            dspReadinessWord=None if self.dsp_readiness_word is None else self.dsp_readiness_word.snapshot(),
            schedulerGuard=None if self.scheduler_guard is None else self.scheduler_guard.snapshot(),
            eventTimerRegisters=None if self.event_timer_registers is None else self.event_timer_registers.snapshot(),
            irqEntryOutput=None if self.irq_entry_output is None else self.irq_entry_output.snapshot(),
            nativeVectorRegisters=None if self.vector_registers is None else self.vector_registers.snapshot(),
            nativeBankedRegisters=None if self.banked_registers is None else self.banked_registers.snapshot(),
            nativeCRTControlRegisters=None if self.crt_control_registers is None else self.crt_control_registers.snapshot(),
            powerInput=None if self.power_input is None else self.power_input.to_report(),
            powerRegisterReads=deepcopy(self.power_reads),
            chargerRegisters=None if self.charger_registers is None else self.charger_registers.snapshot(),
            psuRegisters=None if self.psu_registers is None else self.psu_registers.snapshot(),
            uartRegisters=None if self.uart_registers is None else self.uart_registers.snapshot(),
            uartRXDiagnostic=None if self.uart_rx_diagnostic is None else self.uart_rx_diagnostic.snapshot(),
            bufferRegisters=None if self.buffer_registers is None else self.buffer_registers.snapshot(),
            referenceMMUPageModel=None if self.mmu_pages is None else self.mmu_pages.snapshot(),
            resetCauseRegister=None if self.reset_register is None else self.reset_register.snapshot(),
            emptyNVMStoreReads=deepcopy(self.empty_store_reads),
            compilerScratchStorageFixture=deepcopy(self.scratch),
            hleServices=bool(self.library_effects or self.empty_store_reads))
        if self.library_effects:
            result["modeledSteps"] = self.steps
            result["modeledInstructions"] -= len(self.library_effects)
        return result


class _PoolCheck:
    """Recheck a validated free list by reading all its links in one pass."""

    def __init__(self, cpu, descriptor, base, free):
        self.base = base
        self.free = free
        self.mask = cpu._ram_mask
        self.addresses = (*range(descriptor, descriptor + 5), *free)
        self.read = itemgetter(*self.addresses)
        self.expected = self.read(cpu._ram)

    def matches(self, cpu, base, size, count):
        if (self.base != base or self.expected[:2] != (size, count)
                or self.mask is not cpu._ram_mask
                or not cpu._alias_words.keys().isdisjoint(self.addresses)):
            return False
        try:
            return self.read(cpu._ram) == self.expected
        except KeyError:
            # Let the normal checked walk report the first missing word.
            return False


class NativeControllerRuntime:
    def __init__(self, code, data, *, block_copy_contract, rom_defaults_only=False, onchip_hci_client=False,
                 native_vm_messages=False, experimental_rfcomm_tasks=False, native_version_messages=False,
                 clock_random_input=None, security_heap_input=None, native_link_policy=False, filesystem_input=None,
                 power_input=None, charger_input=None, psu_input=None, native_ps_reads=False, uart_input=None,
                 native_buffer_startup=False, mmu_input=None, mmu_page_input=None, reset_input=None, micbias_input=None,
                 audio_control_input=None, dsp_control_input=None,
                 native_att_startup=False, native_adc_requests=False, native_payload_aliases=False,
                 retention_input=None, native_sdp_startup=False, native_irq_configuration=False,
                 baseband_input=None, scheduler_guard_sample=False, complete_crt_bank_startup=False,
                 native_vm_loader_diagnostic=False, ota_pmalloc_input=None,
                 vm_control_input=None, native_le_connection=False, le_clock_trim_window=None, le_radio_samples=None):
        self.code, self.data, self.contract = _validated_contract(code, data)
        if type(native_le_connection) is not bool or native_le_connection and not (
                onchip_hci_client and native_att_startup and native_sdp_startup and baseband_input is not None):
            raise ValueError("LE connection observation requires the reference ATT, pool lifetime and on-chip controller profile")
        self.native_le_connection = native_le_connection
        oscillator = None
        if le_radio_samples is not None and le_clock_trim_window is None:
            raise ValueError("radio calibration samples require the calibrated reference board")
        if le_clock_trim_window is not None:
            if not native_le_connection or dsp_control_input is None or psu_input is None:
                raise ValueError("live clock calibration requires the LE, DSP-control and PSU board models")
            from native_reference_oscillator import NativeReferenceOscillator
            oscillator = NativeReferenceOscillator(le_clock_trim_window)
        if block_copy_contract is None:
            raise ValueError("native controller runtime requires explicit compiler copy contract")
        if type(rom_defaults_only) is not bool:
            raise ValueError("ROM-defaults board policy must be an explicit boolean")
        if type(onchip_hci_client) is not bool or (onchip_hci_client and not rom_defaults_only):
            raise ValueError("on-chip HCI routing requires the explicit ROM-defaults board policy")
        if type(native_vm_messages) is not bool or (native_vm_messages and not (rom_defaults_only and onchip_hci_client)):
            raise ValueError("native VM messages require the explicit internal-HCI reference profile")
        if type(experimental_rfcomm_tasks) is not bool or (experimental_rfcomm_tasks and not native_vm_messages):
            raise ValueError("experimental RFCOMM tasks require the explicit native VM-message profile")
        if type(native_version_messages) is not bool or (native_version_messages and not experimental_rfcomm_tasks):
            raise ValueError("native version messages require the explicit experimental RFCOMM profile")
        self.experimental_rfcomm_tasks = experimental_rfcomm_tasks
        self.native_version_messages = native_version_messages
        if clock_random_input is not None:
            from native_clock_input import NativeClockRandomInput
            if type(clock_random_input) is not NativeClockRandomInput or not native_version_messages:
                raise ValueError("native clock/random input requires its validated document and version-message profile")
            if clock_random_input.cursor:
                raise ValueError("native clock/random input must be unused")
            clock_random_input = clock_random_input.fresh_copy()
        self.clock_random_input = clock_random_input
        self.guest_clock_diagnostic = None
        self.vm_image_diagnostic = None
        self.vm_program_overlay = None
        if type(native_irq_configuration) is not bool or native_irq_configuration and not (
                rom_defaults_only and clock_random_input is not None):
            raise ValueError("native IRQ configuration requires the explicit reference clock/storage profile")
        self.native_irq_configuration = native_irq_configuration
        if retention_input is not None:
            from native_retention_input import NativeRetentionInput
            if type(retention_input) is not NativeRetentionInput or clock_random_input is None:
                raise ValueError("native retention RAM requires validated explicit input and the native clock profile")
        self.retention_input = retention_input
        if (type(complete_crt_bank_startup) is not bool or complete_crt_bank_startup
                and not (rom_defaults_only and clock_random_input is not None
                    and retention_input is not None)):
            raise ValueError("complete banked CRT slice requires explicit clock and retention inputs")
        self.complete_crt_bank_startup = complete_crt_bank_startup
        if (type(native_vm_loader_diagnostic) is not bool or native_vm_loader_diagnostic
                and not (native_vm_messages and native_buffer_startup
                    and mmu_page_input is not None and filesystem_input is not None)):
            raise ValueError("VM loader diagnostic requires the native VM, buffer, MMU, and filesystem profile")
        self.native_vm_loader_diagnostic = native_vm_loader_diagnostic
        if ota_pmalloc_input is not None:
            from native_ota_pmalloc_input import NativeOTAPmallocInput
            if (type(ota_pmalloc_input) is not NativeOTAPmallocInput
                    or not native_vm_loader_diagnostic or not native_ps_reads):
                raise ValueError("OTA pmalloc overlay requires validated input and the native PS/VM diagnostic")
        self.ota_pmalloc_input = ota_pmalloc_input
        if vm_control_input is not None:
            from native_vm_control_registers import NativeVMControlInput
            if (type(vm_control_input) is not NativeVMControlInput
                    or not native_vm_loader_diagnostic or dsp_control_input is None
                    or not native_irq_configuration):
                raise ValueError("VM control samples require the DSP/IRQ VM-loader diagnostic")
        self.vm_control_input = vm_control_input
        if reset_input is not None:
            from native_reset_input import NativeResetInput
            if type(reset_input) is not NativeResetInput or clock_random_input is None:
                raise ValueError("native reset cause requires validated explicit input and the clock profile")
        self.reset_input = reset_input
        if micbias_input is not None:
            from native_micbias_registers import NativeMicbiasInput
            if type(micbias_input) is not NativeMicbiasInput or clock_random_input is None:
                raise ValueError("native micbias requires validated explicit registers and the clock profile")
        self.micbias_input = micbias_input
        if security_heap_input is not None:
            from native_security_heap import NativeSecurityHeapInput
            if type(security_heap_input) is not NativeSecurityHeapInput or clock_random_input is None:
                raise ValueError("native security heap requires validated synthetic input and the clock/random profile")
        if type(native_link_policy) is not bool or (native_link_policy and security_heap_input is None):
            raise ValueError("native link-policy startup requires the explicit owned security-heap profile")
        self.native_link_policy = native_link_policy
        if filesystem_input is not None:
            from native_filesystem import NativeFilesystemInput
            if type(filesystem_input) is not NativeFilesystemInput or not native_link_policy:
                raise ValueError("native filesystem backing requires validated input and the link-policy profile")
        self.filesystem_input = filesystem_input
        if power_input is not None:
            from native_power_input import NativePowerInput
            if type(power_input) is not NativePowerInput:
                raise ValueError("native power input must be validated")
        self.power_input = power_input
        if charger_input is not None:
            from native_charger_registers import NativeChargerInput
            if type(charger_input) is not NativeChargerInput or clock_random_input is None or power_input is None:
                raise ValueError("native charger input requires validated registers and the clock/power profiles")
        self.charger_input = charger_input
        if psu_input is not None:
            from native_psu_registers import NativePSUInput
            if type(psu_input) is not NativePSUInput or charger_input is None:
                raise ValueError("native PSU input requires validated registers and the charger profile")
        self.psu_input = psu_input
        if type(native_ps_reads) is not bool or native_ps_reads and not (rom_defaults_only and native_vm_messages):
            raise ValueError("native PS read bridge requires the explicit ROM-defaults native VM profile")
        self.native_ps_reads = native_ps_reads
        if uart_input is not None:
            from native_uart_registers import NativeUARTInput
            if type(uart_input) is not NativeUARTInput or psu_input is None:
                raise ValueError("native UART input requires validated registers and the PSU/clock profile")
        self.uart_input = uart_input
        if type(native_buffer_startup) is not bool or (native_buffer_startup and uart_input is None):
            raise ValueError("original native buffer startup requires the explicit UART board profile")
        self.native_buffer_startup = native_buffer_startup
        if (type(scheduler_guard_sample) is not bool or scheduler_guard_sample
                and not (rom_defaults_only and native_buffer_startup)):
            raise ValueError("scheduler guard sample requires the explicit reference buffer profile")
        self.scheduler_guard_sample = scheduler_guard_sample
        if mmu_input is not None:
            from native_mmu_input import NativeMMUInput
            if type(mmu_input) is not NativeMMUInput or not native_buffer_startup:
                raise ValueError("finite MMU samples require validated input and original buffer startup")
        self.mmu_input = mmu_input
        if mmu_page_input is not None:
            from native_mmu_page_input import NativeMMUPageInput
            if (type(mmu_page_input) is not NativeMMUPageInput or not native_buffer_startup
                    or mmu_input is not None):
                raise ValueError("reference MMU pages require original startup and exclude finite samples")
        self.mmu_page_input = mmu_page_input
        if audio_control_input is not None:
            from native_audio_control_registers import NativeAudioControlInput
            if type(audio_control_input) is not NativeAudioControlInput or mmu_page_input is None:
                raise ValueError("native audio control requires explicit register input and reference MMU pages")
        self.audio_control_input = audio_control_input
        self.first_stream_connect_enabled = bool(audio_control_input and audio_control_input.connector_words)
        if self.first_stream_connect_enabled and (micbias_input is None or dsp_control_input is None):
            raise ValueError("first StreamConnect requires shared micbias and DSP control inputs")
        if dsp_control_input is not None:
            from native_dsp_control_registers import NativeDSPControlInput
            if type(dsp_control_input) is not NativeDSPControlInput or mmu_page_input is None:
                raise ValueError("native DSP control requires explicit samples and reference MMU pages")
        self.dsp_control_input = dsp_control_input
        self.reference_dsp_load_attempted = False
        self.reference_dsp_host_ready_success = False
        self.reference_dsp_captured_load_success = False
        self.reference_dsp_send_messages = []
        self.reference_dsp_host_selected_ack = False
        self.reference_dsp_peer_acks = []
        self.postload_peer_send = None
        self.reference_dsp_stream_ports_initialized = False
        self.reference_dsp_stream_sinks = []
        self.reference_stream_connection_initialized = False
        if (type(native_att_startup) is not bool or native_att_startup and not (
                native_vm_messages and clock_random_input is not None and mmu_page_input is not None)):
            raise ValueError("native ATT startup requires the explicit native VM, clock and reference page profiles")
        self.native_att_startup = native_att_startup
        if type(native_adc_requests) is not bool or native_adc_requests and not native_att_startup:
            raise ValueError("native ADC requests require the explicit native ATT/reference startup profile")
        self.native_adc_requests = native_adc_requests
        if type(native_payload_aliases) is not bool or native_payload_aliases and not (
                native_vm_messages and mmu_page_input is not None):
            raise ValueError("native payload aliases require the explicit native VM/reference page profile")
        self.native_payload_aliases = native_payload_aliases
        if type(native_sdp_startup) is not bool or native_sdp_startup and not (
                native_att_startup and native_payload_aliases):
            raise ValueError("native SDP startup requires the explicit ATT and disjoint-payload profiles")
        self.native_sdp_startup = native_sdp_startup
        if baseband_input is not None:
            from native_baseband_input import NativeBasebandInput
            if (type(baseband_input) is not NativeBasebandInput or not native_sdp_startup
                    or not native_adc_requests or not native_irq_configuration or retention_input is None):
                raise ValueError("baseband startup requires validated input and explicit SDP/ADC/IRQ/retention profiles")
        self.baseband_input = baseband_input
        self._call_stack_top = 0x8c00 if mmu_page_input is not None else 0x7000
        self._call_stack_start = 0x8400 if mmu_page_input is not None else 0x6800
        self.rom_defaults_only = rom_defaults_only
        self.onchip_hci_client = onchip_hci_client
        ram = {0x3b: 3, 0xe17b: 3, 0xe17c: 0xa000, 0xe17d: 0xa300,
            0xe17e: 0, 0xe17f: 0, 0xe180: 0, 0xe18c: 0x400, 0xe190: 0x9000,
            0xe258: 0, 0xe27d: 0, 0xe27e: 0, 0xe27f: 0, 0xdd57: 0xffff,
            0xdd58: 0, 0xdd59: 1, 0xe257: 0, 0xe89a: 0, 0xe8f6: 0, 0xdd92: 0xffff, 0xe840: 0,
            0xe2c7: 0, 0xe259: 6, 0xe8eb: 0, 0xe17a: 0, 0xe5be: 0, 0xe99d: 0}
        pools = ((4, 0xa000), (8, 0xa080), (16, 0xa100))
        if rom_defaults_only:
            pools += ((32, 0xa180),)
            ram[0xe17b] = len(pools)
        if native_buffer_startup:
            pools = ()
            for address in (0xe17b, 0xe17c, 0xe17d):
                ram.pop(address)
        self._pool_checks = {}
        self._pool_layout = pools
        self._pool_counts = (8,) * len(pools)
        self._pool_descriptor_base = None if native_buffer_startup else 0xa300
        self._pool_base = None if native_buffer_startup else 0xa000
        for index, (size, base) in enumerate(pools):
            count = 8
            if rom_defaults_only:
                # Explicit deterministic SRAM input, including allocator padding.
                # The native clone copies whole pool blocks, not just messages.
                ram.update({base + offset: 0 for offset in range(size * count)})
            descriptor = (size, count, base + size * count - 1, base, 0, 0, 0)
            ram.update({0xa300 + 7 * index + offset: value for offset, value in enumerate(descriptor)})
            ram.update({base + size * block: base + size * (block + 1) if block + 1 < count else 0
                for block in range(count)})
        aliases = (ConstantAlias(0x506d, 0x106d, 6,
            "Explicit pinned DM task descriptor alias; physical CPU mapping unverified"),
            ConstantAlias(0x5476, 0x1476, 2,
            "Explicit pinned registration dispatch alias; physical CPU mapping unverified"))
        if rom_defaults_only:
            aliases = (ConstantAlias(0x5049, 0x1049, 5 + 29 * 6,
                "Pinned native scheduler header and 29 task descriptors"), aliases[1])
            aliases += (ConstantAlias(0x471b, 0x071b, 604 + 427 * 2 + 2,
                "Pinned compiled PS default values/records under the explicit constant-window convention"),
                ConstantAlias(0x4ce0, 0x0ce0, 0x14,
                "Pinned reference scheduler callback table with zero terminator"),
                ConstantAlias(0x5542, 0x1542, 2,
                "Pinned original task wakeup callback record"),
                ConstantAlias(0x63d1, 0x23d1, 5, "Pinned controller cold initialization template"))
            aliases += (ConstantAlias(0x42ce, 0x02ce, 28 * 2,
                "Pinned native 28-entry callback vector for sources 1 through 28"),)
            aliases += (ConstantAlias(0x44c2, 0x04c2, 20, "Pinned native HCI event handler table"),)
            aliases += (ConstantAlias(0x5fb6, 0x1fb6, 16, "Pinned native HCI command-group directory"),
                ConstantAlias(0x6717, 0x2717, 14, "Pinned native HCI information-command handlers"),
                ConstantAlias(0x5aaf, 0x1aaf, 64, "Pinned native HCI low-energy command handlers"))
            ram.update({0xefea: 0, 0xe8ea: 0, 0xe8c0: 0, 0xe8bf: 0, 0xe2ed: 1, 0xdd7b: 0,
                0xe899: 0, 0xe89b: 0, 0xdde0: 0, 0xe2ef: 0, 0xe2f0: 0,
                0xe8f5: 0, 0xe8ec: 0, 0xe8ed: 0, 0xe91f: 0, 0xe8af: 0})
        if onchip_hci_client:
            # Documented upper-stack policy, not a recovered radio PS capture.
            # Native PS lookup consumes the record; E2EE is never forced here.
            ram.update({0xefea: 0xa400, 0xa400: 0, 0xa401: 0, 0xa402: 0,
                0xa403: 0x23cc, 0xa404: 1, 0xa405: 1})
        if uart_input is not None:
            # Explicit higher-priority PS input, not a write to selected DDF4/5.
            ram.update({0xefea: 0xa420, 0xa420: 0, 0xa421: 0, 0xa422: 0xa400,
                0xa423: 0x21f9, 0xa424: 1, 0xa425: uart_input.host_interface_word})
        if ota_pmalloc_input is not None:
            node, previous = 0xa600, ram[0xefea]
            ram.update({node + offset: word for offset, word in enumerate(
                (0, 0, previous, 0x015f, len(ota_pmalloc_input.words),
                    *ota_pmalloc_input.words))})
            ram[0xefea] = node
        ram_ranges = ((0x3b, 0x3c), (0x6800, 0x7000), (0x9000, 0x9400), (0xa000, 0xa200),
            (0xa300, 0xa315), (0xdd00, 0xde00), (0xe100, 0xec00), (0xefea, 0xefeb))
        if retention_input is not None:
            # EFEB..EFF1 includes the original BootSetPreservedWord payload
            # and checksum bank. Every word comes from the explicit retention
            # document; the native setter then overwrites EFEC itself.
            ram_ranges += ((0xefcf, 0xefd0), (0xefd8, 0xefea), (0xefeb, 0xeff2))
            ram.update(retention_input.memory_inputs())
        if rom_defaults_only:
            ram_ranges = tuple(span for span in ram_ranges if span[0] not in (0xa000, 0xa300))
            ram_ranges += ((0xa000, 0xa280), (0xa300, 0xa31c), (0xded1, 0xded3))
        if native_buffer_startup:
            ram_ranges = tuple(span for span in ram_ranges if span[0] not in (0xa000, 0xa300))
            ram_ranges += ((0x8000, 0x8332), (0xabe0, 0xdd00))
        if mmu_page_input is not None:
            ram_ranges = tuple(span for span in ram_ranges if span[0] != 0x6800)
            ram_ranges += ((0x8400, 0x8c00),)
            if baseband_input is None:
                ram_ranges += ((0xe087, 0xe088),)
        if onchip_hci_client:
            ram_ranges += ((0xa400, 0xa406),)
        if uart_input is not None:
            ram_ranges += ((0xa420, 0xa426), (0xde03, 0xde08),
                (0xde09, 0xde27))
        if native_vm_loader_diagnostic:
            ram_ranges += ((0xde08, 0xde09), (0xde27, 0xde28),
                (0xdeca, 0xdece))
            # 12307 publishes a table and a cursor; 120e8/120d1 compute its
            # timing words, followed by a second allocation at DED5.
            ram_ranges += ((0x33, 0x35), (0xdecf, 0xded1), (0xded3, 0xded6))
            # Host driver state initialized by 10978, 16ea0 and 17078.
            ram_ranges += ((0xde00, 0xde03), (0xde33, 0xde34), (0xde39, 0xde3a),
                           (0xde3b, 0xde3c), (0xde3f, 0xde52), (0xde54, 0xde56),
                           (0xde5e, 0xde5f), (0xde61, 0xde63))
        if native_ps_reads:
            ram_ranges += ((0xa500, 0xa541),)
        if ota_pmalloc_input is not None:
            ram_ranges += ((0xa600, 0xa623),)
        cpu_class = _ControllerCPU
        if native_vm_messages:
            from native_vm_messages import NativeVMCPU, memory_inputs
            cpu_class = NativeVMCPU
            extra_ram, extra_ranges, extra_aliases = memory_inputs()
            ram.update(extra_ram)
            ram_ranges += extra_ranges
            aliases += extra_aliases
        if experimental_rfcomm_tasks:
            from native_rfcomm_tasks import ExperimentalRFCOMMCPU, memory_inputs
            cpu_class = ExperimentalRFCOMMCPU
            extra_ram, extra_ranges, extra_aliases = memory_inputs()
            ram.update(extra_ram)
            ram_ranges += extra_ranges
            aliases += extra_aliases
        if native_link_policy:
            from native_link_policy import LinkPolicyCPU
            cpu_class = LinkPolicyCPU
        if filesystem_input is not None:
            from native_filesystem import FilesystemCPU
            cpu_class = FilesystemCPU
            ram_ranges += ((0xa410, 0xa412),)
            ram.update({0xa410 + n: word for n, word in enumerate(filesystem_input.jedec_words)})
            aliases += (ConstantAlias(0x4e03, 0x0e03, 0x120,
                "Pinned original reference flash-identity/configuration directory"),)
        if native_vm_loader_diagnostic:
            # Cap-sense configuration, two scale words and six PS preload words.
            # The reference CRT BSS contract below covers the previous pad at DEA3.
            ram_ranges += ((0xde95, 0xdea8), (0xdebe, 0xdec1))
            ram_ranges += ((0xde3c, 0xde3d), (0xde56, 0xde5b), (0xec40, 0xec41))
            aliases += (ConstantAlias(0x4df2, 0x0df2, 5,
                "Pinned reference VM-loader indexed table; CPU window unverified"),
                ConstantAlias(0x42ad, 0x02ad, 4,
                    "Pinned four-key clock-request startup lookup table under constant-window convention"),
                ConstantAlias(0x42b1, 0x02b1, 16,
                    "Pinned sixteen-entry later clock-selection lookup table under constant-window convention"),
                ConstantAlias(0x4306, 0x0306, 3,
                    "Pinned three-entry later startup lookup table after callback vector"),
                ConstantAlias(0x40f1, 0x00f1, 32,
                    "Pinned 32-entry native IRQ handler low-word table"),
                ConstantAlias(0x4111, 0x0111, 32,
                    "Pinned 32-entry native IRQ handler high-word table"),
                ConstantAlias(0x4131, 0x0131, 16,
                    "Pinned eight-pair original startup threshold table with terminal zero"),
                ConstantAlias(0x4141, 0x0141, 13,
                    "Pinned thirteen-entry boot register-selection lookup table"),
                ConstantAlias(0x4ccf, 0x0ccf, 1,
                    "Pinned final indexed startup record word under constant-window convention"),
                ConstantAlias(0x4696, 0x0696, 18,
                    "Pinned reference nine-entry VM activation callback table"),
                ConstantAlias(0x6526, 0x2526, 6,
                    "Two micbias and four codec setup key indices passed to 133be"),
                ConstantAlias(0x61c8, 0x21c8, 30,
                    "Contiguous 21- and 9-entry audio PS index lists used by 4b20c and 4babc"),
                ConstantAlias(0x61f4, 0x21f4, 1 + 11 * 5,
                    "Eleven five-word records shared by scheduler registration and dispatch"),
                ConstantAlias(0x44d6, 0x04d6, 0x52a - 0x4d6,
                    "Continuation and zero terminator of the pinned 4d4 event directory"),
                ConstantAlias(0x7cb5, 0x3cb5, 0x57,
                    "Pinned HCI event format pointer table indexed by 70e5b"),
                ConstantAlias(0x5ee5, 0x1ee5, 5,
                    "Two pinned HCI output descriptors consumed in scheduler startup"),
                ConstantAlias(0x4391, 0x0391, 10,
                    "Host setup selector and pointer pairs with terminator used by 16997"),
                ConstantAlias(0x439b, 0x039b, 16,
                    "Four four-word host setup messages copied by 2b199"),
                ConstantAlias(0x520c, 0x120c, 7,
                    "Pinned original PS initialization lookup directory"),
                ConstantAlias(0x5213, 0x1213, 512,
                    "Pinned 256-entry native ROM service directory reached from VM trampoline"))
            ram_ranges += ((0xef00, 0xefcf), (0xefd0, 0xefd8),
                (0xde64, 0xde67))  # PIO callback list and two masks in BSS.
            if retention_input is None:
                ram_ranges += ((0xefeb, 0xeff1),)
        if native_vm_loader_diagnostic or oscillator is not None:
            aliases += (ConstantAlias(0x42c1, 0x02c1, 10, "Original clock frequencies and configurations"),
                ConstantAlias(0x42cb, 0x02cb, 3, "Remaining three original correction factors loaded by 13823"),
                        ConstantAlias(0x5740, 0x1740, 3, "Original three-channel measurement register table"),
                        ConstantAlias(0x4cd0, 0x0cd0, 16, "Original clock-divider lookup"),
                        ConstantAlias(0x4690, 0x0690, 6, "Original clock initializer PS key list"))
        if native_vm_loader_diagnostic or oscillator is not None:
            from native_radio_calibration import calibration_aliases
            aliases += calibration_aliases(self.data)
        if psu_input is not None:
            aliases += (ConstantAlias(0x4677, 0x0677, 4,
                "Pinned original four-entry PSU PS-key index list"),)
        if uart_input is not None:
            aliases += (ConstantAlias(0x415e, 0x015e, 180,
                "Pinned original six-entry native host-driver directory"),)
        if mmu_input is not None or mmu_page_input is not None:
            aliases += (ConstantAlias(0x4545, 0x0545, 105,
                "Pinned original complete 35-record static-buffer descriptor table"),)
        if mmu_page_input is not None:
            aliases += (ConstantAlias(0x4444, 0x0444, 0x4a,
                "Pinned reference stream-connect descriptor region"),
                ConstantAlias(0x4df7, 0x0df7, 12,
                    "Pinned native stream endpoint callback descriptor"),
                ConstantAlias(0x448e, 0x048e, 4,
                "Pinned original audio endpoint close/destructor callback table"),
                ConstantAlias(0x4498, 0x0498, 0x1b,
                "Pinned original audio source/connect descriptor region"),
                ConstantAlias(0x510f, 0x110f, 0x37,
                "Pinned reference stream callback pointer table"),
                ConstantAlias(0x5415, 0x1415, 0x3b,
                "Pinned reference stream callback table slice"))
        if self.first_stream_connect_enabled:
            # The VM-loader table already maps the first word of this slice.
            shared = 1 if native_vm_loader_diagnostic else 0
            aliases += (ConstantAlias(0x622b + shared, 0x222b + shared, 8 - shared,
                "Pinned first StreamConnect audio table slice"),)
        if native_version_messages:
            # Explicit cold random-buffer flag; no entropy or ready state is
            # supplied. Original refill must still execute and may stop on MMIO.
            ram[0xe8c3] = 0
            aliases += (ConstantAlias(0x5478, 0x1478, 2, "Pinned native DM version-selection handler record"),
                ConstantAlias(0x5500, 0x1500, 16, "Pinned native version-dependent HCI event-mask template"))
        if security_heap_input is not None:
            aliases += (ConstantAlias(0x54be, 0x14be, 2, "Pinned native DM security-init handler record"),)
        if native_link_policy:
            aliases += (ConstantAlias(0x5482, 0x1482, 2, "Pinned native DM default-link-policy handler record"),
                ConstantAlias(0x66ff, 0x26ff, 12 * 2, "Pinned native HCI link-policy command dispatch records"),
                ConstantAlias(0x5bfa, 0x1bfa, 2, "Pinned native HCI080f request/response shape record"),
                ConstantAlias(0x6142, 0x2142, 10, "Pinned native HCI link-policy request/response opcode bitmap words"))
        cpu_options = {"power_input": power_input, "charger_input": charger_input, "psu_input": psu_input,
            "uart_input": uart_input, "native_buffer_startup": native_buffer_startup, "mmu_input": mmu_input,
            "mmu_page_input": mmu_page_input, "reset_input": reset_input, "micbias_input": micbias_input,
            "audio_control_input": audio_control_input,
            "dsp_control_input": dsp_control_input,
            "vm_control_input": vm_control_input,
            "native_vm_loader_diagnostic": native_vm_loader_diagnostic,
            "native_irq_configuration": native_irq_configuration, "baseband_input": baseband_input}
        if baseband_input is not None:
            from native_baseband_startup import constant_aliases
            aliases += constant_aliases()
            cpu_options["baseband_startup_contract"] = True
        if native_le_connection:
            from native_le_connection import connection_aliases
            aliases += connection_aliases(self.data)
            cpu_options["le_connection_contract"] = True
        if native_att_startup:
            cpu_options["att_startup_contract"] = True
            if (tuple(self.data.read(a) for a in (0x5fb6, 0x5fb7, 0x6377, 0x6378, 0x63cb, 0x63cc))
                    != (0x802b, 0x2377, 0x0105, 0x60a3, 0x4405, 0x5e86)):
                raise ValueError("reference link-control command directory differs")
            aliases += (ConstantAlias(0x549a, 0x149a, 2,
                "Pinned original DM0312 scan-enable dispatch record; no controller/RF state supplied"),
                # The LE profile already owns the final word at 23cc as a feature mask.
                ConstantAlias(0x6377, 0x2377, 43 * 2 - int(native_le_connection),
                "Original HCI link-control directory; 43 sorted opcode and handler records"),
                ConstantAlias(0x5c34, 0x1c34, 2,
                "Pinned original HCI0c1a command shape record; no completion/RF state supplied"),
                ConstantAlias(0x5c0a, 0x1c0a, 2,
                "Original command shape selected for HCI0c05 before an inquiry"),
                ConstantAlias(0x6170, 0x2170, 1,
                "Original packed response-size word used by the HCI0c05 dispatcher"),
                ConstantAlias(0x6177, 0x2177, 1,
                "Pinned original packed E1A semantic-response size word"),
                ConstantAlias(0x5c48, 0x1c48, 2,
                "Pinned original HCI0c24 class-of-device command shape record"),
                ConstantAlias(0x617a, 0x217a, 1,
                "Pinned original packed E24 semantic-response size word"),
                ConstantAlias(0x54c0, 0x14c0, 2,
                "Pinned original scalar SM0381 service-registration dispatch record"),
                ConstantAlias(0x5aef, 0x1aef, 4 * 2,
                "Pinned original four-entry HCI testing-command directory from5fc0; no physical test/RF access"))
        if native_sdp_startup:
            cpu_options["pool_lifetime_contract"] = True
            aliases += (ConstantAlias(0x7d39, 0x3d39, 0xcc,
                "Pinned original SDP state/action tables including action-bank bytes; reference window unverified"),)
            if baseband_input is not None:
                aliases += (ConstantAlias(0x5ca4, 0x1ca4, 4,
                    "Pinned original EIR HCI completion lookup record; no controller reply inferred"),
                    ConstantAlias(0x618a, 0x218a, 1,
                    "Pinned original EIR HCI completion packed-response size word"))
        if native_adc_requests:
            cpu_options["adc_request_contract"] = True
            aliases += (ConstantAlias(0x51d2, 0x11d2, 14,
                "Pinned original ADC source-selection table; reference constant window unverified"),)
        if charger_input is not None:
            ram_ranges += ((0xde8b, 0xde95),)
        if dsp_control_input is not None:
            ram_ranges += ((0xde68, 0xde8a), (0xdec1, 0xdec2))
            aliases += (ConstantAlias(0x514a, 0x114a, 1,
                "Pinned reference KalimbaLoad KAP header comparison word"),)
        if filesystem_input is not None:
            cpu_options["filesystem_input"] = filesystem_input
        if clock_random_input is not None:
            # Original 0x100c4..0x100cc zero-propagates through 0xefdf. The
            # initialized-data block is instead populated by its original copy.
            # Explicit board inputs take precedence; MMIO and RAM holes do not.
            bss = {address: 0 for start, end in ram_ranges
                for address in range(max(start, 0xdd9b), min(end, 0xefe0))}
            bss.update(ram)
            ram = bss
            ram.update(clock_random_input.memory_inputs())
            cpu_options["clock_random_input"] = clock_random_input
            cpu_options["documented_block_copy"] = True
            cpu_options["security_heap_contract"] = security_heap_input is not None
            aliases += (ConstantAlias(0x40aa, 0x00aa, 71, "Pinned original CRT initialized-data block"),
                ConstantAlias(0x4403, 0x0403, 65, "Pinned original Montgomery generator context"),
                ConstantAlias(0x65cd, 0x25cd, 81 * 2, "Pinned native HCI baseband command dispatch records"))
        if mmu_page_input is not None:
            lo, hi = mmu_page_input.window_start, mmu_page_input.window_end
            if (any(start < hi and lo < end for start, end in ram_ranges)
                    or any(alias.cpu_start < hi and lo < alias.cpu_start + alias.count for alias in aliases)):
                raise ValueError("reference MMU window overlaps ordinary RAM or constant aliases")
            cpu_options["registers"] = {"Y": self._call_stack_top}
        if baseband_input is not None:
            from native_baseband_startup import DRIVER_RAM
            if any(start < high and low < end for low, high in DRIVER_RAM for start, end in ram_ranges):
                raise ValueError("baseband driver RAM overlaps existing storage")
            # Deliberately after BSS fixture construction: original stores alone
            # initialize these sparse driver cells; holes must still fail reads.
            ram_ranges += DRIVER_RAM
            if native_le_connection:
                # The two slot addresses installed by 0x12f6c..0x12f77 delimit
                # the first buffer within the original CRT-cleared BSS. Do not
                # initialize adjacent sparse driver RAM or seed an event type.
                for address in range(0xdeda, 0xdfaa):
                    ram.setdefault(address, 0)
        if native_vm_loader_diagnostic:
            from native_hci_event_formats import event_format_aliases
            aliases += event_format_aliases(self.data, aliases)
        self.cpu = cpu_class(self.code, entry=0x4f467, constants=self.data, constant_aliases=aliases,
            fixture_provenance="Explicit cold native pool/queue/stack/scheduler-context storage; not a physical reset capture",
            ram_ranges=ram_ranges,
            ram=ram, compiler_frame_contract=True, block_copy_contract=block_copy_contract, max_steps=1000000,
            rom_defaults_only=rom_defaults_only, **cpu_options)
        if scheduler_guard_sample:
            from native_scheduler_guard import NativeSchedulerGuard
            self.cpu.scheduler_guard = NativeSchedulerGuard()
        if mmu_page_input is not None:
            self.cpu.stack_lower_bound, self.cpu.stack_upper_bound = 0x8400, 0x8c00
        self.requests = []
        self.rfcomm_requests = []
        self.startup_calls = []
        self.controller_dispatches = []
        self.irq_configuration_initialization = None
        self.irq_configuration_calls = []
        self.protocol_startup_calls = []
        self.security_startup_calls = []
        self.filesystem_startup_calls = []
        self.filesystem_mounts = []
        self.charger_configurations = []
        self.charger_startup_calls = []
        self.psu_startup_calls = []
        self.psu_configurations = []
        self.ps_reads = []
        self.driver_selections = []
        self.uart_startup_calls = []
        self.allocator_startup_calls = []
        self.buffer_directory_startup_calls = []
        self.static_buffer_startup_calls = []
        self.reference_stream_setup_calls = []
        self._reference_audio_live = set()
        self._reference_audio_sinks = set()
        self.power_queries = []
        self.reset_queries = []
        self.power_source_startup = None
        self.power_source_queries = []
        self.micbias_configurations = []
        self.advertising_filter_calls = []
        self.crt_startup = None
        self.retained_clock_initialization = None
        self.cpu.reference_oscillator = oscillator
        if oscillator is not None:
            from native_radio_calibration import NativeRadioCalibration
            self.cpu.radio_calibration = NativeRadioCalibration(self.cpu, samples=le_radio_samples)
        self.vm_messages = None
        self.att_startup = None
        self.adc_requests = None
        self.sdp_startup = None
        self.eir_startup = None
        self.baseband_startup = None
        self.att_database = None
        self.security_heap = None
        if native_vm_messages:
            from native_vm_messages import NativeVMMessageBridge
            self.vm_messages = NativeVMMessageBridge(self, payload_aliases=native_payload_aliases)
        if native_att_startup:
            from native_att_startup import NativeATTStartup
            self.att_startup = NativeATTStartup(self)
        if native_adc_requests:
            from native_adc_requests import NativeADCRequests
            self.adc_requests = NativeADCRequests(self)
        if native_sdp_startup:
            from native_sdp_startup import NativeSDPStartup
            self.sdp_startup = NativeSDPStartup(self)
            self.cpu.sdp_constant_view = self.sdp_startup
            if baseband_input is not None:
                from native_eir_startup import NativeEIRStartup
                self.eir_startup = NativeEIRStartup(self)
        if baseband_input is not None:
            from native_baseband_startup import NativeBasebandStartup
            self.baseband_startup = NativeBasebandStartup(self)
            from native_att_database import NativeATTDatabase
            self.att_database = NativeATTDatabase(self)
            self.cpu.att_database_view = self.att_database
        if security_heap_input is not None:
            from native_security_heap import NativeSecurityHeapBridge
            self.security_heap = NativeSecurityHeapBridge(self, security_heap_input)

    def mount_pinned_vm_program_diagnostic(self):
        if (not self.native_vm_loader_diagnostic or self.filesystem_input is None
                or self.vm_program_overlay is not None or self.cpu.pc != RETURN_FIXTURE
                or self.cpu.frame_stack):
            raise ValueError("VM execution view requires a returned original loader task")
        from native_vm_program_overlay import NativeVMProgramOverlay
        overlay = NativeVMProgramOverlay(self.filesystem_input.filesystem, self.cpu)
        self.cpu.install_code_overlay(overlay.table)
        self.cpu.vm_program_memory = overlay.memory
        self.vm_program_overlay = overlay
        return overlay.to_report()

    def enable_erased_ps_diagnostic(self, value, *, boot_mount=False):
        from native_erased_ps_input import NativeErasedPSInput
        if (type(value) is not NativeErasedPSInput
                or type(boot_mount) is not bool
                or not self.native_vm_loader_diagnostic
                or len(self.filesystem_mounts) != (0 if boot_mount else 1)
                or (boot_mount and (not value.coherent_sector
                    or self.cpu.read(0xe2c4) != 0))
                or self.cpu.vm_image_view is not None or self.cpu.ps_flash_input is not None
                or self.cpu._fault is not None or self.cpu.frame_stack):
            raise ValueError("erased PS input requires a clean VM storage diagnostic")
        self.cpu.ps_flash_input = value

    def enable_boot_fstab_diagnostic(self, value):
        from native_boot_fstab_input import NativeBootFSTABInput
        if (type(value) is not NativeBootFSTABInput or not self.native_vm_loader_diagnostic
                or self.filesystem_mounts or self.cpu.ps_flash_input is None
                or not self.cpu.ps_flash_input.coherent_sector
                or self.cpu.boot_fstab_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("boot FSTAB input requires clean unmounted VM diagnostic")
        self.cpu.boot_fstab_input = value

    def enable_flash_control_diagnostic(self, value):
        from native_flash_control_input import NativeFlashControlInput
        if (type(value) is not NativeFlashControlInput or not self.native_vm_loader_diagnostic
                or getattr(self.cpu, "ps_flash_input", None) is None
                or self.cpu.flash_control_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("flash control sample requires clean erased-PS diagnostic")
        self.cpu.flash_control_input = value

    def enable_low_clock_diagnostic(self, value):
        from native_low_clock_input import NativeLowClockInput
        if (type(value) is not NativeLowClockInput or not self.native_vm_loader_diagnostic
                or getattr(self.cpu, "ps_flash_input", None) is None
                or not self.cpu.ps_flash_input.virtual_flash
                or self.cpu.flash_control_input is None
                or self.cpu.low_clock_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("low clock sample requires clean virtual-PS diagnostic")
        self.cpu.low_clock_input = value

    def enable_flash_erase_diagnostic(self, value):
        from native_flash_erase_input import NativeFlashEraseInput
        if (type(value) is not NativeFlashEraseInput or not self.native_vm_loader_diagnostic
                or getattr(self.cpu, "ps_flash_input", None) is None
                or not self.cpu.ps_flash_input.virtual_flash
                or self.cpu.flash_control_input is None or self.cpu.low_clock_input is None
                or self.cpu.flash_erase_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("erase shadow requires clean virtual-PS diagnostic")
        self.cpu.flash_erase_input = value

    def enable_pio_snapshot_diagnostic(self, value):
        from native_pio_snapshot_input import NativePIOSnapshotInput
        if (type(value) is not NativePIOSnapshotInput or not self.native_vm_loader_diagnostic
                or self.cpu.flash_erase_input is None
                or self.cpu.pio_snapshot_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("PIO snapshot requires clean post-PS diagnostic")
        self.cpu.pio_snapshot_input = value

    def enable_serial_setup_diagnostic(self, value):
        from native_serial_setup_input import NativeSerialSetupInput
        if (type(value) is not NativeSerialSetupInput or not self.native_vm_loader_diagnostic
                or self.cpu.pio_snapshot_input is None
                or self.cpu.pio_snapshot_input.extended_samples is None
                or self.cpu.serial_setup_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("serial setup requires clean full-PIO diagnostic")
        self.cpu.serial_setup_input = value

    def enable_serial_port_diagnostic(self, value):
        from native_serial_port_input import NativeSerialPortInput
        if (type(value) is not NativeSerialPortInput or not self.native_vm_loader_diagnostic
                or self.cpu.serial_setup_input is None
                or self.cpu.serial_port_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("serial port requires clean setup diagnostic")
        self.cpu.serial_port_input = value

    def enable_boot_prelude_diagnostic(self, value):
        from native_boot_prelude_input import NativeBootPreludeInput
        if (type(value) is not NativeBootPreludeInput or not self.native_vm_loader_diagnostic
                or self.cpu.boot_prelude_input is not None or self.cpu._fault is not None
                or self.cpu._executing or self.cpu.frame_stack or value.reads or value.writes):
            raise ValueError("boot prelude shadow requires a clean boot diagnostic and unused input")
        self.cpu.boot_prelude_input = value

    def enable_startup_mmio_diagnostic(self, value):
        from native_startup_mmio_input import NativeStartupMMIOInput
        if (type(value) is not NativeStartupMMIOInput or not self.native_vm_loader_diagnostic
                or self.cpu.ps_flash_input is None
                or not self.cpu.ps_flash_input.coherent_sector
                or self.cpu.serial_port_input is None
                or self.cpu.startup_mmio_input is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("startup MMIO shadow requires clean coherent PS diagnostic")
        self.cpu.startup_mmio_input = value

    def _call(self, entry, al, *, ah=None, max_steps=20000, stack_words=()):
        if type(max_steps) is not int or not 1 <= max_steps <= 4_000_000:
            raise ValueError("native call requires a positive bounded instruction budget")
        if self.cpu._fault is not None or self.cpu.frame_stack:
            raise ValueError("native call requires a clean returned CPU state")
        # The lower-controller LE completion producer takes ten actual stack words.
        lower_completion = self.native_le_connection and entry == 0x42baa
        if (type(stack_words) is not tuple or (len(stack_words) != 10 if lower_completion else len(stack_words) > 8)
                or any(type(word) is not int or not 0 <= word <= 65535 for word in stack_words)):
            raise ValueError("native call requires bounded immutable uint16 stack arguments")
        top = self._call_stack_top - (16 if stack_words else 0)
        if (not self._call_stack_start + 2 <= top <= self._call_stack_top
                or not self.cpu._is_ram(top - 1)
                or any(not self.cpu._is_ram(top + n) or top + n in self.cpu._alias_words
                    for n in range(len(stack_words)))):
            raise ValueError("native call stack arguments exceed the declared CPU stack")
        self.cpu.pc = entry
        self.cpu.write(0xffe1, al)
        if ah is not None:
            self.cpu.write(0xffe0, ah)
        self.cpu.write(0xffe4, top)
        for offset, word in enumerate(stack_words):
            self.cpu.write(top + offset, word)
        self.cpu.write(0xffe3, RETURN_FIXTURE & 65535)
        self.cpu.write(0xffe2, RETURN_FIXTURE >> 16)
        for _ in range(max_steps):
            if self.cpu.pc == RETURN_FIXTURE:
                return
            self.cpu.step()
        if self.cpu.pc == RETURN_FIXTURE:
            return
        self.cpu._fault = {"kind": "native-call-budget", "pcWord": self.cpu.pc,
            "message": "bounded native call did not return", "address": self.cpu.pc, "space": "program"}
        self.cpu._stop = {"kind": "fault"}
        raise NativeExecutionError("native-call-budget", self.cpu.pc, "program")

    def virtual_milliseconds(self):
        native_ms = 0 if self.clock_random_input is None else self.clock_random_input.time_us(self.cpu.steps) // 1000
        diagnostic = self.guest_clock_diagnostic
        if diagnostic is None:
            return native_ms
        guest_steps = diagnostic["machine"].steps - diagnostic["baseGuestSteps"]
        if guest_steps < 0:
            raise ValueError("diagnostic guest clock cannot run backward")
        return max(native_ms, diagnostic["baseMilliseconds"]
            + guest_steps // diagnostic["instructionsPerMillisecond"])

    def enable_guest_clock_diagnostic(self, machine, instructions_per_millisecond):
        if (type(instructions_per_millisecond) is not int
                or not 1 <= instructions_per_millisecond <= 1000000
                or self.guest_clock_diagnostic is not None
                or self.clock_random_input is None or self.vm_messages is None
                or machine.native_controller is not self or machine.messages is None
                or type(machine.steps) is not int or machine.steps <= 0
                or self.cpu._fault is not None or self.cpu.frame_stack
                or machine.messages.now_ms != self.virtual_milliseconds()):
            raise ValueError("guest clock diagnostic requires one clean paused native/guest clock checkpoint")
        self.guest_clock_diagnostic = {"machine": machine, "baseGuestSteps": machine.steps,
            "baseMilliseconds": self.virtual_milliseconds(),
            "instructionsPerMillisecond": instructions_per_millisecond}
        return self.guest_clock_diagnostic_report()

    def guest_clock_diagnostic_report(self):
        row = self.guest_clock_diagnostic
        if row is None:
            return None
        return {"kind": "EXPLICIT_GUEST_STEP_CLOCK_DIAGNOSTIC",
            "baseGuestSteps": row["baseGuestSteps"], "baseMilliseconds": row["baseMilliseconds"],
            "instructionsPerMillisecond": row["instructionsPerMillisecond"],
            "guestStepsSinceBase": row["machine"].steps - row["baseGuestSteps"],
            "currentMilliseconds": self.virtual_milliseconds(), "hardwareTimingVerified": False,
            "nativeInterruptsGenerated": False}

    def enable_vm_image_diagnostic(self, machine, image):
        from native_vm_image_diagnostic import NativeVMImageDiagnostic
        if (self.guest_clock_diagnostic is None
                or self.guest_clock_diagnostic["machine"] is not machine
                or self.vm_image_diagnostic is not None or self.filesystem_input is None
                or len(self.filesystem_mounts) != 1 or self.cpu._fault is not None
                or self.cpu.frame_stack or self.cpu.vm_image_view is not None):
            raise ValueError("VM image diagnostic requires a clean mounted native/guest checkpoint")
        self.vm_image_diagnostic = NativeVMImageDiagnostic(image, machine)
        return self.vm_image_diagnostic.report()

    def find_file_diagnostic(self, machine, name_pointer, name_words):
        view = self.vm_image_diagnostic
        cpu = self.cpu
        if (view is None or self.guest_clock_diagnostic["machine"] is not machine
                or type(name_pointer) is not int or type(name_words) is not int
                or cpu._fault is not None or cpu.frame_stack or cpu.vm_image_view is not None
                or cpu.read(0xe841) != 0):
            raise ValueError("diagnostic FileFind requires a clean pinned guest image")
        icon = (name_pointer, name_words) == (0x93da, 11)
        dsp = (name_pointer, name_words) == (0xb89e, 45)
        resources = machine._native_ui_resources
        utf = resources is not None and resources.admit_utf_lookup(name_pointer, name_words)
        if (icon and (view.file_index is not None
                    or tuple(machine.read(name_pointer + n) for n in range(name_words))
                        != tuple(b"fonts/icons"))
                or dsp and (view.dsp_file_index is not None or view.file_index != 12
                    or tuple(machine.read(name_pointer + n) for n in range(name_words))
                        != tuple(b"two_mic_example_cvsd/two_mic_example_cvsd.kap"))
                or not icon and not dsp and not utf):
            raise ValueError("diagnostic FileFind admits only the observed stock icon or DSP lookup")
        registers = (0xe841, 0xe842, 0xe843, 0xe846, 0xe847)
        saved = tuple(cpu.read(address) for address in registers)
        base = view.constant_flash_base
        try:
            for address, value in zip(registers, (1, 0, 0, base >> 16, base & 65535)):
                cpu.write(address, value)
            cpu.vm_image_view = view
            start = cpu.steps
            self._call(0x4f487, 1, ah=name_pointer, stack_words=(name_words,),
                max_steps=25000 if dsp else 20000)
            if cpu.reg["AL"] != (100 if dsp else 12 if icon else 0):
                raise ValueError("original native lookup did not return the stock file index")
            if dsp:
                view.dsp_file_index = cpu.reg["AL"]
            elif icon:
                view.file_index = cpu.reg["AL"]
            return {"returnedFileIndex": cpu.reg["AL"], "nativeInstructions": cpu.steps - start,
                "originalFileFindExecuted": True,
                "resource": "stock-dsp-kap" if dsp else "stock-icons" if icon else "absent-fonts-utf2gb",
                "imageMapping": view.report()}
        finally:
            cpu.vm_image_view = None
            for address, value in zip(registers, saved):
                if cpu._fault is None:
                    cpu.write(address, value)
                else:
                    cpu._ram[address] = value

    def stream_file_source_diagnostic(self, file_index):
        view = self.vm_image_diagnostic
        cpu = self.cpu
        if (view is None or type(file_index) is not int or file_index != 12
                or view.file_index != file_index or view.source_token is not None
                or cpu._fault is not None or cpu.frame_stack or cpu.vm_image_view is not None):
            raise ValueError("diagnostic StreamFileSource requires the original icon file index")
        start = cpu.steps
        self._call(0x4f47a, file_index)
        if cpu.reg["AL"] == 0:
            raise ValueError("original native StreamFileSource did not create a Source")
        view.source_token = cpu.reg["AL"]
        return {"returnedSourceToken": view.source_token, "nativeInstructions": cpu.steps - start,
            "originalStreamFileSourceExecuted": True, "physicalFlashLayoutVerified": False}

    def available_allocations(self):
        if self.vm_messages is None or self.cpu._fault is not None or self.cpu.frame_stack:
            raise ValueError("original allocation query requires a clean native VM checkpoint")
        start = self.cpu.steps
        self._call(0x4eca3, 0, max_steps=1000)
        return {"returnedFreeSlots": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalNativeBodyExecuted": True}

    def validate_message_time(self, now_ms):
        if self.clock_random_input is not None and (type(now_ms) is not int or not 0 <= now_ms <= 600000):
            raise ValueError("native VM clock sharing is limited to the explicit ten-minute reference timeline")
        if type(now_ms) is not int or now_ms != self.virtual_milliseconds():
            raise ValueError("native VM reference message transfer requires explicit virtual time zero"
                if self.clock_random_input is None else "native VM message time must match the explicit native clock")

    def configure_stream(self, key, value):
        if type(key) is not int or key not in (1, 2, 3) or type(value) is not int or not 0 <= value <= 65535:
            raise ValueError("native runtime admits the bounded SCO stream-configuration fields only")
        start = self.cpu.steps
        self._call(0x1d241, key, ah=value)
        return {"returnedBoolean": self.cpu.reg["AL"], "nativeInstructions": self.cpu.steps - start,
            "streamFlags": self.cpu.read(0xe2c7)}

    def get_clock(self):
        if self.clock_random_input is None:
            raise ValueError("original VmGetClock requires the explicit native clock/random input")
        start = self.cpu.steps
        self._call(0x4ef43, 0)
        return {"nativeEntryWord": 0x4ef43, "nativeInstructions": self.cpu.steps - start,
            "returnedClockMilliseconds": (self.cpu.reg["AH"] << 16) | self.cpu.reg["AL"],
            "clockRegisters": {"AH": self.cpu.reg["AH"], "AL": self.cpu.reg["AL"]},
            "hardwareFrequencyVerified": False, "interruptsGenerated": False}

    def initialize_reference_retained_clock(self):
        cpu = self.cpu
        if (self.retention_input is None or self.clock_random_input is None
                or self.crt_startup is None or len(self.startup_calls) != 6
                or self.retained_clock_initialization is not None
                or self.requests or self.rfcomm_requests
                or cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or cpu.steps + 40002 > cpu.max_steps):
            raise ValueError("retained native clock requires unused original startup, explicit raw retention and a clean bounded CPU")
        if any(pc in cpu.instruction_words for pc in (0x224d4, 0x2af19)):
            raise ValueError("retained native clock initialization has already executed")
        start = cpu.steps
        self._call(0x224d4, 0)
        validated_flag = cpu.read(0xefe1)
        self._call(0x2af19, 0)
        if cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words:
            raise ValueError("original retained native clock did not return cleanly")
        self.retained_clock_initialization = {"nativeEntryWords": (0x224d4, 0x2af19),
            "originalFunctionsReturned": True, "nativeInstructions": cpu.steps - start,
            "validatedRetentionFlag": validated_flag,
            "retainedEpochWords": (cpu.read(0xefe5), cpu.read(0xefe6)),
            "nativeClockBaselineWords": (cpu.read(0xe878), cpu.read(0xe879)),
            "hostSelectedInitialization": True, "hardwareClockVerified": False,
            "nativeResetExecuted": False, "completeBoot": False}
        return deepcopy(self.retained_clock_initialization)

    def initialize_ps_defaults(self):
        if not self.rom_defaults_only:
            raise ValueError("PS initialization requires explicit ROM-defaults/empty-other-stores board input")
        self._call(0x2e700, 0)
        return {"nativePSInitialized": self.cpu.read(0xe8c1), "remapWords": self.cpu.read(0xe8bf)}

    def initialize_reference_irq_configuration(self):
        cpu = self.cpu
        if (cpu.irq_registers is None or self.irq_configuration_initialization is not None
                or self.startup_calls or self.crt_startup is not None
                or cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or cpu.steps + 20001 > cpu.max_steps
                or cpu.irq_registers.snapshot()["resetStores"]
                or any(pc in cpu.instruction_words for pc in (0x14ab5, 0x14ac9))
                or any(cpu.read(address) for address in (0xe181, 0xe182, 0xe183))):
            raise ValueError("IRQ initialization requires unused reference startup and a clean bounded CPU")
        start = cpu.steps
        self._call(0x14ab5, 0)
        state = cpu.irq_registers.snapshot()
        if (not state["initialized"] or any(value != 0 for value in state["words"].values())
                or cpu.read(0x3b) != 7 or cpu.reg["AL"] != 0
                or cpu.frame_stack or cpu.frame_entry_words):
            raise ValueError("original IRQ configuration initializer did not establish its storage")
        self.irq_configuration_initialization = {"nativeEntryWord": 0x14ab5,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "hostSelectedInitialization": True, "registerWordsSeeded": 0,
            "nativeResetExecuted": False, "interruptsGenerated": 0, "completeBoot": False}
        return deepcopy(self.irq_configuration_initialization)

    def _irq_configuration_ready(self):
        cpu = self.cpu
        if (self.irq_configuration_initialization is None or cpu.irq_registers is None
                or not cpu.irq_registers.initialized or cpu._fault is not None
                or cpu.frame_stack or cpu.frame_entry_words
                or cpu.steps + 20001 > cpu.max_steps or len(self.irq_configuration_calls) >= 4096):
            raise ValueError("IRQ configuration requires initialized storage and a clean bounded CPU")

    def _configure_irq(self, entry, al, *, ah=None, **fields):
        self._irq_configuration_ready()
        start = self.cpu.steps
        self._call(entry, al, ah=ah)
        if self.cpu._fault is not None or self.cpu.frame_stack or self.cpu.frame_entry_words:
            raise ValueError("original IRQ configuration did not return cleanly")
        result = {"nativeEntryWord": entry, "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "interruptsGenerated": 0,
            "hardwareMappingVerified": False, **fields}
        self.irq_configuration_calls.append(result)
        return deepcopy(result)

    @staticmethod
    def _irq_source(source):
        if type(source) is not int or not 0 <= source < 32:
            raise ValueError("IRQ source must be an exact integer in 0..31")

    def set_irq_priority(self, source, priority):
        self._irq_source(source)
        if type(priority) is not int or not 0 <= priority < 16:
            raise ValueError("IRQ priority must be an exact integer in 0..15")
        return self._configure_irq(0x14acb, source, ah=priority,
            source=source, requestedPriority=priority)

    def get_irq_priority(self, source):
        self._irq_source(source)
        result = self._configure_irq(0x14ae6, source, source=source)
        result["returnedPriority"] = self.cpu.reg["AL"]
        self.irq_configuration_calls[-1] = deepcopy(result)
        return result

    def set_irq_enabled(self, source, enabled):
        self._irq_source(source)
        if type(enabled) is not bool:
            raise ValueError("IRQ enable selection must be an exact boolean")
        self._irq_configuration_ready()
        return self._configure_irq(0x14b5f, source, ah=int(enabled),
            source=source, requestedEnabled=enabled, deferredMask=bool(self.cpu.read(0xe181)))

    def suspend_irq_mask(self):
        self._irq_configuration_ready()
        if self.cpu.read(0xe181):
            raise ValueError("IRQ mask is already deferred")
        return self._configure_irq(0x14b1c, 0)

    def restore_irq_mask(self):
        self._irq_configuration_ready()
        if self.cpu.read(0xe181) != 1:
            raise ValueError("IRQ mask has no original deferred state")
        return self._configure_irq(0x14b2b, 0)

    def initialize_reference_controller(self, *, defer_irq_to_boot=False, crt_stack_guard=False):
        """Original startup routines under a host-selected reference call order.

        This deliberately does not claim reset/task3/49130 executed. The full
        49130 route still needs native stream initialization after its NOP.
        """
        if (type(defer_irq_to_boot) is not bool
                or type(crt_stack_guard) is not bool or crt_stack_guard and not defer_irq_to_boot
                or not self.rom_defaults_only or not self.onchip_hci_client
                or self.startup_calls):
            raise ValueError("reference startup requires an unused explicit internal-HCI board profile")
        if (defer_irq_to_boot and (not self.native_vm_loader_diagnostic
                or not self.complete_crt_bank_startup
                or not self.native_irq_configuration
                or self.irq_configuration_initialization is not None
                or self.cpu.irq_registers is None
                or self.cpu.irq_registers.snapshot()["resetStores"])):
            raise ValueError("deferred IRQ boot requires a clean banked-CRT VM-loader profile")
        if (self.native_irq_configuration and not defer_irq_to_boot
                and self.irq_configuration_initialization is None):
            self.initialize_reference_irq_configuration()
        if self.clock_random_input is not None:
            if self.crt_startup is not None or self.cpu._fault is not None or self.cpu.frame_stack:
                raise ValueError("reference CRT data copy requires a clean unused runtime")
            if self.complete_crt_bank_startup:
                from native_banked_registers import NativeBankedRegisters
                from native_crt_control_registers import NativeCRTControlRegisters
                self.cpu.banked_registers = NativeBankedRegisters.from_original_crt(self.cpu)
                self.cpu.crt_control_registers = NativeCRTControlRegisters()
            start = self.cpu.steps
            if crt_stack_guard:
                self.cpu.pc = 0x100cd
                for _ in range(5):
                    self.cpu.step()
                if (self.cpu.pc != 0x100d6 or self.cpu.read(0xec40) != 0xaaaa
                        or self.cpu.instruction_words[-5:] != [0x100cd, 0x100cf, 0x100d1, 0x100d3, 0x100d5]):
                    raise ValueError("pinned CRT stack guard producer did not execute its original store")
                # E086 is inside the same CRT-cleared BSS as the rest of the
                # startup state, but DRIVER_RAM was declared after that fixture.
                if not self.cpu._is_ram(0xe086) or 0xe086 in self.cpu._ram:
                    raise ValueError("scheduler radio startup requires untouched E086 BSS storage")
                self.cpu.write(0xe086, 0)
            self.cpu.pc = 0x100d7
            for _ in range(4):
                self.cpu.step()
            if self.cpu.pc != 0x100dd:
                raise ValueError("original CRT initialized-data slice did not reach its exact boundary")
            if self.complete_crt_bank_startup:
                self.cpu.step()
                self.cpu.banked_registers.mark_original_crt_iy()
                for _ in range(18):
                    if self.cpu.pc == 0x100ef:
                        break
                    self.cpu.step()
                if (self.cpu.pc != 0x100ef or not self.cpu.banked_registers.user_mode
                        or self.cpu.reg["Y"] != 0xefcd
                        or not self.cpu.crt_control_registers.snapshot()["allOriginalStoresExecuted"]):
                    raise ValueError("original banked CRT slice did not reach its exact boundary")
            self.crt_startup = {"entryWord": 0x100d7, "stopWord": 0x100dd,
                "modeledSteps": self.cpu.steps - start, "wordsCopied": 71,
                "originalLoadInstructionsExecuted": True, "documentedBCDataEffect": True,
                "nativeResetExecuted": False}
            if self.complete_crt_bank_startup:
                self.crt_startup.update(stopWord=0x100ef, bankedCRTExecuted=True,
                    interruptY=0xefe0, userY=0xefcd)
            if crt_stack_guard:
                self.crt_startup.update(stackGuardStoreWord=0x100d5, stackGuardWord=0xec40,
                    stackGuardFillExecuted=False)
        entries = (0x2e700, 0x239ab, 0x1d3e1, 0x1e124, 0x606c7, 0x2928c)
        if self.native_buffer_startup:
            start = self.cpu.steps
            self._call(entries[0], 0)
            self.startup_calls.append({"entryWord": entries[0], "modeledSteps": self.cpu.steps - start})
            self.select_reference_driver()
            self.initialize_reference_allocator()
            self.initialize_reference_buffer_directory()
            if self.mmu_input is not None or self.mmu_page_input is not None:
                self.initialize_reference_static_buffers()
            entries = entries[1:]
        for entry in entries:
            start = self.cpu.steps
            self._call(entry, 0, ah=0 if entry == 0x2928c else None)
            self.startup_calls.append({"entryWord": entry, "modeledSteps": self.cpu.steps - start})
        if self.security_heap is not None:
            # Source task6 initialization calls these before accepting requests.
            # Do not replay its DD92 phandle reset after guest registration.
            for entry in (0x34351, 0x36ea3, 0x5037f):
                start = self.cpu.steps
                self._call(entry, 0)
                self.security_startup_calls.append({"entryWord": entry, "modeledSteps": self.cpu.steps - start})
        if self.baseband_startup is not None and not defer_irq_to_boot:
            self.baseband_startup.initialize()
        return {"referenceStartupRoutinesReturned": True, "nativeHCIEventQueue": self.cpu.read(0xe89b),
            "nativeResetExecuted": False, "full49130Executed": False,
            "deferredIRQToBoot": defer_irq_to_boot}

    def dispatch_dm(self):
        if not self.cpu.read(0xe89a):
            return {"dispatched": False, "nativeInstructions": 0}
        start = self.cpu.steps
        self.cpu.write(0xe259, 6)
        self._call(0x326a2, 0)
        return {"dispatched": True, "nativeInstructions": self.cpu.steps - start,
            "initializationState": self.cpu.read(0xe8f6)}

    def initialize_reference_protocols(self):
        """Host-selected original task8/task9 initialization, not native reset."""
        if not self.experimental_rfcomm_tasks or len(self.startup_calls) != 6 or self.protocol_startup_calls:
            raise ValueError("protocol initialization requires an unused experimental RFCOMM profile after reference startup")
        from native_rfcomm_tasks import CONTEXT_SLOT
        for entry, argument in ((0x4c324, 0), (0x4d55d, CONTEXT_SLOT)):
            start = self.cpu.steps
            self._call(entry, argument)
            self.protocol_startup_calls.append({"entryWord": entry, "modeledSteps": self.cpu.steps - start})
        if self.filesystem_input is not None:
            self.initialize_reference_filesystem()
        return {"referenceProtocolInitializersReturned": True, "nativeResetExecuted": False}

    def initialize_reference_att(self):
        if self.att_startup is None:
            raise ValueError("ATT initialization requires the explicit native ATT startup profile")
        return self.att_startup.initialize()

    def initialize_reference_filesystem(self):
        if (self.filesystem_input is None or self.filesystem_startup_calls
                or len(self.startup_calls) != 6 or len(self.protocol_startup_calls) != 2):
            raise ValueError("reference filesystem initialization requires an unused explicit backing profile")
        start = self.cpu.steps
        self._call(0x28478, 0xa410)
        if self.cpu.read(0xe851) != 0x0e04:
            raise ValueError("original native flash selection did not select the pinned reference identity")
        self.filesystem_startup_calls.append({"entryWord": 0x28478, "modeledSteps": self.cpu.steps - start,
            "identityInputWords": list(self.filesystem_input.jedec_words), "configurationWord": 0x0e04,
            "physicalFlashIdentityVerified": False})

    def mount_filesystem(self, device, partition, mount_type):
        if (self.filesystem_input is None or len(self.filesystem_startup_calls) != 1
                or any(type(value) is not int or not 0 <= value <= 65535 for value in (device, partition, mount_type))
                or len(self.filesystem_mounts) >= 16):
            raise ValueError("native filesystem mount requires initialized backing and bounded uint16 arguments")
        start = self.cpu.steps
        self._call(0x4fbcf, device, ah=partition, stack_words=(mount_type,))
        value = self.cpu.reg["AL"]
        if value not in (0, 1):
            raise ValueError("original native mount returned a value outside its decoded binary contract")
        result = {"nativeEntryWord": 0x4fbcf, "arguments": [device, partition, mount_type],
            "returnedBoolean": value, "nativeInstructions": self.cpu.steps - start,
            "nativeMountCount": self.cpu.read(0xe7f6), "physicalPartitionMappingVerified": False}
        self.filesystem_mounts.append(result)
        return deepcopy(result)

    def configure_charger(self, key, value):
        if (self.filesystem_input is None or type(key) is not int or not 0 <= key <= 65535
                or type(value) is not int or not 0 <= value <= 65535 or len(self.charger_configurations) >= 64):
            raise ValueError("reference charger execution requires the bounded explicit filesystem profile")
        if key != 3 and len(self.charger_startup_calls) != 1:
            raise ValueError("reference charger execution admits only the decoded key3 no-hardware branch before initialization")
        start = self.cpu.steps
        self._call(0x4f763, key, ah=value)
        result = {"nativeEntryWord": 0x4f763, "key": key, "value": value,
            "returnedBoolean": self.cpu.reg["AL"], "nativeInstructions": self.cpu.steps - start,
            "hardwareChargerAccess": False}
        self.charger_configurations.append(result)
        return deepcopy(result)

    def initialize_reference_charger(self):
        if (self.charger_input is None or self.charger_startup_calls or len(self.startup_calls) != 6
                or len(self.protocol_startup_calls) != 2 or not self.cpu.read(0xe8c1)
                or self.psu_input is None or len(self.psu_startup_calls) != 1):
            raise ValueError("reference charger initialization requires unused explicit registers and original PS initialization")
        start = self.cpu.steps
        self._call(0x2404c, 0)
        self.charger_startup_calls.append({"entryWord": 0x2404c, "modeledSteps": self.cpu.steps - start,
            "trimWord": self.cpu.read(0xe817), "maximumVoltageWord": self.cpu.read(0xe818),
            "voltageStepWord": self.cpu.read(0xe819), "nativeResetExecuted": False,
            "originalFunctionReturned": True, "physicalChargerAccess": False})
        return deepcopy(self.charger_startup_calls[-1])

    def initialize_reference_dsp_readiness(self, input):
        from native_dsp_readiness import NativeDSPReadinessInput, NativeDSPReadinessWord
        if (type(input) is not NativeDSPReadinessInput or not self.rom_defaults_only
                or self.mmu_page_input is None or len(self.charger_startup_calls) != 1
                or self.uart_startup_calls
                or self.cpu.dsp_readiness_word is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("original DSP readiness requires explicit EFED input after charger startup")
        word = NativeDSPReadinessWord(input)
        self.cpu.dsp_readiness_word = word
        start = self.cpu.steps
        self._call(0x24200, 0)
        return {"nativeEntryWord": 0x24200, "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "sample": input.to_report(),
            "accesses": word.snapshot()["accesses"],
            "dd84": self.cpu.read(0xdd84), "dd85": self.cpu.read(0xdd85),
            "hardwareIRQDelivered": False}

    def initialize_reference_psu(self):
        if (self.psu_input is None or self.psu_startup_calls or len(self.startup_calls) != 6
                or len(self.protocol_startup_calls) != 2 or not self.cpu.read(0xe8c1)):
            raise ValueError("reference PSU initialization requires unused explicit registers and original PS initialization")
        start = self.cpu.steps
        self._call(0x225da, 0, max_steps=50000)
        self.psu_startup_calls.append({"entryWord": 0x225da, "modeledSteps": self.cpu.steps - start,
            "vregPinWord": self.cpu.read(0xe2d8), "chargerPinWord": self.cpu.read(0xe2d9),
            "psuModeWord": self.cpu.read(0xe2da), "nativeResetExecuted": False,
            "originalFunctionReturned": True, "physicalPSUAccess": False})
        return deepcopy(self.psu_startup_calls[-1])

    def configure_psu(self, supply, key, value):
        if (self.psu_input is None or len(self.psu_startup_calls) != 1
                or (supply, key, value) != (6, 0, 0)
                or len(self.psu_configurations) >= 64
                or self.cpu._fault is not None or self.cpu.frame_stack):
            raise ValueError("native PSU configuration requires the observed live stock tuple")
        if self.cpu.low_clock_input is None:
            from native_low_clock_input import NativeLowClockInput
            sample = self.clock_random_input.raw_counter(self.cpu.steps)
            self.cpu.low_clock_input = NativeLowClockInput(sample,
                "shared explicit synthetic native counter projected to the observed low-clock pair; "
                "hardware register mapping unverified", timer_mode=0)
            self.cpu._ram_ranges += ((0x0053, 0x005b),)
            self.cpu._ram.update(self.cpu.low_clock_input.memory_inputs())
        start = self.cpu.steps
        self._call(0x4f733, supply, ah=key, stack_words=(value,))
        result = {"nativeEntryWord": 0x4f733, "arguments": [supply, key, value],
            "returnedBoolean": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "physicalPowerAccess": False, "powerEventsGenerated": 0}
        if result["returnedBoolean"] not in (0, 1):
            raise ValueError("original PsuConfigure returned a non-Boolean word")
        self.psu_configurations.append(result)
        return deepcopy(result)

    def retrieve_full_ps(self, key, capacity, *, query=False):
        if (not self.native_ps_reads or not self.cpu.read(0xe8c1)
                or type(key) is not int or not 0 <= key <= 65535
                or type(capacity) is not int or not 0 <= capacity <= 64 or type(query) is not bool
                or query and capacity or len(self.ps_reads) >= 512):
            raise ValueError("native full PS read requires initialized explicit storage and at most 64 output words")
        start = self.cpu.steps
        self._call(0x1a1cf, 0, ah=key, stack_words=(0 if query else 0xa500,
            65535 if query else capacity, 0xa540))
        found = self.cpu.reg["AL"]
        if found not in (0, 1):
            raise ValueError("native PS lookup did not return a decoded boolean")
        length = self.cpu.read(0xa540) if found else 0
        if not query and length > capacity:
            raise ValueError("original native PS copy exceeds its explicit scratch buffer")
        words = [] if query or not found else [self.cpu.read(0xa500 + offset) for offset in range(length)]
        result = {"key": key, "capacityWords": capacity, "query": query, "lookupSucceeded": bool(found),
            "returnedWords": length, "words": words, "nativeEntryWord": 0x1a1cf,
            "nativeInstructions": self.cpu.steps - start,
            "contract": "original full-key PS backend with explicit scratch-buffer marshalling",
            "fullAssistedWrapperExecuted": False, "physicalStorageAccess": False}
        self.ps_reads.append(result)
        return deepcopy(result)

    def select_reference_driver(self):
        expected_calls = 1 if self.native_buffer_startup else 6
        if (self.uart_input is None or self.driver_selections or len(self.startup_calls) != expected_calls
                or not self.cpu.read(0xe8c1)):
            raise ValueError("native driver selection requires unused explicit UART input and original PS initialization")
        start = self.cpu.steps
        self._call(0x10986, 0)
        result = {"entryWord": 0x10986, "modeledSteps": self.cpu.steps - start,
            "selectedModeWord": self.cpu.read(0xddf4), "descriptorWord": self.cpu.read(0xddf5),
            "originalSelectorReturned": True, "physicalHostInterfaceVerified": False}
        self.driver_selections.append(result)
        return deepcopy(result)

    def initialize_reference_allocator(self):
        if (not self.native_buffer_startup or self.allocator_startup_calls
                or len(self.startup_calls) != 1 or len(self.driver_selections) != 1
                or self.protocol_startup_calls or self._pool_layout or not self.cpu.read(0xe8c1)):
            raise ValueError("original allocator startup requires unused early reference state")
        start = self.cpu.steps
        self._call(0x14975, 0, max_steps=300000)
        count, descriptors, base = (self.cpu.read(a) for a in (0xe17b, 0xe17d, 0xe17c))
        if (not 1 <= count <= 64 or descriptors != 0xabe0
                or base != descriptors + 7 * count + (count & 1)):
            raise ValueError("original allocator produced an unsupported descriptor extent")
        pools, counts, cursor = [], [], base
        for index in range(count):
            size, blocks, end, free, used, peak, failures = (
                self.cpu.read(descriptors + 7 * index + n) for n in range(7))
            if (not 2 <= size <= 1024 or size % 2 or pools and size <= pools[-1][0]
                    or not 1 <= blocks <= 1024 or end != cursor + size * blocks - 1
                    or end >= 0xdd54 or (used, peak, failures) != (0, 0, 0)):
                raise ValueError("original allocator produced an unsupported pool layout")
            seen = set()
            while free:
                if (free in seen or not cursor <= free <= end or (free - cursor) % size):
                    raise ValueError("original allocator produced a malformed free list")
                seen.add(free)
                free = self.cpu.read(free)
            if len(seen) != blocks:
                raise ValueError("original allocator did not initialize all free blocks")
            pools.append((size, cursor))
            counts.append(blocks)
            cursor = end + 1
        self._pool_layout, self._pool_counts = tuple(pools), tuple(counts)
        self._pool_descriptor_base, self._pool_base = descriptors, base
        result = {"entryWord": 0x14975, "modeledSteps": self.cpu.steps - start,
            "poolCount": count, "descriptorBaseWord": descriptors, "firstPoolWord": base,
            "endWordExclusive": cursor, "pools": [
                {"sizeWords": size, "baseWord": address, "blocks": blocks}
                for (size, address), blocks in zip(pools, counts)],
            "originalInitializerReturned": True, "nativeResetExecuted": False,
            "physicalPoolLayoutVerified": False}
        self.allocator_startup_calls.append(result)
        return deepcopy(result)

    def initialize_reference_buffer_directory(self):
        if (not self.native_buffer_startup or self.buffer_directory_startup_calls
                or len(self.allocator_startup_calls) != 1 or len(self.startup_calls) != 1):
            raise ValueError("original buffer directory requires unused early allocator state")
        start = self.cpu.steps
        self._call(0x1d3a3, 0)
        if (any(self.cpu.read(a) for a in range(0x8000, 0x81ec))
                or any(self.cpu.read(a) != a - 0x81d2 for a in range(0x81ec, 0x8331))
                or self.cpu.read(0x8331) != 0):
            raise ValueError("original buffer directory/ramp initialization differs from its source contract")
        result = {"entryWord": 0x1d3a3, "modeledSteps": self.cpu.steps - start,
            "directoryWordRange": [0x8000, 0x81ec], "rampWordRange": [0x81ec, 0x8331],
            "originalInitializerReturned": True, "staticBuffersInitialized": False,
            "nativeResetExecuted": False, "physicalMappingVerified": False}
        self.buffer_directory_startup_calls.append(result)
        if self.cpu.mmu_pages is not None:
            self.cpu.mmu_pages.bind(self.cpu, self.live_pool_allocation_words)
        return deepcopy(result)

    def initialize_reference_uart(self):
        if (self.uart_input is None or self.uart_startup_calls or len(self.driver_selections) != 1
                or self.cpu.read(0xddf4) != 4):
            raise ValueError("native UART initialization requires the original selected mode4 driver")
        start = self.cpu.steps
        self._call(0x1084a, 0, max_steps=50000)
        result = {"entryWord": 0x1084a, "modeledSteps": self.cpu.steps - start,
            "driverModeWord": self.cpu.read(0xddf4), "originalDriverInitializerReturned": True,
            "nativeResetExecuted": False, "physicalUARTAccess": False}
        self.uart_startup_calls.append(result)
        return deepcopy(result)

    def initialize_reference_static_buffers(self):
        if (self.mmu_input is None and self.mmu_page_input is None or self.static_buffer_startup_calls
                or len(self.startup_calls) != 1 or len(self.allocator_startup_calls) != 1
                or len(self.buffer_directory_startup_calls) != 1):
            raise ValueError("original static buffers require unused early startup and explicit finite MMU samples")
        start = self.cpu.steps
        self._call(0x1e1a2, 0, max_steps=300000)
        result = {"entryWord": 0x1e1a2, "modeledSteps": self.cpu.steps - start,
            "descriptorWordRange": [0x0545, 0x05ae], "originalInitializerReturned": True,
            "nativeResetExecuted": False, "physicalMappingVerified": False}
        self.static_buffer_startup_calls.append(result)
        return deepcopy(result)

    def reference_stream_setup(self, selector, al, ah=0, third=0):
        if (self.mmu_page_input is None or len(self.static_buffer_startup_calls) != 1
                or len(self.uart_startup_calls) != 1 or len(self.reference_stream_setup_calls) >= 512
                or type(selector) is not int or selector not in (105, 104, 81, 82, 83, 107)
                or any(type(value) is not int or not 0 <= value <= 65535 for value in (al, ah, third))):
            raise ValueError("native stream setup requires initialized explicit reference UART/page backing")
        if selector == 107:
            if (al, ah) != (3, 0) or third > 255 or not any(
                    row["selector"] == 104 and row["returnedAL"] for row in self.reference_stream_setup_calls):
                raise ValueError("native audio startup requires the decoded input tuple after original UART allocation")
        if selector == 83:
            if al not in self._reference_audio_live:
                raise ValueError("native SourceClose requires a live reference-created audio source")
        entry = {105: 0x4f25e, 104: 0x4f255, 81: 0x1d21a, 82: 0x1d0d1,
            83: 0x1d09c, 107: 0x4f2a3}[selector]
        start = self.cpu.steps
        self._call(entry, al, ah=ah, stack_words=(third,) if selector in (105, 107) else ())
        if selector == 107 and self.cpu.reg["AL"]:
            self._reference_audio_live.add(self.cpu.reg["AL"])
        elif selector == 83 and self.cpu.reg["AL"] == 1:
            self._reference_audio_live.remove(al)
        result = {"selector": selector, "nativeEntryWord": entry, "arguments": [al, ah, third],
            "returnedAL": self.cpu.reg["AL"], "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "referencePageContract": True,
            "fullAssistedWrapperExecuted": False,
            "nativeUARTDataPlaneExecuted": False, "physicalUARTAccess": False}
        self.reference_stream_setup_calls.append(result)
        return deepcopy(result)

    def configure_reference_audio_source(self, source, key, high, low):
        observed = (key, high, low) in ((0x302, 0, 16), (0x300, 0, 32000))
        if (self.mmu_page_input is None
                or any(type(value) is not int for value in (source, key, high, low))
                or source not in self._reference_audio_live
                or not observed
                or len(self.reference_stream_setup_calls) >= 512):
            raise ValueError("native SourceConfigure requires the live source and observed config tuple")
        start = self.cpu.steps
        self._call(0x1d10d, source, ah=key, stack_words=(high, low), max_steps=100000)
        result = {"selector": 79, "nativeEntryWord": 0x1d10d,
            "arguments": [source, key, high, low], "returnedNativeAL": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "guestDispatcherABIVerified": False, "guestVisibleReturnVerified": False,
            "physicalAudioInput": False}
        self.reference_stream_setup_calls.append(result)
        return deepcopy(result)

    def configure_null_audio_source(self, source, key, high, low):
        if (any(type(value) is not int for value in (source, key, high, low))
                or (source, key, high, low) != (0, 3, 0, 1)):
            raise ValueError("null SourceConfigure requires the observed invalid-Sink tuple")
        start = self.cpu.steps
        self._call(0x1d10d, source, ah=key, stack_words=(high, low), max_steps=20000)
        if self.cpu.reg["AL"] != 0:
            raise ValueError("original null SourceConfigure returned success")
        return {"selector": 79, "nativeEntryWord": 0x1d10d,
            "arguments": [source, key, high, low], "returnedNativeAL": 0,
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "nullSourceOnly": True, "guestDispatcherABIVerified": False,
            "physicalAudioInput": False}

    def open_reference_audio_sink(self, hardware, instance, channel):
        observed = (hardware, instance, channel) in ((3, 0, 2), (3, 0, 0), (3, 0, 1))
        if (self.mmu_page_input is None or len(self.static_buffer_startup_calls) != 1
                or len(self.uart_startup_calls) != 1
                or any(type(value) is not int for value in (hardware, instance, channel))
                or not observed
                or not any(row["selector"] == 107 for row in self.reference_stream_setup_calls)
                or len(self.reference_stream_setup_calls) >= 512):
            raise ValueError("native StreamAudioSink requires the observed reference audio tuple")
        start = self.cpu.steps
        self._call(0x4f2af, hardware, ah=instance, stack_words=(channel,), max_steps=20000)
        sink = self.cpu.reg["AL"]
        if sink == 0:
            raise ValueError("original reference StreamAudioSink returned a null handle")
        self._reference_audio_sinks.add(sink)
        result = {"selector": 108, "nativeEntryWord": 0x4f2af,
            "arguments": [hardware, instance, channel], "returnedAL": sink,
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "referencePageContract": True, "fullAssistedWrapperExecuted": False,
            "guestDispatcherABIVerified": False, "physicalAudioOutput": False}
        self.reference_stream_setup_calls.append(result)
        return deepcopy(result)

    def configure_reference_audio_sink(self, sink, key, high, low):
        observed = (key, high, low) in ((0x30b, 0, 2), (0x303, 0, 0), (0x303, 0, 19),
            (0x700, 0, 0), (0x301, 0, 32000), (0x301, 0, 8000), (0x701, 0, 16))
        if (self.mmu_page_input is None
                or any(type(value) is not int for value in (sink, key, high, low))
                or sink not in self._reference_audio_sinks
                or not observed
                or len(self.reference_stream_setup_calls) >= 512):
            raise ValueError("native SinkConfigure requires the live sink and observed config tuple")
        start = self.cpu.steps
        self._call(0x1d0fe, sink, ah=key, stack_words=(high, low), max_steps=20000)
        result = {"selector": 80, "nativeEntryWord": 0x1d0fe,
            "arguments": [sink, key, high, low], "returnedNativeAL": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "guestDispatcherABIVerified": False, "guestVisibleReturnVerified": False,
            "physicalAudioOutput": False}
        self.reference_stream_setup_calls.append(result)
        return deepcopy(result)

    def synchronise_tone_sinks(self, left, right):
        calls = self.reference_stream_setup_calls
        if (type(left) is not int or type(right) is not int or left == right
                or not {left, right} <= self._reference_audio_sinks or len(calls) >= 512):
            raise ValueError("stereo tone requires two live reference audio sinks")
        expected = []
        for ch, handle in enumerate((left, right)):
            expected.extend([(108, [3, 0, ch], handle),
                (80, [handle, 0x301, 0, 8000], 1), (80, [handle, 0x701, 0, 16], 1)])
        observed = [(r["selector"], r.get("arguments"), r.get("returnedNativeAL", r.get("returnedAL")))
            for r in calls[-6:]]
        if observed != expected:
            raise ValueError("tone sinks were not opened and configured as a stereo pair")
        start = self.cpu.steps
        self._call(0x1d079, left, ah=right, max_steps=20000)
        value = self.cpu.reg["AL"]
        if value not in (0, 1):
            raise ValueError("invalid original SinkSynchronise Boolean result")
        result = {"selector": 86, "nativeEntryWord": 0x1d079, "arguments": [left, right],
            "returnedNativeAL": value, "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "physicalAudioOutput": False}
        calls.append(result)
        return deepcopy(result)

    def close_reference_audio_sink(self, sink):
        if (self.mmu_page_input is None or type(sink) is not int
                or sink not in self._reference_audio_sinks
                or len(self.reference_stream_setup_calls) >= 512):
            raise ValueError("native SinkClose requires a live reference-created audio sink")
        start = self.cpu.steps
        self._call(0x1d095, sink, max_steps=20000)
        closed = self.cpu.reg["AL"]
        if closed not in (0, 1):
            raise ValueError("original reference SinkClose returned a non-Boolean word")
        if closed:
            self._reference_audio_sinks.remove(sink)
        result = {"selector": 84, "nativeEntryWord": 0x1d095, "arguments": [sink],
            "returnedAL": closed, "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "physicalAudioOutput": False}
        self.reference_stream_setup_calls.append(result)
        return deepcopy(result)

    def get_preserved_word(self):
        startup = None if self.baseband_startup is None else self.baseband_startup.initialization
        if (self.retention_input is None or startup is None
                or not startup["originalFunctionReturned"]
                or startup["validatedRetentionFlag"] != 0
                or self.cpu.read(0xefe1) != 0):
            raise ValueError("preserved-word read requires original invalid-retention validation")
        start = self.cpu.steps
        self._call(0x4ed42, 0)
        if self.cpu.reg["AL"] != 0:
            raise ValueError("original invalid-retention getter returned a nonzero word")
        return {"nativeEntryWord": 0x4ed42, "returnedWord": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "validatedRetentionFlag": 0, "preservedPayloadRead": False,
            "guestDispatcherABIVerified": False, "nativeResetExecuted": False}

    def set_preserved_word(self, value):
        startup = None if self.baseband_startup is None else self.baseband_startup.initialization
        if (type(value) is not int or not 0 <= value <= 0xffff
                or self.retention_input is None or startup is None
                or not startup["originalFunctionReturned"]
                or self.cpu._fault is not None or self.cpu.frame_stack
                or self.cpu.read(0xefec) != 0):
            raise ValueError("preserved-word write requires a clean original retention runtime")
        start = self.cpu.steps
        self._call(0x4ed3a, value)
        if self.cpu.read(0xefec) != value:
            raise ValueError("original preserved-word setter did not retain its argument")
        return {"nativeEntryWord": 0x4ed3a, "writtenWord": value,
            "returnedNativeAL": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "preservedPayloadWritten": True, "guestDispatcherABIVerified": False,
            "nativeResetExecuted": False}

    def set_boot_mode(self, value):
        startup = None if self.baseband_startup is None else self.baseband_startup.initialization
        if (type(value) is not int or not 0 <= value <= 0xffff
                or self.retention_input is None or startup is None
                or not startup["originalFunctionReturned"]
                or self.cpu._fault is not None or self.cpu.frame_stack):
            raise ValueError("boot-mode write requires a clean original retention runtime")
        start = self.cpu.steps
        instruction_start = len(self.cpu.instruction_words)
        self._call(0x4ed4b, value)
        published = self.cpu.read(0xefeb)
        notified = 0x13154 in self.cpu.instruction_words[instruction_start:]
        if published != value or not notified:
            raise ValueError("original boot-mode setter did not publish and notify its argument: "
                             f"published={published:#x}, notified={notified}")
        return {"nativeEntryWord": 0x4ed4b, "writtenBootMode": value,
            "returnedNativeAL": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "originalBootModeNotificationExecuted": True,
            "guestDispatcherABIVerified": False, "nativeResetExecuted": False}

    def get_unavailable_sink_bdaddr(self, sink):
        if type(sink) is not int or sink not in (0, 0xffff):
            raise ValueError("address query requires an observed unavailable Sink handle")
        if self.cpu._fault is not None or self.cpu.frame_stack:
            raise ValueError("unavailable Sink address query requires a clean retained native runtime")
        start = self.cpu.steps
        self._call(0x1d199, sink, ah=0)
        if self.cpu.reg["AL"] != 0:
            raise ValueError("original unavailable Sink address query returned success")
        return {"nativeEntryWord": 0x1d199, "arguments": [sink], "returnedBoolean": 0,
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "remoteAddressRead": False, "outputWritten": False,
            "nonNullSinkModeled": False, "guestDispatcherABIVerified": False}

    def source_from_invalid_sink(self, sink):
        if type(sink) is not int or sink != 0xffff or self.mmu_page_input is None:
            raise ValueError("invalid-Sink source query requires the observed sentinel")
        start = self.cpu.steps
        self._call(0x1d21a, sink, max_steps=20000)
        if self.cpu.reg["AL"] != 0:
            raise ValueError("original invalid-Sink source query returned a handle")
        return {"nativeEntryWord": 0x1d21a, "returnedSource": 0,
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "nonUARTSourceModeled": False, "guestDispatcherABIVerified": False}

    def register_reference_kalimba_task(self, task):
        if (type(task) is not int or task != 0xb966 or self.vm_messages is None
                or self.cpu.read(0xe2cf) != 0):
            raise ValueError("native Kalimba task registration requires the observed empty task slot")
        queue = (self.cpu.read(0xe8af), self.cpu.read(0xe27d))
        start = self.cpu.steps
        self._call(0x4f4b1, task, max_steps=20000)
        prior = self.cpu.reg["AL"]
        if (prior != 0 or self.cpu.read(0xe2cf) != task
                or (self.cpu.read(0xe8af), self.cpu.read(0xe27d)) != queue):
            raise ValueError("original Kalimba task registration changed unexpected native state")
        return {"nativeEntryWord": 0x4f4b1, "task": task, "previousTask": prior,
            "nativeInstructions": self.cpu.steps - start, "originalFunctionReturned": True,
            "dspCodeExecuted": False, "dspEventGenerated": False,
            "guestDispatcherABIVerified": False}

    def enable_reference_event_timer_diagnostic(self):
        if (not self.rom_defaults_only or not self.native_irq_configuration
                or self.cpu.event_timer_registers is not None or self.cpu._fault is not None
                or self.cpu.frame_stack or self.cpu.frame_entry_words):
            raise ValueError("reference timer diagnostic requires clean IRQ-capable controller state")
        from native_event_timer_registers import NativeEventTimerRegisters
        self.cpu.event_timer_registers = NativeEventTimerRegisters()

    def enable_reference_vector_diagnostic(self):
        if (not self.rom_defaults_only or not self.native_irq_configuration
                or self.cpu.vector_registers is not None or self.cpu._fault is not None
                or self.cpu.frame_stack or self.cpu.frame_entry_words):
            raise ValueError("reference vector diagnostic requires clean IRQ-capable controller state")
        from native_vector_registers import NativeVectorRegisters
        self.cpu.vector_registers = NativeVectorRegisters(
            guest_service_restore=self.vm_program_overlay is not None)

    def enable_reference_banked_context_diagnostic(self):
        iy = self.code.instruction(0x100dd)
        if (not self.rom_defaults_only or not self.native_irq_configuration
                or self.cpu.banked_registers is not None or self.cpu._fault is not None
                or self.cpu.frame_stack or self.cpu.frame_entry_words
                or (iy.mnemonic, iy.register, iy.mode, iy.operand) != ("ld", "Y", 0, -4128)):
            raise ValueError("banked XAP diagnostic requires pinned CRT and clean user-mode state")
        from native_banked_registers import NativeBankedRegisters
        self.cpu.flag_control |= 0x10
        self.cpu.banked_registers = NativeBankedRegisters(self.cpu, 0xefe0)

    def initialize_reference_dsp_event_gate(self):
        if (not self.rom_defaults_only or not self.native_buffer_startup
                or not self.allocator_startup_calls or not self.startup_calls
                or self.cpu.dsp_event_gate is not None or self.cpu._fault is not None
                or self.cpu.frame_stack):
            raise ValueError("DSP event gate requires one clean initialized reference controller")
        from native_dsp_event_gate import NativeDSPEventGate
        gate = NativeDSPEventGate()
        self.cpu.dsp_event_gate = gate
        start = self.cpu.steps
        self._call(0x10b40, 0, max_steps=20000)
        if gate.word != 0 or gate.accesses != [("write", 0x10b42, 0)]:
            raise ValueError("original DSP event gate initializer changed its observed write")
        return {"nativeEntryWord": 0x10b40, "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "gateWord": gate.word,
            "hardwareIRQDelivered": False, "dspMessageDelivered": False,
            "installedV147ROMVerified": False}

    def run_reference_dsp_task_idle(self):
        gate, cpu = self.cpu.dsp_event_gate, self.cpu
        if (gate is None or gate.word != 0 or cpu._fault is not None or cpu.frame_stack
                or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0):
            raise ValueError("idle DSP task requires an initialized empty reference queue")
        start, accesses = cpu.steps, len(gate.accesses)
        cpu.write(0xe259, 20)
        self._call(0x10dcd, 0, max_steps=20000)
        observed = gate.accesses[accesses:]
        if (cpu.reg["AL"] != 0 or observed != [
                ("read", 0x10dce, 0), ("read", 0x10e0a, 0)]):
            raise ValueError("original DSP task idle pass changed its observed gate path")
        return {"nativeEntryWord": 0x10dcd, "schedulerTask": 20,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "queueEmpty": True, "hardwareIRQDelivered": False,
            "dspMessageDelivered": False, "installedV147ROMVerified": False}

    def diagnose_reference_kalsim_ready_irq_candidate(self, capture, *, event_index=1):
        from kalsim_ready_capture import validate_ready_boundary_capture
        validated = validate_ready_boundary_capture(capture)
        cpu, registers = self.cpu, self.cpu.dsp_control_registers
        if type(event_index) is not int or event_index not in (0, 1):
            raise ValueError("candidate IRQ requires one of the two observed events")
        event_id = validated["events"][event_index]["id"]
        status = None if registers is None else registers.words.get(0xfb06)
        if (status not in (1, 7)
                or registers.words.get(0xfae0) != event_id
                or cpu.dsp_event_gate is None or cpu._fault is not None
                or cpu.frame_stack or any(cpu.read(address) for address in
                    (0xe83a, 0xe83b, 0xe83c, 0xe8b3, 0xe8b4))):
            raise ValueError("candidate IRQ requires empty queues and explicit register samples")
        start, reads = cpu.steps, len(registers.reads)
        self._call(0x11090, 0, max_steps=50000)
        node = cpu.read(0xe83a)
        if (node == 0 or cpu.read(0xe83b) != node or cpu.read(0xe83c) != 1
                or cpu.read(node + 1) != event_id or cpu.read(node + 4) != 20
                or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or registers.reads[reads:] != [
                    (0xfb06, 0x11091, status), (0xfae0, 0x11096, event_id)]):
            raise ValueError("original candidate IRQ handler changed unexpected queue state")
        return {"nativeEntryWord": 0x11090, "observedKalsimEventID": event_id,
            "deferredNode": node, "deferredTask": 20, "nativeIRQStatusSample": status,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "hostSelectedNativeIRQEntryAndRegisterSamples": True,
            "originalDeferredQueueAppended": True,
            "task20IncomingQueued": False, "hardwareIRQDelivered": False,
            "installedV147ROMVerified": False}

    def diagnose_reference_dsp_ready_queue(self, *, pending_loader=False):
        gate, cpu = self.cpu.dsp_event_gate, self.cpu
        if (type(pending_loader) is not bool or self.retention_input is None
                or gate is None or gate.word != 0
                or cpu._fault is not None or cpu.frame_stack
                or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or cpu.read(0xe820) != (1 if pending_loader else 0)
                or cpu.read(0xddbe) != 0
                or pending_loader and (cpu.dsp_readiness_word is None
                    or cpu.read(0xdd84) != 2 or cpu.read(0xdd85) != 0)):
            state = "initialized pending loader" if pending_loader else "empty initialized reference task"
            raise ValueError(f"READY queue diagnostic requires {state}")
        start, accesses = cpu.steps, len(gate.accesses)
        self._call(0x1a086, 0x14, ah=0x8000, stack_words=(0,), max_steps=20000)
        queued = cpu.read(0xe8b3)
        if (queued == 0 or cpu.read(queued + 1) != 0x8000
                or cpu.read(0xe8b4) != 0):
            raise ValueError("original queue producer did not address task 20 incoming messages")
        cpu.write(0xe259, 20)
        self._call(0x10dcd, 0, max_steps=50000)
        if (gate.word != 1 or gate.accesses[accesses:] != [
                ("read", 0x10dce, 0), ("write", 0x10ddb, 1),
                ("read", 0x10e0a, 1)]
                or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or cpu.read(0xe820) != 0 or cpu.read(0xddbe) != 0
                or pending_loader and (cpu.read(0xdd84) != 1 or cpu.read(0xdd85) != 0)):
            state = "pending-loader" if pending_loader else "empty-loader"
            raise ValueError(f"original READY task did not return on the observed {state} path")
        return {"nativeMessageID": 0x8000, "nativeQueueProducerWord": 0x1a086,
            "nativeTaskEntryWord": 0x10dcd, "schedulerTask": 20,
            "nativeInstructions": cpu.steps - start,
            "hostSelectedMessageAndTask": True, "originalQueueConsumed": True,
            "originalReadyGateSet": True, "loaderCompletionObserved": False,
            "pendingLoaderStateConsumed": pending_loader,
            "dspEventDeliveredFromKalsim": False, "hardwareIRQDelivered": False,
            "installedV147ROMVerified": False}

    def diagnose_reference_second_dsp_ready_queue(self):
        gate, cpu = self.cpu.dsp_event_gate, self.cpu
        if (self.retention_input is None or cpu.dsp_readiness_word is None
                or gate is None or gate.word != 1 or cpu._fault is not None
                or cpu.frame_stack or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or tuple(cpu.read(address) for address in (0xdd84, 0xdd85, 0xe820, 0xddbe))
                    != (1, 0, 0, 0)):
            raise ValueError("second READY diagnostic requires the first pending-loader READY state")
        start = cpu.steps
        before = len(cpu.instruction_words)
        self._call(0x1a086, 0x14, ah=0x8000, stack_words=(0,), max_steps=20000)
        cpu.write(0xe259, 20)
        self._call(0x10dcd, 0, max_steps=50000)
        executed = cpu.instruction_words[before:]
        if (gate.word != 1 or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or tuple(cpu.read(address) for address in (0xdd84, 0xdd85, 0xe820, 0xddbe))
                    != (1, 0, 0, 1)
                or any(pc not in executed for pc in (0x10e98, 0x1add2, 0x1adb8, 0x4f513))):
            raise ValueError("second original READY pass did not reach the status-write branch")
        return {"nativeMessageID": 0x8000, "nativeQueueProducerWord": 0x1a086,
            "nativeTaskEntryWord": 0x10dcd, "schedulerTask": 20,
            "nativeInstructions": cpu.steps - start, "originalStatusWriteExecuted": True,
            "nativeStatusWord": cpu.read(0xddbe), "hostSelectedRepeatReady": True,
            "dspEventDeliveredFromKalsim": False, "hardwareIRQDelivered": False,
            "guestLoadReturnedSuccess": False, "installedV147ROMVerified": False}

    def diagnose_reference_postload_dsp_ready_queue(self):
        gate, cpu = self.cpu.dsp_event_gate, self.cpu
        if (not self.reference_dsp_host_ready_success or gate is None or gate.word != 0
                or cpu._fault is not None or cpu.frame_stack
                or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or tuple(cpu.read(address) for address in
                    (0xdd84, 0xdd85, 0xe820, 0xddbe)) != (2, 0, 1, 1)):
            raise ValueError("post-load READY requires the original successful reference load state")
        start, prior_task = cpu.steps, cpu.read(0xe2cf)
        self._call(0x1a086, 20, ah=0x8000, stack_words=(0,), max_steps=20000)
        cpu.write(0xe259, 20)
        self._call(0x10dcd, 0, max_steps=50000)
        if (gate.word != 1 or cpu.read(0xe8b3) != 0 or cpu.read(0xe8b4) != 0
                or cpu.read(0xe2cf) != prior_task
                or tuple(cpu.read(address) for address in
                    (0xdd84, 0xdd85, 0xe820, 0xddbe)) != (1, 0, 0, 1)):
            raise ValueError("post-load original READY pass changed its observed state")
        return {"nativeMessageID": 0x8000, "nativeQueueProducerWord": 0x1a086,
            "nativeTaskEntryWord": 0x10dcd, "nativeInstructions": cpu.steps - start,
            "hostSelectedPostloadReady": True, "originalReadyGateSet": True,
            "dspEventDeliveredFromKalsim": False, "hardwareIRQDelivered": False,
            "installedV147ROMVerified": False}

    def load_reference_kalimba_sampled_failure(self, file_index):
        cpu, view = self.cpu, self.vm_image_diagnostic
        if (type(file_index) is not int or file_index != 100 or view is None
                or view.dsp_file_index != file_index or self.reference_dsp_load_attempted
                or cpu.dsp_control_registers is None or cpu._fault is not None
                or cpu.frame_stack or cpu.vm_image_view is not None
                or self.dsp_control_input.words != {0xf80c: 0, 0xfa8c: 0,
                    0xfa8d: 1, 0xfaeb: 0}
                or tuple(cpu.read(address) for address in (0xdd84, 0xdd85, 0xe820)) != (0, 0, 0)):
            raise ValueError("sampled KalimbaLoad requires the observed unloaded reference state")
        start = cpu.steps
        image_reads = view.reads
        self._call(0x4f4ee, file_index, max_steps=20000)
        if cpu.reg["AL"] != 0 or cpu.frame_stack or view.reads != image_reads:
            raise ValueError("sampled original KalimbaLoad did not take the observed failure path")
        self.reference_dsp_load_attempted = True
        return {"nativeEntryWord": 0x4f4ee, "returnedNativeAL": 0,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "syntheticRegisterSamples": True, "dspCodeExecuted": False,
            "dspMessagesDelivered": False, "kapPayloadRead": False,
            "guestDispatcherABIVerified": False}

    def load_reference_kalimba_after_host_selected_ready(self, file_index):
        cpu, view = self.cpu, self.vm_image_diagnostic
        controls = self.dsp_control_input.words if self.dsp_control_input is not None else None
        loader_controls = None if controls is None else {
            address: value for address, value in controls.items() if address != 0xfae9}
        if (type(file_index) is not int or file_index != 100 or view is None
                or view.dsp_file_index != file_index or self.reference_dsp_load_attempted
                or cpu.dsp_control_registers is None or cpu.dsp_event_gate is None
                or cpu.dsp_event_gate.word != 1 or cpu._fault is not None
                or cpu.frame_stack or cpu.vm_image_view is not None
                or cpu.read(0xe2cf) != 0xb966
                or controls is not None and controls.get(0xfae9, 0) != 0
                or loader_controls != {0xf80c: 0, 0xfa8c: 0, 0xfa8d: 1, 0xfaeb: 0xc9,
                    0xfafe: 0, 0xfaea: 0, 0xfb00: 0, 0xfb06: 0, 0xfb0e: 0}
                or tuple(cpu.read(address) for address in
                    (0xdd84, 0xdd85, 0xe820, 0xddbe)) != (1, 0, 0, 1)):
            raise ValueError("KalimbaLoad success diagnostic requires prior host-selected READY callbacks")
        start, image_reads = cpu.steps, view.reads
        self._call(0x4f4ee, file_index, max_steps=100000)
        if (cpu.reg["AL"] != 1 or cpu.frame_stack or view.reads != image_reads
                or tuple(cpu.read(address) for address in
                    (0xdd84, 0xdd85, 0xe820, 0xddbe)) != (2, 0, 1, 1)):
            raise ValueError("original KalimbaLoad did not return through the observed READY status")
        self.reference_dsp_load_attempted = True
        self.reference_dsp_host_ready_success = True
        return {"nativeEntryWord": 0x4f4ee, "returnedNativeAL": 1,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "hostSelectedReadyPriorToGuestCall": True, "syntheticRegisterSamples": True,
            "dspCodeExecuted": False, "dspMessagesDelivered": False,
            "kapPayloadRead": False, "guestDispatcherABIVerified": False}

    def send_reference_kalimba_message(self, message_id, argument0, arguments):
        cpu = self.cpu
        expected = (0x2001, 0x1026)
        if (not (self.reference_dsp_host_ready_success or self.reference_dsp_captured_load_success)
                or len(self.reference_dsp_send_messages) >= len(expected)
                or message_id != expected[len(self.reference_dsp_send_messages)]
                or type(argument0) is not int or not 0 <= argument0 <= 65535
                or type(arguments) is not tuple or len(arguments) != 3
                or any(type(word) is not int or not 0 <= word <= 65535 for word in arguments)
                or cpu.dsp_event_gate is None or cpu.dsp_event_gate.word != 1
                or cpu.dsp_control_registers is None or cpu._fault is not None
                or cpu.frame_stack or cpu.read(0xe2cf) != 0xb966):
            raise ValueError("original KalimbaSendMessage requires the observed successful native load and READY state")
        start, writes = cpu.steps, len(cpu.dsp_control_registers.writes)
        sequence_before = tuple(cpu.read(address) for address in (0xde69, 0xde88))
        self._call(0x4f4d4, message_id, ah=argument0,
            stack_words=arguments, max_steps=50000)
        sequence_after = tuple(cpu.read(address) for address in (0xde69, 0xde88))
        events = cpu.dsp_control_registers.writes[writes:]
        event = (0xfaff, 0x10bdb, message_id)
        if (cpu.reg["AL"] not in (0, 1) or cpu.frame_stack
                or cpu.reg["AL"] == 1 and event not in events):
            raise ValueError("original KalimbaSendMessage returned outside its observed Boolean path")
        result = {"nativeEntryWord": 0x4f4d4, "returnedNativeAL": cpu.reg["AL"],
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "nativeEventWrite": event if event in events else None,
            "nativeMailboxWords": tuple(cpu.read(address) for address in
                range(0xde6e, 0xde72)) if event in events else None,
            "nativeSequenceWordsBefore": sequence_before,
            "nativeSequenceWordsAfter": sequence_after,
            "hostSelectedACKBeforeSend": self.reference_dsp_host_selected_ack,
            "hostSelectedPostloadReady": self.reference_dsp_host_ready_success,
            "capturedInflightLoad": self.reference_dsp_captured_load_success, "dspCodeExecuted": False,
            "dspMessageDelivered": False, "hardwareAcknowledgmentModeled": False,
            "installedV147ROMVerified": False}
        self.reference_dsp_send_messages.append(result)
        return deepcopy(result)

    def diagnose_reference_host_selected_dsp_ack(self):
        cpu = self.cpu
        sends = self.reference_dsp_send_messages
        if (len(sends) != 1 or sends[0]["returnedNativeAL"] != 1
                or sends[0]["nativeEventWrite"] != (0xfaff, 0x10bdb, 0x2001)
                or cpu.dsp_event_gate is None or cpu.dsp_event_gate.word != 1
                or cpu._fault is not None or cpu.frame_stack
                or tuple(cpu.read(address) for address in (0xde69, 0xde88)) != (0, 1)):
            raise ValueError("host-selected DSP ACK requires one unacknowledged original send")
        cpu.write(0xde69, 1)
        self.reference_dsp_host_selected_ack = True
        return {"nativeSequenceWords": (cpu.read(0xde69), cpu.read(0xde88)),
            "hostSelectedACK": True, "dspCodeExecuted": False,
            "dspMessageDelivered": False, "hardwareAcknowledgmentObserved": False,
            "installedV147ROMVerified": False}

    def initialize_reference_dsp_stream_ports(self):
        cpu = self.cpu
        controls = cpu.dsp_control_registers
        if (self.reference_dsp_stream_ports_initialized or controls is None
                or cpu._fault is not None or cpu.frame_stack
                or cpu.read(0xe2e5) != 0 or controls.words.get(0xfa8c) != 0):
            raise ValueError("reference stream-port initializer requires unused sampled control state")
        start, writes = cpu.steps, len(controls.writes)
        self._call(0x1c80d, 0, max_steps=20000)
        observed = controls.writes[writes:]
        if (cpu.read(0xe2e5) != 11 or controls.words[0xfa8c] != 7
                or observed != [(0xfa8c, 0x1b196, 4),
                    (0xfa8c, 0x1b19b, 6), (0xfa8c, 0x1b1a0, 7)]):
            raise ValueError("original stream-port initializer changed its observed path")
        self.reference_dsp_stream_ports_initialized = True
        return {"nativeEntryWord": 0x1c80d, "nativeInstructions": cpu.steps - start,
            "nativePortCount": 11, "originalFunctionReturned": True,
            "syntheticRegisterSamples": True, "physicalDSPModeled": False,
            "installedV147ROMVerified": False}

    def initialize_reference_stream_connection_manager(self):
        cpu = self.cpu
        if (self.reference_stream_connection_initialized
                or not self.reference_dsp_stream_ports_initialized
                or cpu._fault is not None or cpu.frame_stack
                or cpu.read(0xdec1) != 0):
            raise ValueError("reference stream connection initializer requires clear BSS state")
        start, instructions = cpu.steps, len(cpu.instruction_words)
        self._call(0x11f28, 0, max_steps=20000)
        if (cpu.read(0xdec1) != 0 or cpu.frame_stack
                or 0x11f33 not in cpu.instruction_words[instructions:]):
            raise ValueError("original stream connection initializer did not clear its global")
        self.reference_stream_connection_initialized = True
        return {"nativeEntryWord": 0x11f28, "nativeInstructions": cpu.steps - start,
            "globalWord": 0xdec1, "globalValue": 0,
            "originalFunctionReturned": True, "referenceBSSFixture": True,
            "physicalStreamConnected": False, "installedV147ROMVerified": False}

    def open_reference_kalimba_sink(self, port):
        cpu = self.cpu
        if (type(port) is not int or port != 4
                or not self.reference_dsp_stream_ports_initialized
                or not self._voice_route_ready()
                or len(self.reference_dsp_stream_sinks) != 0
                or len(self.reference_dsp_send_messages) != 2
                or any(row["returnedNativeAL"] != 1 for row in self.reference_dsp_send_messages)
                or cpu._fault is not None or cpu.frame_stack):
            raise ValueError("original Kalimba Sink requires the observed reference startup state")
        start = cpu.steps
        self._call(0x4f51a, port, max_steps=100000)
        handle = cpu.reg["AL"]
        if handle == 0 or cpu.frame_stack or cpu.read(0xe2e5) != 11:
            raise ValueError("original Kalimba Sink did not return an observed virtual handle")
        result = {"nativeEntryWord": 0x4f51a, "port": port,
            "returnedNativeAL": handle, "nativeInstructions": cpu.steps - start,
            "originalFunctionReturned": True, "hostSelectedACKBeforeOpen": self.reference_dsp_host_selected_ack,
            "virtualSinkHandle": True, "physicalDSPModeled": False,
            "audioSamplesExchanged": False, "installedV147ROMVerified": False}
        self.reference_dsp_stream_sinks.append(result)
        return deepcopy(result)

    def _voice_route_ready(self):
        return ((self.reference_dsp_host_ready_success and self.reference_dsp_host_selected_ack)
            or (self.reference_dsp_captured_load_success and len(self.reference_dsp_peer_acks) == 2))

    def connect_first_reference_stream(self, source, sink):
        cpu, calls = self.cpu, self.reference_stream_setup_calls
        opened = next((row for row in reversed(calls) if row["selector"] == 108), None)
        if (not self.first_stream_connect_enabled or not self.reference_stream_connection_initialized
                or not self._voice_route_ready()
                or len(self.reference_dsp_stream_sinks) != 1 or len(calls) >= 512
                or any(row["selector"] == 75 for row in calls)
                or type(source) is not int or not source or type(sink) is not int
                or sink not in self._reference_audio_sinks or opened is None
                or opened["arguments"] != [3, 0, 0] or opened["returnedAL"] != sink
                or calls[-1]["selector"] != 81 or calls[-1]["returnedAL"] != source
                or calls[-1]["arguments"][0] != self.reference_dsp_stream_sinks[0]["returnedNativeAL"]
                or cpu._fault is not None or cpu.frame_stack):
            raise ValueError("first StreamConnect requires diagnostic READY/ACK and the owned returned endpoints")
        start = cpu.steps
        self._call(0x1d234, source, ah=sink, max_steps=100000)
        result = {"selector": 75, "nativeEntryWord": 0x1d234, "arguments": [source, sink],
            "returnedNativeAL": cpu.reg["AL"], "nativeInstructions": cpu.steps - start,
            "originalFunctionReturned": True, "hostSelectedReadyPriorToGuestCall": self.reference_dsp_host_ready_success,
            "hostSelectedACKBeforeConnect": self.reference_dsp_host_selected_ack, "syntheticRegisterSamples": True,
            "audioSamplesExchanged": False, "physicalStreamConnected": False,
            "installedV147ROMVerified": False}
        calls.append(result)
        return deepcopy(result)

    def query_power(self, selector):
        if (self.power_input is None or type(selector) is not int or selector not in (164, 167)
                or len(self.power_queries) >= 1024):
            raise ValueError("native power query requires explicit input and a decoded sampling API")
        entry = {164: 0x4f72e, 167: 0x4f75e}[selector]
        start = self.cpu.steps
        self._call(entry, 0)
        result = {"nativeEntryWord": entry, "selector": selector, "returnedValue": self.cpu.reg["AL"],
            "nativeInstructions": self.cpu.steps - start, "physicalPowerAccess": False,
            "powerTransitionsGenerated": 0}
        self.power_queries.append(result)
        return deepcopy(result)

    def query_reset_source(self):
        if self.reset_input is None or len(self.reset_queries) >= 256:
            raise ValueError("native reset query requires explicit input and a bounded observation count")
        start = self.cpu.steps
        self._call(0x4f8c6, 0)
        value = self.cpu.reg["AL"]
        if not 0 <= value <= 4:
            raise ValueError("original native reset decoder returned outside its enum range")
        result = {"nativeEntryWord": 0x4f8c6, "nativeInstructions": self.cpu.steps - start,
            "rawCauseWord": self.reset_input.register_word, "returnedResetSource": value,
            "originalFunctionReturned": True, "fullAssistedWrapperExecuted": False,
            "hardwareResetExecuted": False, "resetEventsGenerated": 0}
        self.reset_queries.append(result)
        return deepcopy(result)

    def initialize_reference_power_source(self):
        """Execute the original boot-power latch block, not its enclosing boot routine."""
        if (self.power_input is None or self.psu_input is None or self.power_source_startup is not None
                or self.cpu._fault is not None or self.cpu.frame_stack):
            raise ValueError("boot-power latch requires unused explicit power/PSU inputs and a clean CPU")
        start = self.cpu.steps
        self.cpu.pc = 0x13186
        for _ in range(20):
            if self.cpu.pc == 0x131a3:
                break
            if not 0x13186 <= self.cpu.pc < 0x131a3:
                raise ValueError("original boot-power latch left its decoded block")
            self.cpu.step()
        if self.cpu.pc != 0x131a3:
            raise ValueError("original boot-power latch did not reach its exact boundary")
        self.power_source_startup = {"entryWord": 0x13186, "stopWord": 0x131a3,
            "nativeInstructions": self.cpu.steps - start, "latchedRAMWord": 0xe129,
            "latchedValue": self.cpu.read(0xe129), "originalBlockExecuted": True,
            "fullNativeBootInitializerExecuted": False, "hardwarePowerAccess": False,
            "powerEventsGenerated": 0}
        return deepcopy(self.power_source_startup)

    def query_power_source(self):
        if self.power_source_startup is None or len(self.power_source_queries) >= 1024:
            raise ValueError("boot-power query requires the executed original latch block and bounded observations")
        start = self.cpu.steps
        self._call(0x4f8de, 0)
        result = {"nativeEntryWord": 0x4f8de, "nativeInstructions": self.cpu.steps - start,
            "returnedPowerSource": self.cpu.reg["AL"], "originalFunctionReturned": True,
            "fullAssistedWrapperExecuted": False, "hardwarePowerAccess": False,
            "powerEventsGenerated": 0}
        self.power_source_queries.append(result)
        return deepcopy(result)

    def configure_micbias(self, bias, key, value):
        if (self.micbias_input is None or len(self.micbias_configurations) >= 1024
                or any(type(word) is not int or not 0 <= word <= 65535 for word in (bias, key, value))):
            raise ValueError("native micbias requires explicit input, uint16 arguments and bounded observations")
        start = self.cpu.steps
        self._call(0x4f7bf, bias, ah=key, stack_words=(value,))
        result = {"nativeEntryWord": 0x4f7bf, "bias": bias, "key": key, "value": value,
            "returnedBoolean": self.cpu.reg["AL"], "nativeInstructions": self.cpu.steps - start,
            "originalFunctionReturned": True, "fullAssistedWrapperExecuted": False,
            "physicalMicbiasAccess": False, "audioSamplesGenerated": 0, "powerEventsGenerated": 0}
        self.micbias_configurations.append(result)
        return deepcopy(result)

    def add_advertising_filter(self, operation, ad_type, interval, pattern_length, pattern_words):
        if (self.att_startup is None or self.att_startup.initialization is None
                or len(self.advertising_filter_calls) >= 64
                or any(type(word) is not int or not 0 <= word <= 65535
                    for word in (operation, ad_type, interval, pattern_length))
                or type(pattern_words) is not tuple or not 1 <= len(pattern_words) <= 31
                or not 0 <= pattern_length <= len(pattern_words)
                or any(type(word) is not int or not 0 <= word <= 65535 for word in pattern_words)
                or self.cpu._fault is not None or self.cpu.frame_stack or self.cpu.frame_entry_words
                or self.cpu.steps + 40000 > self.cpu.max_steps):
            raise ValueError("native advertising filter requires initialized ATT and bounded owned pattern words")
        cpu, start = self.cpu, self.cpu.steps
        result = {"nativeEntryWord": 0x4f8f8, "operation": operation, "adType": ad_type,
            "interval": interval, "patternLength": pattern_length, "patternWords": pattern_words,
            "state": "allocating-native-input", "nativeInputConsumed": False,
            "nativeAllocatorEntryWord": 0x157eb, "fullSharedNativeHeap": False,
            "fullAssistedWrapperExecuted": False, "advertisingReportsGenerated": 0,
            "physicalBLEAccess": False}
        self.advertising_filter_calls.append(result)
        self._call(0x157eb, len(pattern_words), ah=0, stack_words=(0, 0))
        logical = cpu.reg["AL"]
        result["nativeLogicalPattern"] = logical
        if logical & 255 or not 0x900 <= logical < 0x1000:
            raise ValueError("native advertising pattern exceeded the isolated owned handle window")
        slot = 0xe18e + 2 * (logical >> 8)
        payload, extent = cpu.read(slot), cpu.read(slot + 1)
        result["nativePatternPayload"] = payload
        if extent != len(pattern_words) or self.live_pool_allocation_words(payload) < len(pattern_words):
            raise ValueError("native advertising pattern allocation has an unexpected extent")
        for offset, word in enumerate(pattern_words):
            cpu.write(payload + offset, word)
        result["state"] = "configuring-original-filter"
        self._call(0x4f8f8, operation, ah=ad_type, stack_words=(interval, pattern_length, logical))
        if (cpu.read(slot), cpu.read(slot + 1)) != (0, 0):
            raise ValueError("original advertising filter did not detach its owned pattern handle")
        if cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15)):
            raise ValueError("original advertising filter retained its consumed pattern bitmap")
        try:
            self.live_pool_allocation_words(payload)
        except ValueError as error:
            if "consistent live pool allocation" not in str(error):
                raise
        else:
            raise ValueError("original advertising filter did not free its consumed input allocation")
        result.update(state="returned", nativeInputConsumed=True, returnedBoolean=cpu.reg["AL"],
            nativeInstructions=cpu.steps - start, originalFunctionReturned=True,
            nativeFilterListHead=cpu.read(0xeab2))
        return deepcopy(result)

    def pump_controller(self, *, max_dispatches=64):
        """Host-selected cooperative dispatch of queued original tasks only."""
        if (type(max_dispatches) is not int or not 1 <= max_dispatches <= 256
                or len(self.startup_calls) != 6):
            raise ValueError("controller pump requires bounded dispatches and completed reference startup routines")
        start = len(self.controller_dispatches)
        tasks = ((6, 0xe89a, 0x326a2), (5, 0xe899, 0x497d6), (7, 0xe89b, 0x1d8b4))
        if self.native_le_connection and self.cpu.le_pending_store is not None:
            tasks += ((4, 0xe898, 0x36751), (4, 0xe897, 0x36751))
        if self.experimental_rfcomm_tasks:
            if len(self.protocol_startup_calls) != 2:
                raise ValueError("experimental protocol dispatch requires the original task initializers")
            tasks += ((8, 0xe89c, 0x4c967), (9, 0xe89d, 0x4d5ce))
        if self.att_startup is not None and self.att_startup.initialization is not None:
            tasks += ((12, 0xe8a0, 0x4d9d0), (12, 0xe8a1, 0x4d9d0))
        if self.sdp_startup is not None and self.sdp_startup.initialization is not None:
            tasks += ((10, 0xe89e, 0x4d60f), (11, 0xe89f, 0x4d7ee))
        for _ in range(max_dispatches):
            ready = next(((task, queue, entry) for task, queue, entry in tasks
                if self.cpu.read(queue)), None)
            if ready is None:
                return {"stop": "queues-idle", "dispatches": len(self.controller_dispatches) - start}
            if len(self.controller_dispatches) >= 4096:
                raise ValueError("native controller dispatch observation budget")
            task, queue, entry = ready
            head, steps = self.cpu.read(queue), self.cpu.steps
            self.cpu.write(0xe259, task)
            if task == 9:
                from native_rfcomm_tasks import CONTEXT_SLOT
                self._call(entry, CONTEXT_SLOT)
            else:
                self._call(entry, 0, max_steps=500000 if self.clock_random_input is not None else 20000)
            self.controller_dispatches.append({"task": task, "entryWord": entry, "queueHeadBefore": head,
                "modeledSteps": self.cpu.steps - steps, "initializationState": self.cpu.read(0xe8f6)})
        return {"stop": "dispatch-budget", "dispatches": len(self.controller_dispatches) - start}

    def registration_confirmation(self):
        """Observe, but never consume/translate, the actual native VM queue head."""
        return self._registration_from(self.primitive_confirmation())

    @staticmethod
    def _registration_from(confirmation):
        if confirmation is not None and confirmation["messageID"] == 4 and confirmation["words"][0] == 0x340:
            return confirmation
        return None

    def live_pool_allocation_words(self, pointer):
        """Read-only preflight of the declared native allocator's live blocks."""
        if type(pointer) is not int:
            raise ValueError("native payload requires an integer pool pointer")
        cpu = self.cpu
        count, descriptors, first = (cpu.read(a) for a in (0xe17b, 0xe17d, 0xe17c))
        read = cpu.read
        layout, counts = self._pool_layout, self._pool_counts
        if (not layout or count != len(layout)
                or descriptors != self._pool_descriptor_base
                or first != self._pool_base):
            boot = self.cpu.boot_prelude_input
            cold_scheduler = (self.crt_startup is not None and self.crt_startup.get("stackGuardStoreWord") == 0x100d5
                and self.cpu.frame_entry_words[:1] == [0x1a0bc] and 0x133b0 in self.cpu.instruction_words)
            if (boot is None or not (0x13158 in self.cpu.frame_entry_words or cold_scheduler)
                    or boot.adc_conversion_input is None
                    or boot.adc_conversion_input.to_report()["conversionsCompleted"] != 2
                    or len(boot.low_status_control_writes) != 3
                    or count != 17 or descriptors != 0xabe0
                    or first != descriptors + 7 * count + (count & 1)):
                raise ValueError("native pool configuration differs from the explicit reference layout")
            layout, counts, cursor = [], [], first
            for index in range(count):
                descriptor = descriptors + 7 * index
                size, blocks, end = (self.cpu.read(descriptor + n) for n in range(3))
                if (not 2 <= size <= 1024 or size % 2
                        or layout and size <= layout[-1][0]
                        or not 1 <= blocks <= 1024
                        or end != cursor + size * blocks - 1 or end >= 0xdd54):
                    raise ValueError("original boot pool descriptor layout is invalid")
                layout.append((size, cursor))
                counts.append(blocks)
                cursor = end + 1
        for index, (size, base) in enumerate(layout):
            count = counts[index]
            end = base + count * size
            if not base <= pointer < end:
                continue
            if (pointer - base) % size:
                raise ValueError("native payload is not at an allocation boundary")
            descriptor = descriptors + 7 * index
            # Preflight reads the physical allocator SRAM. Keep the normal
            # memory bus for alternate layouts and running native instructions.
            # The base reader still checks declared, initialized memory.
            physical = (descriptors == 0xabe0 and descriptor + 4 < base <= end <= 0xdd54
                        and not cpu._executing
                        and (cpu.vm_program_memory is None or not cpu.vm_program_memory.active))
            if physical:
                check = self._pool_checks.get(descriptor)
                if check is not None and pointer not in check.free and check.matches(cpu, base, size, count):
                    return size
                read = partial(NativeXAPModel.read, cpu)
            if (read(descriptor), read(descriptor + 1), read(descriptor + 2)) != (size, count, end - 1):
                raise ValueError("native pool descriptor differs from its declared layout")
            free, seen = read(descriptor + 3), set()
            while free:
                if free in seen or not base <= free < end or (free - base) % size:
                    raise ValueError("native pool free list is malformed")
                seen.add(free)
                free = read(free)
            if pointer in seen or read(descriptor + 4) != count - len(seen):
                raise ValueError("native payload is not a consistent live pool allocation")
            # Keep one plan per physical descriptor. Only ordinary SRAM can
            # use a bulk read. An alias or a changed mapping forces a walk.
            if (physical and cpu._alias_words.keys().isdisjoint(seen)
                    and cpu._alias_words.keys().isdisjoint(range(descriptor, descriptor + 5))):
                self._pool_checks[descriptor] = _PoolCheck(cpu, descriptor, base, seen)
            return size
        raise ValueError("native payload is outside the declared pool allocations")

    def primitive_confirmation(self):
        """Bounded producer-backed observations, not arbitrary primitive support."""
        if len(self.startup_calls) != 6:
            return None
        head = self.cpu.read(0xe8af)
        if not head:
            return None
        message_id, payload = self.cpu.read(head + 1), self.cpu.read(head + 2)
        kind = self.cpu.read(payload)
        producer, count = 0x32642, 4
        if self.baseband_startup is not None and message_id == 4 and kind in (0xe59, 0xe45, 0xe1c, 0xe58):
            from native_inquiry_power import confirmation
            inquiry_confirmation = confirmation(self, payload, command=kind ^ 0x200)
            producer, count = 0x60bca, 3
        elif self.baseband_startup is not None and message_id == 4 and kind == 0xe14:
            from native_local_name import confirmation
            local_name_confirmation = confirmation(self, payload)
            producer, count = 0x370b7, 11
        elif self.baseband_startup is not None and message_id == 4 and kind == 0x2c0:
            from native_sync_register import confirmation
            sync_register_confirmation = confirmation(self, payload)
            producer, count = 0x36d48, 3
        elif self.eir_startup is not None and message_id == 4 and kind == 0xe52:
            eir_confirmation = self.eir_startup.confirmation(payload)
            producer, count = 0x60bca, 3
        elif self.sdp_startup is not None and message_id == 7 and kind == 0x840:
            sdp_confirmation = self.sdp_startup.confirmation(payload)
            producer, count = 0x6b32d, 6
        elif self.experimental_rfcomm_tasks and message_id == 6 and kind == 0x680:
            producer, count = 0x68d2e, 2
        elif self.native_version_messages and message_id == 4 and kind == 0x1201:
            # Original generic HCI-to-DM producer stores the computed type at
            # 0x60bca; unlike the SDK version fields, no reply data is supplied.
            producer, count = 0x60bca, 8
        elif (self.baseband_startup is not None and self.vm_messages is not None
                and message_id == 4 and kind == 0x1209):
            requests = [row for row in self.requests if row["words"] == (0x1009, 2)]
            stores = [row for row in self.cpu.bd_addr_producers if row["nativePayload"] == payload]
            used_steps = {row.get("nativeProducerStore", {}).get("nativeStep")
                for row in self.vm_messages.transfers if row.get("primitiveType") == 0x1209}
            lifetime = self.cpu.pool_lifetimes.get(payload, {})
            if (len(requests) != 1 or len(stores) != 1 or stores[0]["nativeStep"] in used_steps
                    or stores[0]["nativeStep"] <= requests[0]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) != 8
                    or lifetime.get("allocatedStep") != stores[0]["nativeAllocationStep"]
                    or lifetime.get("freedStep") is not None
                    or tuple(self.cpu.read(payload + n) for n in range(3)) != (0x1209, 0x10, 0)):
                raise ValueError("native BD_ADDR reply lacks its original request and live producer generation")
            producer, count = 0x60bca, 7
            bd_addr_store = stores[0]
        elif self.clock_random_input is not None and message_id == 4 and kind == 0x341:
            producer = 0x32fcc if 0x32fcc in self.cpu.instruction_words else 0x33225
            count = 4
        elif self.security_heap is not None and message_id == 4 and kind == 0x3c0:
            ingress = self.security_heap.ingress
            stores = self.cpu.security_producers
            matching = [index for index, store in enumerate(stores) if store["nativePayload"] == payload]
            index = matching[-1] if matching else None
            used_steps = {row.get("nativeProducerStore", {}).get("nativeStep")
                for row in self.vm_messages.transfers if row.get("primitiveType") == 0x3c0}
            if (index is None or index >= len(ingress) or ingress[index]["state"] != "queued"
                    or not ingress[index]["sourceReleased"] or stores[index]["nativeStep"] in used_steps
                    or stores[index]["nativeStep"] <= ingress[index]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) != 32):
                raise ValueError("native security reply lacks its current owned allocation/producer provenance")
            producer, count = 0x34d5c, 27
            security_store = stores[index]
        elif self.native_link_policy and message_id == 4 and kind == 0xa0f:
            stores = self.cpu.link_policy_producers
            if (len(self.requests) != 5 or self.requests[-1]["words"][0] != 0x306
                    or len(stores) != 1 or stores[0]["nativePayload"] != payload
                    or stores[0]["nativeStep"] <= self.requests[-1]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) != 4):
                raise ValueError("native link-policy reply lacks its current owned allocation/producer provenance")
            producer, count = 0x60bca, 3
        elif self.att_startup is not None and message_id == 4 and kind == 0xe05:
            life = self.cpu.pool_lifetimes.get(payload, {})
            stores = self.cpu.event_filter_producers
            epoch = life.get("allocatedStep")
            index = next((i for i, row in enumerate(stores) if row["nativePayload"] == payload
                          and row.get("nativeAllocationStep") == epoch), None)
            requests = [row for row in self.requests if row["words"][0] == 0xc05]
            transfers = [row for row in self.vm_messages.transfers if row.get("primitiveType") == kind]
            if (epoch is None or index is None or index != len(transfers) or index >= len(requests)
                    or len(requests[index]["words"]) < 3
                    or requests[index]["words"][1] != len(requests[index]["words"])
                    or not (requests[index]["nativeStepsAfterSend"] < epoch <= stores[index]["nativeStep"])
                    or life.get("freedStep") is not None or self.live_pool_allocation_words(payload) != 4
                    or self.cpu.read(payload + 1) != 0x10 or self.cpu.read(payload + 2) > 0xff):
                raise ValueError("event-filter confirmation lacks its original request or live allocation")
            producer, count, scan_enable_store = 0x60bca, 3, stores[index]
        elif self.att_startup is not None and message_id == 4 and kind in (0xe1a, 0xe24):
            stores = self.cpu.scan_enable_producers if kind == 0xe1a else self.cpu.class_of_device_producers
            request_type, request_count = (0x312, 3) if kind == 0xe1a else (0xc24, 4)
            requests = [row for row in self.requests
                if len(row["words"]) == request_count and row["words"][0] == request_type]
            matching = [index for index, store in enumerate(stores) if store["nativePayload"] == payload]
            used_steps = {row.get("nativeProducerStore", {}).get("nativeStep")
                for row in self.vm_messages.transfers if row.get("primitiveType") == kind}
            index = matching[-1] if matching else None
            if (index is None or index >= len(requests) or stores[index]["nativeStep"] in used_steps
                    or stores[index]["nativeStep"] < requests[index]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) < 3):
                raise ValueError("native controller configuration reply lacks current allocation/producer provenance")
            producer, count = 0x60bac, 3
            scan_enable_store = stores[index]
        elif self.att_startup is not None and message_id == 4 and kind == 0x3d5:
            stores = self.cpu.sm_register_producers
            requests = [row for row in self.requests if len(row["words"]) == 7 and row["words"][0] == 0x381]
            matching = [index for index, store in enumerate(stores) if store["nativePayload"] == payload]
            used_steps = {row.get("nativeProducerStore", {}).get("nativeStep")
                for row in self.vm_messages.transfers if row.get("primitiveType") == 0x3d5}
            index = matching[-1] if matching else None
            if (index is None or index >= len(requests) or stores[index]["nativeStep"] in used_steps
                    or stores[index]["nativeStep"] < requests[index]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) < 7):
                raise ValueError("native SM registration reply lacks current allocation/producer provenance")
            source = requests[index]["words"]
            pointer, seen, service = self.cpu.read(0xeb3a), set(), None
            while pointer:
                if pointer in seen or len(seen) >= 64 or self.live_pool_allocation_words(pointer) < 9:
                    raise ValueError("native SM service list lacks bounded live allocation ownership")
                seen.add(pointer)
                fields = tuple(self.cpu.read(pointer + n) for n in range(9))
                if fields[4] == 1 and (fields[1] & 0xbfff, fields[2]) == (source[3] & 0xbfff, source[4]):
                    if service is not None:
                        raise ValueError("native SM registration has ambiguous general service ownership")
                    service = {"nativePayload": pointer, "words": fields,
                        "allocationWords": self.live_pool_allocation_words(pointer)}
                pointer = fields[0]
            reply = tuple(self.cpu.read(payload + n) for n in range(7))
            if (service is None or reply[2:6] != (source[2], source[3], service["words"][2], source[5])
                    or reply[6] != service["words"][3] or service["words"][5] != source[5]):
                raise ValueError("native SM reply fields differ from its original request/service record")
            producer, count = 0x50dcd, 7
            sm_register_store = stores[index]
        elif self.att_startup is not None and message_id == 6 and kind == 0x681:
            stores = self.cpu.rfcomm_server_producers
            requests = [row for row in self.rfcomm_requests if len(row["words"]) == 5 and row["words"][0] == 0x601]
            matching = [index for index, store in enumerate(stores) if store["nativePayload"] == payload]
            used_steps = {row.get("nativeProducerStore", {}).get("nativeStep")
                for row in self.vm_messages.transfers if row.get("primitiveType") == 0x681}
            index = matching[-1] if matching else None
            if (index is None or index >= len(requests) or stores[index]["nativeStep"] in used_steps
                    or stores[index]["nativeStep"] < requests[index]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) < 5):
                raise ValueError("native RFCOMM server reply lacks current allocation/producer provenance")
            producer, count = 0x68d15, 5
            rfcomm_server_store = stores[index]
        elif self.att_database is not None and message_id == 0x12 and kind == 0x982:
            database_confirmation = self.att_database.confirmation(payload)
            producer, count = 0x6cc1c, 3
        elif self.att_startup is not None and message_id == 0x12 and kind == 0x980:
            stores = self.cpu.att_producers
            if (len(self.att_startup.requests) != 1 or len(stores) != 1
                    or stores[0]["nativePayload"] != payload
                    or stores[0]["nativeStep"] < self.att_startup.requests[0]["nativeStepsAfterSend"]
                    or self.live_pool_allocation_words(payload) < 3):
                raise ValueError("native ATT reply lacks its current live allocation/producer provenance")
            producer, count = 0x6cc3e, 3
        elif self.native_le_connection and message_id == 4 and kind in (0x347, 0x35d):
            from native_le_connection import link_indication
            indication = link_indication(self, payload, kind)
            producer, count = indication["storeWord"], len(indication["words"])
        elif message_id != 4 or kind != 0x340:
            raise ValueError(f"native VM ingress message {message_id:#x}, primitive {kind:#06x} "
                "is outside the bounded startup confirmation adapter")
        result = {"queueHead": head, "messageID": message_id, "nativePayload": payload,
            "words": tuple(self.cpu.read(payload + offset) for offset in range(count)),
            "nativeConfirmationProducerExecuted": producer in self.cpu.instruction_words,
            "transferredToVM": False}
        if kind in (0x347, 0x35d):
            result["nativeProducerStore"] = deepcopy(indication)
        elif kind in (0xe59, 0xe45, 0xe1c, 0xe58):
            result.update(inquiry_confirmation)
        elif kind == 0xe14:
            result.update(local_name_confirmation)
        elif kind == 0x2c0:
            result.update(sync_register_confirmation)
        elif kind == 0xe52:
            result.update(eir_confirmation)
        elif kind == 0x3c0:
            result["nativeProducerStore"] = deepcopy(security_store)
        elif kind == 0x1209:
            result["nativeProducerStore"] = deepcopy(bd_addr_store)
        elif kind == 0x840:
            result.update(sdp_confirmation)
        elif kind == 0xa0f:
            result["nativeProducerStore"] = deepcopy(self.cpu.link_policy_producers[0])
        elif kind == 0x982:
            result.update(database_confirmation)
        elif kind == 0x980:
            result["nativeProducerStore"] = deepcopy(self.cpu.att_producers[0])
        elif kind == 0x681:
            result["nativeProducerStore"] = deepcopy(rfcomm_server_store)
        elif kind in (0xe05, 0xe1a, 0xe24):
            result["nativeProducerStore"] = deepcopy(scan_enable_store)
        elif kind == 0x3d5:
            result.update(nativeProducerStore=deepcopy(sm_register_store), nativeServiceRecord=deepcopy(service))
        return result

    def send_dm(self, logical_pointer, words):
        return self._send_primitive(0x4f467, 0xe89a, self.requests, logical_pointer, words)

    def send_rfcomm(self, logical_pointer, words):
        if self.vm_messages is None:
            raise ValueError("native RFCOMM send requires the explicit VM-message reference profile")
        return self._send_primitive(0x4f349, 0xe89d, self.rfcomm_requests, logical_pointer, words)

    def _validate_primitive_source(self, logical_pointer, words):
        if self.cpu._fault is not None or self.cpu.frame_stack or self.cpu.frame_entry_words:
            raise ValueError("native send requires a clean returned CPU before staging its source")
        if type(logical_pointer) is not int or not 0x101 <= logical_pointer < 0x500:
            raise ValueError("native send requires a logical VM stack payload")
        if (type(words) is not tuple or not 1 <= len(words) < 20 or logical_pointer + len(words) > 0x500
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)):
            raise ValueError("native send requires bounded immutable uint16 words in the logical stack")
        native = 0x9000 + logical_pointer - 0x100
        if any(not self.cpu._is_ram(address) or address in self.cpu._alias_words
                for address in range(native - 1, native + len(words))):
            raise ValueError("native primitive source requires a complete writable unaliased stack span")
        return native

    def _send_primitive(self, entry, queue, observations, logical_pointer, words):
        native = self._validate_primitive_source(logical_pointer, words)
        if len(observations) >= 256:
            raise ValueError("native request observation budget")
        self.cpu.write(native - 1, len(words))
        for offset, word in enumerate(words):
            self.cpu.write(native + offset, word)
        start = self.cpu.steps
        self._call(entry, logical_pointer)
        # The original class2 dispatcher defines the void return as AH:AL=0.
        # Execute that ABI projection, not its unrelated outer-frame epilogue.
        self.cpu.pc = 0x31bbb
        self.cpu.step()
        self.cpu.step()
        if self.cpu.pc != 0x31bbd:
            raise ValueError("original void ABI projection changed")
        self.cpu.pc = RETURN_FIXTURE
        observations.append({"logicalPointer": logical_pointer, "words": words,
            "nativeStepsAfterSend": self.cpu.steps,
            "nativeInstructions": self.cpu.steps - start, "nativeQueueHead": self.cpu.read(queue),
            "voidABIRegisters": {"AH": self.cpu.reg["AH"], "AL": self.cpu.reg["AL"]}})
        return deepcopy(observations[-1])

    def snapshot(self):
        try:
            confirmation, observation_error = self.primitive_confirmation(), None
        except ValueError as error:
            # Preserve diagnostics at unsupported ingress instead of losing the
            # guest's terminal boundary while constructing its report.
            confirmation, observation_error = None, str(error)
        return deepcopy({"kind": "ORIGINAL_NATIVE_DM_QUEUE_RUNTIME", "requests": self.requests,
            "rfcommRequests": self.rfcomm_requests,
            "rfcommQueueHead": self.cpu.read(0xe89d) if self.vm_messages is not None else None,
            "nativeQueueHead": self.cpu.read(0xe89a), "nativeQueueCount": self.cpu.read(0xe27d),
            "nativeInitializationState": self.cpu.read(0xe8f6), "cpu": self.cpu.snapshot(),
            "coldPoolAndQueueFixture": not self.native_buffer_startup,
            "coldQueueFixture": True, "schedulerContextRegisterFixture": {"word": 0xffe7, "value": 0xefe0},
            "queueSerialFixtureStartsAt": 1, "nativeDebugSinkFixture": "disabled",
            "streamFlagsFixtureStartsAt": 0, "dmSchedulerCurrentTaskFixture": self.cpu.read(0xe259),
            "dmSchedulerInitialTaskFixture": 6,
            "scoConnectionListFixture": "empty", "initialSCOStreamModeFixture": 0,
            "romDefaultsOnlyBoardPolicy": self.rom_defaults_only,
            "onchipHCIClientPSOverride": self.onchip_hci_client,
            "referenceStartupCalls": self.startup_calls,
            "experimentalRFCOMMTasks": self.experimental_rfcomm_tasks,
            "nativeVersionMessages": self.native_version_messages,
            "nativeLinkPolicy": self.native_link_policy,
            "nativeSecurityHeap": None if self.security_heap is None else self.security_heap.snapshot(),
            "securityStartupCalls": self.security_startup_calls,
            "filesystemStartupCalls": self.filesystem_startup_calls,
            "filesystemMounts": self.filesystem_mounts,
            "chargerConfigurations": self.charger_configurations,
            "chargerStartupCalls": self.charger_startup_calls,
            "psuStartupCalls": self.psu_startup_calls,
            "psuConfigurations": self.psu_configurations,
            "persistentReads": self.ps_reads,
            "otaPmallocInput": None if self.ota_pmalloc_input is None else self.ota_pmalloc_input.to_report(),
            "vmProgramOverlay": None if self.vm_program_overlay is None else self.vm_program_overlay.to_report(),
            "driverSelections": self.driver_selections,
            "uartStartupCalls": self.uart_startup_calls,
            "originalBufferStartupProfile": self.native_buffer_startup,
            "nativeCallStackWordRange": ([0x8400, 0x8c00] if self.mmu_page_input is not None else [0x6800, 0x7000]),
            "allocatorStartupCalls": self.allocator_startup_calls,
            "bufferDirectoryStartupCalls": self.buffer_directory_startup_calls,
            "staticBufferStartupCalls": self.static_buffer_startup_calls,
            "referenceStreamSetupCalls": self.reference_stream_setup_calls,
            "referenceAudioSourceHandles": sorted(self._reference_audio_live),
            "referenceAudioSinkHandles": sorted(self._reference_audio_sinks),
            "audioControlInput": None if self.audio_control_input is None else self.audio_control_input.to_report(),
            "dspControlInput": None if self.dsp_control_input is None else self.dsp_control_input.to_report(),
            "powerQueries": self.power_queries,
            "resetCauseQueries": self.reset_queries,
            "bootPowerLatch": self.power_source_startup,
            "bootPowerQueries": self.power_source_queries,
            "micbiasConfigurations": self.micbias_configurations,
            "nativeATTStartup": None if self.att_startup is None else self.att_startup.snapshot(),
            "nativeADCRequests": None if self.adc_requests is None else self.adc_requests.snapshot(),
            "nativeSDPStartup": None if self.sdp_startup is None else self.sdp_startup.snapshot(),
            "nativeEIRStartup": None if self.eir_startup is None else self.eir_startup.snapshot(),
            "nativeBasebandStartup": None if self.baseband_startup is None else self.baseband_startup.snapshot(),
            "nativeATTDatabase": None if self.att_database is None else self.att_database.snapshot(),
            "nativeIRQConfiguration": {"enabled": self.native_irq_configuration,
                "initialization": self.irq_configuration_initialization, "calls": self.irq_configuration_calls,
                "interruptsGenerated": 0, "completeBoot": False},
            "nativeRetentionInput": None if self.retention_input is None else self.retention_input.to_report(),
            "retainedClockInitialization": deepcopy(self.retained_clock_initialization),
            "nativeAdvertisingFilterCalls": self.advertising_filter_calls,
            "referenceCRTDataInitialization": self.crt_startup,
            "referenceBSSDataPolicy": None if self.clock_random_input is None else {
                "sourceWords": [0x100c4, 0x100cc], "originalZeroPropagationRange": [0xdd54, 0xefe0],
                "appliedRangeAfterInitializedData": [0xdd9b, 0xefe0], "declaredRAMOnly": True,
                "explicitBoardInputsTakePrecedence": True, "nativeBSSClearInstructionsExecuted": False,
                "kind": "PINNED_CRT_SOURCE_DERIVED_BSS_INPUTS_NOT_HARDWARE_RESET"},
            "nativeClockRandomInput": None if self.clock_random_input is None else self.clock_random_input.to_report(self.cpu.steps),
            "guestClockDiagnostic": self.guest_clock_diagnostic_report(),
            "vmImageDiagnostic": None if self.vm_image_diagnostic is None else self.vm_image_diagnostic.report(),
            "referenceDSPHostReadyLoadSucceeded": self.reference_dsp_host_ready_success,
            "referenceDSPSendMessages": self.reference_dsp_send_messages,
            "referenceDSPHostSelectedACK": self.reference_dsp_host_selected_ack,
            "referenceDSPPeerACKs": self.reference_dsp_peer_acks,
            "referenceDSPStreamPortsInitialized": self.reference_dsp_stream_ports_initialized,
            "referenceDSPStreamSinks": self.reference_dsp_stream_sinks,
            "referenceStreamConnectionInitialized": self.reference_stream_connection_initialized,
            "protocolStartupCalls": self.protocol_startup_calls,
            "controllerDispatches": self.controller_dispatches,
            "nativeRegistrationConfirmation": self._registration_from(confirmation),
            "nativePrimitiveConfirmation": confirmation,
            "nativeVMIngressObservationError": observation_error,
            "nativeVMMessages": None if self.vm_messages is None else self.vm_messages.snapshot(),
            "initialPoolContentsFixture": ("original 14975 initializer with explicit memset ABI contract"
                if self.native_buffer_startup else "zeroed storage plus free-list links"
                if self.rom_defaults_only else "free-list links only; remaining words unknown"),
            "nativeResetExecuted": False, "physicalPoolLayoutVerified": False,
            "completeBoot": False, "peripheralReady": False, "controllerCompletionsInvented": 0})
