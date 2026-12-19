"""Opt-in reference native VM-message ABI, not full VM or hardware execution.

The original queue, MessageWait and handle mapping execute. The native memcpy
library ABI and three register-storage inputs remain explicit model contracts.
No response body is created by this adapter. The time-zero profile is bounded.
"""
from copy import deepcopy

from native_controller_runtime import _ControllerCPU
from native_inquiry_power import QUERY_CONTRACTS, TRACE_STAGES, trace_log, provenance_stem
from native_xap_execution import ConstantAlias, NativeExecutionError


INQUIRY_HANDLER_BY_PC = {handler: command for command, (_, _, handler) in QUERY_CONTRACTS.items()}
MAX_LOCAL_NAME_PRODUCERS = 16  # Includes the original pre-BD_ADDR startup reply.
# Only these original instruction sites can append inquiry trace rows during step().
INQUIRY_TRACE_PCS = frozenset((0x1d7a8, 0x60bca, 0x323bd, 0x2b1a4, 0x4f46d)) | frozenset(
    INQUIRY_HANDLER_BY_PC)


def memory_inputs():
    ram = {0xe2cb: 0, 0xe2ca: 0, 0xe188: 0, 0xe189: 0, 0xe18d: 0x9400,
        0xe9a4: 0, 0xe9a5: 0, 0xe9a6: 0, 0xe8ae: 0, 0xe89d: 0}
    ram.update({address: 0 for address in range(0xe171, 0xe177)})
    ram.update({address: 0 for address in range(0xe20e, 0xe212)})
    ram.update({0xe18e + 2 * page + offset: 0 for page in range(9, 64) for offset in (0, 1)})
    # Type0 is direct writable RAM, not ROM/type1 or special-object/type2.
    for page in range(1, 9):
        base = 0x9000 + (page - 1) * 256
        ram.update({0xe18e + 2 * page: base, 0xe18f + 2 * page: 0x100})
    return ram, ((0x9400, 0x9800),), (ConstantAlias(0x4309, 0x0309, 4,
        "Pinned native VM memory-access callback table; explicit constant-window convention"),)


class NativeVMCPU(_ControllerCPU):
    # These observers can read additional words or change ATT device state
    # even if the decoded instruction itself only writes ordinary memory.
    _ATT_DATABASE_STORES = frozenset((0x71ceb, 0x71cee, 0x71cf2, 0x6cc1c, 0x6cc20))
    _EXTRA_RETURNS = {0x15966: (0x15949, 9), 0x2e8f3: (0x2e8a7, 22),
                      0x1581a: (0x157ec, 8), 0x1a767: (0x1a74f, 4),
                      0x2acfd: (0x2acc3, 8), 0x30a36: (0x309f2, 5), 0x57011: (0x56fd2, 7)}
    _DEVICE_SITES = (_ControllerCPU._DEVICE_SITES | _ATT_DATABASE_STORES | INQUIRY_TRACE_PCS
                     | frozenset(_EXTRA_RETURNS) | {
                         0x100f7,  # memcpy
                         0x19f6e, 0x1478e, 0x1486f,  # pool lifetimes
                         0x57d25, 0x325fa, 0x1d996,  # LE indications
                         0x6b32d, 0x6a8db, 0x34d5c, 0x6cc48, 0x68d1f, 0x50dcd,
                         0x370b7, 0x4e295, 0x36d48, 0x36d4c,  # producer logs
                     })

    def __init__(self, *args, clock_random_input=None, security_heap_contract=False,
                 att_startup_contract=False, adc_request_contract=False, pool_lifetime_contract=False,
                 baseband_startup_contract=False, le_connection_contract=False, **options):
        if clock_random_input is not None:
            from native_clock_input import NativeClockRandomInput
            if type(clock_random_input) is not NativeClockRandomInput:
                raise ValueError("native CPU requires validated clock/random input")
        self.clock_random_input = clock_random_input
        if type(security_heap_contract) is not bool or (security_heap_contract and clock_random_input is None):
            raise ValueError("security producer observation requires the explicit native clock profile")
        self.security_heap_contract, self.security_producers = security_heap_contract, []
        if type(att_startup_contract) is not bool or att_startup_contract and clock_random_input is None:
            raise ValueError("ATT producer observation requires the explicit native clock profile")
        self.att_startup_contract, self.att_producers = att_startup_contract, []
        if (type(baseband_startup_contract) is not bool or baseband_startup_contract and
                (not att_startup_contract or options.get("native_irq_configuration") is not True)):
            raise ValueError("baseband producer observation requires explicit ATT and native IRQ configuration")
        self.baseband_startup_contract = baseband_startup_contract
        if type(le_connection_contract) is not bool or le_connection_contract and not (
                baseband_startup_contract and pool_lifetime_contract):
            raise ValueError("LE indication observation requires baseband and pool lifetime tracking")
        self.le_connection_contract, self.le_indications = le_connection_contract, {}
        self.le_pending_store = None
        self.inquiry_power_producers = []
        self.inquiry_power_requests = []
        self.inquiry_power_clones, self.inquiry_power_completions = [], []
        self.inquiry_power_lowerings = []
        self.inquiry_power_ingress = []
        self.local_name_producers = []
        self.extended_name_trace = False
        self.eir_producers = []
        self.bd_addr_producers = []
        self.sync_register_ingress, self.sync_register_lowerings = [], []
        self.sync_register_producers, self.sync_register_completions = [], []
        for stage in TRACE_STAGES:
            setattr(self, "inquiry_mode_" + stage, [])
            setattr(self, "inquiry_scan_activity_" + stage, [])
            setattr(self, "inquiry_scan_type_" + stage, [])
        if type(adc_request_contract) is not bool or adc_request_contract and not att_startup_contract:
            raise ValueError("ADC request frame tracking requires the explicit ATT startup profile")
        self.adc_request_contract = adc_request_contract
        if type(pool_lifetime_contract) is not bool or pool_lifetime_contract and not att_startup_contract:
            raise ValueError("pool lifetime observation requires the explicit ATT/reference profile")
        self.pool_lifetime_contract = pool_lifetime_contract
        self.pool_lifetimes, self._pool_lifetime_undo = {}, None
        self.sdp_producers, self.sdp_retentions = [], []
        self.rfcomm_server_producers = []
        self.scan_enable_producers = []
        self.class_of_device_producers = []
        self.event_filter_producers = []
        self.sm_register_producers = []
        self.mmu_latch, self.manual_epilogues = 0, []
        super().__init__(*args, **options)

    @property
    def local_name_trace_limit(self):
        return 64 if self.extended_name_trace else MAX_LOCAL_NAME_PRODUCERS

    def read(self, address):
        if (self.vm_program_memory is not None
                and self.vm_program_memory.handles(self.pc, address,
                    self._is_ram(address) or address in self._alias_words)):
            return self.vm_program_memory.read(address)
        if address in (0x0f, 0x10):
            if self.clock_random_input is not None:
                counter = self.clock_random_input.raw_counter(self.steps)
                return counter >> 16 if address == 0x0f else counter & 65535
            return 0  # Explicit frozen raw-counter input; no frequency/IRQ claim.
        if address == 0xf810 and self.clock_random_input is not None:
            if not self._executing or self.pc not in (0x2e882, 0x2e854):
                raise ValueError("entropy input is restricted to the original bit-sampling instructions")
            return self.clock_random_input.sample_bit()
        if address == 0xfcd1:
            return self.mmu_latch
        if address == 0xfff3:
            if address not in self.scratch:
                raise NativeExecutionError("uninitialized-scratch-fixture", address)
            return self.scratch[address]
        return super().read(address)

    def write(self, address, value):
        if (self.vm_program_memory is not None
                and self.vm_program_memory.handles(self.pc, address,
                    self._is_ram(address) or address in self._alias_words)):
            self.vm_program_memory.write(address, value)
            return
        if address in (0xfcd1, 0xfff3):
            if self._fault is not None or type(value) is not int:
                raise ValueError("invalid or terminal native VM register-storage write")
            if address == 0xfcd1:
                self.mmu_latch = value & 65535
            else:
                self.scratch[address] = value & 65535
            return
        if self.pool_lifetime_contract and self._executing and self.pc in (0x19f6e, 0x1486f):
            lifetime = self.pool_lifetimes.get(value, {})
            if (lifetime.get("allocatedStep") is not None
                    and lifetime.get("freedStep") is not None and self.pc == 0x19f6e):
                raise NativeExecutionError("enqueue-freed-native-node", value)
            if (lifetime.get("allocatedStep") is not None
                    and lifetime.get("freedStep") is not None and self.pc == 0x1486f):
                raise NativeExecutionError("double-free-native-pool", value)
        if self.baseband_startup_contract and self._executing and self.pc == 0x1d7a8:
            command = self.read(address - 1)
            if command in QUERY_CONTRACTS:
                log = trace_log(self, command, "lowerings")
                lifetime = self.pool_lifetimes.get(address - 1, {})
                if (value != 0 or len(log) >= 64 or lifetime.get("allocatedStep") is None
                        or lifetime.get("freedStep") is not None):
                    raise ValueError("native inquiry lowering requires its live original DM allocation")
                log.append({"storeWord": self.pc, "nativePayload": address - 1,
                    "nativeStep": self.steps, "nativeAllocationStep": lifetime["allocatedStep"],
                    "words": tuple(self.read(address - 1 + n)
                        for n in range(2 + len(QUERY_CONTRACTS[command][1])))})
        result = super().write(address, value)
        if (self.baseband_startup_contract and self._executing and self.pc == 0x4e295
                and self.read(address - 1) == 0x280):
            payload = address - 1
            lifetime = self.pool_lifetimes.get(payload, {})
            if (value != 0x10
                    or len(self.sync_register_lowerings) >= 16
                    or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
                raise ValueError("original sync-register phandle rewrite lacks its live request")
            self.sync_register_lowerings.append({"storeWord": self.pc, "nativePayload": payload,
                "nativeStep": self.steps, "nativeAllocationStep": lifetime["allocatedStep"],
                "words": tuple(self.read(payload + n) for n in range(6))})
        if (self.baseband_startup_contract and self._executing
                and self.att_database_view is not None
                and self.pc in self._ATT_DATABASE_STORES):
            self.att_database_view.observe_write(self, address, value)
        if self.pool_lifetime_contract and self._executing and self.pc in (0x1478e, 0x1486f):
            payload = self.read(0xfff9) if self.pc == 0x1478e else value
            if type(payload) is not int or not 0 < payload < 0xf000 or self._pool_lifetime_undo is None:
                raise ValueError("native pool lifetime observation requires an original ordinary pool transition")
            if payload not in self.pool_lifetimes and len(self.pool_lifetimes) >= 8192:
                raise ValueError("native pool lifetime observation budget exceeded")
            if payload not in self._pool_lifetime_undo:
                self._pool_lifetime_undo[payload] = deepcopy(self.pool_lifetimes.get(payload))
            previous = self.pool_lifetimes.get(payload, {})
            self.pool_lifetimes[payload] = ({"allocatedStep": self.steps, "freedStep": None,
                "allocationStoreWord": self.pc, "poolDescriptorWord": address - 3}
                if self.pc == 0x1478e else {**previous, "freedStep": self.steps, "freeStoreWord": self.pc})
        if self.le_connection_contract and self._executing and self.pc == 0x57d25 and address == 0xeabd and value:
            life = self.pool_lifetimes.get(value, {})
            if (self.le_pending_store is not None or life.get("allocatedStep") is None
                    or life.get("freedStep") is not None or 0x465a6 not in self.frame_entry_words):
                raise ValueError("unexpected pending LE advertising allocation")
            self.le_pending_store = (value, life["allocatedStep"])
        if self.le_connection_contract and self._executing and (
                (self.pc == 0x325fa and value == 0x347) or (self.pc == 0x1d996 and value == 0x35d)):
            acl = self.read(0xe8eb)
            expected_frames = [0x33e26, 0x3299e, 0x325ef] if value == 0x347 else [0x1d986]
            if (value in self.le_indications or self.frame_entry_words[-len(expected_frames):] != expected_frames
                    or not self.pool_lifetimes.get(acl) or not self.pool_lifetimes.get(address)):
                raise ValueError("unexpected LE indication producer or allocation")
            self.le_indications = {**self.le_indications, value: {"storeWord": self.pc, "nativePayload": address, "nativeStep": self.steps,
                "nativeAllocationStep": self.pool_lifetimes[address]["allocatedStep"], "acl": acl,
                "aclAllocationStep": self.pool_lifetimes[acl]["allocatedStep"]}}
        if self.pool_lifetime_contract and self._executing and self.pc == 0x6b32d:
            if value != 0x840 or len(self.sdp_producers) >= 64:
                raise ValueError("native SDP confirmation exceeded its original producer contract")
            self.sdp_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        if self.pool_lifetime_contract and self._executing and self.pc == 0x6a8db:
            if len(self.sdp_retentions) >= 64:
                raise ValueError("native SDP retention observation budget exceeded")
            self.sdp_retentions.append({"storeWord": self.pc, "nativeRecordNode": address - 11,
                "nativeHandle": value, "nativeStep": self.steps})
        if self.security_heap_contract and self._executing and self.pc == 0x34d5c:
            if value != 0x3c0 or len(self.security_producers) >= 16:
                raise ValueError("native security producer observation exceeded its bounded original header store")
            self.security_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        if self.att_startup_contract and self._executing and self.pc == 0x6cc48:
            if value != 0x980 or len(self.att_producers) >= 16:
                raise ValueError("native ATT producer observation exceeded its original header-store contract")
            self.att_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        if self.att_startup_contract and self._executing and self.pc == 0x68d1f:
            if value != 0x681 or len(self.rfcomm_server_producers) >= 16:
                raise ValueError("native RFCOMM server producer exceeded its original header-store contract")
            self.rfcomm_server_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        if self.att_startup_contract and self._executing and self.pc == 0x60bca and value in (0xe05, 0xe1a, 0xe24):
            stores = {0xe05: self.event_filter_producers, 0xe1a: self.scan_enable_producers,
                      0xe24: self.class_of_device_producers}[value]
            if len(stores) >= 16:
                raise ValueError("native controller configuration producer observation budget exceeded")
            store = {"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value}
            if value in (0xe05, 0xe1a) and self.pool_lifetime_contract:
                life = self.pool_lifetimes.get(address, {})
                if life.get("allocatedStep") is None or life.get("freedStep") is not None:
                    raise ValueError("scan confirmation header lacks a live original allocation")
                store["nativeAllocationStep"] = life["allocatedStep"]
            stores.append(store)
        if (self.baseband_startup_contract and self.pool_lifetime_contract
                and self._executing and self.pc == 0x60bca and value == 0xe52):
            lifetime = self.pool_lifetimes.get(address)
            if (len(self.eir_producers) >= 16 or lifetime is None
                    or lifetime.get("allocatedStep") is None
                    or lifetime.get("freedStep") is not None):
                raise ValueError("native EIR confirmation lacks a live original producer allocation")
            self.eir_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value,
                "nativeAllocationStep": lifetime["allocatedStep"]})
        if self.att_startup_contract and self._executing and self.pc == 0x50dcd:
            if value != 0x3d5 or len(self.sm_register_producers) >= 16:
                raise ValueError("native SM registration producer observation exceeded its original header-store contract")
            self.sm_register_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value})
        if (self.baseband_startup_contract and self._executing and self.pc == 0x60bca
                and value ^ 0x200 in QUERY_CONTRACTS):
            log = trace_log(self, value ^ 0x200, "producers")
            lifetime = self.pool_lifetimes.get(address)
            if (len(log) >= 64 or lifetime is None
                    or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
                raise ValueError("native inquiry-power producer requires a bounded live original allocation")
            log.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value,
                "nativeAllocationStep": lifetime["allocatedStep"]})
        if (self.baseband_startup_contract and self.pool_lifetime_contract
                and self._executing and self.pc == 0x60bca and value == 0x1209):
            lifetime = self.pool_lifetimes.get(address)
            if (len(self.bd_addr_producers) >= 16 or lifetime is None
                    or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
                raise ValueError("native BD_ADDR producer lacks a live original allocation")
            self.bd_addr_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value,
                "nativeAllocationStep": lifetime["allocatedStep"]})
        if self.baseband_startup_contract and self._executing and self.pc == 0x370b7:
            lifetime = self.pool_lifetimes.get(address, {})
            if len(self.local_name_producers) >= self.local_name_trace_limit:
                raise ValueError("local-name producer trace budget exhausted")
            if (value != 0xe14
                    or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
                raise ValueError("original local-name header store lacks a live outer allocation")
            self.local_name_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value,
                "nativeAllocationStep": lifetime["allocatedStep"]})
        if self.baseband_startup_contract and self._executing and self.pc == 0x36d48:
            lifetime = self.pool_lifetimes.get(address, {})
            if (value != 0x2c0 or len(self.sync_register_producers) >= 16
                    or lifetime.get("allocatedStep") is None or lifetime.get("freedStep") is not None):
                raise ValueError("original sync-register producer lacks a live reply allocation")
            self.sync_register_producers.append({"storeWord": self.pc, "nativePayload": address,
                "nativeStep": self.steps, "primitiveType": value,
                "nativeAllocationStep": lifetime["allocatedStep"]})
        if self.baseband_startup_contract and self._executing and self.pc == 0x36d4c:
            payload = address - 2
            lifetime = self.pool_lifetimes.get(payload, {})
            stores = [row for row in self.sync_register_producers
                if row["nativePayload"] == payload
                and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
            if (len(stores) != 1 or len(self.sync_register_completions) >= 16
                    or lifetime.get("freedStep") is not None):
                raise ValueError("original sync-register completion lacks its current producer")
            self.sync_register_completions.append({"storeWord": self.pc,
                "nativePayload": payload, "nativeStep": self.steps,
                "nativeAllocationStep": lifetime["allocatedStep"],
                "producerStep": stores[0]["nativeStep"],
                "words": tuple(self.read(payload + n) for n in range(3))})
        if self.baseband_startup_contract and self._executing and self.pc == 0x323bd:
            payload = address - 1
            lifetime = self.pool_lifetimes.get(payload, {})
            if self.le_connection_contract:
                kind = self.read(payload)
                store = self.le_indications.get(kind)
                if (store and store["nativePayload"] == payload and store["nativeAllocationStep"] == lifetime.get("allocatedStep")
                        and self.frame_entry_words[-2:] == [0x325ef if kind == 0x347 else 0x1d986, 0x323b8]):
                    if "completedStep" in store or lifetime.get("freedStep") is not None:
                        raise ValueError("duplicate or expired LE indication")
                    self.le_indications = {**self.le_indications, kind: {**store, "completedStep": self.steps,
                        "completedStoreWord": self.pc, "words": tuple(self.read(payload+i) for i in range(15 if kind == 0x347 else 9))}}
            for command in QUERY_CONTRACTS:
                stores = [row for row in trace_log(self, command, "producers")
                    if row["nativePayload"] == payload
                    and row["nativeAllocationStep"] == lifetime.get("allocatedStep")]
                if stores:
                    log = trace_log(self, command, "completions")
                    if len(stores) != 1 or len(log) >= 64:
                        raise ValueError("native inquiry completed-body observation exceeded its original producer contract")
                    log.append({"storeWord": self.pc, "nativePayload": payload,
                        "nativeStep": self.steps, "producerStep": stores[0]["nativeStep"],
                        "nativeAllocationStep": lifetime["allocatedStep"],
                        "words": tuple(self.read(payload + n) for n in range(3))})
        return result

    def _compiler_block_copy(self, item):
        if item.start == 0x597c2 and self.le_connection_contract:
            frame = self.reg["Y"]
            if (self.frame_entry_words[-4:] != [0x5a01b, 0x659be, 0x574e9, 0x597b2]
                    or (self.reg["AL"], self.reg["X"], self.reg["AH"]) != (8, frame + 4, frame + 13)
                    or self.read(frame + 12) != 0x0e):
                raise ValueError("LE feature copy does not match the original peripheral packet frame")
            super()._compiler_block_copy(item)
            # 597cc subtracts nine to pass the header at Y+12 and eight copied bytes.
            self.reg["AH"] = frame + 21
            self._unknown_registers.discard("AH")
            self._copy_events[-1].update(inferredAHAfter=frame + 21,
                registerEffectEvidence="peripheral feature packet call-site inference; silicon unverified")
            return
        command = (self.read(self.reg["X"]) if self.baseband_startup_contract
            and item.start == 0x2b1a4 else None)
        if command in QUERY_CONTRACTS:
            log = trace_log(self, command, "clones")
            source, destination, step = self.reg["X"], self.reg["AH"], self.steps
            source_life = self.pool_lifetimes.get(source, {})
            destination_life = self.pool_lifetimes.get(destination, {})
            copy_words = 2 if command == 0xc58 else 4
            if (len(log) >= 64 or self.reg["AL"] != copy_words
                    or any(life.get("allocatedStep") is None or life.get("freedStep") is not None
                        for life in (source_life, destination_life))):
                raise ValueError("native inquiry-power clone requires two live original allocation generations")
            words = tuple(self.read(source + n) for n in range(2 + len(QUERY_CONTRACTS[command][1])))
            result = super()._compiler_block_copy(item)
            log.append({"copyWord": item.start, "nativeStep": step,
                "sourcePayload": source, "sourceAllocationStep": source_life["allocatedStep"],
                "nativePayload": destination, "nativeAllocationStep": destination_life["allocatedStep"],
                "copyWords": copy_words, "words": words})
            return result
        if (not self.att_startup_contract or item.start != 0x45d7b
                or type(self.reg["AL"]) is not int or self.reg["AL"] != 0):
            return super()._compiler_block_copy(item)
        source, destination = self.reg["X"], self.reg["AH"]
        ordinary = lambda pointer: (type(pointer) is int and 0 <= pointer < 0xf000
            and self._is_ram(pointer) and pointer not in self._alias_words)
        if (len(self._copy_events) >= 4096 or not ordinary(source) or not ordinary(destination)
                or not self.frame_entry_words or self.frame_entry_words[-1] != 0x45d48
                or type(self.reg["Y"]) is not int or not self.frame_stack
                or self.frame_stack[-1] != (self.reg["Y"] + 4, 4)):
            raise ValueError("empty advertising pattern copy requires its original frame and ordinary RAM with event capacity")
        # GCC movstrqi emits the supplied count without a zero guard. This is
        # its empty data effect, not a claim about enhanced silicon semantics.
        self.reg["AL"] = 0
        self._unknown_registers.update(("AH", "X"))
        self._unknown_flags.update(self.flags)
        self._copy_events.append({"word": item.start, "sourceWord": source, "destinationWord": destination,
            "words": 0, "scope": "pinned GCC movstrqi empty advertising-copy effect; silicon unverified",
            "emptyCopyInference": True, "memoryReadOrWritten": False})
        self.pc, self.steps = item.next_address, self.steps + 1

    def _memcpy_contract(self):
        destination, source = self.read(0xffe1), self.read(0xffe0)
        count = self.read(self.read(0xffe4))
        if not 1 <= count <= 4096 or len(self.library_effects) >= self.MAX_LIBRARY_EFFECTS:
            raise ValueError("bounded native memcpy contract exceeded")
        if (source + count > 0xf000 or destination + count > 0xf000
                or source < destination + count and destination < source + count
                or not all(self._is_ram(destination + n) and destination + n not in self._alias_words
                    for n in range(count))):
            raise ValueError("native memcpy requires nonoverlapping complete ordinary writable RAM")
        values = tuple(self.read(source + n) for n in range(count))
        target = (self.read(0xffe2) << 16) | self.read(0xffe3)
        before = {destination + n: self._ram.get(destination + n) for n in range(count)}
        self._write_undo, self._executing = {}, True
        try:
            for n, value in enumerate(values):
                self.write(destination + n, value)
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
        self.library_effects.append({"entryWord": 0x100f7, "contract": "native word memcpy ABI",
            "destinationWord": destination, "sourceWord": source, "words": count,
            "originalFunctionBodyExecuted": False})
        self._stop = {"kind": "stepped", "execution": "native-library-contract", "entryWord": 0x100f7}

    def _step_with_devices(self):
        original_pc = self.pc
        prior_indications = self.le_indications
        prior_pending = self.le_pending_store
        entropy_cursor = self.clock_random_input.cursor if self.clock_random_input is not None else None
        producer_count = len(self.security_producers)
        att_producer_count = len(self.att_producers)
        rfcomm_server_producer_count = len(self.rfcomm_server_producers)
        scan_enable_producer_count = len(self.scan_enable_producers)
        class_of_device_producer_count = len(self.class_of_device_producers)
        event_filter_producer_count = len(self.event_filter_producers)
        local_name_producer_count = len(self.local_name_producers)
        eir_producer_count = len(self.eir_producers)
        bd_addr_producer_count = len(self.bd_addr_producers)
        sync_counts = tuple(len(rows) for rows in (self.sync_register_ingress,
            self.sync_register_lowerings, self.sync_register_producers,
            self.sync_register_completions))
        inquiry_counts = (
            {(command, stage): len(trace_log(self, command, stage))
                for command in QUERY_CONTRACTS for stage in TRACE_STAGES}
            if self.baseband_startup_contract and original_pc in INQUIRY_TRACE_PCS else {}
        )
        sm_register_producer_count = len(self.sm_register_producers)
        self._pool_lifetime_undo = {} if self.pool_lifetime_contract else None
        sdp_producer_count, sdp_retention_count = len(self.sdp_producers), len(self.sdp_retentions)
        try:
            if self._fault is not None or self.steps >= self.max_steps:
                return super()._step_with_devices()
            if self.pc == 0x100f7:
                return self._memcpy_contract()
            if self.baseband_startup_contract and self.pc == 0x4f46d:
                head = self.read(0xe89a)
                payload = self.read(head + 2) if head else None
                command = self.read(payload) if payload is not None else None
                if command in QUERY_CONTRACTS:
                    log = trace_log(self, command, "ingress")
                    lifetime = self.pool_lifetimes.get(payload, {})
                    if (len(log) >= 64 or lifetime.get("allocatedStep") is None
                            or lifetime.get("freedStep") is not None):
                        raise ValueError("native inquiry-power ingress requires its original live DM allocation")
                    log.append({"returnWord": self.pc, "nativePayload": payload,
                        "nativeStep": self.steps, "nativeAllocationStep": lifetime["allocatedStep"],
                        "words": tuple(self.read(payload + n)
                            for n in range(2 + len(QUERY_CONTRACTS[command][1])))})
                if command == 0x280:
                    lifetime = self.pool_lifetimes.get(payload, {})
                    if (len(self.sync_register_ingress) >= 16
                            or lifetime.get("allocatedStep") is None
                            or lifetime.get("freedStep") is not None):
                        raise ValueError("original sync-register ingress lacks its live copied request")
                    self.sync_register_ingress.append({"returnWord": self.pc,
                        "nativePayload": payload, "nativeStep": self.steps,
                        "nativeAllocationStep": lifetime["allocatedStep"],
                        "words": tuple(self.read(payload + n) for n in range(6))})
            handler_command = (INQUIRY_HANDLER_BY_PC.get(self.pc)
                if self.baseband_startup_contract else None)
            if handler_command is not None:
                log = trace_log(self, handler_command, "requests")
                payload = self.reg["AL"] if handler_command == 0xc58 else self.reg["X"]
                lifetime = self.pool_lifetimes.get(payload, {})
                if (len(log) >= 64 or lifetime.get("allocatedStep") is None
                        or lifetime.get("freedStep") is not None):
                    raise ValueError("native inquiry-power handler requires a live original request generation")
                log.append({"loadWord": self.pc, "nativePayload": payload,
                    "nativeStep": self.steps, "nativeAllocationStep": lifetime["allocatedStep"],
                    "words": tuple(self.read(payload + n)
                        for n in range(2 + len(QUERY_CONTRACTS[handler_command][1])))})
            if (self.pc in self._EXTRA_RETURNS
                    and (self.pc != 0x2acfd or self.uart_registers is not None)
                    and (self.pc != 0x30a36 or self.adc_request_contract)
                    and (self.pc != 0x57011 or self.le_connection_contract)):
                # Original tails restore one extra word pushed before ENTERL.
                # All original instructions execute; only shadow-frame tracking
                # needs to account for the separately pushed argument word.
                entry, size = self._EXTRA_RETURNS[self.pc]
                if (not self.frame_entry_words or self.frame_entry_words[-1] != entry
                        or self.frame_stack[-1] != (self.read(0xffe4) - 1, size)
                        or len(self.manual_epilogues) >= 256):
                    raise ValueError("native VM varargs epilogue does not match its compiler frame")
                return_word = self.pc
                result = super()._step_with_devices()
                self.frame_stack.pop()
                self.frame_entry_words.pop()
                self.manual_epilogues.append({"entryWord": entry, "returnWord": return_word,
                    "originalTailExecuted": True, "extraArgumentWords": 1})
                return result
            return super()._step_with_devices()
        except ValueError as error:
            self.le_indications = prior_indications
            self.le_pending_store = prior_pending
            del self.sdp_producers[sdp_producer_count:]
            del self.sdp_retentions[sdp_retention_count:]
            if self._pool_lifetime_undo is not None:
                for pointer, previous in self._pool_lifetime_undo.items():
                    if previous is None:
                        self.pool_lifetimes.pop(pointer, None)
                    else:
                        self.pool_lifetimes[pointer] = previous
            del self.security_producers[producer_count:]
            del self.att_producers[att_producer_count:]
            del self.rfcomm_server_producers[rfcomm_server_producer_count:]
            del self.scan_enable_producers[scan_enable_producer_count:]
            del self.class_of_device_producers[class_of_device_producer_count:]
            del self.event_filter_producers[event_filter_producer_count:]
            del self.local_name_producers[local_name_producer_count:]
            del self.eir_producers[eir_producer_count:]
            del self.bd_addr_producers[bd_addr_producer_count:]
            for rows, count in zip((self.sync_register_ingress,
                    self.sync_register_lowerings, self.sync_register_producers,
                    self.sync_register_completions), sync_counts):
                del rows[count:]
            for (command, stage), count in inquiry_counts.items():
                del trace_log(self, command, stage)[count:]
            del self.sm_register_producers[sm_register_producer_count:]
            if self.clock_random_input is not None:
                self.clock_random_input.cursor = entropy_cursor
            if self._fault is None:
                self.pc = original_pc
                self._fault = {"kind": getattr(error, "kind", "native-vm-contract-fault"),
                    "message": str(error), "pcWord": original_pc,
                    "address": getattr(error, "address", None), "space": getattr(error, "space", None)}
                self._stop = {"kind": "fault"}
            raise

    def snapshot(self):
        result = super().snapshot()
        if self.le_connection_contract:
            result["nativeLEIndicationStores"] = deepcopy(self.le_indications)
        result.update(nativeVMRegisterFixtures={"rawCounterWords": [0x0f, 0x10],
            "rawCounterValue": 0, "rawCounterFrozen": True, "frequencyVerified": False,
            "interruptsGenerated": False, "mmuControlWord": 0xfcd1,
            "mmuControlLatch": self.mmu_latch, "hardwareMMUSemanticsVerified": False},
            manualVarargsEpilogues=deepcopy(self.manual_epilogues))
        result["nativeSecurityProducerStores"] = deepcopy(self.security_producers)
        result["nativeATTProducerStores"] = deepcopy(self.att_producers)
        result["nativeRFCOMMServerProducerStores"] = deepcopy(self.rfcomm_server_producers)
        result["nativeScanEnableProducerStores"] = deepcopy(self.scan_enable_producers)
        result["nativeClassOfDeviceProducerStores"] = deepcopy(self.class_of_device_producers)
        result["nativeEventFilterProducerStores"] = deepcopy(self.event_filter_producers)
        result["nativeInquiryPowerProducerStores"] = deepcopy(self.inquiry_power_producers)
        result["nativeEIRProducerStores"] = deepcopy(self.eir_producers)
        result["nativeBDAddrProducerStores"] = deepcopy(self.bd_addr_producers)
        result["nativeInquiryPowerRequestLoads"] = deepcopy(self.inquiry_power_requests)
        result["nativeInquiryPowerCloneCopies"] = deepcopy(self.inquiry_power_clones)
        result["nativeInquiryPowerCompletedStores"] = deepcopy(self.inquiry_power_completions)
        result["nativeInquiryPowerLoweringStores"] = deepcopy(self.inquiry_power_lowerings)
        result["nativeInquiryPowerIngressReturns"] = deepcopy(self.inquiry_power_ingress)
        result["nativeInquiryModeProducerStores"] = deepcopy(self.inquiry_mode_producers)
        result["nativeInquiryModeRequestLoads"] = deepcopy(self.inquiry_mode_requests)
        result["nativeInquiryModeCloneCopies"] = deepcopy(self.inquiry_mode_clones)
        result["nativeInquiryModeCompletedStores"] = deepcopy(self.inquiry_mode_completions)
        result["nativeInquiryModeLoweringStores"] = deepcopy(self.inquiry_mode_lowerings)
        result["nativeInquiryModeIngressReturns"] = deepcopy(self.inquiry_mode_ingress)
        result["nativePageScanActivityProducerStores"] = deepcopy(self.inquiry_scan_activity_producers)
        result["nativePageScanActivityRequestLoads"] = deepcopy(self.inquiry_scan_activity_requests)
        result["nativePageScanActivityCloneCopies"] = deepcopy(self.inquiry_scan_activity_clones)
        result["nativePageScanActivityCompletedStores"] = deepcopy(self.inquiry_scan_activity_completions)
        result["nativePageScanActivityLoweringStores"] = deepcopy(self.inquiry_scan_activity_lowerings)
        result["nativePageScanActivityIngressReturns"] = deepcopy(self.inquiry_scan_activity_ingress)
        result["nativeInquiryScanTypeProducerStores"] = deepcopy(self.inquiry_scan_type_producers)
        result["nativeInquiryScanTypeRequestLoads"] = deepcopy(self.inquiry_scan_type_requests)
        result["nativeInquiryScanTypeCloneCopies"] = deepcopy(self.inquiry_scan_type_clones)
        result["nativeInquiryScanTypeCompletedStores"] = deepcopy(self.inquiry_scan_type_completions)
        result["nativeInquiryScanTypeLoweringStores"] = deepcopy(self.inquiry_scan_type_lowerings)
        result["nativeInquiryScanTypeIngressReturns"] = deepcopy(self.inquiry_scan_type_ingress)
        result["nativeLocalNameProducerStores"] = deepcopy(self.local_name_producers)
        result["nativeSyncRegisterIngressReturns"] = deepcopy(self.sync_register_ingress)
        result["nativeSyncRegisterLoweringStores"] = deepcopy(self.sync_register_lowerings)
        result["nativeSyncRegisterProducerStores"] = deepcopy(self.sync_register_producers)
        result["nativeSyncRegisterCompletedStores"] = deepcopy(self.sync_register_completions)
        result["nativeSMRegisterProducerStores"] = deepcopy(self.sm_register_producers)
        result["nativePoolLifetimes"] = deepcopy(self.pool_lifetimes)
        result["nativeSDPProducerStores"] = deepcopy(self.sdp_producers)
        result["nativeSDPRetentionStores"] = deepcopy(self.sdp_retentions)
        result["nativeADCRequestFrameTracking"] = {"enabled": self.adc_request_contract,
            "functionEntryWord": 0x309f1, "enterWord": 0x309f2, "returnWord": 0x30a36,
            "originalInstructionsReplaced": False, "extraArgumentWords": 1,
            "hardwareConversionImplemented": False}
        result["experimentalEmptyAdvertisingCopy"] = {"enabled": self.att_startup_contract, "word": 0x45d7b,
            "source": "pinned GCC xap.c:4194..4217 / xap.md:2335..2347",
            "compilerDataEffect": "zero words read or written; AH/X/flags remain unknown",
            "otherZeroCountSitesSupported": False, "hardwareVerified": False}
        if self.clock_random_input is not None:
            result["nativeClockRandomInput"] = self.clock_random_input.to_report(self.steps)
            result["nativeVMRegisterFixtures"].update(rawCounterFrozen=False,
                rawCounterValue=self.clock_random_input.raw_counter(self.steps))
        return result


class NativeVMMessageBridge:
    """Bounded startup confirmations backed by their original pool allocations."""
    def __init__(self, runtime, *, payload_aliases=False):
        if type(payload_aliases) is not bool:
            raise ValueError("native VM payload alias policy must be an exact boolean")
        if payload_aliases and runtime.mmu_page_input is None:
            raise ValueError("native VM payload aliases require the reference MMU page profile")
        self.runtime, self.task = runtime, 0
        self.payload_aliases = payload_aliases
        self.transfers, self.owned, self.freed = [], {}, []
        self.imported_chunks, self.freed_chunks = {}, []
        self.att_binding = None
        self.att_registration_attempted = False
        self.att_descriptor_syncs = 0

    def payload_window(self):
        return (0xd800, 0xf000) if self.payload_aliases else None

    def _next_guest_payload(self, words):
        if (not self.payload_aliases or type(words) is not int or not 1 <= words <= 256
                or len(self.owned) + len(self.imported_chunks) >= 64):
            raise ValueError("native guest payload alias size/ownership budget exceeded")
        start, end = self.payload_window()
        spans = {**self.owned, **self.imported_chunks}
        if len(spans) != len(self.owned) + len(self.imported_chunks):
            raise ValueError("native guest payload aliases overlap")
        for pointer, row in sorted(spans.items()):
            if not start <= pointer < pointer + row["words"] <= end:
                raise ValueError("native guest payload alias has an inconsistent owned span")
            if start + words <= pointer:
                return start
            start = pointer + row["words"]
        if start + words <= end:
            return start
        raise ValueError("native guest payload alias window is exhausted")

    def register_bluestack(self, task, task_words):
        if (type(task) is not int or not 0x500 <= task <= 0x8f5
                or type(task_words) is not tuple or len(task_words) != 2
                or any(type(w) is not int or not 0 <= w <= 65535 for w in task_words)):
            raise ValueError("native VM bridge requires an explicit initialized global TaskData")
        cpu = self.runtime.cpu
        for offset, value in enumerate(task_words):
            cpu.write(0x9400 + task - 0x500 + offset, value)
        self.runtime._call(0x4f414, task)
        if cpu.read(0xe2cb) != task:
            raise ValueError("original native BlueStack registration rejected the task")
        prior, self.task = cpu.read(0xffe1), task
        return prior

    @staticmethod
    def _att_descriptor(task, task_words, owner_span):
        if (type(task) is not int or type(owner_span) is not tuple or len(owner_span) != 2
                or any(type(word) is not int for word in owner_span)
                or not 0x1000 <= owner_span[0] == task < task + owner_span[1] <= 0x4000
                or not 2 <= owner_span[1] <= 4096
                or type(task_words) is not tuple or len(task_words) != 2
                or any(type(word) is not int or not 0 <= word <= 65535 for word in task_words)):
            raise ValueError("native ATT binding requires an exact live heap owner and two initialized descriptor words")

    def _validate_att_binding(self):
        binding, cpu = self.att_binding, self.runtime.cpu
        if binding is None or binding["state"] != "registered":
            raise ValueError("native ATT task has no completed owned descriptor binding")
        logical = binding["nativeTask"]
        slot = 0xe18e + 2 * (logical >> 8)
        if (cpu.read(0xe2cc) != logical
                or (cpu.read(slot), cpu.read(slot + 1)) != (binding["nativePayload"], 2)
                or not cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15))
                or self.runtime.live_pool_allocation_words(binding["nativePayload"]) != binding["allocationWords"]
                or tuple(cpu.read(binding["nativePayload"] + n) for n in range(2)) != binding["copiedDescriptor"]):
            raise ValueError("native ATT descriptor slot, bitmap or allocation lifetime changed")
        return binding

    def register_att(self, task, task_words, owner_span):
        self._att_descriptor(task, task_words, owner_span)
        runtime, cpu = self.runtime, self.runtime.cpu
        if (runtime.att_startup is None or runtime.att_startup.initialization is None
                or cpu._fault is not None or cpu.frame_stack):
            raise ValueError("native ATT registration requires initialized ATT and a clean native CPU")
        start = cpu.steps
        if self.att_binding is None:
            if self.att_registration_attempted or cpu.read(0xe2cc):
                raise ValueError("native ATT registration requires an unused recipient slot")
            self.att_registration_attempted = True
            # A descriptor-only boundary copy into an original allocation,
            # never a remap of the guest heap or an occupied native page.
            runtime._call(0x157eb, 2, ah=0, stack_words=(0, 0))
            logical = cpu.reg["AL"]
            if logical & 255 or not 0x900 <= logical < 0x1000:
                raise ValueError("native ATT descriptor allocation exceeded the isolated handle window")
            slot = 0xe18e + 2 * (logical >> 8)
            payload, extent = cpu.read(slot), cpu.read(slot + 1)
            capacity = runtime.live_pool_allocation_words(payload)
            if extent != 2 or capacity < 2:
                raise ValueError("native ATT descriptor allocation has an unexpected extent")
            self.att_binding = {"guestTask": task, "nativeTask": logical, "nativePayload": payload,
                "guestOwner": owner_span, "allocationWords": capacity, "descriptorWords": 2,
                "state": "allocated", "registrationCount": 0,
                "fullSharedNativeHeap": False, "nativeTaskPointerTranslated": True}
        else:
            binding = self._validate_att_binding()
            if (binding["guestTask"] != task or binding["guestOwner"] != owner_span
                    or binding["registrationCount"] >= 64):
                raise ValueError("native ATT binding replacement or registration budget is unsupported")
        binding = self.att_binding
        expected_prior = 0 if binding["registrationCount"] == 0 else binding["nativeTask"]
        if cpu.read(0xe2cc) != expected_prior:
            raise ValueError("native ATT recipient changed before registration")
        for offset, word in enumerate(task_words):
            cpu.write(binding["nativePayload"] + offset, word)
        runtime._call(0x4f8e3, binding["nativeTask"])
        if cpu.reg["AL"] != expected_prior or cpu.read(0xe2cc) != binding["nativeTask"]:
            raise ValueError("original native ATT registration rejected the mapped descriptor")
        binding.update(state="registered", copiedDescriptor=task_words,
            registrationCount=binding["registrationCount"] + 1)
        self._validate_att_binding()
        return {"previousTask": 0 if not expected_prior else task, "nativeEntryWord": 0x4f8e3,
            "nativeInstructions": cpu.steps - start, "originalFunctionReturned": True,
            "fullAssistedWrapperExecuted": False, "descriptorBoundaryCopy": True,
            "fullSharedNativeHeap": False, "attEventsGenerated": 0}

    def sync_att_from_guest(self, machine):
        binding = self._validate_att_binding()
        task, owner = binding["guestTask"], binding["guestOwner"]
        if machine.heap.blocks.get(task) != owner[1] or self.att_descriptor_syncs >= 4096:
            raise ValueError("native ATT descriptor lost its guest owner or synchronization budget")
        words = tuple(machine.read(task + n) for n in range(2))
        self._att_descriptor(task, words, owner)
        if words == binding["copiedDescriptor"]:
            return
        for offset, word in enumerate(words):
            self.runtime.cpu.write(binding["nativePayload"] + offset, word)
        binding["copiedDescriptor"] = words
        self.att_descriptor_syncs += 1

    def _confirmed_free_step(self, row):
        store = row["nativeProducerStore"]
        receipts = [r for r in self.freed if r.get("nativeProducerStore") == store
            and r["logicalPayload"] == row["logicalPayload"] and r["nativePayload"] == row["nativePayload"]
            and r.get("nativeMessageFreeExecuted") and r.get("nativeFreeEntryWord") == 0x4f0c8]
        if len(receipts) == 1 and receipts[0].get("nativeFreeStep", -1) > store["nativeStep"]:
            return receipts[0]["nativeFreeStep"]
        return None

    def _late_primitive_owners(self):
        adc = {pointer: row for pointer, row in self.owned.items()
               if row.get("messageID") == 0x8025}
        if any(row.get("nativeProducerStore") != 0x1ba57
               or tuple(row.get("deliveredWords", ()))[:1] not in ((1,), (4,), (6,))
               or row.get("released") is not False for row in adc.values()):
            raise ValueError("native ADC ownership cannot be excluded from startup ordering")
        return {pointer: row for pointer, row in self.owned.items() if pointer not in adc}

    def _post_bd_scan_request(self, confirmation):
        """Authorize only the observed released BD_ADDR -> new scan-enable exchange."""
        cpu = self.runtime.cpu
        bd = self.transfers[-1]
        previous = bd.get("nativeProducerStore")
        if (not self.payload_aliases or self.runtime.baseband_startup is None
                or [r.get("primitiveType") for r in self.transfers[-2:]] != [0xe52, 0x1209]
                or self._late_primitive_owners() or not all(r["released"] for r in self.transfers)
                or previous not in cpu.bd_addr_producers):
            raise ValueError("late scan confirmation requires a released original BD_ADDR predecessor")
        free_step = self._confirmed_free_step(bd)
        if free_step is None:
            raise ValueError("late scan confirmation requires the original BD_ADDR MessageFree")
        requests = [r for r in self.runtime.requests if r["words"][0] == 0x312
            and r.get("nativeStepsAfterSend", -1) > free_step]
        payload = confirmation["nativePayload"]
        store = confirmation.get("nativeProducerStore", {})
        life = cpu.pool_lifetimes.get(payload, {})
        allocation = life.get("allocatedStep")
        if (len(requests) != 1 or requests[0]["words"] != (0x312, 3, 2)
                or confirmation["messageID"] != 4 or confirmation["words"] != (0xe1a, 0x10, 0)
                or self.runtime.live_pool_allocation_words(payload) != 4
                or life.get("allocationStoreWord") != 0x1478e or life.get("freedStep") is not None
                or allocation is None or store.get("storeWord") != 0x60bca
                or store.get("primitiveType") != 0xe1a or store.get("nativePayload") != payload
                or store.get("nativeAllocationStep") != allocation
                or type(store.get("nativeStep")) is not int
                or not requests[0]["nativeStepsAfterSend"] < allocation <= store["nativeStep"] < cpu.steps
                or [r for r in cpu.scan_enable_producers if r.get("nativeStep", -1) > free_step] != [store]):
            raise ValueError("late scan confirmation lacks its new request and live producer generation")
        return requests[0]

    def _post_scan_local_name(self, confirmation):
        # The scan and name can both be live while the guest processes its UI queue.
        scans = [i for i, r in enumerate(self.transfers) if "nativePostBDScanRequest" in r]
        if len(scans) != 1:
            return False
        i = scans[0]
        if ([r.get("primitiveType") for r in self.transfers[i - 2:i + 1]] != [0xe52, 0x1209, 0xe1a]
                or not all(r["released"] for r in self.transfers[:i])):
            return False
        scan, names = self.transfers[i], self.transfers[i + 1:]
        request = confirmation["nativeLocalNameRequest"]
        store = scan["nativeProducerStore"]
        cpu = self.runtime.cpu
        if (sum(r.get("primitiveType") == 0xe14 for r in self.transfers) >= cpu.local_name_trace_limit
                or scan["nativePostBDScanRequest"] not in self.runtime.requests
                or store not in cpu.scan_enable_producers
                or self.imported_chunks):
            return False
        last_step = store["nativeStep"]
        for name in names:
            if (name.get("primitiveType") != 0xe14 or not name["released"]
                    or not name.get("nativeNameChunkReleased") or not name.get("nativeNameChunkImported")
                    or name["nativeLocalNameRequest"]["nativeStepsAfterSend"] <= last_step):
                return False
            name_store = name["nativeProducerStore"]
            if name_store not in cpu.local_name_producers or self._confirmed_free_step(name) is None:
                return False
            last_step = name_store["nativeStep"]
        if request["nativeStepsAfterSend"] <= last_step:
            return False
        if scan["released"]:
            return not self._late_primitive_owners() and self._confirmed_free_step(scan) is not None
        life = cpu.pool_lifetimes.get(scan["nativePayload"], {})
        logical = scan["nativeLogicalPayload"]
        slot = 0xe18e + 2 * (logical >> 8)
        return (self._late_primitive_owners() == {scan["logicalPayload"]: scan}
            and life.get("allocatedStep") == store["nativeAllocationStep"]
            and life.get("freedStep") is None
            and (cpu.read(slot), cpu.read(slot + 1)) == (scan["nativePayload"], 4)
            and tuple(cpu.read(scan["nativePayload"] + n) for n in range(3)) == scan["deliveredWords"])

    def _released_post_bd_history(self):
        """Recognize the one admitted BD_ADDR -> scan -> local-name sequence."""
        indices = [i for i, row in enumerate(self.transfers)
                   if row.get("primitiveType") == 0x1209]
        if len(indices) != 1:
            return False
        i = indices[0]
        if (i < 1 or i + 1 >= len(self.transfers)
                or self.transfers[i - 1].get("primitiveType") != 0xe52):
            return False
        bd, scan = self.transfers[i], self.transfers[i + 1]
        if (scan.get("primitiveType") != 0xe1a
                or scan.get("nativePostBDScanRequest", {}).get("words") != (0x312, 3, 2)
                or not all(row["released"] and self._confirmed_free_step(row) is not None
                           for row in (bd, scan))):
            return False
        names = []
        for row in self.transfers[i + 2:]:
            if row.get("primitiveType") != 0xe14:
                break
            names.append(row)
        return bool(names) and all(
            row["released"] and row.get("nativeNameChunkImported") and row.get("nativeNameChunkReleased")
            and self._confirmed_free_step(row) is not None
            for row in names)

    def take_confirmation(self, consumer, *, now_ms):
        self.runtime.validate_message_time(now_ms)
        if type(consumer) is not int or not 0x100 <= consumer <= 0x4fd:
            raise ValueError("native VM consumer requires a complete three-word logical stack span")
        confirmation = self.runtime.primitive_confirmation()
        if confirmation is None:
            return None
        adc_owned = {pointer: row for pointer, row in self.owned.items()
                     if row.get("messageID") == 0x8025}
        if any(row.get("nativeProducerStore") != 0x1ba57
               or tuple(row.get("deliveredWords", ()))[:1] not in ((1,), (4,), (6,))
               or row.get("released") is not False for row in adc_owned.values()):
            raise ValueError("native ADC ownership cannot be excluded from startup ordering")
        ordered_owned = {pointer: row for pointer, row in self.owned.items() if pointer not in adc_owned}
        kind = confirmation["words"][0]
        rfcomm, version, selection, security = kind == 0x680, kind == 0x1201, kind == 0x341, kind == 0x3c0
        bd_addr = kind == 0x1209
        link_policy = kind == 0xa0f
        att = kind == 0x980
        att_database = kind == 0x982 and self.runtime.att_database is not None
        rfcomm_server = kind == 0x681
        scan_enable = kind == 0xe1a
        late_scan_request = None
        class_of_device = kind == 0xe24
        event_filter = kind == 0xe05
        sm_register = kind == 0x3d5
        sdp_register = kind == 0x840
        local_name = kind == 0xe14
        sync_register = kind == 0x2c0
        eir_reply = kind == 0xe52 and self.runtime.eir_startup is not None
        from native_inquiry_power import enabled as inquiry_power_enabled
        inquiry_profile = inquiry_power_enabled(self.runtime)
        inquiry_config = kind in (0xe59, 0xe45, 0xe1c, 0xe58) and inquiry_profile
        later_types = (0x681, 0xe1a, 0xe24, 0x3d5, 0x3c0, 0x840) + ((0xe59, 0xe45, 0xe1c, 0xe58, 0xe14, 0x2c0, 0xe52, 0x982) if inquiry_profile else ())
        if self._released_post_bd_history():
            later_types += (0x1209,)
        if kind in (0x347, 0x35d):
            valid_sequence = (self.runtime.native_le_connection and self.payload_aliases
                and any(row.get("primitiveType") == 0x982 and row["released"] for row in self.transfers)
                and not any(row.get("primitiveType") == kind for row in self.transfers)
                and (kind == 0x347 or any(row.get("primitiveType") == 0x347 for row in self.transfers))
                and confirmation.get("nativeProducerStore") == self.runtime.cpu.le_indications.get(kind))
        elif event_filter:
            valid_sequence = (self.payload_aliases and inquiry_profile and self.runtime.cpu.pool_lifetime_contract
                and any(r.get("primitiveType") == 0x982 and r["released"] for r in self.transfers)
                and len(confirmation["words"]) == 3 and confirmation["words"][:2] == (kind, 0x10)
                and confirmation["words"][2] <= 0xff and confirmation["nativeProducerStore"]["storeWord"] == 0x60bca)
        elif rfcomm:
            valid_sequence = (self.runtime.experimental_rfcomm_tasks and len(self.transfers) == 1
                and self.transfers[0]["messageID"] == 0x8004 and self.transfers[0]["released"]
                and not ordered_owned and confirmation["words"] == (0x680, 0x10))
        elif version:
            valid_sequence = (self.runtime.native_version_messages and len(self.transfers) == 2
                and [row["messageID"] for row in self.transfers] == [0x8004, 0x8006]
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and len(confirmation["words"]) == 8 and confirmation["words"][:2] == (0x1201, 0x10))
        elif bd_addr:
            valid_sequence = (self.payload_aliases and self.runtime.baseband_startup is not None
                and self.transfers and self.transfers[-1].get("primitiveType") == 0xe52
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and len(confirmation["words"]) == 7
                and confirmation["words"][:3] == (0x1209, 0x10, 0)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == 0x60bca)
        elif selection:
            valid_sequence = (self.runtime.clock_random_input is not None and len(self.transfers) == 3
                and [row["messageID"] for row in self.transfers] == [0x8004, 0x8006, 0x8004]
                and self.transfers[-1].get("primitiveType") == 0x1201
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and len(confirmation["words"]) == 4 and confirmation["words"][:2] == (0x341, 0x10))
        elif security:
            initial_security = (self.runtime.security_heap is not None and len(self.transfers) == 4
                and self.transfers[-1].get("primitiveType") == 0x341
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and len(confirmation["words"]) == 27 and confirmation["words"][:2] == (0x3c0, 0x10))
            repeated_security = (self.payload_aliases and self.runtime.att_startup is not None
                and 7 <= len(self.transfers) < 55 and all(row["released"] for row in self.transfers[:6])
                and self.transfers[6].get("primitiveType") == 0x980
                and all(row.get("primitiveType") in ((0x681, 0xe1a, 0xe24, 0x3d5, 0x3c0) + ((0xe59, 0xe45, 0xe1c, 0xe58, 0xe14, 0x2c0, 0xe52, 0x982) if inquiry_profile else ())) for row in self.transfers[7:])
                and len(confirmation["words"]) == 27 and confirmation["words"][:2] == (0x3c0, 0x10)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == 0x34d5c)
            valid_sequence = initial_security or repeated_security
        elif link_policy:
            valid_sequence = (self.runtime.native_link_policy and len(self.transfers) == 5
                and self.transfers[-1].get("primitiveType") == 0x3c0
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and len(confirmation["words"]) == 3 and confirmation["words"][:2] == (0xa0f, 0x10))
        elif att:
            binding = self._validate_att_binding()
            valid_sequence = (self.runtime.att_startup is not None and len(self.transfers) == 6
                and all(row["released"] for row in self.transfers) and not ordered_owned
                and self.transfers[-1].get("primitiveType") == 0xa0f
                and len(confirmation["words"]) == 3 and confirmation["words"][:2] == (0x980, 0x10)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == 0x6cc48)
        elif att_database:
            binding = self._validate_att_binding()
            valid_sequence = (inquiry_profile and 7 <= len(self.transfers) < 39
                and all(row["released"] for row in self.transfers[:6])
                and self.transfers[6].get("primitiveType") == 0x980
                and all(row.get("primitiveType") in later_types for row in self.transfers[7:])
                and all(row.get("primitiveType") in (0x980,) + later_types for row in ordered_owned.values())
                and len(confirmation["words"]) == 3 and confirmation["words"][:2] == (0x982, 0x10)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == 0x6cc1c)
        elif rfcomm_server:
            valid_sequence = (self.runtime.att_startup is not None and 7 <= len(self.transfers) < 39
                and all(row["released"] for row in self.transfers[:6])
                and self.transfers[6].get("primitiveType") == 0x980
                and all(row.get("primitiveType") in later_types for row in self.transfers[7:])
                and all(row.get("primitiveType") in (0x980,) + later_types for row in ordered_owned.values())
                and len(confirmation["words"]) == 5 and confirmation["words"][:2] == (0x681, 0x10)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == 0x68d1f)
        elif (scan_enable and self.transfers
                and (self.transfers[-1].get("bluetoothReturnPageScan")
                     or self.transfers[-1].get("primitiveType") == 0x1209)):
            if self.transfers[-1].get("bluetoothReturnPageScan"):
                page = self.transfers[-1]
                page_store = page["nativeProducerStore"]
                store = confirmation.get("nativeProducerStore", {})
                cpu = self.runtime.cpu
                page_life = cpu.pool_lifetimes.get(page["nativePayload"], {})
                page_slot = 0xe18e + 2 * (page["nativeLogicalPayload"] >> 8)
                page_valid = (not ordered_owned and self._confirmed_free_step(page) is not None if page["released"] else
                              ordered_owned == {page["logicalPayload"]: page}
                              and page_life.get("allocatedStep") == page_store["nativeAllocationStep"]
                              and page_life.get("freedStep") is None
                              and (cpu.read(page_slot), cpu.read(page_slot + 1)) == (page["nativePayload"], 4)
                              and tuple(cpu.read(page["nativePayload"] + n) for n in range(3)) == page["deliveredWords"])
                payload = confirmation["nativePayload"]
                life = cpu.pool_lifetimes.get(payload, {})
                allocation = life.get("allocatedStep")
                candidates = [r for r in self.runtime.requests if r["words"] == (0x312, 3, 2)
                              and page_store["nativeStep"] < r["nativeStepsAfterSend"] <= store["nativeStep"]]
                valid_sequence = (
                    len(candidates) == 1 and page_valid and confirmation["words"] == (0xe1a, 0x10, 0)
                    and store in cpu.scan_enable_producers
                    and allocation is not None and store["nativeAllocationStep"] == allocation
                    and candidates[0]["nativeStepsAfterSend"] < allocation <= store["nativeStep"] < cpu.steps
                    and life.get("freedStep") is None and self.runtime.live_pool_allocation_words(payload) == 4
                )
            else:
                late_scan_request = self._post_bd_scan_request(confirmation)
                valid_sequence = True
        elif local_name and any(r.get("primitiveType") == 0x1209 for r in self.transfers):
            valid_sequence = self._post_scan_local_name(confirmation)
        elif inquiry_config and kind == 0xe1c and any(
                r.get("primitiveType") == 0xe05 and r["released"] for r in self.transfers):
            # The stock Bluetooth Return path restores this page-scan
            # activity after its event-filter confirmation was delivered.
            # The allocator and original producer are preflighted below.
            valid_sequence = (
                self.payload_aliases and self.runtime.cpu.pool_lifetime_contract
                and 7 <= len(self.transfers) < 55 and not ordered_owned
                and all(row["released"] for row in self.transfers)
                and any(row.get("primitiveType") == 0x982 for row in self.transfers)
                and confirmation["words"] == (0xe1c, 0x10, 0)
                and confirmation["nativePageScanActivityRequest"]["words"] == (0x0c1c, 4, 0x0800, 0x12)
            )
        elif scan_enable or class_of_device or sm_register or sdp_register or inquiry_config or local_name or sync_register or eir_reply:
            valid_sequence = (self.runtime.att_startup is not None and 7 <= len(self.transfers) < 55
                and all(row["released"] for row in self.transfers[:6])
                and self.transfers[6].get("primitiveType") == 0x980
                and all(row.get("primitiveType") in later_types for row in self.transfers[7:])
                and all(row.get("primitiveType") in (0x980,) + later_types for row in ordered_owned.values())
                and len(confirmation["words"]) == (11 if local_name else 6 if sdp_register else 7 if sm_register else 3)
                and confirmation["words"][:2] == (kind, 0x10)
                and confirmation.get("nativeProducerStore", {}).get("storeWord") == (
                    0x370b7 if local_name else 0x36d48 if sync_register else 0x6b32d if sdp_register else 0x50dcd if sm_register else 0x60bca))
        else:
            valid_sequence = not self.transfers and confirmation["words"] == (0x340, 0x10, 0x400, 0)
        if not self.task or not valid_sequence or not confirmation["nativeConfirmationProducerExecuted"]:
            raise ValueError("native VM bridge admits only the ordered original DM/RFCOMM startup confirmations")
        cpu = self.runtime.cpu
        live_words = self.runtime.live_pool_allocation_words(confirmation["nativePayload"])
        allocation_words = live_words if self.runtime.native_buffer_startup else 32 if security else 8 if version else 4
        if (live_words != allocation_words or not len(confirmation["words"]) <= allocation_words <= 256):
            raise ValueError("native startup payload has the wrong allocator size class")
        if inquiry_config:
            from native_inquiry_power import confirmation as inquiry_confirmation
            if (confirmation.get("nativeProducerStore") != inquiry_confirmation(
                    self.runtime, confirmation["nativePayload"], command=kind ^ 0x200)["nativeProducerStore"]
                    or allocation_words != 4):
                raise ValueError("native inquiry-power transfer requires its current original producer")
        if local_name:
            from native_local_name import confirmation as name_confirmation
            name = name_confirmation(self.runtime, confirmation["nativePayload"])
            if (confirmation.get("nativeProducerStore") != name["nativeProducerStore"]
                    or confirmation.get("nativeLocalNameChunk") != name["nativeLocalNameChunk"]
                    or confirmation.get("nativeLocalNameRequest") != name["nativeLocalNameRequest"]
                    or allocation_words != 16):
                raise ValueError("native local-name transfer requires both current original allocations")
        if sync_register:
            from native_sync_register import confirmation as sync_confirmation
            sync = sync_confirmation(self.runtime, confirmation["nativePayload"])
            if (confirmation.get("nativeProducerStore") != sync["nativeProducerStore"]
                    or confirmation.get("nativeSyncRegisterCompletedStore")
                        != sync["nativeSyncRegisterCompletedStore"]
                    or allocation_words != 4):
                raise ValueError("native sync-register transfer requires its original request and producer")
        if eir_reply:
            eir = self.runtime.eir_startup.confirmation(confirmation["nativePayload"])
            if (confirmation.get("nativeProducerStore") != eir["nativeProducerStore"]
                    or confirmation.get("nativeEIRReply") != eir["nativeEIRReply"]
                    or allocation_words != 4):
                raise ValueError("native EIR transfer requires its original retained object and reply")
        guest_payload = self._next_guest_payload(allocation_words) if self.payload_aliases else None
        native_task = binding["nativeTask"] if att or att_database else self.task
        recipient_slot = 0xe2cc if att or att_database else 0xe2cb
        if cpu.read(recipient_slot) != native_task or cpu.read(0xe2ca):
            raise ValueError("native startup delivery requires the registered task and an empty native VM queue")
        cpu.write(0xe259, 16)
        self.runtime._call(0x3072f, 0)
        self.runtime._call(0x4f116, consumer)
        if (cpu.read(0xffe0), cpu.read(0xffe1)) != (0, 0):
            raise ValueError("original native MessageWait did not deliver an immediate message")
        target = 0x9000 + consumer - 0x100
        task, message_id, logical = tuple(cpu.read(target + n) for n in range(3))
        if (task != native_task or message_id != (0x8012 if att or att_database else 0x8007 if sdp_register else 0x8006 if rfcomm or rfcomm_server else 0x8004) or logical & 255
                or not 0x900 <= logical < (0x4000 if self.payload_aliases else 0x1000)):
            raise ValueError("native VM delivery is outside the bounded registration/isolated-handle profile")
        slot = 0xe18e + 2 * (logical >> 8)
        native, words = cpu.read(slot), cpu.read(slot + 1)
        # The mapper exposes the allocator size class, not semantic length.
        # Semantic length and pool size differ; the original pool table also
        # has a two-word class which the small reference fixture does not.
        if native != confirmation["nativePayload"] or words != allocation_words:
            raise ValueError("native VM delivery must retain the original startup pool allocation")
        exposed = guest_payload if self.payload_aliases else logical
        observation = {"task": binding["guestTask"] if att or att_database else task, "messageID": message_id, "logicalPayload": exposed,
            "nativePayload": native, "words": words, "consumer": consumer,
            "nativeMessageWaitExecuted": True, "payloadCopied": False, "released": False}
        if self.payload_aliases:
            observation.update(nativeLogicalPayload=logical, payloadPointerTranslated=True,
                guestPayloadMapping="explicit disjoint alias window; not native silicon addressing")
        if kind in (0x347, 0x35d):
            observation.update(primitiveWordCount=len(confirmation["words"]), primitiveType=kind, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
        elif rfcomm:
            observation.update(primitiveWordCount=2, primitiveType=0x680)
        elif version:
            observation.update(primitiveWordCount=8, primitiveType=0x1201)
        elif bd_addr:
            observation.update(primitiveWordCount=7, primitiveType=0x1209,
                deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
        elif selection:
            observation.update(primitiveWordCount=4, primitiveType=0x341, deliveredWords=confirmation["words"])
        elif security:
            observation.update(primitiveWordCount=27, primitiveType=0x3c0, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
        elif link_policy:
            observation.update(primitiveWordCount=3, primitiveType=0xa0f, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
        elif att:
            observation.update(primitiveWordCount=3, primitiveType=0x980, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]),
                nativeTask=task, taskPointerTranslated=True, descriptorBoundaryCopy=True,
                fullSharedNativeHeap=False)
        elif att_database:
            observation.update(primitiveWordCount=3, primitiveType=0x982, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]),
                nativeATTDatabase=deepcopy(confirmation["nativeATTDatabase"]),
                nativeTask=task, taskPointerTranslated=True, descriptorBoundaryCopy=True,
                fullSharedNativeHeap=False)
        elif rfcomm_server:
            observation.update(primitiveWordCount=5, primitiveType=0x681, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
        elif event_filter or scan_enable or class_of_device or sm_register or sdp_register or inquiry_config or local_name or sync_register or eir_reply:
            observation.update(primitiveWordCount=11 if local_name else 6 if sdp_register else 7 if sm_register else 3, primitiveType=kind, deliveredWords=confirmation["words"],
                nativeProducerStore=deepcopy(confirmation["nativeProducerStore"]))
            if late_scan_request is not None:
                observation["nativePostBDScanRequest"] = deepcopy(late_scan_request)
            if local_name:
                observation.update(nativeLocalNameRequest=deepcopy(confirmation["nativeLocalNameRequest"]),
                    nativeLocalNameChunk=deepcopy(confirmation["nativeLocalNameChunk"]),
                    nativeNameChunkImported=False, nativeNameChunkReleased=False)
            if sync_register:
                observation.update({key: deepcopy(confirmation[key]) for key in (
                    "nativeSyncRegisterRequest", "nativeSyncRegisterIngress",
                    "nativeSyncRegisterLowering", "nativeSyncRegisterCompletedStore")})
            if eir_reply:
                observation["nativeEIRReply"] = deepcopy(confirmation["nativeEIRReply"])
            if sm_register:
                observation["nativeServiceRecord"] = deepcopy(confirmation["nativeServiceRecord"])
            if sdp_register:
                observation["nativeSDPRecord"] = deepcopy(confirmation["nativeSDPRecord"])
            if inquiry_config:
                stem = provenance_stem(kind ^ 0x200)
                observation.update({stem + suffix: deepcopy(confirmation[stem + suffix])
                    for suffix in ("Request", "RequestLoad")})
                if kind == 0xe1c and any(r.get("primitiveType") == 0xe05 and r["released"] for r in self.transfers):
                    observation["bluetoothReturnPageScan"] = True
        self.owned[exposed] = deepcopy(observation)
        self.transfers.append(deepcopy(observation))
        if eir_reply:
            self.runtime.eir_startup.mark_delivered(confirmation["nativePayload"])
        return deepcopy(observation)

    def import_local_name_chunk(self, machine, handle):
        """Run original API121 with only its live guest wrapper frame bound."""
        cpu = self.runtime.cpu
        if (not self.payload_aliases or type(handle) is not int or cpu._fault is not None
                or cpu.frame_stack or cpu.frame_entry_words or cpu._executing
                or machine.pc != 0x289 or machine.reg["X"] != 121
                or not machine.frame_stack or not machine.frame_entry_words
                or machine.frame_entry_words[-1] != 0x172):
            raise ValueError("local-name import requires the original live API121 wrapper")
        y = machine.reg["Y"]
        if (not 0x100 <= y < 0x500 or machine.frame_stack[-1] != (y + 3, 3)
                or cpu.read(0xe190) != 0x9000 or cpu.read(0xddc0) != 0):
            raise ValueError("local-name import lacks its saved guest Y and page-one frame")
        frame = (121, machine.read(y + 1), machine.read(y + 2))
        if (any(type(word) is not int or not 0 <= word <= 65535 for word in frame)
                or (frame[2] << 16 | frame[1]) != 0x2b17e):
            raise ValueError("local-name import lacks its original saved continuation")
        native_frame = 0x9000 + y - 0x100
        if (native_frame + 3 > 0x9400 or any(not cpu._is_ram(native_frame + n)
                or native_frame + n in cpu._alias_words for n in range(3))):
            raise ValueError("local-name import frame is outside the native page-one backing")
        candidates = [(alias, row) for alias, row in self.owned.items()
            if row.get("primitiveType") == 0xe14
            and row["nativeLocalNameChunk"]["nativePayload"] == handle]
        if len(candidates) != 1:
            raise ValueError("local-name import has no unique delivered outer owner")
        outer_alias, outer = candidates[0]
        chunk = outer["nativeLocalNameChunk"]
        life = cpu.pool_lifetimes.get(handle, {})
        outer_life = cpu.pool_lifetimes.get(outer["nativePayload"], {})
        native_outer = outer["nativeLogicalPayload"]
        outer_slot = 0xe18e + 2 * (native_outer >> 8)
        matches = [index for index, row in enumerate(self.transfers)
            if row.get("primitiveType") == 0xe14 and row["logicalPayload"] == outer_alias
            and row["nativeProducerStore"] == outer["nativeProducerStore"]]
        if (len(matches) != 1 or outer["released"] or outer["nativeNameChunkImported"]
                or (0x8004, outer_alias) not in machine.delivered_messages
                or tuple(cpu.read(outer["nativePayload"] + n) for n in range(11)) != outer["deliveredWords"]
                or (cpu.read(outer_slot), cpu.read(outer_slot + 1)) != (outer["nativePayload"], 16)
                or outer_life.get("allocatedStep") != outer["nativeProducerStore"]["nativeAllocationStep"]
                or outer_life.get("freedStep") is not None
                or life.get("allocatedStep") != chunk["nativeAllocationStep"]
                or life.get("freedStep") is not None
                or self.runtime.live_pool_allocation_words(handle) != 32
                or any(row["nativePayload"] == handle for row in self.imported_chunks.values())
                or any(cpu.read(0xe18e + 2 * page) == handle for page in range(9, 64))):
            raise ValueError("local-name import requires an unimported live name-chunk generation")
        guest_alias = self._next_guest_payload(32)
        pool_before = deepcopy(cpu.pool_lifetimes)
        octets_before = tuple(cpu.read(handle + n) for n in range(32))
        scoped_words = (0xddc0, native_frame, native_frame + 1, native_frame + 2)
        previous = {address: cpu._ram.get(address) for address in scoped_words}
        call_started = False
        try:
            for offset, word in enumerate(frame):
                cpu.write(native_frame + offset, word)
            cpu.write(0xddc0, y)
            start = cpu.steps
            call_started = True
            self.runtime._call(0x4f424, handle, max_steps=20000)
            native_logical = cpu.reg["AL"]
            if (type(native_logical) is not int or native_logical & 255
                    or not 0x900 <= native_logical < 0x4000
                    or native_logical in (row.get("nativeLogicalPayload") for row in self.owned.values())
                    or (cpu.read(0xe18e + 2 * (native_logical >> 8)),
                        cpu.read(0xe18f + 2 * (native_logical >> 8))) != (handle, 32)
                    or not cpu.read(0xe20e + ((native_logical >> 8) >> 4))
                        & (1 << ((native_logical >> 8) & 15))
                    or cpu.pool_lifetimes != pool_before
                    or tuple(cpu.read(handle + n) for n in range(32)) != octets_before
                    or cpu.read(0xddc0) != y
                    or tuple(cpu.read(native_frame + n) for n in range(3)) != frame):
                raise ValueError("original API121 did not preserve the owned name-chunk mapping")
        except ValueError as error:
            if call_started and cpu._fault is None:
                cpu._fault = {"kind": "native-local-name-import-contract-fault",
                    "message": str(error), "pcWord": cpu.pc}
                cpu._stop = {"kind": "fault"}
            raise
        finally:
            for address, old in previous.items():
                if old is None:
                    cpu._ram.pop(address, None)
                else:
                    cpu._ram[address] = old
        imported = {"guestPayload": guest_alias, "nativeLogicalPayload": native_logical,
            "nativePayload": handle, "words": 32,
            "nativeAllocationStep": chunk["nativeAllocationStep"],
            "outerGuestPayload": outer_alias, "outerNativePayload": outer["nativePayload"],
            "originalAPI121Executed": True, "nativeInstructions": cpu.steps - start,
            "payloadCopied": False, "released": False}
        self.imported_chunks[guest_alias] = deepcopy(imported)
        self.owned[outer_alias]["nativeNameChunkImported"] = True
        self.transfers[matches[0]]["nativeNameChunkImported"] = True
        return deepcopy(imported)

    def release_imported_local_name_chunk(self, machine, pointer):
        cpu = self.runtime.cpu
        if (type(pointer) is not int or pointer not in self.imported_chunks
                or cpu._fault is not None or cpu.frame_stack or cpu.frame_entry_words
                or machine.pc != 0x289 or machine.reg["X"] != 1
                or not machine.frame_stack or not machine.frame_entry_words
                or machine.frame_entry_words[-1] != 0x2a):
            raise ValueError("local-name chunk free requires its original live guest free wrapper")
        y = machine.reg["Y"]
        if (machine.frame_stack[-1] != (y + 3, 3)
                or (machine.read(y + 2) << 16 | machine.read(y + 1)) != 0x2b15e):
            raise ValueError("local-name chunk free lacks its saved guest continuation")
        row = self.imported_chunks[pointer]
        outer = self.owned.get(row["outerGuestPayload"])
        native, logical = row["nativePayload"], row["nativeLogicalPayload"]
        life = cpu.pool_lifetimes.get(native, {})
        slot = 0xe18e + 2 * (logical >> 8)
        bitmap_word = 0xe20e + ((logical >> 8) >> 4)
        bitmap_mask = 1 << ((logical >> 8) & 15)
        if (outer is None or outer.get("primitiveType") != 0xe14
                or outer["released"] or not outer["nativeNameChunkImported"]
                or outer["nativeNameChunkReleased"]
                or (0x8004, row["outerGuestPayload"]) not in machine.delivered_messages
                or outer["nativePayload"] != row["outerNativePayload"]
                or outer["nativeLocalNameChunk"]["nativePayload"] != native
                or life.get("allocatedStep") != row["nativeAllocationStep"]
                or life.get("freedStep") is not None
                or self.runtime.live_pool_allocation_words(native) != 32
                or (cpu.read(slot), cpu.read(slot + 1)) != (native, 32)
                or not cpu.read(bitmap_word) & bitmap_mask):
            raise ValueError("local-name chunk free requires its exact live imported generation")
        before = deepcopy(cpu.pool_lifetimes)
        outer_slot = 0xe18e + 2 * (outer["nativeLogicalPayload"] >> 8)
        outer_mapping = (cpu.read(outer_slot), cpu.read(outer_slot + 1))
        start = cpu.steps
        try:
            self.runtime._call(0x4f1ec, logical, max_steps=20000)
            freed_life = cpu.pool_lifetimes.get(native, {})
            changed = [address for address, value in cpu.pool_lifetimes.items()
                if value != before.get(address)]
            if ((cpu.read(slot), cpu.read(slot + 1)) != (0, 0)
                    or cpu.read(bitmap_word) & bitmap_mask
                    or changed != [native]
                    or freed_life.get("allocatedStep") != row["nativeAllocationStep"]
                    or freed_life.get("freeStoreWord") != 0x1486f
                    or type(freed_life.get("freedStep")) is not int
                    or not start <= freed_life["freedStep"] < cpu.steps
                    or (cpu.read(outer_slot), cpu.read(outer_slot + 1)) != outer_mapping
                    or cpu.pool_lifetimes[outer["nativePayload"]]["freedStep"] is not None):
                raise ValueError("original free did not independently release the name chunk")
        except ValueError as error:
            if cpu._fault is None:
                cpu._fault = {"kind": "native-local-name-free-contract-fault",
                    "message": str(error), "pcWord": cpu.pc}
                cpu._stop = {"kind": "fault"}
            raise
        released = dict(row, released=True, originalFreeEntryWord=0x4f1ec,
            nativeInstructions=cpu.steps - start)
        self.freed_chunks.append(deepcopy(released))
        del self.imported_chunks[pointer]
        outer["nativeNameChunkReleased"] = True
        for transfer in self.transfers:
            if (transfer.get("primitiveType") == 0xe14 and not transfer["released"]
                    and transfer["logicalPayload"] == row["outerGuestPayload"]
                    and transfer["nativeProducerStore"] == outer["nativeProducerStore"]):
                transfer["nativeNameChunkReleased"] = True
        return deepcopy(released)

    def contains(self, pointer, count=1):
        if type(pointer) is not int or type(count) is not int or count < 0:
            return False
        return any(start <= pointer <= pointer + count <= start + row["words"]
            for start, row in {**self.owned, **self.imported_chunks}.items())

    def release(self, message_id, pointer):
        if type(message_id) is not int or type(pointer) is not int or pointer not in self.owned:
            raise ValueError("native MessageFree requires a live delivered payload handle")
        row = self.owned[pointer]
        if message_id != row["messageID"] or message_id not in (0x8004, 0x8006, 0x8007, 0x8012):
            raise ValueError("native MessageFree message identity does not match the owned startup primitive")
        matching = [index for index, transfer in enumerate(self.transfers)
            if not transfer["released"] and transfer["logicalPayload"] == pointer
            and transfer["nativePayload"] == row["nativePayload"]]
        if len(matching) != 1:
            raise ValueError("native MessageFree requires one matching outstanding transfer")
        cpu = self.runtime.cpu
        native_logical = row.get("nativeLogicalPayload", pointer)
        slot = 0xe18e + 2 * (native_logical >> 8)
        if (cpu.read(slot), cpu.read(slot + 1)) != (row["nativePayload"], row["words"]):
            raise ValueError("native VM handle no longer identifies the delivered allocation")
        # Registration and local-version replies share envelope 0x8004.
        expected_kind = row.get("primitiveType", 0x340)
        if cpu.read(row["nativePayload"]) != expected_kind:
            raise ValueError("native MessageFree requires the original owned startup discriminant")
        if expected_kind in (0x3c0, 0xa0f):
            count, extent = (27, 32) if expected_kind == 0x3c0 else (3, 4)
            if (self.runtime.security_heap is None or self.runtime.live_pool_allocation_words(row["nativePayload"]) != extent
                    or tuple(cpu.read(row["nativePayload"] + n) for n in range(count)) != row["deliveredWords"]):
                raise ValueError("native startup MessageFree requires the immutable original reply")
        elif expected_kind == 0x980:
            self._validate_att_binding()
            if (message_id != 0x8012 or self.runtime.live_pool_allocation_words(row["nativePayload"]) != row["words"]
                    or tuple(cpu.read(row["nativePayload"] + n) for n in range(3)) != row["deliveredWords"]):
                raise ValueError("native ATT MessageFree requires its immutable original producer-backed reply")
        elif expected_kind == 0x982:
            if self.runtime.att_database is None:
                raise ValueError("ATT database MessageFree requires its explicit original profile")
            self.runtime.att_database.validate_release(row, self.transfers[matching[0]])
        elif expected_kind in (0x347, 0x35d):
            from native_le_connection import link_indication
            store = link_indication(self.runtime, row["nativePayload"], expected_kind)
            if (message_id != 0x8004 or store != row["nativeProducerStore"]
                    or row["deliveredWords"] != self.transfers[matching[0]]["deliveredWords"]):
                raise ValueError("LE opened MessageFree requires its original delivered indication")
        elif expected_kind == 0x1209:
            lifetime = cpu.pool_lifetimes.get(row["nativePayload"], {})
            if (message_id != 0x8004 or row["words"] != 8
                    or self.runtime.live_pool_allocation_words(row["nativePayload"]) != 8
                    or tuple(cpu.read(row["nativePayload"] + n) for n in range(7)) != row["deliveredWords"]
                    or lifetime.get("allocatedStep") != row["nativeProducerStore"]["nativeAllocationStep"]
                    or lifetime.get("freedStep") is not None):
                raise ValueError("native BD_ADDR MessageFree requires its unchanged live producer generation")
        elif expected_kind == 0x681:
            if (message_id != 0x8006 or self.runtime.live_pool_allocation_words(row["nativePayload"]) != row["words"]
                    or tuple(cpu.read(row["nativePayload"] + n) for n in range(5)) != row["deliveredWords"]):
                raise ValueError("native RFCOMM MessageFree requires its immutable server-registration reply")
        elif expected_kind in (0xe59, 0xe45, 0xe1c, 0xe58):
            from native_inquiry_power import validate_release
            validate_release(self.runtime, row, self.transfers[matching[0]])
        elif expected_kind == 0xe14:
            from native_local_name import validate_release
            validate_release(self.runtime, row, self.transfers[matching[0]])
        elif expected_kind == 0x2c0:
            from native_sync_register import validate_release
            validate_release(self.runtime, row, self.transfers[matching[0]])
        elif expected_kind in (0xe05, 0xe1a, 0xe24, 0x3d5):
            if (message_id != 0x8004 or self.runtime.live_pool_allocation_words(row["nativePayload"]) != row["words"]
                    or tuple(cpu.read(row["nativePayload"] + n)
                        for n in range(7 if expected_kind == 0x3d5 else 3)) != row["deliveredWords"]):
                raise ValueError("native controller configuration MessageFree requires its immutable original producer-backed reply")
            if expected_kind in (0xe05, 0xe1a) and cpu.pool_lifetime_contract:
                life = cpu.pool_lifetimes.get(row["nativePayload"], {})
                if (row["nativeProducerStore"] != self.transfers[matching[0]]["nativeProducerStore"]
                        or life.get("allocatedStep") != row["nativeProducerStore"]["nativeAllocationStep"]
                        or life.get("freedStep") is not None):
                    raise ValueError("scan MessageFree requires the delivered allocation generation")
        elif expected_kind == 0x840:
            if (message_id != 0x8007 or self.runtime.live_pool_allocation_words(row["nativePayload"]) != row["words"]
                    or tuple(cpu.read(row["nativePayload"] + n) for n in range(6)) != row["deliveredWords"]):
                raise ValueError("native SDP MessageFree requires its immutable original registration reply")
        elif message_id == 0x8007:
            raise ValueError("native SDP envelope has no matching admitted primitive")
        elif message_id == 0x8012:
            raise ValueError("native ATT envelope has no matching admitted primitive")
        start = cpu.steps
        self.runtime._call(0x4f0c8, message_id, ah=native_logical)
        if (cpu.read(slot), cpu.read(slot + 1)) != (0, 0):
            raise ValueError("original native MessageFree did not detach the logical payload")
        mask = 1 << ((native_logical >> 8) & 15)
        if cpu.read(0xe20e + ((native_logical >> 8) >> 4)) & mask:
            raise ValueError("original native MessageFree left the handle bitmap set")
        if expected_kind in (0x980, 0x982):
            self._validate_att_binding()
        if (expected_kind in (0xe59, 0xe45, 0xe1c, 0xe58, 0xe14, 0x2c0, 0x982, 0x1209, 0x347, 0x35d)
                or expected_kind in (0xe05, 0xe1a) and cpu.pool_lifetime_contract):
            lifetime = cpu.pool_lifetimes.get(row["nativePayload"], {})
            if (lifetime.get("allocatedStep") != row["nativeProducerStore"]["nativeAllocationStep"]
                    or lifetime.get("freeStoreWord") != 0x1486f
                    or lifetime.get("freedStep") is None or not start <= lifetime["freedStep"] < cpu.steps):
                raise ValueError("original inquiry-power MessageFree did not free the delivered pool generation")
        released = dict(row, released=True, nativeMessageFreeExecuted=True,
            nativeFreeEntryWord=0x4f0c8, modeledFreeSteps=cpu.steps - start)
        if expected_kind in (0x1209, 0xe14) or "nativePostBDScanRequest" in row:
            released["nativeFreeStep"] = lifetime["freedStep"]
        self.freed.append(released)
        del self.owned[pointer]
        self.transfers[matching[0]]["released"] = True
        return deepcopy(released)

    def _address(self, pointer):
        for start, row in self.owned.items():
            if start <= pointer < start + row["words"]:
                return row["nativePayload"] + pointer - start
        for start, row in self.imported_chunks.items():
            if start <= pointer < start + row["words"]:
                cpu = self.runtime.cpu
                logical = row["nativeLogicalPayload"]
                page = logical >> 8
                life = cpu.pool_lifetimes.get(row["nativePayload"], {})
                if (life.get("allocatedStep") != row["nativeAllocationStep"]
                        or life.get("freedStep") is not None
                        or (cpu.read(0xe18e + 2 * page), cpu.read(0xe18f + 2 * page))
                            != (row["nativePayload"], row["words"])
                        or not cpu.read(0xe20e + (page >> 4)) & (1 << (page & 15))):
                    raise ValueError("imported native name chunk lost its original allocation or VM mapping")
                return row["nativePayload"] + pointer - start
        raise ValueError("native VM payload is not a live owned word")

    def is_released_word(self, pointer):
        return type(pointer) is int and (any(row["logicalPayload"] <= pointer < row["logicalPayload"] + row["words"]
            for row in self.freed) or any(row["guestPayload"] <= pointer < row["guestPayload"] + row["words"]
            for row in self.freed_chunks)) and not self.contains(pointer)

    def is_reserved_word(self, pointer):
        return type(pointer) is int and (0x900 <= pointer < 0x1000
            or self.payload_aliases and 0xd800 <= pointer < 0xf000)

    def read(self, pointer):
        return self.runtime.cpu.read(self._address(pointer))

    def write(self, pointer, value):
        self.runtime.cpu.write(self._address(pointer), value)

    def snapshot(self):
        return deepcopy({"kind": "BOUNDED_ORIGINAL_NATIVE_VM_MESSAGE_ADAPTER", "task": self.task,
            "guestPayloadAliasWindow": self.payload_window(), "nativeAddressingVerified": False,
            "attTaskBinding": self.att_binding, "attDescriptorBoundaryCopies": self.att_descriptor_syncs,
            "transfers": self.transfers, "owned": self.owned, "freed": self.freed,
            "importedNameChunks": self.imported_chunks, "freedNameChunks": self.freed_chunks,
            "payloadsSynthesized": 0, "fullNativeVMQueueBackend": False,
            "nativeResetExecuted": False, "completeBoot": False, "peripheralReady": False})
