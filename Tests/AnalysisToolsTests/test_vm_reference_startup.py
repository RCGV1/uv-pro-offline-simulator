import json
from pathlib import Path
import unittest
from unittest.mock import patch

from recover_vm_boot_contracts import SOURCES, build_audit
from recover_vm_host_contract import HOST_SOURCES
from vm_assisted_hle import PersistentInput, create_hle_session
from vm_compiler_model import CompilerFrameVM
from vm_reference_board import BOARD_SOURCES, ReferenceBoard
from probe_vm_boot import pinned_sections


class ReferenceStartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        paths = {"image": root / ".local/decoded-v147/vm.normalized.bin"}
        for prefix, directory, names in (("audit", "vm-full-rom-research/evidence", SOURCES),
                                        ("host", "vm-245-research", HOST_SOURCES),
                                        ("board", "vm-board-io-evidence", BOARD_SOURCES)):
            paths.update({prefix + ":" + name: root / ".local" / directory / name for name in names})
        if not all(path.is_file() for path in paths.values()):
            raise unittest.SkipTest("requires private pinned original VM/SDK corpus")
        raw = {name: path.read_bytes() for name, path in paths.items()}
        cls.image = raw["image"]
        cls.audit = build_audit(cls.image, {name: raw["audit:" + name] for name in SOURCES})
        cls.host_sources = {name: raw["host:" + name] for name in HOST_SOURCES}
        cls.board_sources = {name: raw["board:" + name] for name in BOARD_SOURCES}

    def session(self, mode, **options):
        blank = PersistentInput(json.dumps({"kind": "UVPRO_OFFLINE_PERSISTENT_INPUT", "schema": 1,
            "complete": True, "records": {},
            "provenance": {"kind": "synthetic-fixture", "label": "explicit blank test store"}}).encode())
        return create_hle_session(self.image, self.audit, persistent_input=options.pop("persistent_input", blank),
            volatile_ps_writes=True, pio_fixture=True, virtual_scheduler=True, boot_mode=mode,
            bccmd_sources=self.host_sources, reference_board=ReferenceBoard(self.board_sources),
            stack_message_contract=True, **options)

    def test_native_guest_entry_replay_matches_first_cold_reset_service(self):
        session = self.session(1, logical_stack_contract=True, native_guest_entry_replay=True)
        model = session.model
        self.assertEqual(model.reg, {"AH": 0, "AL": 0, "X": 0, "XH": 0, "Y": 0x1ff})
        self.assertEqual(model.flag_control, 0x50)
        self.assertEqual((model.stack_lower_bound, model.memory[0x100:0x200]), (0, [0] * 256))
        for _ in range(4326):
            model.step()
        self.assertEqual((model.pc, model.reg["X"], model.reg["AL"], model.reg["AH"],
                          model.reg["Y"], model.reg["XH"]),
                         (0x289, 9, 14, 1049, 494, 2))
        provenance = session._metadata["nativeGuestEntryReplay"]
        self.assertTrue(provenance["enabled"])
        self.assertFalse(provenance["nativeResetExecutedInThisSession"])
        self.assertFalse(session._metadata["completeBoot"])
        with self.assertRaisesRegex(ValueError, "pinned stock VM and logical stack"):
            self.session(1, native_guest_entry_replay=True)

    def test_modes_one_through_four_reach_real_guest_dm_registration_request(self):
        for mode in (1, 2, 3, 4):
            with self.subTest(mode=mode):
                session = self.session(mode)
                report = session.advance(30000)
                boundary = report["controllerBoundary"]
                self.assertEqual(boundary["words"], [0x300, 0, 0x400])
                self.assertEqual(boundary["storage"], "live-caller-stack-with-size-header")
                self.assertEqual(boundary["status"], "observed-not-consumed")
                self.assertFalse(boundary["confirmationGenerated"])
                self.assertFalse(boundary["nativeControllerExecuted"])
                self.assertEqual(report["pendingTrap"]["selector"], 118)
                registrations = [row for row in report["hleCalls"] if row["selector"] == 122]
                self.assertEqual(len(registrations), 1)
                self.assertEqual(report["hostTasks"]["bluestackTask"], registrations[0]["task"])
                self.assertFalse(any(row["selector"] == 118 for row in report["hleCalls"]))
                self.assertFalse(report["session"]["peripheralReady"])
                self.assertFalse(report["completeBoot"])
                attempts = session.attempts
                self.assertEqual(session.advance(100), report)
                self.assertEqual(session.attempts, attempts)

    def test_mode_zero_maintenance_is_not_bluetooth_readiness(self):
        report = self.session(0).advance(25000)
        self.assertIsNone(report["controllerBoundary"])
        self.assertEqual(report["hostTasks"]["bluestackTask"], 0)
        self.assertFalse(any(row["selector"] == 122 for row in report["hleCalls"]))
        self.assertTrue(any(row["selector"] == 212 for row in report["hleCalls"]))
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertFalse(report["producedUARTDrawing"])

    def test_registration_producer_does_not_initialize_reserved_flags(self):
        words, _, constants = pinned_sections(self.image)
        for prior in (0, 0x400, 0xa55a, 0xffff):
            with self.subTest(prior=prior):
                machine = CompilerFrameVM(words, constants)
                machine.pc = 0x2a03a
                flag_address = machine.reg["Y"] - 7 + 3
                machine.write(flag_address, prior)
                writes = []
                original = machine.write

                def observed(address, value):
                    writes.append(address & 65535)
                    original(address, value)

                machine.write = observed
                for _ in range(16):
                    if machine.pc == 0x166:
                        break
                    machine.step()
                self.assertEqual(machine.pc, 0x166)
                pointer = machine.reg["AL"]
                self.assertEqual([machine.read(pointer + offset) for offset in range(3)], [0x300, 0, prior])
                self.assertNotIn(flag_address, writes)
                self.assertIn(flag_address, machine.initialized_data)

    def test_logical_stack_guest_request_reaches_original_native_copy_boundary(self):
        from probe_native_dm import reference_tables, probe_vm_stack_conversion
        root = Path(__file__).resolve().parents[2] / ".local/native-rom-followup"
        paths = (root / "sdk199-gordon-stack.xpv", root / "sdk199-gordon-stack.xdv")
        if not all(path.is_file() for path in paths):
            self.skipTest("requires private pinned native artifacts")
        code, data = reference_tables(*(path.read_bytes() for path in paths))
        legacy = self.session(1).advance(30000)
        logical = self.session(1, logical_stack_contract=True).advance(30000)
        old, new = legacy["controllerBoundary"], logical["controllerBoundary"]
        self.assertEqual(logical["guestInstructionsModeled"], legacy["guestInstructionsModeled"])
        self.assertEqual(new["pointer"], 0x4e7)
        self.assertEqual(new["words"], old["words"])
        for boundary, accepted in ((old, False), (new, True)):
            result = probe_vm_stack_conversion(code, data,
                logical_pointer=boundary["pointer"], payload_words=tuple(boundary["words"]))
            self.assertEqual(result["acceptedByStackConverterOnly"], accepted)
            self.assertFalse(result["payloadCopied"])
            self.assertFalse(result["confirmationGenerated"])
            if accepted:
                self.assertEqual(result["nativeSourceArgument"], 0x93e7)
                self.assertEqual(result["nativeWordCountArgument"], 3)
        self.assertTrue(logical["stackAddressContract"]["logicalStackEnabled"])
        self.assertFalse(logical["stackAddressContract"]["physicalMappingVerified"])
        self.assertFalse(logical["completeBoot"])

    def native_runtime(self, *, startup=False, messages=False, rfcomm=False, version_messages=False,
                       clock_random_input=None, security_heap_input=None, native_link_policy=False):
        from native_controller_runtime import NativeControllerRuntime
        from native_copy_contract import CompilerBlockCopyContract
        from probe_native_dm import reference_tables
        root = Path(__file__).resolve().parents[2]
        paths = (root / ".local/native-rom-followup/sdk199-gordon-stack.xpv",
            root / ".local/native-rom-followup/sdk199-gordon-stack.xdv",
            root / ".local/vm-full-frame-research/csr-gcc-3.3.3-xap-patch.tar.gz")
        if not all(path.is_file() for path in paths):
            self.skipTest("requires private pinned original native/compiler artifacts")
        code, data = reference_tables(*(path.read_bytes() for path in paths[:2]))
        native = NativeControllerRuntime(code, data,
            block_copy_contract=CompilerBlockCopyContract(paths[2].read_bytes()),
            rom_defaults_only=startup, onchip_hci_client=startup, native_vm_messages=messages,
            experimental_rfcomm_tasks=rfcomm, native_version_messages=version_messages,
            clock_random_input=clock_random_input, security_heap_input=security_heap_input,
            native_link_policy=native_link_policy)
        if startup:
            native.initialize_reference_controller()
        if rfcomm:
            native.initialize_reference_protocols()
        return native

    def test_actual_guest_request_is_copied_queued_and_dispatched_without_early_confirmation(self):
        native = self.native_runtime()
        report = self.session(1, logical_stack_contract=True, native_controller=native).advance(30000)
        self.assertEqual(native.requests[0]["logicalPointer"], 0x4e7)
        self.assertEqual(native.requests[0]["words"], (0x300, 0, 0x400))
        self.assertEqual(native.cpu.read(0xe8f6), 2)
        self.assertEqual(native.cpu.read(0xe27d), 0)
        self.assertIsNone(native.registration_confirmation())
        self.assertTrue(any(call["selector"] == 118 for call in report["hleCalls"]))
        self.assertTrue(any(call["selector"] == 78 for call in report["hleCalls"]))
        self.assertFalse(report["completeBoot"])
        self.assertFalse(report["session"]["peripheralReady"])

    def test_original_controller_confirmation_stops_before_unmodeled_vm_transfer_or_timeout(self):
        native = self.native_runtime(startup=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        report = session.advance(30000)
        confirmation = native.registration_confirmation()
        self.assertEqual(confirmation["words"], (0x340, 0x10, 0x400, 0))
        self.assertTrue(confirmation["nativeConfirmationProducerExecuted"])
        self.assertFalse(confirmation["transferredToVM"])
        self.assertEqual(native.requests[0]["logicalPointer"], 0x4e7)
        self.assertEqual(len(native.controller_dispatches), 14)
        self.assertEqual(report["pendingTrap"]["selector"], 18)
        self.assertTrue(report["controllerBoundary"]["nativeControllerExecuted"])
        self.assertTrue(report["controllerBoundary"]["confirmationGenerated"])
        self.assertFalse(report["controllerBoundary"]["confirmationTransferredToVM"])
        self.assertIn("native-to-VM message transfer ABI", report["stop"]["detail"])
        self.assertFalse(any(call["selector"] == 6 for call in report["hleCalls"]))
        self.assertFalse(report["completeBoot"])
        self.assertFalse(report["producedUARTDrawing"])
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertEqual(session.advance(100), report)

    def test_actual_guest_consumes_and_natively_frees_confirmation_then_queues_rfcomm(self):
        native = self.native_runtime(startup=True, messages=True)
        report = self.session(1, logical_stack_contract=True, native_controller=native).advance(30000)
        bridge = report["nativeController"]["nativeVMMessages"]
        self.assertEqual(len(bridge["transfers"]), 1)
        transfer, = bridge["transfers"]
        self.assertEqual((transfer["task"], transfer["messageID"], transfer["logicalPayload"]),
            (0x8b3, 0x8004, 0x900))
        self.assertFalse(transfer["payloadCopied"])
        self.assertTrue(transfer["released"])
        self.assertEqual(bridge["owned"], {})
        self.assertTrue(bridge["freed"][0]["nativeMessageFreeExecuted"])
        self.assertEqual((native.cpu.read(0xe1a0), native.cpu.read(0xe1a1)), (0, 0))
        free_calls = [call for call in report["hleCalls"] if call["selector"] == 20
            and call.get("nativePayloadReleased")]
        self.assertEqual([(call["messageID"], call["payload"]) for call in free_calls], [(0x8004, 0x900)])
        self.assertTrue(report["controllerBoundary"]["confirmationTransferredToVM"])
        self.assertTrue(any(call.get("nativeRegistrationExecuted") for call in report["hleCalls"]))
        self.assertEqual(len(native.rfcomm_requests), 1)
        self.assertNotEqual(native.cpu.read(0xe89d), 0)
        self.assertIn("native RFCOMM task startup/dispatch", report["stop"]["detail"])
        self.assertFalse(any(call["selector"] == 6 for call in report["hleCalls"]))
        for flag in ("completeBoot", "producedUARTDrawing", "v147CompatibilityVerified"):
            self.assertFalse(report[flag])
        self.assertFalse(report["session"]["peripheralReady"])

    def model_with_native_payload(self):
        native = self.native_runtime(startup=True, messages=True)
        native.pump_controller()
        native.vm_messages.register_bluestack(0x8b3, (2, 1))
        native.send_dm(0x101, (0x300, 0, 0x400))
        native.pump_controller()
        native.vm_messages.take_confirmation(0x4f9, now_ms=0)
        return self.session(1, logical_stack_contract=True, native_controller=native).model, native

    def test_experimental_guest_consumes_rfcomm_and_reaches_native_version_reply_without_synthesis(self):
        native = self.native_runtime(startup=True, messages=True, rfcomm=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        report = session.advance(50000)
        transfers = native.vm_messages.transfers
        self.assertEqual([row["messageID"] for row in transfers], [0x8004, 0x8006])
        self.assertTrue(all(row["released"] and not row["payloadCopied"] for row in transfers))
        self.assertEqual([row["words"] for row in native.requests], [(0x300, 0, 0x400), (0x1001, 2)])
        self.assertEqual(native.rfcomm_requests[0]["words"], (0x600, 0xffff))
        self.assertEqual(native.vm_messages.owned, {})
        self.assertEqual([row["messageID"] for row in native.vm_messages.freed], [0x8004, 0x8006])
        self.assertTrue(all(row["nativeMessageFreeExecuted"] for row in native.vm_messages.freed))
        self.assertEqual(report["guestInstructionsModeled"], 14200)
        self.assertEqual(report["messageQueue"]["virtualMilliseconds"], 0)
        self.assertIn("primitive 0x1201", report["stop"]["detail"])
        self.assertIn("bounded startup confirmation adapter", report["stop"]["detail"])
        self.assertIsNone(native.cpu._fault)
        head = native.cpu.read(0xe8af)
        self.assertNotEqual(head, 0)
        self.assertEqual(native.cpu.read(head + 1), 4)
        payload = native.cpu.read(head + 2)
        self.assertEqual(tuple(native.cpu.read(payload + n) for n in range(8)),
            (0x1201, 0x10, 0, 9, 0x3526, 9, 10, 0x3526))
        self.assertEqual(native.cpu.read(0xe1a0), 0)
        self.assertEqual(native.cpu.read(0xe20e) & (1 << 9), 0)
        self.assertEqual(report["nativeController"]["nativeVMIngressObservationError"], report["stop"]["detail"])
        self.assertFalse(any(call["selector"] == 6 for call in report["hleCalls"]))
        for flag in ("completeBoot", "producedUARTDrawing", "v147CompatibilityVerified"):
            self.assertFalse(report[flag])
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertEqual(session.advance(100), report)

    def test_native_time_rejects_before_dispatch_or_software_deadline_advance(self):
        native = self.native_runtime(startup=True, messages=True, rfcomm=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        model = session.model
        model.reg.update(AL=0x400, Y=0x3f0)
        for n in range(3):
            model.write(0x400 + n, 0)
        model.messages.advance_by(1)
        before = (native.snapshot(), model.messages.pending, model.messages.now_ms)
        with patch.object(native, "pump_controller", wraps=native.pump_controller) as pump:
            with self.assertRaisesRegex(ValueError, "dispatch requires explicit virtual time zero"):
                model.queue_service(18, {})
        pump.assert_not_called()
        self.assertEqual((native.snapshot(), model.messages.pending, model.messages.now_ms), before)

        native = self.native_runtime(startup=True, messages=True, rfcomm=True)
        native.pump_controller()
        model = self.session(1, logical_stack_contract=True, native_controller=native).model
        model.reg.update(AL=0x400, Y=0x3f0)
        for n in range(3):
            model.write(0x400 + n, 0)
        model.messages.send_later(0x8b3, 1, 0, 1)
        before = (native.snapshot(), model.messages.pending, model.messages.now_ms)
        with self.assertRaisesRegex(ValueError, "reference timers are frozen at time zero"):
            model.queue_service(18, {})
        self.assertEqual((native.snapshot(), model.messages.pending, model.messages.now_ms), before)

    def test_actual_guest_natively_delivers_and_frees_version_then_selects_version(self):
        native = self.native_runtime(startup=True, messages=True, rfcomm=True, version_messages=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        report = session.advance(100000)
        bridge = native.vm_messages
        self.assertEqual([row["messageID"] for row in bridge.transfers], [0x8004, 0x8006, 0x8004])
        version = bridge.transfers[-1]
        self.assertEqual((version["primitiveType"], version["primitiveWordCount"], version["words"]),
            (0x1201, 8, 8))
        self.assertTrue(all(row["released"] and not row["payloadCopied"] for row in bridge.transfers))
        self.assertEqual(bridge.owned, {})
        self.assertEqual(bridge.freed[-1]["modeledFreeSteps"], 285)
        self.assertTrue(all(row["nativeMessageFreeExecuted"] for row in bridge.freed))
        self.assertEqual([row["words"] for row in native.requests],
            [(0x300, 0, 0x400), (0x1001, 2), (0x301, 7)])
        self.assertEqual((native.cpu.read(0xe1a0), native.cpu.read(0xe1a1)), (0, 0))
        self.assertEqual(native.cpu.read(0xe20e) & (1 << 9), 0)
        self.assertEqual(report["guestInstructionsModeled"], 14439)
        self.assertEqual(report["messageQueue"]["virtualMilliseconds"], 0)
        self.assertEqual(native.cpu._fault["kind"], "uninitialized-data")
        self.assertEqual(native.cpu._fault["address"], 0xe94e)
        self.assertEqual(native.cpu._fault["pcWord"], 0x3ec09)
        self.assertNotIn(0xe94d, native.cpu._ram)
        self.assertNotIn(0xe94e, native.cpu._ram)
        self.assertIn("0xe94e", report["stop"]["detail"])
        self.assertFalse(any(call["selector"] == 6 for call in report["hleCalls"]))
        for flag in ("completeBoot", "producedUARTDrawing", "v147CompatibilityVerified"):
            self.assertFalse(report[flag])
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertEqual(session.advance(100), report)

    def test_version_queue_capacity_preflight_preserves_original_reply(self):
        native = self.native_runtime(startup=True, messages=True, rfcomm=True, version_messages=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        model, queue_service = session.model, session.model.queue_service

        def saturate_before_version_wait(selector, call):
            if selector == 18 and len(native.vm_messages.transfers) == 2 and len(native.requests) == 2:
                while len(model.messages.pending) < 256:
                    model.messages.send(0x8b3, 0x1234, 0)
            return queue_service(selector, call)

        with patch.object(model, "queue_service", side_effect=saturate_before_version_wait):
            report = session.advance(100000)
        self.assertIn("finite message queue/admission budget exhausted", report["stop"]["detail"])
        self.assertEqual(len(native.vm_messages.transfers), 2)
        self.assertEqual(native.vm_messages.owned, {})
        self.assertEqual(native.primitive_confirmation()["words"],
            (0x1201, 0x10, 0, 9, 0x3526, 9, 10, 0x3526))
        self.assertIsNone(native.registration_confirmation())
        self.assertIsNone(native.cpu._fault)
        self.assertEqual((native.cpu.read(0xe1a0), native.cpu.read(0xe1a1)), (0, 0))
        self.assertNotIn(0x900, model.queued_payloads)

    def test_clock_input_runs_original_random_generator_and_version_selection(self):
        from test_native_clock_input import clock_input
        entropy = [0x1234, 0xabcd, 0x5a5a, 0xa55a, 0x0f0f, 0xf0f0,
            0x1357, 0x2468, 0x55aa, 0xaa55, 0xff00, 0x00ff]
        fixture = clock_input(initialCounter=0, instructionsPerQuantum=32, ticksPerQuantum=32,
            entropyWords=entropy * 4)
        native = self.native_runtime(startup=True, messages=True, rfcomm=True,
            version_messages=True, clock_random_input=fixture)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        report = session.advance(100000)
        self.assertEqual([row["words"] for row in native.requests],
            [(0x300, 0, 0x400), (0x1001, 2), (0x301, 7)])
        self.assertEqual(native.clock_random_input.cursor, 448)
        self.assertEqual(fixture.cursor, 0)
        self.assertEqual([native.cpu.read(0xe8c4 + n) for n in range(12)], (entropy * 4)[16:28])
        self.assertEqual(native.cpu.read(0xe8c3), 1)
        for pc in (0x100dc, 0x3ec03, 0x73c81, 0x2e882, 0x2e825, 0x1a253, 0x4de7a):
            self.assertIn(pc, native.cpu.instruction_words)
        self.assertGreater(report["messageQueue"]["virtualMilliseconds"], 0)
        self.assertEqual(report["messageQueue"]["virtualMilliseconds"], native.virtual_milliseconds())
        self.assertIsNone(native.cpu._fault)
        self.assertEqual(native.cpu.read(0xdd5a), 0x403)
        self.assertEqual(native.crt_startup["wordsCopied"], 71)
        self.assertEqual(report["guestInstructionsModeled"], 15091)
        self.assertEqual(len(native.vm_messages.transfers), 4)
        selected = native.vm_messages.transfers[-1]
        self.assertEqual(selected["primitiveType"], 0x341)
        self.assertEqual(selected["deliveredWords"], (0x341, 0x10, 7, 0))
        self.assertEqual(native.vm_messages.freed[-1]["modeledFreeSteps"], 273)
        self.assertTrue(all(row["released"] for row in native.vm_messages.transfers))
        self.assertEqual(native.vm_messages.owned, {})
        pointer = report["pendingTrap"]["AL"]
        self.assertEqual(session.model.heap.blocks[pointer], 28)
        self.assertEqual(session.model.read(pointer), 0x380)
        self.assertNotIn(pointer + 26, session.model.initialized_data)
        self.assertIn(hex(pointer + 26), report["stop"]["detail"])
        self.assertFalse(report["completeBoot"])
        self.assertFalse(report["producedUARTDrawing"])
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertEqual(session.advance(100), report)

    def test_explicit_security_heap_runs_original_reply_and_free_without_zeroing_guest_tail(self):
        from native_security_heap import NativeSecurityHeapInput
        from test_native_clock_input import clock_input
        replies = []
        for tail in ([0xbeef, 0xcafe], [0x1234, 0xabcd]):
            with self.subTest(tail=tail):
                fixture = NativeSecurityHeapInput(json.dumps({"kind": "UVPRO_NATIVE_SECURITY_HEAP_INPUT",
                    "schema": 1, "provenance": {"kind": "synthetic-fixture", "label": "explicit test bytes"},
                    "tailWords": tail}).encode())
                entropy = [0x1234, 0xabcd, 0x5a5a, 0xa55a, 0x0f0f, 0xf0f0,
                    0x1357, 0x2468, 0x55aa, 0xaa55, 0xff00, 0x00ff] * 4
                native = self.native_runtime(startup=True, messages=True, rfcomm=True, version_messages=True,
                    clock_random_input=clock_input(initialCounter=0, instructionsPerQuantum=32,
                        ticksPerQuantum=32, entropyWords=entropy), security_heap_input=fixture)
                session = self.session(1, logical_stack_contract=True, native_controller=native)
                bridge, cpu = native.vm_messages, native.cpu
                original_release, original_take = bridge.release, bridge.take_confirmation
                guarded_frees, guarded_transfers = [], []

                def checked_take(consumer, *, now_ms):
                    confirmation = native.primitive_confirmation()
                    if confirmation is not None and confirmation["words"][0] == 0x3c0:
                        before = (cpu.steps, dict(cpu._ram), dict(bridge.owned), len(bridge.transfers))
                        store = cpu.security_producers[0]
                        pointer = store["nativePayload"]
                        store["nativePayload"] = pointer + 32
                        with self.assertRaisesRegex(ValueError, "producer provenance"):
                            original_take(consumer, now_ms=now_ms)
                        store["nativePayload"] = pointer
                        self.assertEqual((cpu.steps, dict(cpu._ram), dict(bridge.owned), len(bridge.transfers)), before)
                        guarded_transfers.append(True)
                    return original_take(consumer, now_ms=now_ms)

                def checked_release(message_id, pointer):
                    row = bridge.owned[pointer]
                    if row.get("primitiveType") == 0x3c0:
                        payload = row["nativePayload"]
                        for offset, value in ((0, 0x642), (1, 0xffff), (7, 1), (26, 1)):
                            prior = cpu.read(payload + offset)
                            cpu.write(payload + offset, value)
                            before = (cpu.steps, dict(cpu._ram), dict(bridge.owned))
                            with self.assertRaisesRegex(ValueError, "original owned|immutable original"):
                                original_release(message_id, pointer)
                            self.assertEqual((cpu.steps, dict(cpu._ram), dict(bridge.owned)), before)
                            cpu.write(payload + offset, prior)
                        guarded_frees.append(True)
                    return original_release(message_id, pointer)

                with patch.object(bridge, "take_confirmation", side_effect=checked_take), \
                        patch.object(bridge, "release", side_effect=checked_release):
                    report = session.advance(100000)
                self.assertEqual((guarded_transfers, guarded_frees), ([True], [True]))
                self.assertEqual(report["guestInstructionsModeled"], 15639)
                self.assertEqual(len(bridge.transfers), 5)
                reply = bridge.transfers[-1]
                self.assertEqual(reply["primitiveType"], 0x3c0)
                self.assertEqual((reply["words"], reply["primitiveWordCount"]), (32, 27))
                self.assertEqual(reply["deliveredWords"][:2], (0x3c0, 0x10))
                self.assertEqual(reply["deliveredWords"][7], 0)
                self.assertFalse(reply["payloadCopied"])
                self.assertEqual(bridge.freed[-1]["modeledFreeSteps"], 301)
                self.assertTrue(all(row["released"] for row in bridge.transfers))
                self.assertEqual(bridge.owned, {})
                replies.append(reply["deliveredWords"])
                ingress = native.security_heap.ingress[0]
                source = ingress["sourceLogicalPointer"]
                self.assertEqual(ingress["syntheticGuestOffsets"], (26, 27))
                self.assertEqual(ingress["words"][-2:], tuple(tail))
                self.assertTrue(ingress["sourceReleased"])
                self.assertNotEqual(source, ingress["nativeLogicalPointer"])
                self.assertEqual(ingress["nativeLogicalPointer"], 0x900)
                self.assertNotIn(source, session.model.heap.blocks)
                self.assertFalse(any(source + n in session.model.initialized_data for n in range(28)))
                self.assertEqual([row["entryWord"] for row in native.security_startup_calls],
                    [0x34351, 0x36ea3, 0x5037f])
                self.assertEqual(cpu.read(0xe8fe), 0x937)
                self.assertEqual(cpu.read(0xe902), 0)
                for pc in (0x157ec, 0x1581a, 0x155bb, 0x34dc5, 0x34d5c, 0x4f0c8):
                    self.assertIn(pc, cpu.instruction_words)
                # Next unsupported primitive remains a strict constant boundary.
                self.assertEqual(cpu._fault["address"], 0x1483)
                self.assertEqual(report["controllerBoundary"]["words"], [0x306, 5, 5])
                self.assertEqual(report["messageQueue"]["virtualMilliseconds"], native.virtual_milliseconds())
                for key in ("completeBoot", "producedUARTDrawing", "v147CompatibilityVerified"):
                    self.assertFalse(report[key])
                self.assertFalse(report["session"]["peripheralReady"])
        self.assertEqual(replies[0], replies[1])

    def test_link_policy_and_explicit_heap_backing_reach_real_filesystem_mount(self):
        from native_security_heap import NativeSecurityHeapInput
        from vm_heap_input import AssistedHeapInput
        from test_native_clock_input import clock_input
        source = NativeSecurityHeapInput(json.dumps({"kind": "UVPRO_NATIVE_SECURITY_HEAP_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "unit test tail"},
            "tailWords": [0xbeef, 0xcafe]}).encode())
        backing = AssistedHeapInput(json.dumps({"kind": "UVPRO_ASSISTED_HEAP_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "unit test initial backing"},
            "startWord": 0x1000, "wordCount": 0x3000, "fillWord": 0}).encode())
        entropy = [0x1234, 0xabcd, 0x5a5a, 0xa55a, 0x0f0f, 0xf0f0,
            0x1357, 0x2468, 0x55aa, 0xaa55, 0xff00, 0x00ff] * 4
        native = self.native_runtime(startup=True, messages=True, rfcomm=True, version_messages=True,
            clock_random_input=clock_input(initialCounter=0, instructionsPerQuantum=32,
                ticksPerQuantum=32, entropyWords=entropy), security_heap_input=source, native_link_policy=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native, heap_input=backing)
        report = session.advance(100000)
        self.assertEqual(report["guestInstructionsModeled"], 26625)
        self.assertEqual(report["pendingTrap"]["selector"], 204)
        self.assertEqual((report["pendingTrap"]["AL"], report["pendingTrap"]["AH"]), (1, 1))
        self.assertIn("PartitionMountFilesystem", report["stop"]["detail"])
        self.assertIsNone(native.cpu._fault)
        self.assertGreater(native.cpu.steps, 287000)
        self.assertLess(native.cpu.steps, 300000)
        self.assertEqual(native.requests[-1]["words"], (0x306, 5, 5))
        self.assertEqual([native.cpu.read(address) for address in (0xe8f9, 0xe8f8, 0xea23)], [5, 5, 5])
        ingress = native.security_heap.ingress[0]
        self.assertEqual(ingress["syntheticGuestOffsets"], ())
        self.assertEqual(ingress["words"][-2:], (0, 0))
        self.assertTrue(ingress["sourceReleased"])
        self.assertEqual(len(native.vm_messages.transfers), 6)
        self.assertEqual(len(native.vm_messages.freed), 5)
        policy = native.vm_messages.transfers[-1]
        self.assertEqual(policy["deliveredWords"], (0xa0f, 0x10, 0))
        self.assertEqual(policy["primitiveWordCount"], 3)
        self.assertFalse(policy["released"])
        self.assertFalse(policy["payloadCopied"])
        pointer = policy["logicalPayload"]
        self.assertEqual(native.live_pool_allocation_words(policy["nativePayload"]), 4)
        self.assertIn(pointer, session.model.queued_payloads)
        self.assertTrue(any(message.payload == pointer and message.message_id == 0x8004
            for message in session.model.messages.pending))
        self.assertEqual(native.cpu.link_policy_producers, [policy["nativeProducerStore"]])
        for pc in (0x3352f, 0x67682, 0x60c12, 0x4ef43, 0x27c7c, 0x47847, 0x66f23):
            self.assertIn(pc, native.cpu.instruction_words)
        empty = [row for row in native.cpu.snapshot()["compilerCopyEvents"] if row.get("emptyCopyInference")]
        self.assertEqual(len(empty), 1)
        self.assertEqual((empty[0]["sourceWord"], empty[0]["words"]), (0, 0))
        self.assertFalse(empty[0]["memoryReadOrWritten"])
        self.assertTrue(any(row["selector"] == 21 for row in report["hleCalls"]))
        clocks = [row for row in report["hleCalls"] if row["selector"] == 34]
        self.assertEqual(len(clocks), 1)
        self.assertEqual(clocks[0]["nativeEntryWord"], 0x4ef43)
        self.assertLessEqual(clocks[0]["returnedClockMilliseconds"], native.virtual_milliseconds())
        self.assertEqual(report["messageQueue"]["virtualMilliseconds"], native.virtual_milliseconds())
        self.assertFalse(any(row["selector"] in (104, 105, 181, 197, 204) for row in report["hleCalls"]))
        self.assertFalse(report["assistedHeapBackingInput"]["physicalLayoutVerified"])
        self.assertFalse(report["assistedHeapBackingInput"]["allocationInitializesMemory"])
        for key in ("completeBoot", "producedUARTDrawing", "v147CompatibilityVerified"):
            self.assertFalse(report[key])
        self.assertFalse(report["session"]["peripheralReady"])
        self.assertFalse(report["hostTasks"]["attTaskRegistered"])
        self.assertEqual(session.advance(100), report)

    def test_running_native_clock_rejects_reverse_time_and_future_timer_dispatch(self):
        from test_native_clock_input import clock_input
        native = self.native_runtime(startup=True, messages=True, rfcomm=True,
            version_messages=True, clock_random_input=clock_input(initialCounter=0))
        native.pump_controller()
        model = self.session(1, logical_stack_contract=True, native_controller=native).model
        model.reg.update(AL=0x400, Y=0x3f0)
        for offset in range(3):
            model.write(0x400 + offset, 0)
        model.synchronize_native_clock()
        model.messages.send_later(0x8b3, 1, 0, 1)
        before = (native.snapshot(), model.messages.pending, model.messages.now_ms)
        with self.assertRaisesRegex(ValueError, "timer/interrupt dispatch is not modeled"):
            model.queue_service(18, {})
        self.assertEqual((native.snapshot(), model.messages.pending, model.messages.now_ms), before)
        model.messages.advance_by(1)
        before = (native.snapshot(), model.messages.pending, model.messages.now_ms)
        with patch.object(native, "pump_controller", wraps=native.pump_controller) as pump:
            with self.assertRaisesRegex(ValueError, "cannot reverse"):
                model.queue_service(18, {})
        pump.assert_not_called()
        self.assertEqual((native.snapshot(), model.messages.pending, model.messages.now_ms), before)

    def test_watchdog_expiry_aligns_clocks_and_does_not_mask_a_native_failure(self):
        from test_native_clock_input import clock_input
        native = self.native_runtime(startup=True, messages=True, rfcomm=True,
            version_messages=True, clock_random_input=clock_input(initialCounter=0,
                instructionsPerQuantum=32, ticksPerQuantum=32))
        model = self.session(1, logical_stack_contract=True, native_controller=native).model
        model.synchronize_native_clock()
        model.reference_board.watchdog_deadline = model.messages.now_ms + 1
        native.cpu.steps += 3200  # Explicit elapsed-step fixture for the expiry edge.
        with self.assertRaisesRegex(ValueError, "watchdog"):
            model.synchronize_native_clock()
        self.assertEqual(model.messages.now_ms, native.virtual_milliseconds())
        self.assertEqual(model.reference_board.clock_ms, model.messages.now_ms)
        with patch.object(model, "_service", side_effect=ValueError("original native failure")):
            with self.assertRaisesRegex(ValueError, "original native failure"):
                model.service()
        self.assertIn("watchdog", model.native_clock_sync_error)
        self.assertEqual(model.reference_board.clock_ms, model.messages.now_ms)

    def test_native_handle_window_cannot_create_unowned_shadow_ram(self):
        model, native = self.model_with_native_payload()
        self.assertEqual(model.read(0x900), 0x340)
        for address in (0x904, 0x9ff, 0xfff):
            with self.subTest(address=hex(address)):
                before = set(model.initialized_data)
                with self.assertRaisesRegex(ValueError, "unowned native VM handle"):
                    model.write(address, 0xbeef)
                with self.assertRaisesRegex(ValueError, "unowned native VM handle"):
                    model.read(address)
                self.assertEqual(model.initialized_data, before)
                self.assertFalse(model.buffer_valid(address, 1, writing=True))
        native.vm_messages.release(0x8004, 0x900)
        for address in range(0x900, 0x904):
            with self.subTest(freed=hex(address)):
                with self.assertRaisesRegex(ValueError, "freed native VM payload"):
                    model.read(address)
                with self.assertRaisesRegex(ValueError, "freed native VM payload"):
                    model.write(address, 0xbeef)

    def test_native_queued_cancellation_preserves_queue_and_ownership(self):
        model, native = self.model_with_native_payload()
        model.messages.send(0x8b3, 0x8004, 0x900)
        model.queued_payloads.add(0x900)
        model.reg.update(AL=0x8b3, AH=0x8004)
        before = (model.messages.pending, set(model.queued_payloads), native.snapshot())
        with self.assertRaisesRegex(ValueError, "cancellation is not modeled; ownership preserved"):
            model.queue_service(17, {})
        self.assertEqual((model.messages.pending, model.queued_payloads, native.snapshot()), before)
        self.assertEqual(model.read(0x900), 0x340)

    def test_queue_capacity_failure_does_not_consume_the_native_confirmation(self):
        native = self.native_runtime(startup=True, messages=True)
        session = self.session(1, logical_stack_contract=True, native_controller=native)
        model, queue_service = session.model, session.model.queue_service

        def saturate_before_native_wait(selector, call):
            if selector == 18 and native.requests and not native.vm_messages.transfers:
                while len(model.messages.pending) < 256:
                    model.messages.send(0x8b3, 0x1234, 0)
            return queue_service(selector, call)

        with patch.object(model, "queue_service", side_effect=saturate_before_native_wait):
            report = session.advance(30000)
        self.assertIn("finite message queue/admission budget exhausted", report["stop"]["detail"])
        self.assertEqual(native.vm_messages.transfers, [])
        self.assertEqual(native.vm_messages.owned, {})
        self.assertIsNotNone(native.registration_confirmation())
        self.assertNotEqual(native.cpu.read(0xe8af), 0)
        self.assertNotIn(0x900, model.queued_payloads)


if __name__ == "__main__":
    unittest.main()
