"""Original firmware on an explicit reference MMU; never silicon/boot proof."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_native_charger_startup as charger_tests
import test_native_mmu_page_input as page_tests
import test_native_uart_registers as uart_tests
from native_mmu_input import NativeMMUInput
from native_mmu_page_input import NativeMMUPageInput
from native_xap_execution import NativeExecutionError
from probe_native_dm import RETURN_FIXTURE
from render_startup_scene import CORPUS, execute_scene


def page_input():
    value = page_tests.document()
    value["freePageTokens"] = list(range(0x1a, 0x15f))
    value["initialPageWord"] = 0xa55a
    return page_tests.page_input(value)


class NativeReferenceMMUTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        charger_tests.NativeChargerStartupTests.setUpClass.__func__(cls)

    runtime = charger_tests.NativeChargerStartupTests.runtime
    initialized = charger_tests.NativeChargerStartupTests.initialized

    def native(self, start=True):
        return self.initialized(start=start, native_buffer_startup=True, native_ps_reads=True,
            mmu_page_input=page_input(), uart_input=uart_tests.fixture())

    def test_initial_cpu_stack_and_frame_bounds_do_not_overlap_the_window(self):
        native = self.native(False)
        cpu = native.cpu
        self.assertEqual(cpu.reg["Y"], 0x8c00)
        self.assertEqual(cpu.snapshot()["fixture"]["registers"]["Y"], 0x8c00)
        self.assertEqual((cpu.stack_lower_bound, cpu.stack_upper_bound), (0x8400, 0x8c00))
        for address in (0x6000, 0x6800, 0x6fff, 0x7fff, 0x8332, 0x83ff, 0x8c00, 0x8fff):
            self.assertFalse(cpu._is_ram(address))
        for address in (0x8400, 0x8bff, 0x9000, 0x9400):
            self.assertTrue(cpu._is_ram(address))
        with self.assertRaisesRegex(NativeExecutionError, "uninitialized"):
            cpu.read(0x8400)
        self.assertFalse(cpu.mmu_pages.is_bound)

    def test_entire_original_35_record_constructor_returns_with_actual_clear_loops(self):
        native = self.native()
        cpu = native.cpu
        self.assertEqual(len(native.static_buffer_startup_calls), 1)
        self.assertEqual(native.static_buffer_startup_calls[0]["descriptorWordRange"], [0x545, 0x5ae])
        self.assertTrue(native.static_buffer_startup_calls[0]["originalInitializerReturned"])
        for record in range(0x545, 0x5ae, 3):
            destination = cpu.read(record + 2)
            self.assertTrue(any(cpu.read(destination + n) for n in range(6)), hex(destination))
        pages = cpu.mmu_pages.snapshot()
        self.assertEqual((pages["freePages"], pages["ownedPages"], pages["windowAccessCount"]), (310, 15, 960))
        self.assertEqual(cpu.instruction_words.count(0x133b9), 960)
        self.assertTrue(all(row[1] == 0x133b9 for row in pages["windowAccessTail"]))
        self.assertTrue(all(words == [0] * 64 for words in pages["materializedPageWords"].values()))
        self.assertEqual(pages["input"]["initialPageWord"], 0xa55a)
        for token, (table, backing, exponent, _) in pages["owners"].items():
            self.assertEqual(cpu.read(table), token)
            self.assertGreaterEqual(native.live_pool_allocation_words(backing), 1 << exponent)
        self.assertEqual(cpu.reg["Y"], 0x8c00)
        self.assertEqual(cpu.frame_stack, [])
        self.assertIsNone(cpu._fault)
        self.assertTrue(cpu.buffer_registers.snapshot()["MMUWindowMapped"])
        for field in ("siliconCompatible", "physicalMappingVerified", "peripheralReady", "completeBoot"):
            self.assertFalse(pages[field])
        self.assertFalse(native.snapshot()["completeBoot"])

    def test_native_uart_and_audio_factories_share_ids_and_source_close_frees_actual_nodes(self):
        native = self.native()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.reference_stream_setup(105, 0x161e, 0, 0)
        sink = native.reference_stream_setup(104, 0)["returnedAL"]
        source = native.reference_stream_setup(81, sink)["returnedAL"]
        self.assertEqual((sink, source), (0xba5f, 0x2ea0))
        self.assertEqual(native.reference_stream_setup(82, source)["returnedAL"], sink)
        for channel in (0, 1):
            audio = native.reference_stream_setup(107, 3, 0, channel)["returnedAL"]
            self.assertNotEqual(audio, source)
            self.assertNotEqual(audio, 0)
            native._call(0x1a780, audio)
            self.assertNotEqual(native.cpu.reg["AL"], 0)
            self.assertEqual(native.reference_stream_setup(83, audio)["returnedAL"], 1)
            native._call(0x1a780, audio)
            self.assertEqual(native.cpu.reg["AL"], 0)
            before = native.cpu.snapshot()
            with self.assertRaises(ValueError):
                native.reference_stream_setup(83, audio)
            self.assertEqual(native.cpu.snapshot(), before)
        self.assertEqual(native.cpu.read(0xeae1), 0)
        head = native.cpu.read(0xe280)
        self.assertEqual((native.cpu.read(head), native.cpu.read(head + 6)), (0x0df7, 0))
        self.assertEqual(native.snapshot()["referenceAudioSourceHandles"], [])
        for address in (0xe280, 0xe281):
            self.assertNotIn(address, native.cpu._host_writes)
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)

    def test_first_demand_allocation_rolls_back_with_native_instruction_failure(self):
        native = self.native()
        cpu = native.cpu
        selector = cpu.read(0xe3b7)
        native._call(0x4df13, selector)
        backing = cpu.read(0x8000 + 4 * selector) + 0x8000
        self.assertEqual(cpu.read(backing), 0)
        cpu.write(0xffe3, 0x6000)
        cpu.write(0xffe0, 0xbeef)
        cpu.pc = 0x133b9
        before = (cpu.mmu_pages.snapshot(), dict(cpu.memory), cpu.reg.copy(), cpu.steps)
        write = cpu.mmu_pages.write

        def failing_write(*args):
            write(*args)
            raise ValueError("injected post-MMU store failure")

        with patch.object(cpu.mmu_pages, "write", side_effect=failing_write):
            with self.assertRaisesRegex(ValueError, "post-MMU"):
                cpu.step()
        self.assertEqual((cpu.mmu_pages.snapshot(), dict(cpu.memory), cpu.reg, cpu.steps), before)
        self.assertEqual(cpu.pc, 0x133b9)
        self.assertEqual(cpu.read(backing), 0)
        self.assertIsNotNone(cpu._fault)

    def test_original_teardown_releases_page_tokens_and_backing_separately(self):
        native = self.native()
        cpu = native.cpu
        backing = cpu.read(0x801c) + 0x8000
        before = cpu.mmu_pages.snapshot()
        native._call(0x1c56e, 0xe31b)
        after = cpu.mmu_pages.snapshot()
        self.assertEqual((after["ownedPages"], after["freePages"]), (before["ownedPages"] - 8, before["freePages"] + 8))
        self.assertEqual([cpu.read(0x801c + n) for n in (0, 1)], [0, 0])
        self.assertEqual(cpu.instruction_words.count(0x31742), 8)
        with self.assertRaises(ValueError):
            native.live_pool_allocation_words(backing)
        self.assertEqual(cpu.frame_stack, [])
        self.assertIsNone(cpu._fault)

    def test_original_uart_sink_descriptor_and_buffer_queries(self):
        native = self.initialized(start=True, native_buffer_startup=True,
            native_ps_reads=True, mmu_page_input=page_input(),
            uart_input=uart_tests.fixture(), native_irq_configuration=True)
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.reference_stream_setup(105, 0x161e, 0, 0)
        sink = native.reference_stream_setup(104, 0)["returnedAL"]
        cpu = native.cpu
        self.assertEqual(sink, 0xba5f)
        self.assertEqual([cpu.read(0x0df7 + offset) for offset in range(12)],
            [native.data.read(0x4df7 + offset) for offset in range(12)])

        for entry, argument, expected in ((0x1d294, 0, 0x03bf),
                                          (0x1d2b5, 0, 0),
                                          (0x1d2b5, 6, 0),
                                          (0x1d294, 0, 0x03b9),
                                          (0x1d284, 0, 0xd400),
                                          (0x1d274, 0, 1)):
            native._call(entry, sink, ah=argument)
            self.assertEqual(cpu.reg["AL"], expected, hex(entry))
        self.assertIsNone(cpu._fault)
        self.assertEqual(cpu.frame_stack, [])
        self.assertEqual(cpu.read(0xe087), 0)

        fixture_bytes = (0, 2, 0, 13, 5, 1)
        for offset, value in enumerate(fixture_bytes):
            cpu.write(0xd400 + offset, value)
        pages_before = deepcopy(cpu.mmu_pages._pages)
        accesses_before = len(cpu.mmu_pages._accesses)
        flush_start = len(cpu.instruction_words)
        native._call(0x1d274, sink, ah=len(fixture_bytes))
        self.assertEqual(cpu.reg["AL"], 1)
        self.assertEqual(cpu.mmu_pages._pages, pages_before)
        self.assertEqual(len(cpu.mmu_pages._accesses), accesses_before)
        flush_trace = cpu.instruction_words[flush_start:]
        self.assertIn(0x27da6, flush_trace)
        self.assertIn(0x188af, flush_trace)
        native._call(0x1d2b5, sink, ah=0)
        self.assertEqual(cpu.reg["AL"], 0)
        native._call(0x1d294, sink)
        self.assertEqual(cpu.reg["AL"], 0x03b9)
        self.assertEqual([cpu.read(0xd400 + offset) for offset in range(len(fixture_bytes))],
            list(fixture_bytes))
        self.assertIs(cpu.uart_registers.snapshot()["uartEvents"], False)

    def test_original_uart_sink_accepts_stock_guest_frames_and_programs_tx(self):
        _, scene = execute_scene(CORPUS, "UV-PRO")
        frames = [bytes.fromhex(value) for value in scene["guestUARTFrames"]]
        self.assertEqual([len(frame) for frame in frames], [6, 43])
        self.assertEqual(frames[1][3], 0x0d)

        native = self.initialized(start=True, native_buffer_startup=True,
            native_ps_reads=True, mmu_page_input=page_input(),
            uart_input=uart_tests.fixture(), native_irq_configuration=True)
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.reference_stream_setup(105, 0x161e, 0, 0)
        sink = native.reference_stream_setup(104, 0)["returnedAL"]
        cpu = native.cpu
        self.assertEqual(sink, 0xba5f)

        completed = 0
        for frame in frames:
            native._call(0x1d2b5, sink, ah=len(frame))
            self.assertEqual(cpu.reg["AL"], 0)
            native._call(0x1d284, sink)
            self.assertEqual(cpu.reg["AL"], 0xd400)
            for offset, value in enumerate(frame):
                cpu.write(0xd400 + offset, value)
            self.assertEqual(bytes(cpu.read(0xd400 + offset) for offset in range(len(frame))), frame)
            native._call(0x1d274, sink, ah=len(frame))
            self.assertEqual(cpu.reg["AL"], 1)
            native._call(0x1d294, sink)
            self.assertEqual(cpu.reg["AL"], 0x03bf - len(frame))
            dispatch_start = len(cpu.instruction_words)
            native._call(0x10902, 0)
            dispatch_trace = cpu.instruction_words[dispatch_start:]
            for entry in (0x18882, 0x2ac0b, 0x18843):
                self.assertIn(entry, dispatch_trace)
            self.assertEqual([cpu.read(address) for address in range(0xde03, 0xde08)],
                [1, 0xe3b1, completed, len(frame), 0])
            uart_state = cpu.uart_registers.snapshot()
            self.assertEqual([row["pc"] for row in uart_state["writeTail"][-4:]],
                [0x2274a, 0x2274e, 0x22750, 0x1886b])
            self.assertEqual([uart_state["words"][key] for key in ("f876", "f879", "f878")],
                [0x77, len(frame), 0])
            completion_start = len(cpu.instruction_words)
            native._call(0x10911, 0)
            completion_trace = cpu.instruction_words[completion_start:]
            for entry in (0x1888c, 0x15e24):
                self.assertIn(entry, completion_trace)
            completed += len(frame)
            self.assertEqual(cpu.read(0xde03), 0)
            self.assertEqual(cpu.read(0xe3b5), completed)
            native._call(0x1d294, sink)
            self.assertEqual(cpu.reg["AL"], 0x03bf)
            self.assertEqual(cpu.uart_registers.snapshot()["words"]["f86e"] & 4, 0)
        self.assertEqual(completed, 49)
        self.assertEqual(cpu.frame_stack, [])
        self.assertIsNone(cpu._fault)
        self.assertIs(cpu.uart_registers.snapshot()["uartEvents"], False)

    def test_uart_kick_and_completion_route_through_original_irq_vector(self):
        from native_irq_controller_diagnostic import NativeIRQControllerDiagnostic
        from native_irq_entry_output import NativeIRQEntryOutput
        from test_native_retained_clock import retention_input

        for completion_status in (4, 0):
            with self.subTest(completion_status=completion_status):
                native = self.initialized(start=True, native_buffer_startup=True,
                    native_ps_reads=True, mmu_page_input=page_input(),
                    uart_input=uart_tests.fixture(), native_irq_configuration=True,
                    retention_input=retention_input(), native_vm_loader_diagnostic=True)
                native.initialize_reference_psu()
                native.initialize_reference_charger()
                native.initialize_reference_uart()
                native.reference_stream_setup(105, 0x161e, 0, 0)
                sink = native.reference_stream_setup(104, 0)["returnedAL"]
                cpu = native.cpu
                native._call(0x1d2b5, sink, ah=6)
                for offset, value in enumerate((0xff, 0x80, 2, 0x0b, 1, 0x0a)):
                    cpu.write(0xd400 + offset, value)
                native._call(0x1d274, sink, ah=6)
                self.assertEqual(cpu.irq_registers._writes[-3:], [
                    (0x52, 0x14b8b, 0), (0x52, 0x14b8e, 1), (0x52, 0x14b90, 0)])

                native.enable_reference_vector_diagnostic()
                native.enable_reference_banked_context_diagnostic()
                cpu.irq_entry_output = NativeIRQEntryOutput(ffe6_sample=0xefe0)
                cpu.irq_controller_diagnostic = NativeIRQControllerDiagnostic(
                    3, 0x1c, subsequent_source_sample=7,
                    uart_status_sample=completion_status)

                def deliver_vector():
                    interrupted = 0x1d294
                    previous_rti = cpu.banked_registers.rti_count
                    trace_start = len(cpu.instruction_words)
                    cpu.pc = interrupted
                    cpu.banked_registers.switch(cpu, False)
                    cpu.flag_control = (cpu.flag_control & ~0x10) | 0x20
                    cpu.reg["X"], cpu.reg["XH"] = interrupted & 0xffff, interrupted >> 16
                    cpu._unknown_registers.difference_update(("X", "XH"))
                    cpu.pc = 0x1000e
                    for _ in range(30000):
                        if cpu.pc == interrupted and cpu.banked_registers.rti_count > previous_rti:
                            return cpu.instruction_words[trace_start:]
                        cpu.step()
                    self.fail("original IRQ vector did not return to the interrupted instruction")

                kick_trace = deliver_vector()
                for entry in (0x1005d, 0x10902, 0x18843, 0x100a8):
                    self.assertIn(entry, kick_trace)
                self.assertEqual(cpu.read(0xde03), 1)
                self.assertEqual(cpu.uart_registers.snapshot()["words"]["f879"], 6)

                completion_trace = deliver_vector()
                self.assertIn(0x1096f, completion_trace)
                self.assertIn(0x100a8, completion_trace)
                self.assertEqual(cpu.banked_registers.rti_count, 2)
                self.assertEqual(cpu.irq_controller_diagnostic.read_events[-1],
                    (0x10962, 0xf9b2, completion_status))
                self.assertEqual(cpu.irq_controller_diagnostic.write_events[-2],
                    (0x10965, 0xf9b3, completion_status))
                if completion_status:
                    for entry in (0x1096d, 0x10911, 0x1888c):
                        self.assertIn(entry, completion_trace)
                    self.assertEqual((cpu.read(0xde03), cpu.read(0xe3b5)), (0, 6))
                else:
                    self.assertNotIn(0x10911, completion_trace)
                    self.assertEqual((cpu.read(0xde03), cpu.read(0xe3b5)), (1, 0))
                self.assertIsNone(cpu._fault)
                self.assertIs(cpu.uart_registers.snapshot()["uartEvents"], False)

    def test_reference_uart_probe_captures_stock_frames_and_drives_vector(self):
        from native_irq_entry_output import NativeIRQEntryOutput
        from native_uart_transfer_probe import NativeUARTTransferProbe
        from test_native_retained_clock import retention_input

        _, scene = execute_scene(CORPUS, "UV-PRO")
        frames = [bytes.fromhex(value) for value in scene["guestUARTFrames"]]
        native = self.initialized(start=True, native_buffer_startup=True,
            native_ps_reads=True, mmu_page_input=page_input(),
            uart_input=uart_tests.fixture(), native_irq_configuration=True,
            retention_input=retention_input(), native_vm_loader_diagnostic=True)
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.reference_stream_setup(105, 0x161e, 0, 0)
        sink = native.reference_stream_setup(104, 0)["returnedAL"]
        native.enable_reference_vector_diagnostic()
        native.enable_reference_banked_context_diagnostic()
        cpu = native.cpu
        cpu.irq_entry_output = NativeIRQEntryOutput(ffe6_sample=0xefe0)
        probe = NativeUARTTransferProbe(cpu)

        for frame in frames:
            native._call(0x1d2b5, sink, ah=len(frame))
            native._call(0x1d284, sink)
            self.assertEqual(cpu.reg["AL"], 0xd400)
            for offset, value in enumerate(frame):
                cpu.write(0xd400 + offset, value)
            native._call(0x1d274, sink, ah=len(frame))
            previous_rti = cpu.banked_registers.rti_count
            cpu.pc = 0x1d294
            for _ in range(30000):
                probe.maybe_deliver()
                if (cpu.banked_registers.rti_count == previous_rti + 2
                        and not probe.fabric.pending_sources):
                    break
                cpu.step()
            else:
                self.fail("reference UART probe did not complete both stock IRQs")
            self.assertEqual(cpu.read(0xde03), 0)
            self.assertEqual(cpu.read(0xe3b5), sum(map(len, probe.transfers)))

        self.assertEqual(probe.transfers, frames)
        self.assertEqual([row["source"] for row in probe.deliveries],
            [0x1c, 7, 0x1c, 7])
        self.assertEqual([value for _, address, value in probe.fabric.write_events
                          if address == 0xf9b3], [4, 4])
        self.assertIsNone(cpu._fault)

    def test_original_partial_release_submits_addressed_clear_then_page_token(self):
        native = self.native()
        cpu = native.cpu
        backing = cpu.read(0x801c) + 0x8000
        token = cpu.read(backing)
        before = cpu.mmu_pages.snapshot()
        native._call(0x2afb4, 7, ah=0, stack_words=(64,))
        after = cpu.mmu_pages.snapshot()
        self.assertEqual(cpu.reg["AL"], 1)
        self.assertEqual(cpu.read(backing), 0)
        self.assertNotIn(token, after["owners"])
        self.assertEqual(after["pendingReleases"], {})
        self.assertEqual((after["ownedPages"], after["freePages"]), (before["ownedPages"] - 1, before["freePages"] + 1))
        for pc in (0x2afe2, 0x2afe4, 0x2afe6):
            self.assertIn(pc, cpu.instruction_words)
        self.assertEqual(cpu.frame_stack, [])
        self.assertIsNone(cpu._fault)

    def test_stack_arguments_frame_saves_and_original_return_preserve_separation(self):
        native = self.native(False)
        cpu = native.cpu
        arguments = tuple(range(8))
        native._call(0x10827, 0x1234, stack_words=arguments)
        self.assertEqual(cpu.reg["Y"], 0x8bf0)
        self.assertEqual([cpu.read(0x8bf0 + n) for n in range(8)], list(arguments))
        for bad in (list(arguments), arguments + (8,), (True,), (65536,)):
            before = cpu.snapshot()
            with self.assertRaises(ValueError):
                native._call(0x10827, 0, stack_words=bad)
            self.assertEqual(cpu.snapshot(), before)
        cpu.write(0xffe4, 0x8c00)
        cpu.write(0xffe3, RETURN_FIXTURE & 65535)
        cpu.write(0xffe2, RETURN_FIXTURE >> 16)
        cpu.pc = 0x1cb6a
        cpu.step()
        self.assertEqual(cpu.reg["Y"], 0x8bfe)
        self.assertEqual([cpu.read(a) for a in (0x8bfe, 0x8bff)], [RETURN_FIXTURE & 65535, RETURN_FIXTURE >> 16])
        cpu.pc = 0x1cb75
        cpu.step()
        self.assertEqual((cpu.pc, cpu.reg["Y"], cpu.frame_stack), (RETURN_FIXTURE, 0x8c00, []))
        self.assertEqual(cpu.mmu_pages.snapshot()["windowAccessCount"], 0)

    def test_profiles_are_exclusive_and_tokens_must_match_original_initialization(self):
        for value in ({}, True, page_input()):
            with self.assertRaises(ValueError):
                self.runtime(mmu_page_input=value)
        native = self.native(False)
        bad = page_tests.document()
        bad["freePageTokens"] = list(reversed(range(0x1a, 0x15f)))
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            native.cpu.buffer_registers.__class__(NativeMMUInput(
                b'{"kind":"UVPRO_NATIVE_MMU_INPUT","schema":1,"provenance":{"kind":"synthetic-fixture","label":"test"},"samples":[{"f8ab":1,"f8aa":2}]}'),
                page_model=native.cpu.mmu_pages)
        bad_native = self.initialized(start=False, native_buffer_startup=True, uart_input=uart_tests.fixture(),
            mmu_page_input=NativeMMUPageInput(page_tests.encoded(bad)))
        with self.assertRaisesRegex(ValueError, "differs from original"):
            bad_native.initialize_reference_controller()
        self.assertFalse(bad_native.cpu.mmu_pages.is_bound)
        self.assertEqual(bad_native.static_buffer_startup_calls, [])


class CoupledReferenceMMUTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        charger_tests.CoupledPowerStartupTests.setUpClass.__func__(cls)

    runtime = charger_tests.NativeChargerStartupTests.runtime
    initialized = charger_tests.NativeChargerStartupTests.initialized
    session = charger_tests.CoupledPowerStartupTests.session

    def test_guest_executes_uart_and_audio_open_close_then_reaches_reset_source(self):
        from vm_heap_input import AssistedHeapInput
        from vm_uart_stream import VirtualUARTInput
        native = self.initialized(native_buffer_startup=True, native_ps_reads=True,
            mmu_page_input=page_input(), uart_input=uart_tests.fixture())
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=AssistedHeapInput(charger_tests.heap_tests.encoded(charger_tests.heap_tests.fixture(fillWord=0))),
            uart_input=VirtualUARTInput(charger_tests.uart_tests.encoded(charger_tests.uart_tests.fixture(capacityWords=1024))))
        report = session.advance(150000)
        self.assertEqual(report["pendingTrap"]["selector"], 180, report["stop"])
        self.assertGreater(report["guestInstructionsModeled"], 88000)
        self.assertEqual([row["selector"] for row in native.reference_stream_setup_calls], [105, 104, 81, 82, 107, 83, 107, 83])
        self.assertEqual([row["returnedAL"] for row in native.reference_stream_setup_calls if row["selector"] == 83], [1, 1])
        self.assertEqual(native.snapshot()["referenceAudioSourceHandles"], [])
        self.assertTrue(all(row["released"] for row in native.vm_messages.transfers))
        self.assertEqual(session.model.reg["Y"], 0x4e0)
        self.assertEqual(native.cpu.frame_stack, [])
        self.assertIsNone(native.cpu._fault)
        for field in ("completeBoot", "producedUARTTraffic", "producedUARTDrawing", "hardwareAccess"):
            self.assertFalse(report[field])
        self.assertEqual(session.advance(100), report)


if __name__ == "__main__":
    unittest.main()
