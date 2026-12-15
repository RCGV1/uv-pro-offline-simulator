"""Offline alias ownership evidence from original native/guest startup bodies."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_native_adc_hle as adc_tests
import test_native_charger_startup as startup_tests
import test_native_uart_registers as uart_tests
import test_vm_assisted_hle as assisted_tests
from native_vm_messages import NativeVMMessageBridge
from test_native_micbias_execution import micbias_input
from test_native_reference_mmu import page_input
from test_native_reset_execution import reset_input
from vm_assisted_hle import AssistedMemoryVM
from vm_isa_model import UnsupportedInstruction


class NativePayloadAliasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        startup_tests.CoupledPowerStartupTests.setUpClass.__func__(cls)

    runtime = startup_tests.NativeChargerStartupTests.runtime
    initialized = startup_tests.NativeChargerStartupTests.initialized
    session = startup_tests.CoupledPowerStartupTests.session
    board = adc_tests.NativeADCHLETests.board

    def native(self, **changes):
        options = dict(native_att_startup=True, native_adc_requests=True,
            native_payload_aliases=True, native_buffer_startup=True, native_ps_reads=True,
            mmu_page_input=page_input(), uart_input=uart_tests.fixture(),
            reset_input=reset_input(0), micbias_input=micbias_input())
        options.update(changes)
        return self.initialized(**options)

    def pending_configuration(self):
        native = self.native()
        native.initialize_reference_att()
        native.initialize_reference_psu()
        native.initialize_reference_charger()
        native.initialize_reference_uart()
        native.initialize_reference_power_source()
        session = self.session(1, logical_stack_contract=True, native_controller=native,
            heap_input=startup_tests.AssistedHeapInput(startup_tests.heap_tests.encoded(
                startup_tests.heap_tests.fixture(fillWord=0))),
            uart_input=startup_tests.VirtualUARTInput(startup_tests.uart_tests.encoded(
                startup_tests.uart_tests.fixture(capacityWords=1024))))
        bridge = native.vm_messages
        take = bridge.take_confirmation

        def pause(consumer, *, now_ms):
            confirmation = native.primitive_confirmation()
            if confirmation is not None and confirmation['words'][0] == 0xe24:
                raise UnsupportedInstruction('test pause before original configuration delivery')
            return take(consumer, now_ms=now_ms)

        with patch.object(bridge, 'take_confirmation', side_effect=pause):
            report = session.advance(180000)
        self.assertIn('test pause before original configuration delivery', report['stop']['detail'])
        self.assertIsNone(native.cpu._fault)
        self.assertEqual(native.cpu.frame_stack, [])
        return native, session

    def test_actual_startup_high_handles_keep_live_heap_disjoint_and_free_native_identity(self):
        native, session = self.pending_configuration()
        bridge, cpu, model = native.vm_messages, native.cpu, session.model
        pending = native.primitive_confirmation()
        self.assertEqual(pending['words'], (0xe24, 0x10, 0))
        self.assertEqual(pending['nativeProducerStore']['storeWord'], 0x60bca)
        self.assertTrue(any(row['words'][0] == 0xc24 for row in native.requests))
        heap = deepcopy((model.heap.blocks, model.memory[0x1000:0x4000]))
        physical = pending['nativePayload']
        capacity = native.live_pool_allocation_words(physical)
        expected_alias = bridge._next_guest_payload(capacity)
        original = tuple(cpu.read(physical + n) for n in range(capacity))
        writes, write = [], cpu.write

        def observe(address, value):
            writes.append(address)
            return write(address, value)

        with patch.object(cpu, 'write', side_effect=observe):
            with patch.object(native, '_call', wraps=native._call) as calls:
                delivery = bridge.take_confirmation(0x400, now_ms=model.messages.now_ms)
        self.assertEqual([call.args[0] for call in calls.call_args_list], [0x3072f, 0x4f116])
        self.assertEqual(delivery['nativePayload'], physical)
        self.assertEqual(delivery['logicalPayload'], expected_alias)
        self.assertEqual(delivery['words'], capacity)
        self.assertFalse(delivery['payloadCopied'])
        self.assertTrue(delivery['nativeMessageWaitExecuted'])
        self.assertTrue(delivery['payloadPointerTranslated'])
        self.assertFalse(set(writes).intersection(range(physical, physical + capacity)))
        self.assertEqual(tuple(cpu.read(physical + n) for n in range(capacity)), original)
        live = list(bridge.owned.values())
        high = [row for row in live if row['nativeLogicalPayload'] >= 0x1000]
        self.assertTrue(high, live)
        self.assertTrue(model.heap.blocks)
        self.assertTrue(any(model.heap.contains(row['nativeLogicalPayload'], 1) for row in high))
        for row in live:
            pointer, logical = row['logicalPayload'], row['nativeLogicalPayload']
            self.assertNotEqual(pointer, logical)
            self.assertNotEqual(pointer, row['nativePayload'])
            self.assertTrue(0xd800 <= pointer < pointer + row['words'] <= 0xf000)
            self.assertEqual(native.live_pool_allocation_words(row['nativePayload']), row['words'])
            self.assertEqual(tuple(model.read(pointer + n) for n in range(row['words'])),
                tuple(cpu.read(row['nativePayload'] + n) for n in range(row['words'])))
            self.assertTrue(model.buffer_valid(pointer, row['words']))
            self.assertFalse(model.buffer_valid(pointer, row['words'] + 1))
        spans = sorted((row['logicalPayload'], row['words']) for row in live)
        for (pointer, words), (following, _) in zip(spans, spans[1:]):
            self.assertLessEqual(pointer + words, following)
        self.assertEqual((model.heap.blocks, model.memory[0x1000:0x4000]), heap)
        pointer = delivery['logicalPayload']
        model.write(pointer + 2, 0x55aa)
        self.assertEqual(cpu.read(physical + 2), 0x55aa)
        cpu.write(physical + 2, original[2])
        self.assertEqual(model.read(pointer + 2), original[2])
        # Reverse delivery order while ATT and ADC descriptors remain owned.
        adc = deepcopy(native.adc_requests._pending_records())
        for row in reversed(live):
            logical, pointer = row['nativeLogicalPayload'], row['logicalPayload']
            slot = 0xe18e + 2 * (logical >> 8)
            before = len(cpu.instruction_words)
            with patch.object(native, '_call', wraps=native._call) as calls:
                freed = bridge.release(row['messageID'], pointer)
            calls.assert_called_once_with(0x4f0c8, row['messageID'], ah=logical)
            self.assertTrue(freed['nativeMessageFreeExecuted'])
            self.assertGreater(freed['modeledFreeSteps'], 0)
            for pc in (0x4f0c8, 0x1563e, 0x1b91d, 0x1480d):
                self.assertIn(pc, cpu.instruction_words[before:])
            self.assertEqual((cpu.read(slot), cpu.read(slot + 1)), (0, 0))
            self.assertLessEqual(bridge._next_guest_payload(row['words']), pointer)
            self.assertFalse(cpu.read(0xe20e + ((logical >> 8) >> 4)) & (1 << ((logical >> 8) & 15)))
            for offset in range(row['words']):
                self.assertTrue(bridge.is_released_word(pointer + offset))
                with self.assertRaisesRegex(UnsupportedInstruction, 'freed native VM payload'):
                    model.read(pointer + offset)
                with self.assertRaisesRegex(UnsupportedInstruction, 'freed native VM payload'):
                    model.write(pointer + offset, 0)
            self.assertEqual(native.adc_requests._pending_records(), adc)
            bridge._validate_att_binding()
            native.adc_requests._validate_binding()
        self.assertEqual((model.heap.blocks, model.memory[0x1000:0x4000]), heap)
        self.assertEqual(bridge._next_guest_payload(256), 0xd800)
        self.assertEqual(model.uart.transmissions, [])
        self.assertEqual(bridge.snapshot()['payloadsSynthesized'], 0)
        self.assertFalse(native.snapshot()['completeBoot'])

    def test_wrong_identity_modified_span_and_payload_reject_without_native_calls(self):
        native, session = self.pending_configuration()
        bridge, cpu = native.vm_messages, native.cpu
        row = bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
        pointer, logical = row['logicalPayload'], row['nativeLogicalPayload']
        slot = 0xe18e + 2 * (logical >> 8)

        def rejected(message, address):
            before = deepcopy((cpu.snapshot(), bridge.snapshot(), cpu._ram))
            with patch.object(native, '_call', wraps=native._call) as calls:
                with self.assertRaises(ValueError):
                    bridge.release(message, address)
            calls.assert_not_called()
            self.assertEqual((cpu.snapshot(), bridge.snapshot(), cpu._ram), before)

        for message, address in ((0x8006, pointer), (True, pointer), (0x8004, True),
                (0x8004, pointer + 1), (0x8004, logical), (0x8004, row['nativePayload'])):
            rejected(message, address)
        for address, value in ((slot, row['nativePayload'] + 1), (slot + 1, row['words'] + 1),
                (row['nativePayload'], 0xe1a), (row['nativePayload'] + 2, 1)):
            old = cpu.read(address)
            cpu.write(address, value)
            rejected(0x8004, pointer)
            cpu.write(address, old)
        bridge.release(0x8004, pointer)
        rejected(0x8004, pointer)

    def test_exhaustion_preflights_original_pending_reply_before_native_calls(self):
        native, session = self.pending_configuration()
        bridge = native.vm_messages
        actual_owned = bridge.owned
        # Explicit occupancy fixtures test preflight, not native provenance.
        fixtures = ({0xd800 + n * 256: {'words': 256, 'primitiveType': 0xe24} for n in range(24)},
            {0xd800 + n: {'words': 1, 'primitiveType': 0xe24} for n in range(64)})
        for occupied in fixtures:
            with self.subTest(spans=len(occupied)):
                bridge.owned = occupied
                before = deepcopy((native.cpu.snapshot(), native.cpu._ram, bridge.snapshot()))
                with patch.object(native, '_call', wraps=native._call) as calls:
                    with self.assertRaisesRegex(ValueError, 'alias.*(exhausted|budget)'):
                        bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)
                calls.assert_not_called()
                self.assertEqual((native.cpu.snapshot(), native.cpu._ram, bridge.snapshot()), before)
                self.assertEqual(native.primitive_confirmation()['words'][0], 0xe24)
        bridge.owned = actual_owned
        self.assertEqual(bridge.take_confirmation(0x400, now_ms=session.model.messages.now_ms)['primitiveType'], 0xe24)

    def test_first_fit_capacity_holes_adjacent_bounds_and_released_word_reuse(self):
        bridge = self.native(start=False).vm_messages
        self.assertEqual(bridge.payload_window(), (0xd800, 0xf000))
        self.assertEqual(bridge._next_guest_payload(256), 0xd800)
        bridge.owned = {0xd800: {'words': 8}, 0xd808: {'words': 4}, 0xd810: {'words': 8}}
        self.assertEqual(bridge._next_guest_payload(4), 0xd80c)
        self.assertEqual(bridge._next_guest_payload(5), 0xd818)
        self.assertTrue(bridge.contains(0xd800, 8))
        self.assertFalse(bridge.contains(0xd800, 9))
        self.assertTrue(bridge.contains(0xd808, 4))
        self.assertFalse(bridge.contains(0xd80b, 2))
        self.assertFalse(bridge.contains(0xd80c))
        bridge.freed.append({'logicalPayload': 0xd800, 'words': 8})
        del bridge.owned[0xd800]
        self.assertEqual(bridge._next_guest_payload(8), 0xd800)
        self.assertTrue(all(bridge.is_released_word(p) for p in range(0xd800, 0xd808)))
        bridge.owned[0xd800] = {'words': 4}
        self.assertFalse(bridge.is_released_word(0xd803))
        self.assertTrue(bridge.is_released_word(0xd804))
        bridge.owned = {0xd800 + n * 256: {'words': 256} for n in range(23)}
        self.assertEqual(bridge._next_guest_payload(256), 0xef00)
        bridge.owned[0xef00] = {'words': 256}
        with self.assertRaisesRegex(ValueError, 'exhausted'):
            bridge._next_guest_payload(1)
        for pointer in (0xd7ff, 0xf000, True):
            self.assertFalse(bridge.is_reserved_word(pointer))
        for pointer in (0xd800, 0xefff):
            self.assertTrue(bridge.is_reserved_word(pointer))

    def test_alias_size_and_boolean_contracts_are_strict(self):
        bridge = self.native(start=False).vm_messages
        for value in (None, False, True, 0, -1, 257, 1.0, '4', [], {}):
            with self.subTest(words=value), self.assertRaises(ValueError):
                bridge._next_guest_payload(value)
        for value in (None, 0, 1, 0.0, 'true', [], {}):
            with self.subTest(flag=value):
                with self.assertRaises(ValueError):
                    NativeVMMessageBridge(None, payload_aliases=value)
                with self.assertRaisesRegex(ValueError, 'native payload aliases'):
                    self.runtime(native_payload_aliases=value)
        for options in ({}, {'native_vm_messages': False, 'experimental_rfcomm_tasks': False,
                'native_version_messages': False}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, 'native payload aliases'):
                self.runtime(native_payload_aliases=True, **options)
        native = self.native(start=False)
        self.assertTrue(native.native_payload_aliases)
        self.assertEqual(native.vm_messages.payload_window(), (0xd800, 0xf000))
        default = self.runtime()
        self.assertFalse(default.native_payload_aliases)
        self.assertIsNone(default.vm_messages.payload_window())
        with self.assertRaisesRegex(ValueError, 'reference MMU page profile'):
            NativeVMMessageBridge(default, payload_aliases=True)

    def test_assisted_vm_rejects_rom_and_global_collisions_at_alias_boundary(self):
        native = self.native(start=False)
        base = assisted_tests.AssistedMemoryTests().fixture(18)
        options = dict(logical_stack_contract=True, native_controller=native)
        for constants, globals_end in (([0] * (0xd801 - 0x7400), 0x8f7), ((), 0xd801)):
            with self.subTest(constants=len(constants), globals_end=globals_end):
                before = deepcopy(native.snapshot())
                with self.assertRaisesRegex(ValueError, 'alias window cannot shadow'):
                    AssistedMemoryVM(base.words, constants, base.api_names, globals_end=globals_end, **options)
                self.assertEqual(native.snapshot(), before)
        model = AssistedMemoryVM(base.words, [0] * (0xd800 - 0x7400), base.api_names, **options)
        self.assertEqual(model.rom_end, 0xd800)
        for pointer in (0xd800, 0xefff):
            self.assertFalse(model.buffer_valid(pointer, 1))
            for operation in (lambda: model.read(pointer), lambda: model.write(pointer, 1)):
                with self.assertRaisesRegex(UnsupportedInstruction, 'unowned native VM handle'):
                    operation()


if __name__ == '__main__':
    unittest.main()
