import hashlib
import json
import unittest

from vm_uart_stream import VirtualUARTInput, VirtualUARTStream


def fixture(**changes):
    value = {"kind": "UVPRO_VIRTUAL_UART_INPUT", "schema": 1,
             "provenance": {"kind": "synthetic-fixture", "label": "UART test"},
             "configurationWords": [0x161E, 0, 0], "sinkHandle": 0xBA5F,
             "sourceHandle": 0x2EA0, "capacityWords": 4, "ctsWord": 0}
    value.update(changes)
    return value


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode()


class VirtualUARTInputTests(unittest.TestCase):
    def test_exact_schema_and_duplicate_keys(self):
        for field in fixture():
            value = fixture()
            del value[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                VirtualUARTInput(encoded(value))
            raw = b"{" + encoded(field) + b":" + encoded(fixture()[field]) + b"," + encoded(fixture())[1:]
            with self.subTest(duplicate=field), self.assertRaises(ValueError):
                VirtualUARTInput(raw)
        for field, value in fixture()["provenance"].items():
            raw = encoded(fixture()).replace(b'"provenance":{',
                                            b'"provenance":{' + encoded(field) + b":" + encoded(value) + b",")
            with self.subTest(duplicate_provenance=field), self.assertRaises(ValueError):
                VirtualUARTInput(raw)
        with self.assertRaises(ValueError):
            VirtualUARTInput(encoded(fixture(extra=0)))

    def test_raw_bytes_and_json_bounds(self):
        raw = encoded(fixture())
        class BytesSubclass(bytes):
            pass
        for invalid in (None, True, {}, raw.decode(), bytearray(raw), memoryview(raw),
                        BytesSubclass(raw), b"", raw.ljust(8193), b"{", b"\xff", b"[]",
                        b"null", b"true", b"1", b"{} trailing", b"[" * 2000):
            with self.subTest(invalid_type=type(invalid)), self.assertRaises(ValueError):
                VirtualUARTInput(invalid)
        bounded = raw.ljust(8192)
        self.assertEqual(VirtualUARTInput(bounded).sha256, hashlib.sha256(bounded).hexdigest())

    def test_fixed_fields_and_configuration_reject_coercion(self):
        cases = {"kind": (None, True, "other"), "schema": (True, 1.0, 0, 2, "1"),
                 "sinkHandle": (True, 0xBA5F + 0.0, "47711", -1, 0, 0x1BA5F),
                 "sourceHandle": (False, 0x2EA0 + 0.0, "11936", -1, 0, 0x12EA0),
                 "capacityWords": (True, False, 1.0, "1", 0, -1, 1025),
                 "ctsWord": (True, False, -1, 65536, "0", 0.0),
                 "configurationWords": (None, {}, "161e", [], [0, 0], [0] * 4,
                                        [True, 0, 0], [0, False, 0], [0, 0, 1.0],
                                        [-1, 0, 0], [0, 65536, 0])}
        for field, invalids in cases.items():
            for invalid in invalids:
                with self.subTest(field=field, invalid=invalid), self.assertRaises(ValueError):
                    VirtualUARTInput(encoded(fixture(**{field: invalid})))
        for capacity in (1, 1024):
            source = VirtualUARTInput(encoded(fixture(capacityWords=capacity, configurationWords=[0, 65535, 0])))
            self.assertEqual(source.capacity_words, capacity)
            self.assertEqual(source.configuration_words, (0, 65535, 0))

    def test_provenance_is_explicit_and_bounded(self):
        invalids = (None, True, [], {}, "synthetic-fixture", {"kind": "synthetic-fixture"},
                    {"label": "test"}, {"kind": "capture", "label": "test"},
                    {"kind": "synthetic-fixture", "label": "test", "extra": 0})
        for provenance in invalids:
            with self.subTest(provenance=provenance), self.assertRaises(ValueError):
                VirtualUARTInput(encoded(fixture(provenance=provenance)))
        for label in (None, True, 1, [], {}, "", " \t\n", "x" * 1025):
            with self.subTest(label=label), self.assertRaises(ValueError):
                VirtualUARTInput(encoded(fixture(provenance={"kind": "synthetic-fixture", "label": label})))
        for label in (" x ", "x" * 1024):
            self.assertEqual(VirtualUARTInput(encoded(fixture(
                provenance={"kind": "synthetic-fixture", "label": label}))).label, label)

    def test_immutable_input_and_detached_reports(self):
        source = VirtualUARTInput(encoded(fixture()))
        original = source.to_report()
        for name in (*source.__slots__, "extra"):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    setattr(source, name, None)
                with self.assertRaises(AttributeError):
                    delattr(source, name)
        self.assertFalse(hasattr(source, "__dict__"))
        report = source.to_report()
        report["configurationWords"][0] = 0
        report["provenance"]["label"] = "changed"
        self.assertEqual(source.to_report(), original)
        for key in ("physicalUARTAccess", "nativeUARTInstructionsExecuted",
                    "timingAccurate", "receivedBytesInvented"):
            self.assertIs(original[key], False)


class VirtualUARTStreamTests(unittest.TestCase):
    def stream(self, capacity=4):
        stream = VirtualUARTStream(VirtualUARTInput(encoded(fixture(capacityWords=capacity))))
        stream.configure(0x161E, 0, 0)
        return stream

    def assert_atomic(self, stream, operation):
        before = stream.snapshot()
        cells = list(stream._cells)
        with self.assertRaises(ValueError):
            operation()
        self.assertEqual(stream.snapshot(), before)
        self.assertEqual(stream._cells, cells)

    def test_rx_credit_preserves_byte_order_and_session_limit(self):
        stream = self.stream()
        self.assertEqual(stream.rx_credit, 0)
        stream.register_task(stream.sink(), 1)
        stream.enable_rx()
        self.assertEqual(stream.rx_map(stream.rx_source), 0xe400)
        self.assertTrue(stream.rx_is_reserved_word(0xe400))
        self.assertFalse(stream.rx_is_reserved_word(0x7000))
        data = bytes(range(256)) * 4
        stream.rx_feed(data)
        self.assertEqual(stream.rx_credit, 0)
        self.assert_atomic(stream, lambda: stream.rx_feed(b"!"))
        stream.rx_drop(stream.rx_source, 17)
        self.assertEqual(stream.rx_credit, 17)
        stream.rx_feed(b"!" * 17)
        self.assertEqual(bytes(stream.rx_read(0xe400 + i) for i in range(1024)),
                         data[17:] + b"!" * 17)
        stream.rx_drop(stream.rx_source, 1024)
        for _ in range(62):
            stream.rx_feed(data)
            stream.rx_drop(stream.rx_source, 1024)
        self.assertEqual(stream.rx_credit, 1007)
        stream.rx_feed(data[:1007])
        stream.rx_drop(stream.rx_source, 1007)
        self.assertEqual(stream.rx_credit, 0)

    def test_explicit_input_configuration_and_handle_identity(self):
        class InputSubclass(VirtualUARTInput):
            pass
        for invalid in (None, True, {}, encoded(fixture()), InputSubclass(encoded(fixture()))):
            with self.subTest(input_type=type(invalid)), self.assertRaises(ValueError):
                VirtualUARTStream(invalid)
        stream = VirtualUARTStream(VirtualUARTInput(encoded(fixture())))
        self.assertIsNone(stream.snapshot()["configuration"])
        self.assertEqual(stream.snapshot()["transmissions"], [])
        self.assertEqual(stream.snapshot()["captureSHA256"], hashlib.sha256(b"").hexdigest())
        for operation in (stream.sink, lambda: stream.map(0xBA5F),
                          lambda: stream.source_from_sink(0xBA5F),
                          lambda: stream.sink_from_source(0x2EA0),
                          lambda: stream.claim(0xBA5F, 1)):
            self.assert_atomic(stream, operation)
        stream.configure(0x161E, 0, 0)
        before = stream.snapshot()
        stream.configure(0x161E, 0, 0)
        self.assertEqual(stream.snapshot(), before)
        for words in ((0, 0, 0), (0x161E, False, 0), (0x161E, 0, 0.0), (0x1161E, 0, 0)):
            self.assert_atomic(stream, lambda: stream.configure(*words))
        self.assertEqual(stream.sink(), 0xBA5F)
        self.assertEqual(stream.source_from_sink(0xBA5F), 0x2EA0)
        self.assertEqual(stream.sink_from_source(0x2EA0), 0xBA5F)
        for handle in (True, False, -1, 0, 0x1BA5F, 0x12EA0, 0xBA5F + 0.0, "sink"):
            for operation in (stream.source_from_sink, stream.sink_from_source, stream.slack,
                              stream.map, lambda h: stream.claim(h, 1),
                              lambda h: stream.flush(h, 1), lambda h: stream.register_task(h, 1)):
                self.assert_atomic(stream, lambda: operation(handle))

    def test_task_registration_never_generates_messages(self):
        stream = self.stream()
        self.assertEqual(stream.register_task(0xBA5F, 1), 0)
        self.assertEqual(stream.register_task(0xBA5F, 65535), 1)
        self.assertEqual(stream.register_task(0xBA5F, 65535), 65535)
        for task in (0, -1, 65536, True, False, 1.0, None):
            self.assert_atomic(stream, lambda: stream.register_task(0xBA5F, task))
        self.assertEqual(stream.snapshot()["generatedPeerMessages"], 0)
        self.assertEqual(stream.transmissions, [])

    def test_reserved_window_is_not_mapping_or_ownership(self):
        stream = self.stream(1)
        for pointer in range(0xD400, 0xD800):
            self.assertTrue(stream.is_reserved_word(pointer))
            self.assertFalse(stream.contains(pointer))
        for pointer in (True, -1, 0xD3FF, 0xD800, 0x1D400, 0xD400 + 0.0):
            self.assertFalse(stream.is_reserved_word(pointer))
        self.assertEqual(stream.map(0xBA5F), 0xD400)
        self.assertEqual(stream.slack(0xBA5F), 1)
        self.assertFalse(stream.contains(0xD400))
        self.assertEqual(stream.transmissions, [])
        before = stream.snapshot()
        self.assertEqual(stream.map(0xBA5F), 0xD400)
        self.assertEqual(stream.snapshot(), before)

    def test_claims_map_and_uninitialized_cells(self):
        stream = self.stream()
        self.assertEqual(stream.cts(), 0)
        self.assertEqual(stream.claim(0xBA5F, 0), 0)
        self.assertEqual(stream.claim(0xBA5F, 2), 0)
        before = stream.snapshot()
        self.assertEqual(stream.claim(0xBA5F, 0), 2)
        self.assertEqual(stream.snapshot(), before)
        self.assertFalse(stream.contains(0xD400))
        self.assert_atomic(stream, lambda: stream.write(0xD400, 0))
        self.assertEqual(stream.map(0xBA5F), 0xD400)
        self.assertTrue(stream.contains(0xD400, 2, writing=True))
        self.assert_atomic(stream, lambda: stream.read(0xD400))
        self.assertEqual(stream.claim(0xBA5F, 2), 2)
        before = stream.snapshot()
        self.assertEqual(stream.claim(0xBA5F, 1), 0xFFFF)
        self.assertEqual(stream.snapshot(), before)
        self.assertEqual(stream.slack(0xBA5F), 0)
        for count in (-1, True, False, 1.0, 65536):
            self.assert_atomic(stream, lambda: stream.claim(0xBA5F, count))
        for pointer, count in ((0xD3FF, 1), (0xD404, 1), (0xD403, 2), (0xFFFF, 2),
                               (0x1D400, 1), (True, 1), (0xD400, True), (0xD400, 0),
                               (0xD400, -1), (0xD400, 65536)):
            self.assertFalse(stream.contains(pointer, count))
        for pointer in (0xD3FF, 0xD404, 0xFFFF, True, 0xD400 + 0.0):
            self.assert_atomic(stream, lambda: stream.read(pointer))
            self.assert_atomic(stream, lambda: stream.write(pointer, 0))
        for value in (True, False, -1, 256, 1.0, None):
            self.assert_atomic(stream, lambda: stream.write(0xD400, value))

    def test_partial_flush_preserves_initialization_and_actual_byte_identity(self):
        stream = self.stream()
        stream.map(0xBA5F)
        stream.claim(0xBA5F, 4)
        stream.write(0xD400, 0)
        stream.write(0xD402, 255)
        self.assert_atomic(stream, lambda: stream.flush(0xBA5F, 5))
        self.assert_atomic(stream, lambda: stream.flush(0xBA5F, 3))
        self.assertIs(stream.flush(0xBA5F, 1), True)
        self.assert_atomic(stream, lambda: stream.read(0xD400))
        self.assertEqual(stream.read(0xD401), 255)
        stream.write(0xD400, 0x81)
        self.assertIs(stream.flush(0xBA5F, 2), True)
        self.assert_atomic(stream, lambda: stream.read(0xD400))
        self.assertEqual(stream.claim(0xBA5F, 3), 1)
        for offset, value in enumerate(b"test"):
            stream.write(0xD400 + offset, value)
        stream.flush(0xBA5F, 4)
        self.assertEqual(stream.transmissions, [b"\x00", b"\x81\xff", b"test"])
        self.assertEqual(stream.snapshot()["transmittedBytes"], 7)
        self.assertEqual(stream.snapshot()["captureSHA256"], hashlib.sha256(b"\x00\x81\xfftest").hexdigest())
        self.assertEqual(stream.snapshot()["claimed"], 0)
        for count in (0, -1, True, 1.0, 1, 65536):
            self.assert_atomic(stream, lambda: stream.flush(0xBA5F, count))

    def test_capture_byte_budget_is_atomic_at_real_limit(self):
        stream = self.stream(1024)
        stream.map(0xBA5F)
        payload = bytes(range(256)) * 4
        for _ in range(1024):
            stream.claim(0xBA5F, 1024)
            for offset, value in enumerate(payload):
                stream.write(0xD400 + offset, value)
            stream.flush(0xBA5F, 1024)
        self.assertEqual(stream.snapshot()["transmittedBytes"], 1024 * 1024)
        self.assertEqual(stream.snapshot()["captureSHA256"], hashlib.sha256(payload * 1024).hexdigest())
        stream.claim(0xBA5F, 1)
        stream.write(0xD400, 42)
        self.assert_atomic(stream, lambda: stream.flush(0xBA5F, 1))
        self.assertEqual(stream.read(0xD400), 42)

    def test_flush_budget_is_atomic_at_real_limit(self):
        stream = self.stream(1)
        stream.map(0xBA5F)
        for _ in range(4096):
            stream.claim(0xBA5F, 1)
            stream.write(0xD400, 7)
            stream.flush(0xBA5F, 1)
        self.assertEqual(len(stream.transmissions), 4096)
        stream.claim(0xBA5F, 1)
        stream.write(0xD400, 8)
        self.assert_atomic(stream, lambda: stream.flush(0xBA5F, 1))
        self.assertEqual(stream.read(0xD400), 8)

    def test_detached_snapshots_and_no_generated_data(self):
        stream = self.stream()
        stream.map(0xBA5F)
        stream.claim(0xBA5F, 1)
        stream.write(0xD400, 42)
        self.assertEqual(stream.transmissions, [])
        stream.flush(0xBA5F, 1)
        original = stream.snapshot()
        snapshot = stream.snapshot()
        snapshot["input"]["provenance"]["label"] = "changed"
        snapshot["input"]["configurationWords"].clear()
        snapshot["configuration"].clear()
        snapshot["transmissions"][0]["bytesHex"] = "fake"
        stream.transmissions.clear()
        self.assertEqual(stream.snapshot(), original)
        self.assertEqual(original["transmissions"], [{"bytesHex": "2a"}])
        self.assertEqual(original["generatedPeerMessages"], 0)
        for key in ("hardwareAccess", "fullBoot", "nativeUARTInstructionsExecuted",
                    "timingAccurate", "receivedBytesInvented"):
            self.assertIs(original[key], False)


if __name__ == "__main__":
    unittest.main()
