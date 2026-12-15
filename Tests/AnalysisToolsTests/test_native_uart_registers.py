"""Static configuration tests only: no native execution or UART traffic."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Scripts"))
import inspect_native_stack as native_source
import native_uart_registers as uart
from native_xap_execution import NativeExecutionError


def document():
    return {"kind": "UVPRO_NATIVE_UART_INPUT", "schema": 1,
            "provenance": {"kind": "synthetic-fixture", "label": "offline UART trim"},
            "hostInterfaceWord": 4,
            "latchedWords": {"f87c": 0xA5A5, "f87e": 0x1234,
                             "f86e": 0xFFFF, "0043": 0xABCD}}


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode()


def fixture(value=None):
    return uart.NativeUARTInput(encoded(document() if value is None else value))


class NativeUARTInputTests(unittest.TestCase):
    def test_bounds_hash_immutability_and_detachment(self):
        raw = encoded(document())
        source = uart.NativeUARTInput(raw)
        self.assertEqual(source.sha256, hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(source.sha256, uart.NativeUARTInput(raw + b" ").sha256)
        uart.NativeUARTInput(raw + b" " * (8192 - len(raw)))
        before = source.to_report()
        report = source.to_report()
        report["latchedWords"].clear()
        report["hostInterfaceWord"] = 0
        self.assertEqual(source.to_report(), before)
        self.assertFalse(hasattr(source, "__dict__"))
        for name in (*source.__slots__, "extra"):
            with self.assertRaises(AttributeError):
                setattr(source, name, None)
            with self.assertRaises(AttributeError):
                delattr(source, name)
        with self.assertRaises(TypeError):
            source.latched_words["f87c"] = 0
        with self.assertRaises(AttributeError):
            source.__init__(raw)

    def test_malformed_nonbytes_duplicates_and_recursion(self):
        class BytesSubclass(bytes):
            pass
        raw = encoded(document())
        invalid = [None, {}, raw.decode(), bytearray(raw), memoryview(raw), BytesSubclass(raw),
                   b"", b"{", b"\xff", b"null", b"[]", b"true", b"1", b" " * 8193,
                   b"[" * 3000 + b"]" * 3000]
        # Duplicate keys are rejected at every object level, including escaped aliases.
        for key, token in (("schema", b"1"), ("hostInterfaceWord", b"4"),
                           ("label", b'"offline UART trim"'), ("f87c", b"42405")):
            member = b'"' + key.encode() + b'":' + token
            invalid.append(raw.replace(member, member + b"," + member))
        invalid.append(raw.replace(b'"schema":1', b'"schema":1,"sch\\u0065ma":1'))
        for bad in invalid:
            with self.subTest(value=repr(bad)[:80]), self.assertRaises(ValueError):
                uart.NativeUARTInput(bad)

    def test_exact_keys_at_every_level(self):
        for section in (None, "provenance", "latchedWords"):
            sample = document() if section is None else document()[section]
            for key in (*sample, "unknown"):
                value = document()
                target = value if section is None else value[section]
                if key == "unknown":
                    target[key] = 0
                else:
                    del target[key]
                with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                    fixture(value)
            if section:
                for bad in (None, [], 0, "value", True):
                    value = document()
                    value[section] = bad
                    with self.assertRaises(ValueError):
                        fixture(value)
        for extra in ("driverPSWord", "ddf4", "readOnlyWords", "ready", "bytes"):
            value = document()
            value[extra] = 0
            with self.assertRaises(ValueError):
                fixture(value)

    def test_exact_types_and_provenance(self):
        bad_words = (True, False, -1, 65536, 1.0, "1", None, [], {}, float("nan"),
                     float("inf"))
        for key in ("hostInterfaceWord", *document()["latchedWords"]):
            for bad in bad_words:
                value = document()
                target = value if key == "hostInterfaceWord" else value["latchedWords"]
                target[key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                    fixture(value)
            for good in (0, 1, 4, 0xFFFF):
                value = document()
                target = value if key == "hostInterfaceWord" else value["latchedWords"]
                target[key] = good
                source = fixture(value)
                if key == "hostInterfaceWord":
                    self.assertEqual(source.host_interface_word, good)
        for key, bads in (("kind", (None, [], "other")),
                          ("schema", (True, False, 1.0, "1", None, 0, 2))):
            for bad in bads:
                value = document()
                value[key] = bad
                with self.assertRaises(ValueError):
                    fixture(value)
        for key, bads in (("kind", (None, [], "physical-capture")),
                          ("label", (None, True, 1, [], "", " \t\n", "x" * 1025))):
            for bad in bads:
                value = document()
                value["provenance"][key] = bad
                with self.assertRaises(ValueError):
                    fixture(value)
        value = document()
        value["provenance"]["label"] = "x" * 1024
        fixture(value)


class NativeUARTRegistersTests(unittest.TestCase):
    def registers(self):
        return uart.NativeUARTRegisters(fixture())

    def assert_atomic_failure(self, registers, operation, error=NativeExecutionError):
        before = registers.snapshot()
        with self.assertRaises(error):
            operation()
        self.assertEqual(registers.snapshot(), before)

    def test_validated_input_exact_handles_and_no_selection_override(self):
        class InputSubclass(uart.NativeUARTInput):
            pass
        for bad in (None, {}, encoded(document()), InputSubclass(encoded(document()))):
            with self.assertRaises(ValueError):
                uart.NativeUARTRegisters(bad)
        registers = self.registers()
        self.assertEqual(set(registers.snapshot()["words"]), set(document()["latchedWords"]))
        for address in (0xF87C, 0xF87E, 0xF86E, 0x0043):
            self.assertTrue(registers.handles(address))
        for address in (True, 67.0, "0043", [], {}, None, 0, 0x0046, 0x0050, 0x0051,
                        0xDDF4, 0x01F9, 0xF87D, 0xF87F, 0x1F87C):
            self.assertFalse(registers.handles(address))
        for host in (0, 4, 0xFFFF):
            value = document()
            value["hostInterfaceWord"] = host
            other = uart.NativeUARTRegisters(fixture(value))
            self.assertEqual(other.snapshot()["words"], registers.snapshot()["words"])

    def test_all_reads_and_exact_pc_execution_guards(self):
        registers = self.registers()
        for address, pcs in uart._READ_PCS.items():
            for pc in pcs:
                self.assertEqual(registers.read(address, pc, True),
                                 document()["latchedWords"][f"{address:04x}"])
                for badpc, executing in ((pc, False), (pc, 1), (pc, None),
                                         (pc + 1, True), (pc - 1, True),
                                         (float(pc), True), (True, True), ([], True)):
                    self.assert_atomic_failure(registers,
                        lambda: registers.read(address, badpc, executing))
        for bad in (True, 67.0, "0043", [], {}, None):
            self.assert_atomic_failure(registers, lambda: registers.read(bad, 0x14AD5, True), ValueError)
            self.assert_atomic_failure(registers, lambda: registers.write(bad, 0, 0x14AE4, True), ValueError)
        for address in (0, 0x0046, 0x0050, 0x0051, 0xDDF4, 0xF87D, 0xF87F):
            for pc in (0x14AD5, 0x2368B, 0x4F266):
                self.assert_atomic_failure(registers, lambda: registers.read(address, pc, True))
        for address in (0xF87C, 0xF87E, 0xF86E, 0x0043):
            for pc in (0x4F266, 0x23670, 0x23676, 0x23680, 0x23685, 0x2368B,
                       0x14AD5, *uart._WRITES):
                if pc not in uart._READ_PCS[address]:
                    self.assert_atomic_failure(registers, lambda: registers.read(address, pc, True))
                if uart._WRITES.get(pc, (None,))[0] != address:
                    self.assert_atomic_failure(registers, lambda: registers.write(address, 0, pc, True))

    def test_writes_masks_constants_and_atomic_rejections(self):
        for pc, (address, mask) in uart._WRITES.items():
            registers = self.registers()
            old = registers.snapshot()["words"].get(f"{address:04x}", 0)
            value = {0x23683: old & ~8, 0x23688: old | 8,
                     0x14AE4: (old & 0x0FFF) | 0x2000,
                     0x1886B: old | 4}.get(pc, old ^ mask)
            registers.write(address, value, pc, True)
            self.assertEqual(registers.snapshot()["words"][f"{address:04x}"], value)
            for bad in (True, False, -1, 65536, 1.0, "1", None, [], {}):
                self.assert_atomic_failure(registers,
                    lambda: registers.write(address, bad, pc, True), ValueError)
            for badpc, executing in ((pc, False), (pc, 1), (pc + 1, True),
                                     (pc - 1, True), (float(pc), True), ([], True)):
                self.assert_atomic_failure(registers,
                    lambda: registers.write(address, value, badpc, executing))
            for other in (0xF87C, 0xF87E, 0xF86E, 0x0043, 0x0046, 0x0050, 0x0051):
                if other != address:
                    self.assert_atomic_failure(registers,
                        lambda: registers.write(other, value, pc, True))
            for bit in range(16):
                if not mask & (1 << bit):
                    self.assert_atomic_failure(registers,
                        lambda: registers.write(address, value ^ (1 << bit), pc, True))
            if pc in (0x23683, 0x23688, 0x14AE4, 0x1886B, 0x18890):
                bit = 0x1000 if pc == 0x14AE4 else 8
                if pc in (0x1886B, 0x18890):
                    bit = 4
                self.assert_atomic_failure(registers,
                    lambda: registers.write(address, value ^ bit, pc, True))
        # PS01C2 and rate words are unbounded, not synthetic field defaults.
        for pc, address in ((0x15BEF, 0xF87C), (0x2367C, 0xF87E)):
            for value in (0, 0xFFFF, 0x8000, 4):
                self.registers().write(address, value, pc, True)
        # Adjacent helper 2369A is deliberately outside the authorized closure.
        registers = self.registers()
        self.assert_atomic_failure(registers,
            lambda: registers.write(0xF86E, 0, 0x236A3, True))

    def test_explicit_preservation_contract(self):
        self.assertEqual(dict(uart._WRITES), {
            0x15BEF: (0xF87C, 0xFFFF), 0x4F294: (0xF87C, 7),
            0x18840: (0xF86E, 4),
            0x1886B: (0xF86E, 4),
            0x18890: (0xF86E, 4),
            0x2367C: (0xF87E, 0xFFFF), 0x23683: (0xF86E, 8),
            0x23688: (0xF86E, 8), 0x14AE4: (0x0043, 0xF000),
            0x2274A: (0xF876, 0xFFFF), 0x2274E: (0xF879, 0xFFFF),
            0x22750: (0xF878, 0xFFFF)})
        for initial in (0, 0xFFFF, 0xA5A5):
            for low_bits in range(8):
                value = document()
                value["latchedWords"]["f87c"] = initial
                registers = uart.NativeUARTRegisters(fixture(value))
                registers.write(0xF87C, (initial & ~7) | low_bits, 0x4F294, True)
            for pc, bit in ((0x23683, 0), (0x23688, 8)):
                value = document()
                value["latchedWords"]["f86e"] = initial
                registers = uart.NativeUARTRegisters(fixture(value))
                registers.write(0xF86E, (initial & ~8) | bit, pc, True)
            value = document()
            value["latchedWords"]["f86e"] = initial
            registers = uart.NativeUARTRegisters(fixture(value))
            registers.write(0xF86E, initial & ~4, 0x18840, True)
            self.assertEqual(registers.read(0xF86E, 0x1883D, True), initial & ~4)
            registers.write(0xF86E, initial | 4, 0x1886B, True)
            self.assertEqual(registers.read(0xF86E, 0x18868, True), initial | 4)
            registers.write(0xF86E, initial & ~4, 0x18890, True)
            self.assertEqual(registers.read(0xF86E, 0x1888D, True), initial & ~4)

    def test_checkpoint_latest_only_and_rollback(self):
        registers = self.registers()
        before = registers.snapshot()
        stale = registers.checkpoint()
        token = registers.checkpoint()
        self.assertIs(type(token), object)
        registers.read(0xF87C, 0x4F266, True)
        registers.write(0xF87C, 0, 0x15BEF, True)
        for bad in (stale, object(), None, {}, self.registers().checkpoint()):
            self.assert_atomic_failure(registers, lambda: registers.restore(bad), ValueError)
        registers.restore(token)
        self.assertEqual(registers.snapshot(), before)
        self.assert_atomic_failure(registers, lambda: registers.restore(token), ValueError)
        next_token = registers.checkpoint()
        registers.write(0xF87C, 1, 0x15BEF, True)
        registers.restore(next_token)
        self.assertEqual(registers.snapshot(), before)

    def test_log_budgets_rollback_detached_snapshot_and_no_events(self):
        registers = self.registers()
        for _ in range(4095):
            registers.read(0xF87C, 0x4F266, True)
            registers.write(0xF87C, 0, 0x15BEF, True)
        before = registers.snapshot()
        token = registers.checkpoint()
        registers.read(0xF87C, 0x4F266, True)
        registers.write(0xF87C, 1, 0x15BEF, True)
        self.assert_atomic_failure(registers, lambda: registers.read(0xF87C, 0x4F266, True))
        self.assert_atomic_failure(registers, lambda: registers.write(0xF87C, 2, 0x15BEF, True))
        snapshot = registers.snapshot()
        self.assertEqual((snapshot["readCount"], snapshot["writeCount"]), (4096, 4096))
        self.assertEqual((len(snapshot["readTail"]), len(snapshot["writeTail"])), (32, 32))
        detached = registers.snapshot()
        detached["words"].clear()
        detached["input"]["latchedWords"].clear()
        detached["readTail"][0]["value"] = -1
        detached["writeTail"].clear()
        self.assertEqual(registers.snapshot(), snapshot)
        for report in (snapshot, snapshot["input"]):
            for key in ("physicalVerified", "hardwareVerified", "timingVerified", "uartEvents"):
                self.assertIs(report[key], False)
        for name in ("events", "fifo", "rx_ready", "tx_ready", "callback", "tick"):
            self.assertFalse(hasattr(registers, name))
        registers.restore(token)
        self.assertEqual(registers.snapshot(), before)
        registers.read(0xF87C, 0x4F266, True)
        registers.write(0xF87C, 2, 0x15BEF, True)


class PinnedUARTSourceTests(unittest.TestCase):
    def test_original_access_closure_and_preservation_instructions(self):
        path = ROOT / ".local/native-rom-followup/sdk199-gordon-stack.xpv"
        if not path.exists():
            self.skipTest("private pinned native source unavailable")
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), native_source.SDK199_CODE_HASH)
        code = native_source.parse_table(raw, "code", load_base=0x10000)
        reads, writes = {}, {}
        modeled = {0xF87C, 0xF87E, 0xF86E, 0x0043, 0xF876, 0xF879, 0xF878}
        # Top-level functions and inspected lower helpers, not an MMIO range.
        for start, end in ((0x4F25E, 0x4F297), (0x15BE1, 0x15C2A),
                           (0x18838, 0x18843), (0x188d6, 0x188e0),
                           (0x18868, 0x1886D), (0x1888D, 0x18892),
                           (0x22747, 0x22753),
                           (0x2366D, 0x2368E), (0x109AA, 0x109B8),
                           (0x14ACB, 0x14AE6), (0x16865, 0x1686E),
                           (0x24712, 0x2471F), (0x14536, 0x1453B),
                           (0x1C7B3, 0x1C7C3), (0x1A1CF, 0x1A1E8),
                           (0x2AB57, 0x2AB6A), (0x2ACC2, 0x2ACFE),
                           (0x14B5F, 0x14B88)):
            pc = start
            while pc < end:
                instruction = code.instruction(pc)
                address = instruction.operand & 65535
                if instruction.mode == 1 and address in modeled:
                    self.assertIn(instruction.mnemonic, ("ld", "st"))
                    (reads if instruction.mnemonic == "ld" else writes)[pc] = address
                    opcode = {"AH": 0x10, "AL": 0x14, "X": 0x18}[instruction.register]
                    opcode += 1 if instruction.mnemonic == "ld" else 0x11
                    self.assertEqual(instruction.words,
                                     ((address + 0x80) & 0xFF00, (address & 255) << 8 | opcode))
                pc = instruction.next_address
            self.assertEqual(pc, end)
        reads[0x14AD5] = 0x0043
        writes[0x14AE4] = 0x0043
        self.assertEqual(reads, {pc: a for a, pcs in uart._READ_PCS.items() for pc in pcs})
        self.assertEqual(writes, {pc: a for pc, (a, _) in uart._WRITES.items()})
        anchors = {
            0x4F261: (0xFC00, 0x1600, 0xF19C), 0x4F264: (0x0484,),
            0x4F265: (0x31F0,), 0x10854: (0xDE00, 0xF415),
            0x1099B: (0x0200, 0xF914), 0x1099D: (0x5F00, 0xC79C),
            0x15BEB: (0x0200, 0xC214), 0x15BED: (0x0C00, 0x779C),
            0x4F269: (0xFD00, 0x4400, 0x209C),
            0x4F290: (0xFD00, 0x4400, 0xDB9C),
            0x4F27C: (0xFEC0,), 0x4F282: (0x01B0,),
            0x4F285: (0xF9C0,), 0x4F28D: (0x04B0,), 0x4F28E: (0x02B0,),
            0x2366F: (0x1BF4,), 0x2367F: (0x0BF4,),
            0x23682: (0xF7C4,), 0x23687: (0x08B4,),
            0x109B5: (0x0714,), 0x109B6: (0xF49C,),
            0x109AC: (0x0210,), 0x109AD: (0x4100, 0x1D9C),
            0x14ACF: (0x0009, 0x02A4), 0x14AD2: (0x4234,),
            0x14AD5: (0x001A,), 0x14AD8: (0x03C4,), 0x14AD9: (0x02A0,),
            0x14ADB: (0x0F14,), 0x14ADC: (0xF9A1,),
            0x14AE1: (0xF9A1,), 0x14AE4: (0x0026,),
        }
        for pc, words in anchors.items():
            with self.subTest(pc=hex(pc)):
                self.assertEqual(code.instruction(pc).words, words)
        self.assertEqual(code.instruction(0x4F261).target, 0x10854)
        self.assertEqual(code.instruction(0x4F269).target, 0x2368B)
        self.assertEqual(code.instruction(0x4F290).target, 0x2366D)
        self.assertEqual(code.instruction(0x15BED).target, 0x16865)
        self.assertEqual(code.instruction(0x109AD).target, 0x14ACB)


if __name__ == "__main__":
    unittest.main()
