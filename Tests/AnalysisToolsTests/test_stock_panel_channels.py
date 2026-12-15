"""Exercise v147 logical channel records backed by fragmented EEPROM blocks."""

from struct import pack, pack_into
import unittest

from stock_panel_channels import list_channel_banks, read_channel_slot


class ChannelStorageTests(unittest.TestCase):
    def setUp(self):
        self.image = bytearray(4096)
        self.blocks = [42, 40, *range(90, 67, -1)]
        self.payload = pack(">370H", *range(370))
        pack_into(">HH", self.image, 0x138, self.blocks[0], 370)
        for index, block in enumerate(self.blocks):
            next_block = self.blocks[index + 1] if index + 1 < len(self.blocks) else 0
            offset = block * 32
            chunk = self.payload[index * 30:(index + 1) * 30]
            pack_into(">H", self.image, offset, next_block)
            self.image[offset + 2:offset + 2 + len(chunk)] = chunk

    def test_reads_first_and_last_slot_across_fragmented_blocks(self):
        first = read_channel_slot(self.image, 1, 1)
        self.assertEqual(first["words"], list(range(10, 22)))
        self.assertEqual(first["segments"], [
            {"offset": 42 * 32 + 22, "length": 10, "hex": self.payload[20:30].hex()},
            {"offset": 40 * 32 + 2, "length": 14, "hex": self.payload[30:44].hex()},
        ])
        last = read_channel_slot(self.image, 1, 30)
        self.assertEqual(last["words"], list(range(358, 370)))
        self.assertEqual(last["segments"][-1]["length"], 20)

    def test_invalid_chain_is_never_returned_as_slot_bytes(self):
        for bad_link in (0, 1, self.blocks[0], 128):
            with self.subTest(link=bad_link):
                pack_into(">H", self.image, self.blocks[0] * 32, bad_link)
                result = read_channel_slot(self.image, 1, 1)
                self.assertEqual(result["status"], "invalid-chain")
                self.assertNotIn("segments", result)

    def test_rejects_overlong_chain(self):
        pack_into(">H", self.image, self.blocks[-1] * 32, 66)
        self.assertEqual(read_channel_slot(self.image, 1, 1)["status"], "invalid-chain")

    def test_reports_empty_and_unexpected_length_separately(self):
        pack_into(">HH", self.image, 0x140, 11, 0)
        banks = list_channel_banks(self.image)
        self.assertEqual([bank["key"] for bank in banks], list(range(70, 76)))
        self.assertEqual([bank["status"] for bank in banks],
                         ["available", "unallocated", "unexpected-length", *["unallocated"] * 3])
        self.assertEqual(read_channel_slot(b"", 6, 30)["status"], "directory-outside-image")
        with self.assertRaises(ValueError):
            read_channel_slot(self.image, 6, 31)
