import unittest

from stock_panel_raw_keys import RAW_KEY_BITS, keyst, stock_action


class RawKeyReportsTests(unittest.TestCase):
    def test_accessory_packet_has_stock_byte_order_and_checksum(self):
        self.assertEqual(keyst(1 << RAW_KEY_BITS["ptt"]), b"$KEYST,00000008*74\r\n")
        self.assertEqual(keyst(1 << RAW_KEY_BITS["digit1"]), b"$KEYST,00040000*78\r\n")
        self.assertEqual(keyst(0), b"$KEYST,00000000*7C\r\n")

    def test_stock_action_uses_an_equivalent_contact_when_available(self):
        self.assertEqual(stock_action("menu", ["select", "back"]), "select")
        self.assertEqual(stock_action("left", ["previous", "return"]), "previous")
        self.assertIsNone(stock_action("digit1", ["menu"]))
        self.assertIsNone(stock_action("left", ["menu"]))
