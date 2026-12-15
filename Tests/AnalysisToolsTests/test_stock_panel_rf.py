import unittest

from stock_panel_rf import VirtualRF


class VirtualRFTests(unittest.TestCase):
    def setUp(self):
        self.radio = VirtualRF()
        self.radio.set_channel(144_625_000)

    def assert_modes(self, handset, peer):
        state = self.radio.state()
        self.assertEqual((state["handset"], state["peer"]), (handset, peer))

    def test_carrier_in_each_direction_and_release(self):
        self.assert_modes("idle", "idle")
        for transmitter, states in (("peer", ("rx", "tx")), ("handset", ("tx", "rx"))):
            with self.subTest(transmitter=transmitter):
                self.radio.transmit(transmitter, True)
                self.assert_modes(*states)
                self.radio.transmit(transmitter, False)
                self.assert_modes("idle", "idle")

    def test_receiver_opens_only_on_matching_channel(self):
        self.radio.set_peer_channel(145_000_000)
        self.radio.transmit("peer", True)
        self.assert_modes("idle", "tx")
        self.radio.set_channel(145_000_000)
        self.assert_modes("rx", "tx")
        self.radio.set_channel(146_000_000)
        self.assert_modes("idle", "tx")
        self.radio.set_peer_channel()
        self.assert_modes("rx", "tx")
        self.assertEqual(self.radio.state()["peerChannelHz"], 146_000_000)

    def test_both_endpoints_are_half_duplex(self):
        self.radio.transmit("handset", True)
        self.radio.transmit("peer", True)
        self.assert_modes("tx", "tx")
        self.radio.transmit("handset", False)
        self.assert_modes("rx", "tx")

    def test_untuning_releases_carrier(self):
        self.radio.transmit("handset", True)
        self.radio.transmit("peer", True)
        self.radio.set_channel(None)
        self.assert_modes("idle", "idle")
        self.assertIsNone(self.radio.state()["peerChannelHz"])
        with self.assertRaises(ValueError):
            self.radio.transmit("handset", True)

        self.radio.set_peer_channel(146_000_000)
        self.radio.transmit("peer", True)
        self.assert_modes("idle", "tx")
        self.radio.set_peer_channel()
        self.assert_modes("idle", "idle")

    def test_invalid_commands_leave_state_unchanged(self):
        baseline = self.radio.state()
        for operation in (
            lambda: self.radio.set_channel(True),
            lambda: self.radio.set_peer_channel(0),
            lambda: self.radio.transmit("external", True),
            lambda: self.radio.transmit("peer", 1),
        ):
            with self.assertRaises(ValueError):
                operation()
            self.assertEqual(self.radio.state(), baseline)
