"""Offline half-duplex carrier model for the handset and a local test peer."""

_ENDPOINTS = ("handset", "peer")
RF_COMMANDS = {
    "rf-ptt-on": ("handset", True),
    "rf-ptt-off": ("handset", False),
    "rf-peer-on": ("peer", True),
    "rf-peer-off": ("peer", False),
}


class VirtualRF:
    """Track carrier and receive state independently of the firmware display.

    The peer follows the handset channel by default. A fixed peer channel
    allows testing that a carrier on another channel leaves the receiver idle.
    """

    def __init__(self):
        self._channel = None
        self._peer_channel = None
        self._keyed = set()

    @staticmethod
    def _validate_channel(channel_hz):
        if channel_hz is not None and (type(channel_hz) is not int or channel_hz <= 0):
            raise ValueError("channel must be a positive integer frequency in Hz or None")

    def set_channel(self, channel_hz):
        self._validate_channel(channel_hz)
        self._channel = channel_hz
        if channel_hz is None:
            self._keyed.discard("handset")
            if self._peer_channel is None:
                self._keyed.discard("peer")

    def set_peer_channel(self, channel_hz=None):
        self._validate_channel(channel_hz)
        self._peer_channel = channel_hz
        if self._channel_for("peer") is None:
            self._keyed.discard("peer")

    def _channel_for(self, endpoint):
        if endpoint == "peer" and self._peer_channel is not None:
            return self._peer_channel
        return self._channel

    def transmit(self, endpoint, active):
        if endpoint not in _ENDPOINTS or type(active) is not bool:
            raise ValueError("transmit requires a handset or peer and a boolean state")
        if active:
            if self._channel_for(endpoint) is None:
                raise ValueError("select a channel before transmitting")
            self._keyed.add(endpoint)
        else:
            self._keyed.discard(endpoint)

    def _mode(self, endpoint, other):
        if endpoint in self._keyed:
            return "tx"
        if other in self._keyed and self._channel_for(endpoint) == self._channel_for(other):
            return "rx"
        return "idle"

    def state(self):
        return {
            "handset": self._mode("handset", "peer"),
            "peer": self._mode("peer", "handset"),
            "channelHz": self._channel,
            "peerChannelHz": self._channel_for("peer"),
        }
