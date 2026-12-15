"""Pinned v147 OTA PSKEY_PMALLOC_APP as an explicit reference-ROM input."""

import hashlib


OTA_SHA256 = "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c"
RECORD_START = 0x06aa
PAYLOAD_START = 0x06b4
PAYLOAD_END = 0x06f0
RECORD_HEADER = bytes.fromhex("0000010002005f211e00")


class NativeOTAPmallocInput:
    def __init__(self, raw):
        if (type(raw) is not bytes or len(raw) != 1072488
                or hashlib.sha256(raw).hexdigest() != OTA_SHA256
                or raw[RECORD_START:PAYLOAD_START] != RECORD_HEADER):
            raise ValueError("OTA pmalloc input requires the pinned v147 update and PS record")
        words = tuple(int.from_bytes(raw[index:index + 2], "little")
            for index in range(PAYLOAD_START, PAYLOAD_END, 2))
        if len(words) != 30 or words[-4:] != (1024, 1, 1024, 1):
            raise ValueError("pinned OTA pmalloc record has unexpected pool pairs")
        self.words = words

    def to_report(self):
        return {"source": "pinned-v147-OTA-PSKEY_PMALLOC_APP",
            "otaSHA256": OTA_SHA256, "publicKey": 0x215f,
            "storeKey": 0x015f, "wordCount": len(self.words),
            "poolPairs": [list(self.words[index:index + 2]) for index in range(0, 30, 2)],
            "installedRadioStoreVerified": False}
