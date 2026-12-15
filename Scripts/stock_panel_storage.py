"""Storage snapshots taken at completed firmware checkpoints."""

import base64
from hashlib import sha256


RECORD_LABELS = {27: "Audio source priorities", 185: "Startup text and color"}
HISTORY_LIMIT = 64


class StorageMonitor:
    def __init__(self, vm):
        self.vm = vm
        self._cursor = 0
        self._eeprom = None
        self._ps_tail = None
        self._snapshot = None

    def snapshot(self):
        vm = self.vm
        calls, ps_tail = vm.i2c_eeprom_diagnostic_calls, vm.storage_ps_events
        last_ps = ps_tail[-1] if ps_tail else None
        if self._snapshot is not None and self._cursor == len(calls) and self._ps_tail is last_ps:
            return self._snapshot
        if self._eeprom is None or any(call["direction"] == "write" for call in calls[self._cursor:]):
            image = vm.i2c_eeprom_diagnostic
            if image is not None:
                self._eeprom = {"bytes": len(image), "base64": base64.b64encode(image).decode("ascii"),
                                "initialSHA256": vm.i2c_eeprom_input_sha256,
                                "sha256": sha256(image).hexdigest()}
        base = vm.persistent_input
        records = base.records if base is not None else {}
        vm_rows = [{"key": key, "words": vm.ps_overlay.get(key, records.get(key, ())),
                    "source": "guest-write" if key in vm.ps_overlay else "boot-fixture",
                    "label": RECORD_LABELS.get(key)}
                   for key in sorted(records.keys() | vm.ps_overlay.keys())]
        csr = vm.csr_persistent_input
        def eeprom_row(call):
            return {"store": "eeprom", "operation": call["direction"],
                        "offset": call["eepromOffset"], "bytes": call["receiveLength"] if call["direction"] == "read"
                        else call["transmitLength"] - 2, "guestStep": call["guestStep"],
                        "guestMilliseconds": call["virtualMilliseconds"],
                        **({"beforeHex": call["beforeHex"], "afterHex": call["afterHex"]}
                           if "beforeHex" in call else {})}

        events = [*(eeprom_row(call) for call in calls[-HISTORY_LIMIT:]), *(ps_tail or ())]
        eeprom_writes = [call for call in calls if call["direction"] == "write"][-HISTORY_LIMIT:]
        writes = [*(eeprom_row(call) for call in eeprom_writes), *(vm.storage_ps_writes or ())]
        events.sort(key=lambda event: event["guestStep"])
        writes.sort(key=lambda event: event["guestStep"])
        revision = 1 if self._snapshot is None else self._snapshot["revision"] + 1
        self._cursor, self._ps_tail = len(calls), last_ps
        self._snapshot = {"schema": 1, "revision": revision, "scope": "simulated-session-storage",
            "vmPS": {"fixtureComplete": base.complete if base else False, "records": vm_rows},
            "csrPS": {"fixtureComplete": csr.complete if csr else False, "records": [
                {"key": key, "words": words} for key, words in sorted(csr.records.items())] if csr else []},
            "eeprom": self._eeprom, "recentAccesses": events,
            "recentWrites": writes, "accessHistoryLimitPerJournal": HISTORY_LIMIT,
            "writeHistoryLimitPerStore": HISTORY_LIMIT}
        return self._snapshot
