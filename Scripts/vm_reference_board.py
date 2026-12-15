"""Explicit SDK-reference virtual board; never physical UV-Pro state or RF.

The generic CSR BDADDR is a documented SDK default, not a captured identity.
LED pads/state are a declared three-pad virtual fixture. Configuration latches
are not host indicators, physical pin transitions or generated messages.
"""
import hashlib
import json

from vm_isa_model import UnsupportedInstruction


SDK = "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/328b39fb3fa322fff40dba1bff09bb9a386eca4d/"
BOARD_SOURCES = {
    "sdk199-pskeys.txt": ("22dfb6139c701297e862f8165da90fa8bb0ecd010771ebdcbb893da3dad8e4dc",
        SDK + "firmware/assisted/unified/gordon/pskeys.txt"),
    "led-19.9.h": ("e7b2cf1dac81a55d86686f57371932d1c8a21ac67a452a01053c65f5b9dd6464",
        SDK + "tools/include/firmware/led.h"),
    "led_if-19.9.h": ("ecdb8526f97ffcb36239fda0cbf12b422c8516fbee711caf0bc18dbd321c6e47",
        SDK + "tools/include/firmware/app/led/led_if.h"),
    "ps-19.9.h": ("eda9de1d78d20f4624a672c7dfd64dc1d1d36a64fb7c33a6afecb968e2cb7add",
        SDK + "tools/include/firmware/ps.h"),
    "vm-19.9.h": ("decf8aaf3dc667825f2b595fe8b2f6bf06ea65607c199f3d1920ff413dbff692",
        SDK + "tools/include/firmware/vm.h"),
    "vm_if-19.9.h": ("57e82314f28fbc68c9971b9e0beddffd70e3052b2c30e3bb3ec7397ea5a4cc39",
        SDK + "tools/include/firmware/app/vm/vm_if.h"),
}


class ReferenceBoard:
    APIS = {169: "ChargerDebounce", 171: "LedConfigure", 212: "VmSoftwareWdKick", 224: "PsSetStore", 225: "PsGetStore"}

    def __init__(self, sources):
        self.provenance = []
        for name, (digest, url) in BOARD_SOURCES.items():
            raw = sources[name]
            if type(raw) is not bytes or len(raw) > 600000 or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("original reference-board evidence hash mismatch: " + name)
            self.provenance.append({"file": name, "sha256": digest, "url": url,
                "deliveryAuthenticated": False})
        self.leds = [{"enabled": False, "duty": 0, "period": 0, "flashEnabled": False,
            "flashRate": 0, "invert": False, "drive": False, "tristate": False} for _ in range(3)]
        self.ps_store = 0
        self.charger_debounce = None
        self.clock_ms, self.watchdog_deadline, self.watchdog_stage = 0, None, 0

    def observe_time(self, now_ms):
        if type(now_ms) is not int or not self.clock_ms <= now_ms <= (1 << 63) - 1:
            raise ValueError("virtual-board clock must be monotonic integer milliseconds")
        self.clock_ms = now_ms
        if self.watchdog_deadline is not None and now_ms >= self.watchdog_deadline:
            raise UnsupportedInstruction("virtual VM software watchdog expired; native restart is not modeled")

    def kick_watchdog(self, timeout, now_ms):
        if type(timeout) is not int or not 0 <= timeout <= 65535:
            raise ValueError("watchdog argument must be uint16")
        self.observe_time(now_ms)
        if 1 <= timeout <= 300:
            self.watchdog_deadline, self.watchdog_stage = now_ms + 1000 * timeout, 0
            return True
        if timeout == 0xd021:
            self.watchdog_stage = 1
        elif timeout == 0xed09 and self.watchdog_stage == 1:
            self.watchdog_stage = 2
        elif timeout == 0 and self.watchdog_stage == 2:
            self.watchdog_deadline, self.watchdog_stage = None, 0
            return True
        else:
            self.watchdog_stage = 0
        return False

    def csr_document(self):
        return json.dumps({"kind": "UVPRO_OFFLINE_CSR_PERSISTENT_INPUT", "schema": 1,
            "complete": False, "records": {"1": [0, 0xa5a5, 0x5b, 2], "9702": [0]},
            "provenance": {"kind": "synthetic-fixture",
                "label": "SDK19.9 generic BDADDR/FSTAB defaults; not physical UV-Pro state"}}, sort_keys=True).encode("ascii")

    def set_store(self, store):
        if type(store) is not int or store not in (0, 1, 8):
            raise UnsupportedInstruction("reference board models default, empty implementation and empty transient PS stores only")
        self.ps_store = store

    def full_record(self, key, default_input):
        if self.ps_store in (1, 8):
            return ()
        return default_input.record(key)

    def configure_led(self, led, key, value):
        if any(type(number) is not int or not 0 <= number <= 65535 for number in (led, key, value)):
            raise ValueError("LED arguments must be unmasked uint16 values")
        if led >= len(self.leds) or key > 9:
            return False
        if key in (5, 6):
            raise UnsupportedInstruction("LED hold-time range is not established by the original header")
        if key == 1 and value > 4095 or key in (2, 4) and value > 15:
            return False
        state = self.leds[led]
        boolean_keys = {0: "enabled", 3: "flashEnabled", 7: "invert", 8: "drive", 9: "tristate"}
        if key in boolean_keys:
            state[boolean_keys[key]] = bool(value)
        else:
            state[{1: "duty", 2: "period", 4: "flashRate"}[key]] = value
            if key == 2:
                state["flashRate"] = max(state["flashRate"], value)
        return True

    def configure_charger_debounce(self, enables, count, period):
        if any(type(word) is not int or not 0 <= word <= 65535 for word in (enables, count, period)):
            raise ValueError("charger debounce arguments must be unmasked uint16 words")
        failed = enables & 0xfffc
        if not failed:
            self.charger_debounce = {"enables": enables, "countWord": count, "periodWord": period}
        return failed

    def snapshot(self):
        return {"kind": "EXPLICIT_SDK199_REFERENCE_BOARD", "sourceEvidence": [row.copy() for row in self.provenance],
            "physicalStateCaptured": False, "physicalCompatibilityVerified": False,
            "nativeROMExecuted": False, "hostOrControllerMessagesGenerated": 0,
            "csrRecordsSupplied": [1, 9702], "csrStoreComplete": False,
            "selectedPSStore": self.ps_store,
            "chargerDebounce": None if self.charger_debounce is None else self.charger_debounce.copy(),
            "chargerTransitionsGenerated": 0,
            "watchdog": {"clockMilliseconds": self.clock_ms, "deadlineMilliseconds": self.watchdog_deadline,
                "disableStage": self.watchdog_stage, "nativeRestartImplemented": False,
                "timebase": "explicit scheduler milliseconds; no CPU-instruction or wall-clock duration"},
            "leds": [state.copy() for state in self.leds],
            "assumptions": ["Generic SDK-default BDADDR is NOT the radio manufacturing address.",
                "Three virtual LED pads start disabled with zero duty/period/rate; not measured reset state.",
                "Implementation/transient stores start empty; other store selections are not modeled.",
                "Configuration is latched even while disabled; no physical light or PWM transitions are generated."]}
