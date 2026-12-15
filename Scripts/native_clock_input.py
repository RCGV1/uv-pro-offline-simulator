"""Explicit bounded synthetic clock/entropy inputs, not hardware verification."""
import hashlib
import json


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native clock-input key")
        result[key] = value
    return result


class NativeClockRandomInput:
    __slots__ = ("initial_counter", "seed", "instructions_per_quantum", "ticks_per_quantum",
        "entropy_words", "cursor", "sha256", "label", "_raw", "step_limit",
        "_wait_pivot", "_wait_multiplier")

    def __setattr__(self, name, value):
        if name != "cursor" and hasattr(self, name):
            raise AttributeError("native clock-input configuration is immutable")
        if name == "cursor" and (type(value) is not int or not 0 <= value <= 16 * len(self.entropy_words)):
            raise ValueError("native entropy cursor out of bounds")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError("native clock-input attributes cannot be deleted")

    def __init__(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= 32768:
            raise ValueError("native clock input requires bounded JSON bytes")
        value = json.loads(raw, object_pairs_hook=_object)
        keys = {"kind", "schema", "provenance", "initialCounter", "instructionsPerQuantum",
            "ticksPerQuantum", "lcgSeed", "entropyWords"}
        if (type(value) is not dict or set(value) != keys
                or value["kind"] != "UVPRO_NATIVE_CLOCK_RANDOM_INPUT"
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise ValueError("native clock input schema mismatch")
        provenance = value["provenance"]
        if (type(provenance) is not dict or set(provenance) != {"kind", "label"}
                or provenance["kind"] != "synthetic-fixture"
                or type(provenance["label"]) is not str or not provenance["label"].strip()
                or len(provenance["label"]) > 1024):
            raise ValueError("native clock input requires explicit synthetic-fixture provenance")
        for name, low, high in (("initialCounter", 0, 0xffffffff), ("lcgSeed", 0, 0xffffffff),
                ("instructionsPerQuantum", 8, 4096), ("ticksPerQuantum", 1, 4096)):
            if type(value[name]) is not int or not low <= value[name] <= high:
                raise ValueError("native clock input integer out of bounds: " + name)
        words = value["entropyWords"]
        if (type(words) is not list or not 1 <= len(words) <= 512
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)):
            raise ValueError("native entropy requires 1..512 explicit uint16 words")
        self.initial_counter, self.seed = value["initialCounter"], value["lcgSeed"]
        self.instructions_per_quantum, self.ticks_per_quantum = value["instructionsPerQuantum"], value["ticksPerQuantum"]
        self.entropy_words, self.cursor = tuple(words), 0
        self._raw = raw
        self.step_limit = 1_000_000
        self._wait_pivot, self._wait_multiplier = None, 1
        self.sha256, self.label = hashlib.sha256(raw).hexdigest(), provenance["label"]

    def enable_extended_boot_trace(self):
        """Increase only the observation span, not time, counter slope or entropy."""
        object.__setattr__(self, "step_limit", 4_000_000)
        return self.step_limit

    def enable_virtual_wait_acceleration(self, pivot_step, multiplier):
        if (type(pivot_step) is not int or not 0 <= pivot_step <= self.step_limit
                or type(multiplier) is not int or not 2 <= multiplier <= 64
                or self._wait_pivot is not None):
            raise ValueError("virtual wait acceleration requires one bounded pivot and multiplier")
        object.__setattr__(self, "_wait_pivot", pivot_step)
        object.__setattr__(self, "_wait_multiplier", multiplier)

    def time_us(self, steps):
        if type(steps) is not int or not 0 <= steps <= self.step_limit:
            raise ValueError("native clock exceeds its modeled-step budget")
        elapsed = steps // self.instructions_per_quantum * self.ticks_per_quantum
        if self._wait_pivot is not None and steps > self._wait_pivot:
            elapsed += ((steps - self._wait_pivot) // self.instructions_per_quantum
                        * self.ticks_per_quantum * (self._wait_multiplier - 1))
        return self.initial_counter + elapsed

    def raw_counter(self, steps):
        return self.time_us(steps) & 0xffffffff

    def sample_bit(self):
        if self.cursor >= 16 * len(self.entropy_words):
            raise ValueError("explicit native entropy input exhausted")
        bit = (self.entropy_words[self.cursor // 16] >> (15 - self.cursor % 16)) & 1
        self.cursor += 1
        return bit

    def memory_inputs(self):
        result = {0xe94d: self.seed >> 16, 0xe94e: self.seed & 65535,
            0xe8c2: 0, 0xe8c3: 0, 0xdd8e: 0, 0xe8d0: 0, 0xe8d1: 0}
        return result

    def fresh_copy(self):
        if self.cursor or self._wait_pivot is not None:
            raise ValueError("native clock input must be unused before binding")
        result = NativeClockRandomInput(self._raw)
        if self.step_limit > result.step_limit:
            result.enable_extended_boot_trace()
        return result

    def to_report(self, steps):
        report = {"kind": "EXPLICIT_SYNTHETIC_NATIVE_CLOCK_RANDOM_INPUT", "sha256": self.sha256,
            "label": self.label, "initialCounter": self.initial_counter, "initialLCGSeed": self.seed,
            "instructionsPerQuantum": self.instructions_per_quantum, "ticksPerQuantum": self.ticks_per_quantum,
            "unwrappedMicroseconds": self.time_us(steps), "rawCounter": self.raw_counter(steps),
            "entropyWordsSupplied": len(self.entropy_words), "entropyBitsConsumed": self.cursor,
            "entropySamplingPolicy": "one explicit bit per original F810 sampling instruction, MSB-first",
            "hardwareFrequencyVerified": False, "hardwareEntropyVerified": False,
            "cryptographicallySecure": False, "interruptsGenerated": False,
            "instructionTimingPolicy": "synthetic reference quanta; not measured native CPU cycles"}
        if self._wait_pivot is not None:
            report["virtualWaitAcceleration"] = {"pivotStep": self._wait_pivot,
                "multiplier": self._wait_multiplier, "physicalTimingVerified": False}
        return report
