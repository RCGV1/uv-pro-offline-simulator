"""Bounded offline task registration contracts, not numeric trap bindings.

Original firmware19.9 message.h declares Task MessageHostBccmdTask(Task task):
register a recipient and return the previous task, or zero if none. The SDK's
ahi_host_spi.c uses a static TaskData; its conditional placeholder returning
the input task is NOT the contract implemented here.
MessageSystemTask and MessageAttTask likewise return the old task or zero.

No host messages, USB/power transitions, callback dispatch, ownership transfers or native register
effects are modeled. Initial absence and pointer checks are explicit model
policies, not recovered ROM behavior. NULL deregistration is unspecified.
"""
from types import MappingProxyType

from vm_isa_model import UnsupportedInstruction


_HEADER_URL = (
    "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/"
    "328b39fb3fa322fff40dba1bff09bb9a386eca4d/tools/include/firmware/message.h#L256"
)
_HEADER_SHA256 = "91ab76296c809d2dd583a0b7d61cfe16ed49b6213ab08cbe3cef68806841f6a2"
_ASSUMPTIONS = (
    "Initial state has no registered BCCMD, PIO or charger task: explicit model policy.",
    "Initial state has no registered BlueStack or ATT task; they have independent HLE registration slots.",
    "Initial state has no registered system task: explicit HLE model assumption, not recovered ROM behavior.",
    "TaskData is two initialized uint16 words, high then low, encoding a uint24 callback; nonzero except deferred ATT initialization.",
    "ATT may register an initialized zero handler before guest initialization; registration does not prove callback readiness.",
    "Injected span policy admits only static constants, initialized globals or owned heap/stack.",
    "NULL deregistration is unsupported; validation failures leave registration unchanged.",
    "Registration does not generate host messages or dispatch the guest handler.",
    "Source contract does not establish a numeric selector or native compatibility.",
)


class VMHostTasks:
    """Independent BCCMD/BlueStack/PIO/charger/system/ATT slots without events.

    code_words is the length of guest code mapped at word zero. buffer_valid
    must return True only for a permitted complete two-word TaskData span.
    read_word must enforce initialized guest reads, raising UnsupportedInstruction
    (or a subclass) on unavailable data. Both injections must be read-only and
    non-reentrant; neither is a guest message-handler callback.
    """

    def __init__(self, *, read_word, buffer_valid, code_words):
        if not callable(read_word) or not callable(buffer_valid):
            raise ValueError("requires initialized read_word and TaskData span validation policies")
        if type(code_words) is not int or not 1 <= code_words <= 1 << 24:
            raise ValueError("guest code length must be 1..16777216 words")
        self._read_word, self._buffer_valid = read_word, buffer_valid
        self._code_words = code_words
        self._bccmd_task = 0
        self._bluestack_task = 0
        self._pio_task = 0
        self._charger_task = 0
        self._system_task = 0
        self._att_task = 0

    def _validate_task(self, task, api_name, *, allow_zero_handler=False):
        if type(task) is not int or not 0 <= task <= 65535:
            raise UnsupportedInstruction("Task must be an unmasked uint16 word pointer")
        if task == 0:
            raise UnsupportedInstruction("NULL deregistration is not defined by " + api_name)
        if task + 2 > 65536 or self._buffer_valid(task, 2) is not True:
            raise UnsupportedInstruction("TaskData needs a permitted nonwrapping two-word span")
        high, low = self._read_word(task), self._read_word(task + 1)
        if any(type(word) is not int or not 0 <= word <= 65535 for word in (high, low)):
            raise UnsupportedInstruction("TaskData words must be unmasked uint16 values")
        if high > 255:
            raise UnsupportedInstruction("TaskData handler exceeds a uint24 code address")
        handler = (high << 16) | low
        if allow_zero_handler and handler == 0:
            return
        if not 0 < handler < self._code_words:
            raise UnsupportedInstruction("TaskData handler must be nonzero and within supplied guest code")

    def register_bccmd_task(self, task):
        """MessageHostBccmdTask: validate atomically, replace, return prior Task."""
        self._validate_task(task, "MessageHostBccmdTask")
        previous = self._bccmd_task
        self._bccmd_task = task
        return previous

    def register_bluestack_task(self, task):
        """MessageBlueStackTask: a separate slot, never an ATT recipient."""
        self._validate_task(task, "MessageBlueStackTask")
        previous = self._bluestack_task
        self._bluestack_task = task
        return previous

    def register_pio_task(self, task):
        """Register an initialized PIO recipient without manufacturing changes."""
        self._validate_task(task, "MessagePioTask")
        previous = self._pio_task
        self._pio_task = task
        return previous

    def register_charger_task(self, task):
        self._validate_task(task, "MessageChargerTask")
        previous = self._charger_task
        self._charger_task = task
        return previous

    def register_system_task(self, task):
        """MessageSystemTask: replace a validated recipient without system events."""
        self._validate_task(task, "MessageSystemTask")
        previous = self._system_task
        self._system_task = task
        return previous

    def register_att_task(self, task):
        """Register the ATT recipient, not the BlueStack recipient or a BLE link."""
        self._validate_task(task, "MessageAttTask", allow_zero_handler=True)
        previous = self._att_task
        self._att_task = task
        return previous

    def snapshot(self):
        """Detached, deeply read-only state and declared contract provenance."""
        return MappingProxyType({
            "kind": "OFFLINE_BCCMD_REGISTRATION_CONTRACT",
            "apiName": "MessageHostBccmdTask", "bccmdTask": self._bccmd_task,
            "bluestackTask": self._bluestack_task,
            "pioTask": self._pio_task,
            "chargerTask": self._charger_task,
            "systemTask": self._system_task,
            "attTask": self._att_task,
            "bluestackContract": _HEADER_URL.rsplit("#", 1)[0] + "#L202",
            "pioContract": _HEADER_URL.rsplit("#", 1)[0] + "#L149",
            "chargerContract": _HEADER_URL.rsplit("#", 1)[0] + "#L221",
            "systemContract": _HEADER_URL.rsplit("#", 1)[0] + "#L129-L148",
            "attContract": _HEADER_URL.rsplit("#", 1)[0] + "#L238",
            "attTaskRegistered": bool(self._att_task), "controllerMessagesGenerated": 0,
            "attHandlerReadinessVerified": False,
            "codeWords": self._code_words,
            "provenance": (_HEADER_URL, "sha256:" + _HEADER_SHA256),
            "assumptions": _ASSUMPTIONS,
            "nativeCompatibilityVerified": False,
        })
