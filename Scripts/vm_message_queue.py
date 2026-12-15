"""Bounded offline message scheduling, not a VM/controller implementation.

Source contracts: SDK message-19.9.h:62-127,263-286 and message_-19.9.h;
the original assisted SDK19.5 libc names selectors 16..21 as below. Their
compatibility with v147/0x3207 is not established by the SDK0x3205 library.

Consumer layout (word offsets from MessageWait's argument): task=0, id=1,
payload=2. v147 MessageLoop at 0x3d8d4..0x3d8dd passes Y+1 and reads
Y+1/Y+2/Y+3; 0x3d8ef..0x3d8f1 passes id/payload to MessageFree. The
independent original blutunode.xap MessageLoop does the same in small mode.
No handler address is part of the output: the guest loads it from TaskData.

Time advances ONLY via advance_to/advance_by, never by waiting or wall clock.
Deadline order, FIFO ties (including delay zero/D_IMMEDIATE), and polling a
live condition on wait are deterministic model policies, not recovered ROM
priority/wakeup behavior. A condition is eligible when the supplied initialized
uint16 read returns zero. Missing/invalid reads fail closed, not zero-fill.

Payloads are opaque caller-resolved VM pointers. This module neither copies
stack-backed MESSAGE_MAKE blocks nor establishes ownership. The integrator
must resolve/copy those before enqueue, retain them through delivery, then
implement MessageFree (including message-specific ownership). Cancellation
returns removed records for explicit cleanup, not a fabricated successful free.
flush_task additionally requires external task deregistration. No host callback
dispatch, controller completion generation, memory writes, or registrations.
"""

from bisect import bisect_right
from dataclasses import dataclass
from operator import attrgetter
from typing import Callable


D_IMMEDIATE = 0xffffffff
MAX_DELAY_MS = 0xffffffff
MAX_VIRTUAL_MS = (1 << 63) - 1
MESSAGE_WAIT_WORDS = 3
_DEADLINE = attrgetter("due_ms")
ASSISTED_SELECTORS = {
    16: "MessageSendLater", 17: "MessageCancelFirst", 18: "MessageWait",
    19: "MessageSendConditionally", 20: "MessageFree", 21: "MessageFlushTask",
}


class QueueContractError(ValueError):
    """Caller input/unsupported behavior cannot be silently approximated."""


class QueueCapacityExceeded(RuntimeError):
    """Explicit model capacity exhausted; no guest success is implied."""


def _integer(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise QueueContractError(f"{name} must be an integer in {low}..{high}")
    return value


@dataclass(frozen=True)
class QueuedMessage:
    task: int
    message_id: int
    payload: int
    due_ms: int
    sequence: int
    condition: int | None = None

    @property
    def consumer_words(self):
        """The three words consumed by the actual compiled MessageLoop."""
        return (self.task, self.message_id, self.payload)


@dataclass(frozen=True)
class WaitResult:
    delivery: QueuedMessage | None
    sleep_ms: int
    reason: str

    @property
    def consumer_words(self):
        # An idle wait does not initialize the guest output buffer.
        return None if self.delivery is None else self.delivery.consumer_words


@dataclass(frozen=True)
class TaskFlush:
    task: int
    messages: tuple[QueuedMessage, ...]

    @property
    def count(self):
        return len(self.messages)

    @property
    def deregister_task(self):
        """Required external registration cleanup, even when count is zero."""
        return self.task


class VMMessageQueue:
    """Finite queue accepting only explicit VM values and initialized reads.

    max_pending bounds resident records; max_messages bounds lifetime admissions
    and sequence values, even across repeated send/cancel cycles. Neither limit
    is a claim about the actual firmware allocator. Capacity errors are atomic.
    """

    def __init__(self, *, max_pending=256, max_messages=4096, now_ms=0):
        self._max_pending = _integer("max_pending", max_pending, 1, 65535)
        self._max_messages = _integer("max_messages", max_messages, 1, 1000000)
        self._now_ms = _integer("now_ms", now_ms, 0, MAX_VIRTUAL_MS)
        self._accepted = 0
        self._pending = []

    @property
    def now_ms(self):
        return self._now_ms

    @property
    def pending(self):
        """Immutable snapshot in deterministic scheduled order."""
        return tuple(self._pending)

    @property
    def accepted_messages(self):
        return self._accepted

    def advance_to(self, milliseconds):
        self._now_ms = _integer("virtual time", milliseconds, self._now_ms, MAX_VIRTUAL_MS)

    def advance_by(self, milliseconds):
        _integer("elapsed milliseconds", milliseconds, 0, MAX_VIRTUAL_MS)
        self.advance_to(self._now_ms + milliseconds)

    def ensure_capacity(self):
        """Read-only admission preflight for synchronous native-message transfer."""
        if len(self._pending) >= self._max_pending or self._accepted >= self._max_messages:
            raise QueueCapacityExceeded("finite message queue/admission budget exhausted")

    def _enqueue(self, task, message_id, payload, due_ms, condition=None):
        _integer("task (null task behavior is unsupported)", task, 1, 65535)
        _integer("message_id", message_id, 0, 65535)
        _integer("resolved payload pointer", payload, 0, 65535)
        _integer("deadline", due_ms, self._now_ms, MAX_VIRTUAL_MS)
        self.ensure_capacity()
        message = QueuedMessage(task, message_id, payload, due_ms, self._accepted, condition)
        if not self._pending or self._pending[-1].due_ms <= due_ms:
            self._pending.append(message)
        else:
            # Insert after all equal deadlines to retain admission order.
            index = bisect_right(self._pending, due_ms, key=_DEADLINE)
            self._pending.insert(index, message)
        self._accepted += 1
        return message

    def send_later(self, task, message_id, payload, delay_ms):
        """SDK MessageSendLater16: uint32 milliseconds; -1 encoded as uint32."""
        _integer("delay_ms", delay_ms, 0, MAX_DELAY_MS)
        delay = 0 if delay_ms == D_IMMEDIATE else delay_ms
        return self._enqueue(task, message_id, payload, self._now_ms + delay)

    def send(self, task, message_id, payload):
        """Original MessageSend helper supplies two 0xffff delay words."""
        return self.send_later(task, message_id, payload, D_IMMEDIATE)

    def send_conditionally(self, task, message_id, payload, condition):
        """SDK MessageSendConditionally19: c points to a live uint16, not a value."""
        _integer("non-null condition address", condition, 1, 65535)
        return self._enqueue(task, message_id, payload, self._now_ms, condition)

    def wait(self, read_word: Callable[[int], int] | None = None):
        """Take at most one ready message, or describe a wait without advancing.

        read_word must enforce guest bounds and initialized reads. Its exceptions
        propagate without dequeue. It must be side-effect-free and non-reentrant.
        Conditional-only waits use the uint32 sleep range, but require an
        external condition change/wakeup followed by another explicit wait.
        """
        blocked = False
        for index, message in enumerate(self._pending):
            if message.due_ms > self._now_ms:
                return WaitResult(None, message.due_ms - self._now_ms, "deadline")
            if message.condition is not None:
                if not callable(read_word):
                    raise QueueContractError("conditional wait requires an initialized read_word callback")
                value = _integer("condition word", read_word(message.condition), 0, 65535)
                if value:
                    blocked = True
                    continue
            self._pending.pop(index)
            return WaitResult(message, 0, "ready")
        return WaitResult(None, MAX_DELAY_MS, "condition" if blocked else "empty")

    def cancel_first(self, task, message_id):
        """SDK17: return removed record or None; caller derives bool and cleans up.

        'First' uses scheduled deadline/FIFO order here. The header does not
        specify ordering across conditional and timed queues.
        """
        self._validate_match(task, message_id)
        for index, message in enumerate(self._pending):
            if (message.task, message.message_id) == (task, message_id):
                return self._pending.pop(index)
        return None

    def cancel_all(self, task, message_id):
        """SDK helper MessageCancelAll: count is len(returned cleanup records)."""
        self._validate_match(task, message_id)
        removed = tuple(m for m in self.pending if (m.task, m.message_id) == (task, message_id))
        self._pending = [m for m in self._pending if (m.task, m.message_id) != (task, message_id)]
        return removed

    def flush_task(self, task):
        """SDK21 queue half only: returned TaskFlush requires deregistration."""
        _integer("task", task, 1, 65535)
        removed = tuple(m for m in self.pending if m.task == task)
        self._pending = [m for m in self._pending if m.task != task]
        return TaskFlush(task, removed)

    @staticmethod
    def _validate_match(task, message_id):
        _integer("task", task, 1, 65535)
        _integer("message_id", message_id, 0, 65535)
