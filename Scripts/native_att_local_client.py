"""Original SDK ATT client/server on ATT_CID_LOCAL and the stock v147 database.

This is an in-process protocol diagnostic. It has no RF bearer, remote LE
connection, or guest application-command backend. The host supplies client
requests; original code serializes, parses, looks up and confirms them.
"""
from contextlib import contextmanager
from copy import deepcopy
from uuid import UUID

from inspect_native_stack import SDK199_CODE_HASH, SDK199_DATA_HASH


def _handle(value):
    if type(value) is not int or not 1 <= value <= 0xffff:
        raise ValueError("ATT handle must be an integer in 1..65535")
    return value


def _uuid(value):
    if len(value) == 2:
        return f"{int.from_bytes(value, 'little'):08x}-0000-1000-8000-00805f9b34fb"
    if len(value) == 16:
        return str(UUID(bytes=value[::-1]))
    raise ValueError("original ATT value does not contain a 16/128-bit UUID")


class NativeATTLocalClient:
    MAX_REQUESTS = 64
    # Pinned opcode descriptors and the original RAM-mbuf method vector.
    ROM_SPANS = ((0x2947, 31 * 3), (0x22ea, 16))
    # primitive type: (semantic words, result index, value length index, pointer index)
    CONFIRMATIONS = {0x991: (8, 3, 6, 7), 0x98d: (7, 4, 5, 6), 0x98e: (6, 3, 4, 5),
                     0x992: (4, 3, None, None)}

    def __init__(self, runtime):
        if (runtime.code.sha256 != SDK199_CODE_HASH or runtime.data.sha256 != SDK199_DATA_HASH
                or runtime.att_database is None or not runtime.att_database.retentions):
            raise ValueError("local ATT requires the pinned original controller and retained stock database")
        runtime.att_database._validate_source()
        self.runtime = runtime
        self.transactions = []
        self._busy = False

    def _preflight(self):
        cpu = self.runtime.cpu
        if (self._busy or len(self.transactions) >= self.MAX_REQUESTS or cpu._fault is not None
                or cpu._executing or cpu.frame_stack or cpu.frame_entry_words
                or any(cpu.read(a) for a in (*range(0xe897, 0xe8a2), 0xe8af, 0xe2ca))
                or cpu.steps + 50000 > cpu.max_steps):
            raise ValueError("local ATT requires idle queues, a clean CPU and a bounded request budget")
        self.runtime.att_database._validate_source()
        self.runtime.vm_messages._validate_att_binding()

    @contextmanager
    def _rom(self, extra_spans=()):
        cpu, additions = self.runtime.cpu, {}
        for start, count in (*self.ROM_SPANS, *extra_spans):
            for address in range(start, start + count):
                source = address + 0x4000
                self.runtime.data.read(source)
                if (cpu._is_ram(address) or cpu._alias_words.get(address, source) != source
                        or address not in cpu._alias_words and source in cpu._alias_words.values()):
                    raise ValueError("local ATT constant table overlaps another mapping")
                if address not in cpu._alias_words:
                    additions[address] = source
        cpu._alias_words.update(additions)
        try:
            yield
        finally:
            for address in additions:
                del cpu._alias_words[address]

    def _take(self, expected):
        runtime, cpu = self.runtime, self.runtime.cpu
        node = cpu.read(0xe8af)
        if not node or runtime.live_pool_allocation_words(node) < 5 or cpu.read(node + 1) != 0x12:
            raise ValueError("local ATT confirmation lacks its original scheduler envelope")
        payload = cpu.read(node + 2)
        count, result_at, size_at, pointer_at = self.CONFIRMATIONS[expected]
        allocation_words = runtime.live_pool_allocation_words(payload)
        if allocation_words < count:
            raise ValueError("truncated original ATT confirmation")
        body = tuple(cpu.read(payload + i) for i in range(count))
        if body[:3] != (expected, 0x10, 0):
            raise ValueError("local ATT received a different recipient, bearer or primitive")
        size, pointer = (body[size_at], body[pointer_at]) if size_at is not None else (0, 0)
        if (not 0 <= size <= 512 or size and (not pointer
                or runtime.live_pool_allocation_words(pointer) < size)):
            raise ValueError("original ATT confirmation value is outside its owned allocation")
        octets = tuple(cpu.read(pointer + i) for i in range(size))
        if any(value > 255 for value in octets):
            raise ValueError("ATT confirmation contains a non-byte value")
        outer_epoch = cpu.pool_lifetimes[payload]["allocatedStep"]
        value_epoch = cpu.pool_lifetimes[pointer]["allocatedStep"] if pointer else None
        cpu.write(0xe259, 16)
        runtime._call(0x3072f, 0)
        runtime._call(0x4f116, 0x400)
        task, message, logical = (cpu.read(0x9300 + i) for i in range(3))
        if (task != cpu.read(0xe2cc) or message != 0x8012
                or not 0x900 <= logical < 0x4000 or logical & 255
                or (cpu.read(0xe18e + 2 * (logical >> 8)),
                    cpu.read(0xe18f + 2 * (logical >> 8))) != (payload, allocation_words)):
            raise ValueError("original MessageWait did not map the ATT confirmation")
        # The client owns the returned value separately from the primitive.
        if pointer:
            runtime._call(0x1480d, pointer)
        runtime._call(0x4f0c8, message, ah=logical)
        outer = cpu.pool_lifetimes[payload]
        value = cpu.pool_lifetimes[pointer] if pointer else None
        released = (outer["allocatedStep"] == outer_epoch and outer["freedStep"] is not None
            and (value is None or value["allocatedStep"] == value_epoch and value["freedStep"] is not None))
        if not released:
            raise ValueError("original ATT client cleanup did not release the received generations")
        return {"words": body, "result": body[result_at], "value": bytes(octets).hex(),
            "outerReleased": True, "valueReleased": True, "nativeTask": task,
            "originalMessageWaitAndFreeExecuted": True}

    def _release_app_notice(self, notice):
        runtime, cpu = self.runtime, self.runtime.cpu
        source = notice["nativePayload"]
        epoch = cpu.pool_lifetimes[source]["allocatedStep"]
        cpu.write(0xe259, 16)
        runtime._call(0x3072f, 0)
        runtime._call(0x4f116, 0x400)
        task, message, logical = (cpu.read(0x9300 + i) for i in range(3))
        if (task != cpu.read(0xe2cc) or message != 0x8012
                or not 0x900 <= logical < 0x4000 or logical & 255
                or cpu.read(0xe18e + 2 * (logical >> 8)) != source):
            raise ValueError("MessageWait did not map the application notice")
        runtime._call(0x4f0c8, message, ah=logical)
        lifetime = cpu.pool_lifetimes[source]
        if lifetime["allocatedStep"] != epoch or lifetime["freedStep"] is None:
            raise ValueError("original stack did not release the application notice")

    def _respond_to_local_read(self, handle, value):
        """Answer one firmware-issued ATT_ACCESS_IND on the local bearer."""
        runtime, cpu = self.runtime, self.runtime.cpu
        pending = runtime.att_startup._queued(0xe8af)["nodes"]
        expected = (0x997, 0x10, 0, handle, 0x8001, 0, 0, 0)
        if (len(pending) != 1 or pending[0]["messageID"] != 0x12
                or pending[0]["allocationWords"] != expected):
            raise ValueError("ATT did not request the expected application read")
        self._release_app_notice(pending[0])
        runtime._call(0x1474b, len(value))
        data = cpu.reg["AL"]
        if runtime.live_pool_allocation_words(data) < len(value):
            raise ValueError("application reply allocation is too small")
        for offset, byte in enumerate(value):
            cpu.write(data + offset, byte)
        runtime._call(0x1cacf, 7)
        response = cpu.reg["AL"]
        if runtime.live_pool_allocation_words(response) < 7:
            raise ValueError("ATT_ACCESS_RSP allocation is too small")
        for offset, word in enumerate((0x915, 0x10, 0, handle, 0, len(value), data)):
            cpu.write(response + offset, word)
        runtime._call(0x1a086, 12, ah=0x12, stack_words=(response,))
        if runtime.pump_controller(max_dispatches=16)["stop"] != "queues-idle":
            raise ValueError("application read response exceeded the native dispatch budget")
        return list(expected)

    def _exchange(self, request, confirmation, *, application_value=None, write_value=None):
        self._preflight()
        cpu, runtime = self.runtime.cpu, self.runtime
        row = {"request": request, "packets": [], "confirmations": []}
        previous_task, step = cpu.read(0xe259), cpu.step

        def observe():
            if cpu.pc == 0x6b609:
                record = cpu.reg["AL"]
                begin, end = cpu.read(record + 17), cpu.read(record + 18)
                if cpu.read(record + 1) != 0 or not 0 < end - begin <= 512:
                    raise ValueError("ATT packet observation requires its bounded local bearer")
                row["packets"].append(bytes(cpu.read(p) for p in range(begin, end)).hex())
            return step()

        self._busy = True
        self.transactions.append(row)
        start = cpu.steps
        try:
            with self._rom():
                if write_value is not None:
                    runtime._call(0x1474b, len(write_value))
                    value_pointer = cpu.reg["AL"]
                    if runtime.live_pool_allocation_words(value_pointer) < len(write_value):
                        raise ValueError("ATT write request value allocation is too small")
                    for offset, byte in enumerate(write_value):
                        cpu.write(value_pointer + offset, byte)
                    request = (*request, value_pointer)
                runtime._call(0x1cacf, len(request))
                payload = cpu.reg["AL"]
                for offset, word in enumerate(request):
                    cpu.write(payload + offset, word)
                runtime._call(0x1a086, 12, ah=0x12, stack_words=(payload,))
                cpu.step = observe
                result = runtime.pump_controller(max_dispatches=64)
                if result["stop"] != "queues-idle":
                    raise ValueError("local ATT did not finish its bounded original dispatch")
                if application_value is not None:
                    row["applicationReadIndication"] = self._respond_to_local_read(request[3], application_value)
                cpu.step = step
                while cpu.read(0xe8af):
                    if len(row["confirmations"]) >= 32:
                        raise ValueError("local ATT confirmation budget exceeded")
                    row["confirmations"].append(self._take(confirmation))
                if not row["confirmations"]:
                    raise ValueError("local ATT produced no original confirmation")
                row["nativeInstructions"] = cpu.steps - start
                return deepcopy(row["confirmations"])
        finally:
            cpu.step = step
            self._busy = False
            if cpu._fault is None:
                cpu.write(0xe259, previous_task)

    def _discover(self, primitive, confirmation, start, end, uuid):
        start, end = _handle(start), _handle(end)
        if start > end:
            raise ValueError("ATT handle range is reversed")
        request = (primitive, 0x10, 0, start, end, 1, 0, uuid, 0, 0, 0, 0, 0, 0)
        return self._exchange(request, confirmation)

    def discover_primary_services(self):
        result, start = [], 1
        while start <= 0xffff:
            rows = self._discover(0x90f, 0x991, start, 0xffff, 0x2800)
            for row in rows:
                if row["result"] == 0x0a:
                    return result
                if row["result"] not in (0, 0xff79):
                    raise ValueError(f"original ATT service discovery returned {row['result']:#x}")
                words = row["words"]
                if not start <= words[4] <= words[5] <= 0xffff:
                    raise ValueError("original ATT service range did not advance")
                result.append({"startHandle": words[4], "endHandle": words[5],
                    "uuid": _uuid(bytes.fromhex(row["value"]))})
            start = result[-1]["endHandle"] + 1
        return result

    def discover_characteristics(self, start, end):
        start, end = _handle(start), _handle(end)
        result = []
        while start <= end:
            rows = self._discover(0x90b, 0x98d, start, end, 0x2803)
            for row in rows:
                if row["result"] == 0x0a:
                    return result
                if row["result"] not in (0, 0xff79):
                    raise ValueError(f"original ATT characteristic discovery returned {row['result']:#x}")
                value = bytes.fromhex(row["value"])
                handle = row["words"][3]
                if not start <= handle <= end or len(value) not in (5, 19):
                    raise ValueError("invalid original characteristic declaration")
                result.append({"declarationHandle": handle, "properties": value[0],
                    "valueHandle": int.from_bytes(value[1:3], "little"), "uuid": _uuid(value[3:])})
            start = result[-1]["declarationHandle"] + 1
        return result

    def read(self, handle):
        rows = self._exchange((0x90c, 0x10, 0, _handle(handle)), 0x98e)
        if len(rows) != 1 or rows[0]["result"] != 0:
            raise ValueError(f"original ATT read failed: {[r['result'] for r in rows]}")
        return bytes.fromhex(rows[0]["value"])

    def read_app_value(self, handle, application_value):
        """Run a read and an explicit application response through native ATT."""
        if type(application_value) is not bytes or not 1 <= len(application_value) <= 22:
            raise ValueError("application read payload must fit the default local ATT MTU")
        handle = _handle(handle)
        rows = self._exchange((0x90c, 0x10, 0, handle), 0x98e, application_value=application_value)
        if len(rows) != 1 or rows[0]["result"] != 0:
            raise ValueError("original ATT did not confirm the application read")
        return bytes.fromhex(rows[0]["value"])

    def write_request(self, handle, value):
        """Run an ATT Write Request on the original local bearer and return its result."""
        handle = _handle(handle)
        if type(value) is not bytes or not 1 <= len(value) <= 20:
            raise ValueError("ATT write must fit the default local MTU")
        rows = self._exchange((0x910, 0x10, 0, handle, 0, len(value)), 0x992, write_value=value)
        if len(rows) != 1:
            raise ValueError("unexpected number of ATT write confirmations")
        return rows[0]["result"]

    def snapshot(self):
        return deepcopy({"originalClientAndServerExecuted": True, "localDatabaseBearer": True,
            "overTheAirBLE": False, "stockGuestCommandHandlerVerified": False,
            "hostSuppliedClientRequests": True, "transactions": self.transactions})
