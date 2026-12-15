"""Explicit reference page MMU, not a recovered Gordon hardware specification.

Original firmware supplies directory entries, live backing tables and accesses.
This opt-in contract supplies demand allocation and opaque direct page tokens.
Those effects remain labeled model assumptions, never silicon verification.
"""
from collections import deque
from copy import deepcopy

from native_xap_execution import NativeExecutionError


class NativeMMUPages:
    def __init__(self, validated_input):
        from native_mmu_page_input import NativeMMUPageInput
        if type(validated_input) is not NativeMMUPageInput:
            raise ValueError("reference MMU pages require validated explicit input")
        self.input = validated_input
        self._cpu = self._allocation_words = None
        self._free = deque(validated_input.tokens)
        self._owners, self._pages, self._pending_release = {}, {}, {}
        self._address_latch = None
        self._accesses, self._effects = [], []
        self._checkpoint = None
        self._undo = None

    @property
    def is_bound(self):
        return self._cpu is not None

    def bind(self, cpu, allocation_words):
        if self._cpu is not None or not callable(allocation_words):
            raise ValueError("reference MMU binding requires unused original startup state")
        source = self.input
        if (any(cpu.read(a) for a in range(source.directory_start, source.directory_end))
                or tuple(cpu.read(a) for a in range(source.free_start, source.free_end)) != source.tokens
                or cpu.read(source.free_end) != 0):
            raise ValueError("reference MMU input differs from original directory/token initialization")
        self._cpu, self._allocation_words = cpu, allocation_words

    def handles_window(self, address):
        return type(address) is int and self.input.window_start <= address < self.input.window_end

    def handles_register(self, address):
        return type(address) is int and address in (0xf8a7, 0xf892, 0xf891)

    def capacity_pair(self):
        self._bound()
        return self.input.capacity_end - len(self._free), self.input.capacity_high_word

    def _bound(self):
        if self._cpu is None:
            raise NativeExecutionError("reference-mmu-not-bound", self.input.window_start)

    def _access(self, address):
        if type(address) is not int:
            raise ValueError("reference MMU address requires an exact integer")
        self._bound()
        if (self._cpu._fault is not None or self._cpu._executing is not True
                or len(self._accesses) >= 65536 or len(self._effects) >= 8192):
            raise NativeExecutionError("reference-mmu-execution-or-budget", address)

    def _remember(self, category, key, old):
        if self._undo is None:
            raise ValueError("reference MMU mutation requires an instruction checkpoint")
        self._undo[category].setdefault(key, old)

    def _binding(self, address):
        selector = self._cpu.buffer_registers.window_selector()
        slots = (self.input.directory_end - self.input.directory_start) // 4
        if not 1 <= selector < slots:
            raise NativeExecutionError("reference-mmu-invalid-selector", address)
        slot = self.input.directory_start + 4 * selector
        offset, header = self._cpu.read(slot), self._cpu.read(slot + 1)
        exponent = header >> 8
        if not offset or header & 255 or exponent > 7:
            raise NativeExecutionError("reference-mmu-unsupported-directory", slot)
        backing = self.input.backing_bias + offset
        count = 1 << exponent
        if (backing + count > 0xf000 or self._allocation_words(backing) < count
                or (selector != 0x77 or header != 0x400)
                and address - self.input.window_start >= count * self.input.page_words):
            raise NativeExecutionError("reference-mmu-backing-or-window-extent", address)
        index, word = divmod(address - self.input.window_start, self.input.page_words)
        if selector == 0x77 and header == 0x400:
            index %= count
        return backing + index, (backing + index, backing, exponent, index), word

    def _table_write(self, address, value):
        self._remember("table", address, self._cpu._ram.get(address))
        self._cpu.write(address, value)

    def _allocate(self, table_word, owner):
        if not self._free:
            raise NativeExecutionError("reference-mmu-page-exhaustion", table_word)
        token = self._free[0]
        if token in self._owners or table_word in self._pending_release.values():
            raise NativeExecutionError("reference-mmu-inconsistent-page-ownership", table_word)
        self._remember("owners", token, None)
        self._free.popleft()
        self._undo["free"].append(("appendleft", token))
        self._owners[token] = owner
        if token not in self._pages:
            self._remember("pages", token, None)
            self._pages[token] = [self.input.initial_page_word] * self.input.page_words
        self._table_write(table_word, token)
        self._effects.append({"kind": "reference-demand-page-allocation", "nativePC": self._cpu.pc,
            "tableWord": table_word, "token": token, "modelEffectNotOriginalStore": True})
        return token

    def read(self, address):
        self._access(address)
        if not self.handles_window(address):
            raise NativeExecutionError("reference-mmu-address-outside-window", address)
        table, owner, word = self._binding(address)
        token = self._cpu.read(table)
        if not token or self._owners.get(token) != owner:
            raise NativeExecutionError("reference-mmu-unallocated-or-unowned-read", table)
        value = self._pages[token][word]
        self._accesses.append(("read", self._cpu.pc, address, token, word, value))
        return value

    def write(self, address, value):
        self._access(address)
        if not self.handles_window(address) or type(value) is not int or not 0 <= value <= 65535:
            raise NativeExecutionError("reference-mmu-invalid-window-write", address)
        table, owner, word = self._binding(address)
        token = self._cpu.read(table)
        if not token:
            token = self._allocate(table, owner)
        elif self._owners.get(token) != owner:
            raise NativeExecutionError("reference-mmu-unowned-page-token", table)
        self._remember("words", (token, word), self._pages[token][word])
        self._pages[token][word] = value
        self._accesses.append(("write", self._cpu.pc, address, token, word, value))

    def _uart_ring_binding(self):
        self._bound()
        cpu = self._cpu
        selector = cpu.read(0xe3b7)
        slot = self.input.directory_start + 4 * selector
        if (selector != 0x78 or slot + 1 >= self.input.directory_end
                or cpu.read(slot + 1) != 0x600):
            raise NativeExecutionError("reference-uart-ring-directory-mismatch", slot)
        backing = self.input.backing_bias + cpu.read(slot)
        if backing != 0xccee or self._allocation_words(backing) < 64:
            raise NativeExecutionError("reference-uart-ring-backing-mismatch", backing)
        return backing

    def reference_uart_peripheral_write(self, offset, data):
        """Model unverified UART DMA into the original source's page directory."""
        if (type(offset) is not int or type(data) is not bytes or not data
                or len(data) > 1024 or not 0 <= offset < 4096
                or offset + len(data) > 4096):
            raise ValueError("reference UART peripheral write must fit the ring")
        if self._cpu._executing or self._cpu._fault is not None:
            raise NativeExecutionError("reference-uart-peripheral-write-during-execution", offset)
        backing = self._uart_ring_binding()
        indices = range(offset // 64, (offset + len(data) - 1) // 64 + 1)
        missing = []
        for index in indices:
            table = backing + index
            token = self._cpu.read(table)
            owner = (table, backing, 6, index)
            if token:
                if self._owners.get(token) != owner:
                    raise NativeExecutionError("reference-uart-peripheral-page-not-owned", table)
            else:
                missing.append((table, owner))
        if len(missing) > len(self._free) or len(self._effects) >= 8192:
            raise NativeExecutionError("reference-uart-peripheral-page-budget", backing)
        if any(token in self._owners or token in self._pending_release
               for token in list(self._free)[:len(missing)]):
            raise NativeExecutionError("reference-uart-peripheral-token-not-free", backing)
        for table, owner in missing:
            token = self._free.popleft()
            self._owners[token] = owner
            if token not in self._pages:
                self._pages[token] = [self.input.initial_page_word] * 64
            self._cpu.write(table, token)
        for position, value in enumerate(data, offset):
            table, word = backing + position // 64, position % 64
            self._pages[self._cpu.read(table)][word] = value
        self._effects.append({"kind": "reference-uart-peripheral-byte-write",
            "bufferSelector": 0x78, "offset": offset, "byteCount": len(data),
            "pagesAllocated": len(missing), "modelEffectNotOriginalStore": True})

    def reference_uart_peripheral_read(self, offset, count):
        if (type(offset) is not int or type(count) is not int
                or not 0 <= offset < 4096 or not 1 <= count <= 1024
                or offset + count > 4096):
            raise ValueError("reference UART peripheral read must fit the ring")
        backing = self._uart_ring_binding()
        result = bytearray()
        for position in range(offset, offset + count):
            table, word = backing + position // 64, position % 64
            token = self._cpu.read(table)
            if not token or self._owners.get(token) != (table, backing, 6, position // 64):
                raise NativeExecutionError("reference-uart-peripheral-unowned-read", table)
            value = self._pages[token][word]
            if value > 255:
                raise NativeExecutionError("reference-uart-peripheral-nonbyte-cell", table)
            result.append(value)
        return bytes(result)

    def write_register(self, address, value):
        self._access(address)
        if type(value) is not int or not 0 <= value <= 65535:
            raise NativeExecutionError("reference-mmu-invalid-register-value", address)
        permitted = {0xf892: (0x2afe2,), 0xf891: (0x2afe4,), 0xf8a7: (0x31742, 0x2afe6)}
        if self._cpu.pc not in permitted.get(address, ()):
            raise NativeExecutionError("reference-mmu-register-outside-original-instruction", address)
        if address == 0xf892:
            if self._address_latch is not None:
                raise NativeExecutionError("reference-mmu-address-update-pending", address)
            self._address_latch = value
        elif address == 0xf891:
            table = self._address_latch
            if table is None or value != 0:
                raise NativeExecutionError("reference-mmu-unsupported-addressed-update", address)
            token = self._cpu.read(table)
            owner = self._owners.get(token)
            if owner is None or owner[0] != table or token in self._pending_release:
                raise NativeExecutionError("reference-mmu-unowned-addressed-update", table)
            self._remember("pending", token, None)
            self._pending_release[token] = table
            self._table_write(table, 0)
            self._address_latch = None
            self._effects.append({"kind": "reference-addressed-table-clear", "tableWord": table,
                "token": token, "nativePC": self._cpu.pc, "modelEffectNotOriginalStore": True})
        else:
            self._release(value)

    def _release(self, token):
        owner = self._owners.get(token)
        if owner is None or token in self._free:
            raise NativeExecutionError("reference-mmu-release-not-owned", token)
        table, backing, _, _ = owner
        if self._cpu.pc == 0x2afe6:
            if self._pending_release.get(token) != table or self._cpu.read(table) != 0:
                raise NativeExecutionError("reference-mmu-release-needs-addressed-clear", table)
            self._remember("pending", token, table)
            del self._pending_release[token]
        else:
            if (self._cpu.read(table) != token or any(
                    self._cpu.read(slot) == backing - self.input.backing_bias
                    for slot in range(self.input.directory_start + 4, self.input.directory_end, 4))):
                raise NativeExecutionError("reference-mmu-full-release-needs-invalidated-directory", table)
        self._remember("owners", token, owner)
        del self._owners[token]
        self._free.append(token)
        self._undo["free"].append(("pop", token))
        self._effects.append({"kind": "reference-page-token-release", "token": token,
            "tableWord": table, "nativePC": self._cpu.pc, "modelEffectNotOriginalStore": True})

    def checkpoint(self):
        token = object()
        self._undo = {name: {} for name in ("owners", "pending", "pages", "words", "table")}
        self._undo["free"] = []
        self._checkpoint = (token, len(self._accesses), len(self._effects), self._address_latch)
        return token

    def restore(self, token):
        saved = self._checkpoint
        if saved is None or token is not saved[0]:
            raise ValueError("stale or foreign reference MMU checkpoint")
        for action, value in reversed(self._undo["free"]):
            if action == "appendleft":
                self._free.appendleft(value)
            elif self._free.pop() != value:
                raise ValueError("reference MMU rollback free-list mismatch")
        for name, target in (("owners", self._owners), ("pending", self._pending_release)):
            for key, old in self._undo[name].items():
                if old is None:
                    target.pop(key, None)
                else:
                    target[key] = old
        for (page, index), value in self._undo["words"].items():
            self._pages[page][index] = value
        for page in self._undo["pages"]:
            self._pages.pop(page, None)
        for address, old in self._undo["table"].items():
            if old is None:
                self._cpu._ram.pop(address, None)
            else:
                self._cpu._ram[address] = old
        del self._accesses[saved[1]:]
        del self._effects[saved[2]:]
        self._address_latch = saved[3]
        self._checkpoint = self._undo = None

    def snapshot(self):
        return deepcopy({"kind": "EXPLICIT_REFERENCE_PAGE_MMU_NOT_SILICON_SPECIFICATION",
            "input": self.input.to_report(), "boundToOriginalDirectory": self._cpu is not None,
            "freePages": len(self._free), "ownedPages": len(self._owners),
            "freeTokenOrder": list(self._free), "owners": self._owners,
            "materializedPageWords": self._pages, "pendingReleases": self._pending_release,
            "pendingTableAddress": self._address_latch,
            "windowAccessCount": len(self._accesses), "windowAccessTail": self._accesses[-32:],
            "effectCount": len(self._effects), "effectTail": self._effects[-32:],
            "modelAssumptions": ["opaque direct tokens", "64-word demand-allocated pages",
                "capacity-end minus free-page count", "addressed table clear", "FIFO token reuse",
                "UART peripheral byte writes through original source directory",
                "1024-word cyclic UART sink window for selector 0x77"],
            "physicalMappingVerified": False, "siliconCompatible": False,
            "peripheralReady": False, "completeBoot": False})
