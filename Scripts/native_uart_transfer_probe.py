"""Opt-in reference UART transfer and IRQ delivery for the native ROM.

The D400 byte-cell mapping and immediate completion are diagnostic choices,
not verified DMA addressing or hardware timing.
"""

from native_xap_execution import NativeExecutionError


class NativeUARTIRQFabric:
    READ_SITES = {0x4e: 0x1004e, 0x4f: 0x10054, 0xf9b2: 0x10962}
    WRITE_SITES = {0x37: 0x10050, 0x41: 0x1006b, 0xf9b3: 0x10965}
    MAX_EVENTS = 4096

    def __init__(self):
        self.pending_sources = []
        self.uart_status = 0
        self.sampled_source = None
        self.read_events = []
        self.write_events = []

    def queue(self, source, *, uart_status=0):
        if (type(source) is not int or source not in (7, 0x1c)
                or type(uart_status) is not int or uart_status not in (0, 2, 4)
                or (source == 7) != (uart_status in (2, 4))
                or len(self.pending_sources) >= 8 or self.uart_status and uart_status):
            raise ValueError("invalid or overlapping reference UART IRQ")
        self.pending_sources.append(source)
        self.uart_status |= uart_status

    def handles(self, address, pc):
        return (type(address) is int and type(pc) is int
            and (self.READ_SITES.get(address) == pc
                or self.WRITE_SITES.get(address) == pc))

    def read(self, address, pc, executing):
        if (executing is not True or self.READ_SITES.get(address) != pc
                or len(self.read_events) >= self.MAX_EVENTS):
            raise NativeExecutionError("reference-uart-irq-read-outside-vector", address)
        if address == 0x4e:
            value = 3 if self.pending_sources else 0
        elif address == 0x4f:
            if not self.pending_sources or self.sampled_source is not None:
                raise NativeExecutionError("reference-uart-irq-source-unavailable", address)
            value = self.pending_sources[0]
            self.sampled_source = value
        else:
            value = self.uart_status
        self.read_events.append((pc, address, value))
        return value

    def write(self, address, value, pc, executing):
        if (executing is not True or self.WRITE_SITES.get(address) != pc
                or type(value) is not int or not 0 <= value <= 0xffff
                or len(self.write_events) >= self.MAX_EVENTS):
            raise NativeExecutionError("reference-uart-irq-write-outside-vector", address)
        if address == 0x41:
            if self.sampled_source is None or self.pending_sources[0] != self.sampled_source:
                raise NativeExecutionError("reference-uart-irq-ack-without-source", address)
            self.pending_sources.pop(0)
            self.sampled_source = None
        elif address == 0xf9b3:
            if value not in (2, 4) or self.uart_status != value:
                raise NativeExecutionError("reference-uart-status-ack-without-status", address)
            self.uart_status = 0
        self.write_events.append((pc, address, value))

    def checkpoint(self):
        return (list(self.pending_sources), self.uart_status, self.sampled_source,
            len(self.read_events), len(self.write_events))

    def restore(self, checkpoint):
        sources, status, sampled, reads, writes = checkpoint
        self.pending_sources = sources
        self.uart_status = status
        self.sampled_source = sampled
        del self.read_events[reads:]
        del self.write_events[writes:]

    def snapshot(self):
        def events(rows):
            return [{"pc": hex(pc), "address": hex(address), "value": value}
                    for pc, address, value in rows[-32:]]

        return {"kind": "REFERENCE_UART_IRQ_FABRIC_NOT_HARDWARE",
            "pendingSources": list(self.pending_sources), "uartStatus": self.uart_status,
            "sampledSource": self.sampled_source,
            "readCount": len(self.read_events), "readTail": events(self.read_events),
            "writeCount": len(self.write_events), "writeTail": events(self.write_events),
            "controllerSemanticsVerified": False, "hardwareEffectVerified": False}


class NativeUARTTransferProbe:
    STROBE = ((0x52, 0x14b8b, 0), (0x52, 0x14b8e, 1), (0x52, 0x14b90, 0))

    def __init__(self, cpu):
        if (cpu.uart_registers is None or cpu.irq_registers is None
                or cpu.banked_registers is None or cpu.irq_controller_diagnostic is not None):
            raise ValueError("reference UART probe requires initialized native IRQ and UART state")
        self.cpu = cpu
        self.fabric = NativeUARTIRQFabric()
        cpu.irq_controller_diagnostic = self.fabric
        self._irq_cursor = len(cpu.irq_registers._writes)
        self._uart_cursor = len(cpu.uart_registers._writes)
        self._armed_kicks = 0
        self.transfers = []
        self.deliveries = []

    def _capture(self):
        cpu = self.cpu
        uart = cpu.uart_registers._words
        if not self._armed_kicks or len(self.transfers) >= 256:
            raise ValueError("reference UART transfer has no pending stock kick")
        ring = cpu.read(0xde04)
        if ring != 0xe3b1:
            raise ValueError("reference UART transfer descriptor mismatch")
        length = uart[0xf879]
        offset = uart[0xf878]
        start = cpu.read(0xde05)
        producer = cpu.read(ring + 3)
        if start + length >= 1024:
            valid_progress = offset == 0 and producer == (start + length) % 1024
        else:
            valid_progress = producer >= start + length
        if (cpu.read(0xde03) != 1
                or not 1 <= length <= 1024 or not 0 <= offset < 1024
                or offset + length > 1024
                or cpu.read(0xde06) != length or cpu.read(0xde07) != offset
                or cpu.read(ring + 1) >> 8 != uart[0xf876]
                or not 0 <= start < 1024 or cpu.read(ring + 4) != start
                or not valid_progress):
            raise ValueError("reference UART transfer descriptor mismatch")
        cells = [cpu.read(0xd400 + offset + index) for index in range(length)]
        if any(cell > 255 for cell in cells):
            raise ValueError("reference UART transfer contains non-byte cells")
        self.transfers.append(bytes(cells))
        self._armed_kicks -= 1
        self.fabric.queue(7, uart_status=4)

    def maybe_deliver(self):
        cpu = self.cpu
        irq_writes = cpu.irq_registers._writes
        for index in range(max(0, self._irq_cursor - 2), len(irq_writes) - 2):
            if tuple(irq_writes[index:index + 3]) == self.STROBE and index + 3 > self._irq_cursor:
                self.fabric.queue(0x1c)
                self._armed_kicks += 1
        self._irq_cursor = len(irq_writes)
        uart_writes = cpu.uart_registers._writes
        for address, pc, _ in uart_writes[self._uart_cursor:]:
            if (address, pc) == (0xf86e, 0x1886b):
                self._capture()
        self._uart_cursor = len(uart_writes)
        bank = cpu.banked_registers
        if (not self.fabric.pending_sources or cpu._fault is not None or cpu._executing
                or not bank.user_mode or self.deliveries
                and bank.rti_count <= self.deliveries[-1]["rtiCountBeforeDelivery"]):
            return False
        if cpu.flag_control & 0x10 == 0:
            raise ValueError("reference UART IRQ requires a resumable user bank")
        source = self.fabric.pending_sources[0]
        interrupted = cpu.pc
        baseline = bank.rti_count
        bank.switch(cpu, False)
        cpu.flag_control = (cpu.flag_control & ~0x10) | 0x20
        cpu.reg["X"], cpu.reg["XH"] = interrupted & 0xffff, interrupted >> 16
        cpu._unknown_registers.difference_update(("X", "XH"))
        cpu.pc = 0x1000e
        self.deliveries.append({"source": source, "interruptedWord": interrupted,
            "rtiCountBeforeDelivery": baseline, "hardwareVerified": False})
        return True


class NativeUARTFrameBridge:
    """Copy a guest frame through isolated original native UART sink routines."""

    def __init__(self, native, sink, *, source=None):
        from native_irq_entry_output import NativeIRQEntryOutput

        if source is not None and (source != 0x2ea0 or native.cpu.read(0xe3b7) != 0x78):
            raise ValueError("attached native UART source does not match the live ring")
        native.enable_reference_vector_diagnostic()
        native.enable_reference_banked_context_diagnostic()
        self.native = native
        self.sink = sink
        self.cpu = native.cpu
        self.cpu.irq_entry_output = NativeIRQEntryOutput(ffe6_sample=0xefe0,
            max_stores=1024)
        self.probe = NativeUARTTransferProbe(self.cpu)
        self.source = source
        self._rx_timer_initialized = False
        self._rx_position = 0
        self._transmitted_bytes = self._received_bytes = self._receive_interrupts = 0
        self._discarded_observations = {}
        self._history_compactions = 0

    def compact_history(self):
        """Keep recent host observations after a completed transfer/IRQ only.

        The guest TX log owns the wire history. These diagnostic tails are not
        guest memory, saved frames, page ownership, register latches or time.
        Ordinary standalone probes retain their full histories unless opted in.
        """
        cpu, probe = self.cpu, self.probe
        if (cpu._fault is not None or cpu._executing or cpu.frame_stack or cpu.frame_entry_words
                or not cpu.banked_registers.user_mode or probe._armed_kicks
                or probe.fabric.pending_sources or probe.fabric.uart_status
                or probe.fabric.sampled_source is not None or cpu.irq_registers._strobe_cursor):
            raise ValueError("UART history requires a clean completed user-mode boundary")
        logs = {"transfers": probe.transfers, "deliveries": probe.deliveries,
            "fabricReads": probe.fabric.read_events, "fabricWrites": probe.fabric.write_events,
            "entryReads": cpu.irq_entry_output.reads, "entryWrites": cpu.irq_entry_output.writes,
            "irqReads": cpu.irq_registers._reads, "irqWrites": cpu.irq_registers._writes,
            "uartReads": cpu.uart_registers._reads, "uartWrites": cpu.uart_registers._writes,
            "bufferReads": cpu.buffer_registers._reads, "bufferWrites": cpu.buffer_registers._writes}
        changed = False
        for name, rows in logs.items():
            drop = max(0, len(rows) - 32)
            # Do not discard a strobe or transfer write the IRQ observer has
            # not examined yet. Adjust its host cursor along with its log.
            if name == "irqWrites":
                drop = min(drop, probe._irq_cursor)
                probe._irq_cursor -= drop
            elif name == "uartWrites":
                drop = min(drop, probe._uart_cursor)
                probe._uart_cursor -= drop
            if drop:
                del rows[:drop]
                self._discarded_observations[name] = self._discarded_observations.get(name, 0) + drop
                changed = True
        self._history_compactions += int(changed)

    def snapshot(self):
        return {"referenceControllerUART": True,
            "transfers": self._discarded_observations.get("transfers", 0) + len(self.probe.transfers),
            "transmittedBytes": self._transmitted_bytes, "receivedBytes": self._received_bytes,
            "irqDeliveries": self._discarded_observations.get("deliveries", 0) + len(self.probe.deliveries),
            "receiveInterrupts": self._receive_interrupts,
            "historyCompactions": self._history_compactions,
            "discardedObservationCounts": dict(self._discarded_observations),
            "syntheticIRQAndPageMapping": True, "guestNativeByteCopies": True,
            "physicalUARTVerified": False}

    def transmit(self, frame):
        if type(frame) is not bytes or not 0 < len(frame) <= 0x3bf:
            raise ValueError("reference UART bridge requires a bounded guest frame")
        cpu = self.cpu
        before = len(self.probe.transfers)
        self.native._call(0x1d2b5, self.sink, ah=len(frame))
        if cpu.reg["AL"] != 0:
            raise ValueError("original UART sink did not reserve the guest frame")
        self.native._call(0x1d284, self.sink)
        if cpu.reg["AL"] != 0xd400:
            raise ValueError("original UART sink did not map the reference byte cells")
        for offset, value in enumerate(frame):
            cpu.write(0xd400 + offset, value)
        self.native._call(0x1d274, self.sink, ah=len(frame))
        if cpu.reg["AL"] != 1:
            raise ValueError("original UART sink did not flush the guest frame")
        previous_rti = cpu.banked_registers.rti_count
        cpu.pc = 0x1d294
        for _ in range(30000):
            self.probe.maybe_deliver()
            if (cpu.banked_registers.rti_count == previous_rti + 2
                    and not self.probe.fabric.pending_sources
                    and len(self.probe.transfers) == before + 1):
                self._transmitted_bytes += len(frame)
                return self.probe.transfers[-1]
            cpu.step()
        raise ValueError("reference UART bridge did not finish the original IRQ pair")

    def receive(self, data):
        """Pass explicit MCU bytes through modeled pages and stock RX services."""
        from native_uart_rx_samples import NativeUARTRXSamples

        if type(data) is not bytes or not 0 < len(data) <= 1024:
            raise ValueError("reference UART receive requires bounded MCU bytes")
        cpu = self.cpu
        if self.source is None:
            self.source = self.native.reference_stream_setup(81, self.sink)["returnedAL"]
            if self.source != 0x2ea0:
                raise ValueError("original UART source handle differs from the reference")
        if not self._rx_timer_initialized:
            self.native.enable_reference_event_timer_diagnostic()
            self.native._call(0x146e0, 0)
            self._rx_timer_initialized = True
        output = bytearray()
        remaining = data
        while remaining:
            offset = self._rx_position & 0xfff
            chunk, remaining = remaining[:4096 - offset], remaining[4096 - offset:]
            pages = cpu.mmu_pages
            pages.reference_uart_peripheral_write(offset, chunk)
            next_position = (self._rx_position + len(chunk)) & 0xffff
            cpu.uart_rx_diagnostic = NativeUARTRXSamples(
                f870=0, f873=0, f8b9=next_position, f8b8=0)
            previous_rti = cpu.banked_registers.rti_count
            cpu.pc = 0x1d294
            self.probe.fabric.queue(7, uart_status=2)
            if not self.probe.maybe_deliver():
                raise ValueError("reference UART receive IRQ could not be delivered")
            for _ in range(30000):
                if cpu.banked_registers.rti_count > previous_rti:
                    break
                cpu.step()
            else:
                raise ValueError("reference UART receive IRQ did not return")
            if cpu.uart_rx_diagnostic.cursor != 5:
                raise ValueError("reference UART receive samples were not consumed")
            self._receive_interrupts += 1
            self.native._call(0x1d269, self.source)
            if cpu.reg["AL"] != len(chunk):
                raise ValueError("original UART source size differs from MCU bytes")
            self.native._call(0x1d24c, self.source)
            if cpu.reg["AL"] != 0xe400:
                raise ValueError("original UART source did not map the expected window")
            mapped = pages.reference_uart_peripheral_read(cpu.read(0xe3ba) & 0xfff, len(chunk))
            if mapped != chunk:
                raise ValueError("reference UART ring differs from MCU bytes")
            self.native._call(0x1d25c, self.source, ah=len(chunk))
            self.native._call(0x1d269, self.source)
            if cpu.reg["AL"] != 0:
                raise ValueError("original UART source did not consume the MCU bytes")
            self._rx_position = next_position
            self._received_bytes += len(chunk)
            output.extend(mapped)
        return bytes(output)
