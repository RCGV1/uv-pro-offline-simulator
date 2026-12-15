"""Instruction-scoped synthetic controller and UART status samples for IRQ probes.

These samples are not a model of pending, acknowledgement, or IRQ generation.
"""

from native_xap_execution import NativeExecutionError


class NativeIRQControllerDiagnostic:
    READ_SITES = {0x4e: 0x1004e, 0x4f: 0x10054}
    WRITE_SITES = {0x37: 0x10050, 0x41: 0x1006b}
    UART_READ_SITE = (0xf9b2, 0x10962)
    UART_WRITE_SITE = (0xf9b3, 0x10965)
    MAX_EVENTS = 16

    def __init__(self, status_sample, source_sample, *, subsequent_source_sample=None,
                 uart_status_sample=None):
        if type(status_sample) is not int or not 0 <= status_sample <= 0xffff:
            raise ValueError("IRQ controller status sample requires an exact uint16")
        if type(source_sample) is not int or not 0 <= source_sample < 32:
            raise ValueError("IRQ controller source sample requires an exact source 0..31")
        if (subsequent_source_sample is not None
                and (type(subsequent_source_sample) is not int
                     or not 0 <= subsequent_source_sample < 32)):
            raise ValueError("subsequent IRQ source sample requires an exact source 0..31")
        if (uart_status_sample is not None and (type(uart_status_sample) is not int
                or not 0 <= uart_status_sample <= 0xffff)):
            raise ValueError("UART completion status sample requires an exact uint16")
        self.status_sample = status_sample
        self.source_sample = source_sample
        self.subsequent_source_sample = subsequent_source_sample
        self.uart_status_sample = uart_status_sample
        self.read_events = []
        self.write_events = []

    def handles(self, address, pc):
        return (type(address) is int and type(pc) is int
            and (self.READ_SITES.get(address) == pc
                or self.WRITE_SITES.get(address) == pc
                or self.uart_status_sample is not None and (
                    (address, pc) == self.UART_READ_SITE
                    or (address, pc) == self.UART_WRITE_SITE)))

    def read(self, address, pc, executing):
        if (executing is not True or not (self.READ_SITES.get(address) == pc
                or self.uart_status_sample is not None and (address, pc) == self.UART_READ_SITE)
                or len(self.read_events) >= self.MAX_EVENTS):
            raise NativeExecutionError("irq-controller-read-outside-diagnostic", address)
        if address == 0x4e:
            value = self.status_sample
        elif address == 0x4f:
            previous = sum(1 for _, observed, _ in self.read_events if observed == 0x4f)
            if previous == 0:
                value = self.source_sample
            elif previous == 1 and self.subsequent_source_sample is not None:
                value = self.subsequent_source_sample
            else:
                raise NativeExecutionError("irq-controller-source-samples-exhausted", address)
        else:
            value = self.uart_status_sample
        self.read_events.append((pc, address, value))
        return value

    def write(self, address, value, pc, executing):
        if (executing is not True or not (self.WRITE_SITES.get(address) == pc
                or self.uart_status_sample is not None and (address, pc) == self.UART_WRITE_SITE)
                or type(value) is not int or not 0 <= value <= 0xffff
                or len(self.write_events) >= self.MAX_EVENTS):
            raise NativeExecutionError("irq-controller-write-outside-diagnostic", address)
        if (address == self.UART_WRITE_SITE[0]
                and (value != self.uart_status_sample
                    or sum(a == self.UART_WRITE_SITE[0] for _, a, _ in self.write_events)
                    >= sum(a == self.UART_READ_SITE[0] and v == value
                           for _, a, v in self.read_events))):
            raise NativeExecutionError("irq-uart-status-ack-without-sample", address)
        self.write_events.append((pc, address, value))

    def checkpoint(self):
        return len(self.read_events), len(self.write_events)

    def restore(self, checkpoint):
        reads, writes = checkpoint
        del self.read_events[reads:]
        del self.write_events[writes:]

    def snapshot(self):
        def report(events):
            return [{"pc": hex(pc), "address": hex(address), "value": value}
                    for pc, address, value in events]
        return {"syntheticStatusSample": self.status_sample,
                "syntheticSourceSample": self.source_sample,
                "syntheticSubsequentSourceSample": self.subsequent_source_sample,
                "syntheticUARTStatusSample": self.uart_status_sample,
                "readEvents": report(self.read_events),
                "originalWrites": report(self.write_events),
                "controllerSemanticsVerified": False,
                "hardwareEffectVerified": False}
