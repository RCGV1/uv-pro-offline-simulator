"""Explicit SDK19.9 scheduler guard sample, not a verified reset value."""

from native_xap_execution import NativeExecutionError


class NativeSchedulerGuard:
    ADDRESS = 0xEC40
    READ_PC = 0x1A0E4
    SAMPLE = 0xAAAA

    def __init__(self):
        self.read_count = 0

    def handles(self, address):
        return address == self.ADDRESS

    def read(self, address, pc, executing):
        if address != self.ADDRESS or pc != self.READ_PC or executing is not True:
            raise NativeExecutionError("scheduler-guard-read-outside-original-instruction", address)
        if self.read_count >= 4096:
            raise NativeExecutionError("scheduler-guard-read-budget", address)
        self.read_count += 1
        return self.SAMPLE

    def write(self, address, value, pc, executing):
        raise NativeExecutionError("scheduler-guard-is-read-only-sample", address)

    def checkpoint(self):
        return self.read_count

    def restore(self, count):
        self.read_count = count

    def snapshot(self):
        return {"address": self.ADDRESS, "sample": self.SAMPLE,
            "readCount": self.read_count, "installedResetValueVerified": False,
            "originalWriterObserved": False, "completeSchedulerCycle": False}
