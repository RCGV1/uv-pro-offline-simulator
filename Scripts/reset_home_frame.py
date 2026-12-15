"""Observe the first completed stock home dispatch without feeding the VM events."""


class HomeDispatch:
    def __init__(self):
        self.cursor = self.frames = self.maps = 0
        self.scheduled = self.pending = self.completed = None

    def observe(self, calls, opcodes):
        for row in calls[self.cursor:]:
            selector = row["selector"]
            if (selector == 16 and (row.get("task"), row.get("messageID")) == (0x9470, 3)
                    and row.get("payload") and row.get("delayMilliseconds") == 2000):
                self.scheduled = (row["payload"], row["deadlineMilliseconds"])
            elif selector == 18:
                self.pending = None
                if (self.scheduled and (row.get("task"), row.get("messageID")) == (0x9470, 3)
                        and row.get("payload") == self.scheduled[0]
                        and row["virtualMilliseconds"] >= self.scheduled[1]):
                    self.pending = (row["payload"], self.frames, row["virtualMilliseconds"])
                    self.maps = 0
            elif selector == 66 and row.get("returnedBoolean"):
                self.frames += 1
            elif self.pending and selector == 70 and row.get("stockUIResourceContract"):
                self.maps += 1
            elif self.pending and selector == 20:
                payload, start, when = self.pending
                if (row.get("messageID"), row.get("payload")) == (3, payload):
                    draws = [i + 1 for i in range(start, self.frames) if opcodes[i] == 0x0d]
                    if self.completed is None and draws and self.maps:
                        self.completed = {"task": 0x9470, "messageID": 3, "payload": payload,
                            "dueMilliseconds": self.scheduled[1], "deliveredMilliseconds": when, "payloadFreed": True,
                            "drawingFrames": draws, "iconMappings": self.maps}
                self.pending = None
        self.cursor = len(calls)
        if self.frames != len(opcodes):
            raise ValueError("guest flushes do not match the live MCU frame sequence")
