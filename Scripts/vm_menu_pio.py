"""Narrow queue contract for the stock UART keypad parser's own PIO notice."""

from mcu_menu_key import MENU_BITMAP
from vm_isa_model import UnsupportedInstruction


PIO_CHANGED = 0x8023
PIO_TASK_HANDLER = 0x4707


class MenuPioNotification:
    """Admit only the two guest-executed null-payload sends and matching frees.

    This does not post a message in response to a host switch. The stock UART
    parser must observe each MCU report, update its latch and execute the
    original MessageSend wrapper before a notice is queued.
    """

    EDGE_BITMAPS = (MENU_BITMAP, 0)

    def __init__(self, vm, wire_packets):
        self._vm = vm
        self._wire_packets = wire_packets
        self._original = vm.queue_service
        self._task = None
        self._closed = False
        self.sent = []
        self.freed = []
        vm.queue_service = self._dispatch

    def close(self):
        if not self._closed:
            self._vm.queue_service = self._original
            self._closed = True

    def _at_wrapper(self, selector, entries, branch, returns):
        vm = self._vm
        y = vm.reg["Y"]
        if (vm.pc != 0x289 or vm.previous_instruction != branch or vm.reg["X"] != selector
                or vm.frame_entry_words[-len(entries):] != entries
                or vm.frame_stack[-1:] != [(y + 3, 3)]):
            return False
        for depth, word in enumerate(returns, 1):
            top, _ = vm.frame_stack[-depth]
            if (vm.read(top - 1) << 16 | vm.read(top - 2)) != word:
                return False
        return True

    def _dispatch(self, selector, call):
        vm = self._vm
        al, ah = vm.reg["AL"], vm.reg["AH"]
        if selector == 16 and ah == PIO_CHANGED:
            next_edge = len(self.sent)
            if (next_edge >= len(self.EDGE_BITMAPS) or self._task is not None or len(self._wire_packets) <= next_edge
                    or not self._at_wrapper(16, [0x17983, 0x1c277, 0x3d8b8, 0x62], 0x64,
                                            (0x3d8c1, 0x1c319))
                    or 0x21280 not in vm.frame_entry_words[:-4]
                    or al == 0 or al != vm.read(0x0543)
                    or not vm.buffer_valid(al, 2)
                    or (vm.read(al), vm.read(al + 1)) != (0, PIO_TASK_HANDLER)
                    or vm.read(vm.reg["Y"] + 3) != 0 or vm.caller_u32(1) != 0xffffffff):
                raise UnsupportedInstruction("MENU PIO notice requires the original UART parser send")
            bitmap = self.EDGE_BITMAPS[next_edge]
            if (self._wire_packets[next_edge]["bitmap"] != bitmap
                    or (vm.read(0x0767) << 16 | vm.read(0x0768)) != bitmap):
                raise UnsupportedInstruction("MENU PIO notice does not match the MCU report and guest latch")
            row = vm.messages.send(al, PIO_CHANGED, 0)
            self._task = al
            self.sent.append(bitmap)
            call.update(task=al, messageID=PIO_CHANGED, payload=0, delayMilliseconds=0xffffffff,
                        deadlineMilliseconds=row.due_ms, stockUARTMenuPioNotice=True)
            return
        if selector == 20 and al == PIO_CHANGED and ah == 0:
            delivery = next((r for r in reversed(vm.hle_calls) if r["selector"] == 18), {})
            if (self._task is None
                    or not self._at_wrapper(20, [0x3d8d3, 0x282], 0x284, (0x3d8f4,))
                    or (delivery.get("task"), delivery.get("messageID"), delivery.get("payload"))
                        != (self._task, PIO_CHANGED, 0)
                    or vm.delivered_messages.count((PIO_CHANGED, 0)) != 1):
                raise UnsupportedInstruction("MENU PIO notice requires its original delivered null payload")
            vm.delivered_messages.remove((PIO_CHANGED, 0))
            self.freed.append(self.sent[-1])
            self._task = None
            call.update(messageID=PIO_CHANGED, payload=0, stockUARTMenuPioNotice=True)
            return
        return self._original(selector, call)
