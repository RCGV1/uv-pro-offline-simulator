"""Mapped keypad contacts through the v147 display MCU's stock KEYST input."""

from contextlib import ExitStack, closing
from functools import reduce
from operator import xor

from mcu_back_key import BackKeyContact
from mcu_down_key import DownKeyContact
from mcu_menu_key import MenuKeyPin
from mcu_up_key import UpKeyContact
from stock_panel_channel_step import NextContact, PreviousContact
from vm_menu_pio import MenuPioNotification


KEYST_UART = 0x40013800
RAW_KEY_BITS = {"menu": 5, "back": 3, "up": 4, "down": 1, "left": 6, "right": 7,
                **{f"digit{digit}": 9 + digit for digit in range(10)},
                "star": 19, "hash": 20, "ptt": 27}
CONTACT_ACTIONS = {"menu": ("menu", "select"), "back": ("back", "return"),
                   "up": ("up",), "down": ("down",), "left": ("previous",), "right": ("next",)}
GPIO_CONTACTS = {"menu": MenuKeyPin, "back": BackKeyContact, "up": UpKeyContact,
                 "down": DownKeyContact, "left": PreviousContact, "right": NextContact}


def stock_action(key, eligible):
    return next((action for action in CONTACT_ACTIONS.get(key, ()) if action in eligible), None)


def keyst(bitmap):
    data = b"KEYST," + bitmap.to_bytes(4, "little").hex().upper().encode("ascii")
    return b"$" + data + b"*" + f"{reduce(xor, data, 0):02X}".encode("ascii") + b"\r\n"


def tap_raw_key(live, key):
    """Send only a physical contact report. Let the stock firmware handle it."""
    from stock_panel_session import HOLD_MS, _key_bitmap

    vm = live.vm
    if (not live.mcu.live_uart or live.key_packets is not None or _key_bitmap(vm)
            or (key not in GPIO_CONTACTS and not live.mcu.board.uart_receiver_ready(KEYST_UART))):
        raise ValueError("raw keypad requires a live, released stock contact")
    bitmap = 1 << RAW_KEY_BITS[key]
    pressed = live.now
    wire = []
    notice = MenuPioNotification(vm, wire)
    notice.EDGE_BITMAPS = (bitmap, 0)
    live.key_packets = wire
    released = None
    first_frame = live.frame_cursor
    previous = live.mcu.panel.png(logical=True)
    try:
        with ExitStack() as stack:
            contact = stack.enter_context(closing(GPIO_CONTACTS[key](live.mcu))) if key in GPIO_CONTACTS else None

            def set_contact(active):
                if contact is not None:
                    contact.set_pressed(active)
                else:
                    live.mcu.board.feed_uart(KEYST_UART, keyst(bitmap if active else 0))

            set_contact(True)
            for _ in range(96):
                live.tick()
                if released is None and live.now - pressed >= 500:
                    raise RuntimeError("stock keypad did not consume the press within the short-contact window")
                if released is None and notice.freed == [bitmap] and live.now - pressed >= HOLD_MS:
                    set_contact(False)
                    released = live.now
                if (released is not None and [packet["bitmap"] for packet in wire] == [bitmap, 0]
                        and not _key_bitmap(vm) and notice.freed == [bitmap, 0]):
                    break
            else:
                raise RuntimeError("stock keypad did not consume the contact and release")
        opcodes = live.mcu.replay_opcodes
        drawing_frames = [index + 1 for index in range(first_frame, min(live.frame_cursor, len(opcodes)))
                          if opcodes[index] == 0x0d]
        drawing_frame = drawing_frames[-1] if drawing_frames else None
        draw_pending = drawing_frame is not None and not live.ready(drawing_frame)
        png = previous if draw_pending else live.mcu.panel.png(logical=True)
        return {"rawContact": key, "pressMilliseconds": pressed, "releaseMilliseconds": released,
                "wirePackets": wire, "stockPioNoticesFreed": list(notice.freed),
                "firstReplayFrame": first_frame, "drawingFrame": drawing_frame,
                "drawPending": draw_pending}, png
    finally:
        live.key_packets = None
        notice.close()
