"""Stock v147 PA8 Channel select and PB15 Return on the retained display MCU."""

from mcu_back_key import BACK_BITMAP, BackKeyContact
from mcu_menu_key import MENU_BITMAP, MenuKeyPin
from vm_menu_pio import MenuPioNotification


CHANNEL_STATE = 8
_DISPLAY = (0x9470, 2)
_SEND = [0x141ac, 0x141a1, 0x141b3, 0x3d8b8, 0x62]
_SELECT = [0x1545e, 0x15339, 0x11a65, 0x11667, *_SEND]
_RETURN = [0x1c277, 0x1c249, 0x1545e, 0x15339, 0x11e06, *_SEND]


class _ChannelNotice(MenuPioNotification):
    def __init__(self, vm, wire, bitmap, entries, target):
        self.EDGE_BITMAPS = (bitmap, 0)
        self.entries, self.target = entries, target
        self.request = None
        super().__init__(vm, wire)

    def _dispatch(self, selector, call):
        vm = self._vm
        if selector != 16 or (vm.reg["AL"], vm.reg["AH"]) != _DISPLAY:
            return super()._dispatch(selector, call)
        payload = vm.read(vm.reg["Y"] + 3)
        if (self.request is not None or [r["bitmap"] for r in self._wire_packets] != [self.EDGE_BITMAPS[0]]
                or not self._at_wrapper(16, self.entries, 0x64, (0x3d8c1, 0x1420d))
                or not payload or not vm.buffer_valid(payload, 2) or vm.read(payload) != self.target):
            raise RuntimeError("display request is not the original Channel select/return producer")
        super()._dispatch(selector, call)
        self.request = payload


def _require_released(live):
    from stock_panel_session import _key_bitmap

    if not live.mcu.live_uart or live.key_packets is not None or _key_bitmap(live.vm):
        raise ValueError("Channel contacts require an idle live stock panel")


def tap_channel_select(live):
    """Return (action, PNG) for PA8 on highlighted Channel, without publishing a session phase."""
    from stock_panel_session import MENU_STATE, _selection, _ui_state

    _require_released(live)
    before = live.mcu.panel.png(logical=True)
    if (_ui_state(live.vm), _selection(live.vm)) != (MENU_STATE, 0) or live.menu_highlight(before) != "Channel":
        raise ValueError("Channel select requires the highlighted Channel entry in Main Menu")
    return _tap(live, before, MenuKeyPin, MENU_BITMAP, _SELECT, CHANNEL_STATE,
                (b"CH Switch", b"Edit", b"Return"))


def tap_channel_return(live):
    """Return (action, PNG) for PB15 back to highlighted Channel, without publishing a session phase."""
    from stock_panel_session import MENU_LABELS, MENU_STATE, _selection, _ui_state

    _require_released(live)
    vm = live.vm
    if _ui_state(vm) != CHANNEL_STATE or (vm.read(0x663) >> 5 & 31) != MENU_STATE:
        raise ValueError("Channel return requires CH Switch with Main Menu as the previous screen")
    before = live.mcu.panel.png(logical=True)
    action, png = _tap(live, before, BackKeyContact, BACK_BITMAP, _RETURN, MENU_STATE,
                       (b"Main Menu", *(label.encode("ascii") for label in MENU_LABELS)))
    if _selection(vm) != 0 or live.menu_highlight(png) != "Channel":
        raise RuntimeError("Channel return did not restore the highlighted Channel entry")
    return action, png


def _tap(live, before, contact_type, bitmap, entries, target, labels):
    from stock_panel_session import HOLD_MS, _display_dispatch, _key_bitmap, _ui_state

    vm = live.vm
    press, first_call = live.now, len(vm.hle_calls)
    wire, keys = [], [0]
    release = dispatch = None
    with contact_type(live.mcu) as contact:
        notice = _ChannelNotice(vm, wire, bitmap, entries, target)
        live.key_packets = wire
        try:
            contact.set_pressed(True)
            for _ in range(64):
                stop = live.tick(_DISPLAY[1] if dispatch is None else None)
                current = _key_bitmap(vm)
                if current != keys[-1]:
                    keys.append(current)
                if stop["reason"] == "message-dispatch-checkpoint":
                    dispatch = _display_dispatch(vm.hle_calls, stop, first_call,
                                                 live.mcu.replay_opcodes, _DISPLAY[1])
                    if notice.request != dispatch["payload"] or _ui_state(vm) != target:
                        raise RuntimeError("Channel contact did not dispatch its own screen request")
                if release is None and live.now >= press + HOLD_MS:
                    contact.set_pressed(False)
                    release = live.now
                if dispatch and release is not None and notice.freed == [bitmap, 0]:
                    break
            else:
                raise RuntimeError(f"Channel contact deadline: wire={wire}, latch={keys}, PIO={notice.freed}")

            # Wait for the frames already queued at release, without sealing
            # the MCU or stopping ordinary guest/UI traffic.
            frame_target = live.frame_cursor
            png = live.wait_for_draw(frame_target)
            draws = [live.frames[i - 1] for i in dispatch["drawingFrames"]]
            if (keys != [0, bitmap, 0] or _key_bitmap(vm) or notice.sent != notice.freed
                    or [r["bitmap"] for r in wire] != [bitmap, 0] or not all(contact.scanner_reads.values())
                    or _ui_state(vm) != target or png == before
                    or not all(any(label in frame for frame in draws) for label in labels)):
                raise RuntimeError("Channel contact lacks the exclusive release or its completed stock draw")
            return {"pressMilliseconds": press, "releaseMilliseconds": release,
                    "scannerReads": dict(contact.scanner_reads), "wirePackets": wire,
                    "guestKeyBitmaps": keys, "stockPioNoticesFreed": notice.freed,
                    "displayDispatch": dispatch, "drawTargetFrame": frame_target,
                    "guestFramesQueued": live.frame_cursor, "mcuFramesAccepted": live.mcu.replay_accepted}, png
        finally:
            live.key_packets = None
            notice.close()
