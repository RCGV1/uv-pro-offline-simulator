"""Execute a single v147 Back contact on an already rendered stock Main Menu."""

from mcu_back_key import BACK_BITMAP, BackKeyContact, BackPioNotification


class _BackNotice(BackPioNotification):
    """Observe the guest's original previous-screen request before ownership transfers."""

    def __init__(self, vm, wire_packets):
        self.home_requests = []
        super().__init__(vm, wire_packets)

    def _dispatch(self, selector, call):
        vm = self._vm
        if selector == 16 and (vm.reg["AL"], vm.reg["AH"]) == (0x9470, 2):
            payload = vm.read(vm.reg["Y"] + 3)
            entries = [0x1c277, 0x1c249, 0x1545e, 0x15339, 0x11e06, 0x141ac,
                       0x141a1, 0x141b3, 0x3d8b8, 0x62]
            checks = {
                "singleRequest": not self.home_requests,
                "wirePress": bool(self._wire_packets)
                    and self._wire_packets[0]["payload"] == "0900000008",
                "releasedLatch": (vm.read(0x767), vm.read(0x768)) == (0, 0),
                "wrapper": self._at_wrapper(16, entries, 0x64, (0x3d8c1, 0x1420d)),
                "livePayload": vm.buffer_valid(payload, 2),
                "homePayload": (vm.read(payload), vm.read(payload + 1)) == (3, 0x8003),
            }
            failed = [name for name, passed in checks.items() if not passed]
            if failed:
                raise RuntimeError("display request is not the measured stock UART Back producer: "
                    + ", ".join(failed) + f"; frames={vm.frame_entry_words[-len(entries):]}")
            # The pressed-bit callback precedes the latch stores at 1c30b/1c30d.
            top, size = vm.frame_stack[-len(entries)]
            if tuple(vm.read(top - size + i) for i in (2, 3, 4)) != (0, BACK_BITMAP, 3):
                raise RuntimeError("Back did not originate in the parser's PB15 press branch")
            super()._dispatch(selector, call)
            self.home_requests.append(payload)
            return
        return super()._dispatch(selector, call)


def tap_back(live):
    """Return (action, PNG) after the retained MCU accepts the guest's Home draws.

    Does not change session phase or menu index. The caller publishes Home only
    after this function returns. No synthetic PIO, UART, or scene messages.
    """
    from stock_panel_session import (
        HOLD_MS, HOME_STATE, MENU_LABELS, MENU_MESSAGE, MENU_STATE, _display_dispatch,
        _key_bitmap, _selection, _ui_state,
    )

    vm = live.vm
    index = _selection(vm)
    if (live.key_packets is not None or _key_bitmap(vm) or _ui_state(vm) != MENU_STATE
            or (vm.read(0x663) >> 5 & 31) != HOME_STATE or index >= len(MENU_LABELS)
            or live.menu_highlight(live.mcu.panel.png(logical=True)) != MENU_LABELS[index]):
        raise ValueError("Back requires a rendered Main Menu with channel Home as its previous screen")
    press, first_call = live.now, len(vm.hle_calls)
    wire, keys = [], [0]
    dispatch = release = None
    with BackKeyContact(live.mcu) as contact:
        notice = _BackNotice(vm, wire)
        live.key_packets = wire
        try:
            contact.set_pressed(True)
            for _ in range(64):
                stop = live.tick(MENU_MESSAGE if dispatch is None else None)
                current = _key_bitmap(vm)
                if current != keys[-1]:
                    keys.append(current)
                if stop["reason"] == "message-dispatch-checkpoint":
                    dispatch = _display_dispatch(vm.hle_calls, stop, first_call,
                                                 live.mcu.replay_opcodes, MENU_MESSAGE)
                    if notice.home_requests != [dispatch["payload"]] or _ui_state(vm) != HOME_STATE:
                        raise RuntimeError("Back did not dispatch its original Home request")
                if (release is None and not contact.scanner_reads["low"]
                        and live.now - press >= 500):
                    raise RuntimeError("stock Back scanner did not sample the short contact")
                # A guest tick can advance past the nominal hold interval before
                # the display MCU reaches PB15 in its matrix scan.  Keep the
                # physical contact closed until the original scanner has sampled
                # the low level at least once; otherwise a real short press is
                # nondeterministically lost at the host scheduling boundary.
                if (release is None and contact.scanner_reads["low"]
                        and live.now >= press + HOLD_MS):
                    contact.set_pressed(False)
                    release = live.now
                if dispatch and release is not None and notice.freed == [BACK_BITMAP, 0]:
                    break
            else:
                raise RuntimeError(f"Back deadline: wire={wire}, guest={keys}, PIO={notice.freed}, "
                    f"scanner={contact.scanner_reads}, now={live.now}, press={press}, release={release}")

            draws = dispatch["drawingFrames"]
            png = live.wait_for_draw(draws[-1])
            if (keys != [0, BACK_BITMAP, 0] or not all(contact.scanner_reads.values())
                    or [r["payload"] for r in wire] != ["0900000008", "0900000000"]
                    or notice.sent != notice.freed or _key_bitmap(vm) or _ui_state(vm) != HOME_STATE
                    or not all(any(label in live.frames[i - 1] for i in draws)
                               for label in (b"Menu", b"Group"))):
                raise RuntimeError("Back lacks the exclusive release or completed channel Home redraw")
            return {"pressMilliseconds": press, "releaseMilliseconds": release,
                    "scannerReads": dict(contact.scanner_reads), "wirePackets": wire,
                    "guestKeyBitmaps": keys, "stockPioNoticesFreed": list(notice.freed),
                    "displayDispatch": dispatch}, png
        finally:
            notice.close()
            live.key_packets = None
